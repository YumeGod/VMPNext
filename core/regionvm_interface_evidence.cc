#include "precompiled.h"
#include "regionvm_interface_evidence.h"
#include "regionvm_pdb_signature.h"
#include "regionvm_report.h"
#include "regionvm_selection.h"
#include "regionvm_verify.h"

#include "../runtime/common.h"
#include "../runtime/crypto.h"
#include "objects.h"
#include "osutils.h"
#include "streams.h"
#include "files.h"
#include "processors.h"
#include "intel.h"
#include "pefile.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <set>
#include <utility>

namespace regionvm {
namespace {

using project_xml::Fail;

class InvalidEvidence : public std::runtime_error {
public:
	explicit InvalidEvidence(const char *reason) : std::runtime_error(reason) {}
};

void Require(bool valid, const char *reason)
{
	if (!valid)
		throw InvalidEvidence(reason);
}

enum class JsonKind { Null, Boolean, Number, String, Object, Array };

struct Json {
	JsonKind kind = JsonKind::Null;
	std::string text;
	std::map<std::string, Json> object;
	std::vector<Json> array;

	const Json &Member(const char *key) const
	{
		const auto member = object.find(key);
		Require(kind == JsonKind::Object && member != object.end(), "Evidence is missing a required JSON member");
		return member->second;
	}
	const std::string &String() const
	{
		Require(kind == JsonKind::String, "Evidence expected a JSON string");
		return text;
	}
	uint32_t Number() const
	{
		uint32_t value = 0;
		Require(kind == JsonKind::Number && project_xml::ParseUnsigned(text.c_str(), value), "Evidence expected an unsigned JSON integer");
		return value;
	}
	const std::vector<Json> &Elements() const
	{
		Require(kind == JsonKind::Array, "Evidence expected a JSON array");
		return array;
	}
};

void AppendCodepoint(std::string &text, uint32_t point)
{
	if (point <= 0x7f) {
		text += static_cast<char>(point);
		return;
	}
	unsigned tails = point < 0x800 ? 1 : point < 0x10000 ? 2 : 3;
	const unsigned lead = tails == 1 ? 0xc0 : tails == 2 ? 0xe0 : 0xf0;
	text += static_cast<char>(lead | (point >> (tails * 6)));
	while (tails) {
		--tails;
		text += static_cast<char>(0x80 | ((point >> (tails * 6)) & 0x3f));
	}
}

class JsonReader {
public:
	explicit JsonReader(const std::string &text) : text_(text) {}
	Json Parse();

private:
	char Peek() const { return position_ < text_.size() ? text_[position_] : '\0'; }
	bool Consume(char value);
	void Whitespace();
	void Literal(const char *literal);
	uint32_t HexWord();
	std::string String();
	std::string Number();
	Json Value(unsigned depth);
	const std::string &text_;
	size_t position_ = 0;
};

bool JsonReader::Consume(char value)
{
	if (Peek() != value)
		return false;
	++position_;
	return true;
}

void JsonReader::Whitespace()
{
	while (Peek() == ' ' || Peek() == '\t' || Peek() == '\r' || Peek() == '\n')
		++position_;
}

void JsonReader::Literal(const char *literal)
{
	const size_t size = std::strlen(literal);
	Require(text_.compare(position_, size, literal) == 0, "Invalid JSON literal in evidence");
	position_ += size;
}

uint32_t JsonReader::HexWord()
{
	uint32_t value = 0;
	for (unsigned index = 0; index < 4; ++index) {
		const char digit = Peek();
		uint32_t number;
		if (digit >= '0' && digit <= '9')
			number = digit - '0';
		else if (digit >= 'a' && digit <= 'f')
			number = digit - 'a' + 10;
		else if (digit >= 'A' && digit <= 'F')
			number = digit - 'A' + 10;
		else
			throw InvalidEvidence("Invalid JSON Unicode escape in evidence");
		value = value * 16 + number;
		++position_;
	}
	return value;
}

std::string JsonReader::String()
{
	Require(Consume('"'), "Expected a JSON string in evidence");
	std::string result;
	while (!Consume('"')) {
		const unsigned char byte = Peek();
		Require(byte >= 0x20, "Unterminated JSON string or invalid control byte in evidence");
		++position_;
		if (byte != '\\') {
			result += static_cast<char>(byte);
			continue;
		}
		const char escaped = Peek();
		Require(escaped != '\0', "Truncated JSON string escape in evidence");
		++position_;
		switch (escaped) {
		case '"': case '/': case '\\': result += escaped; break;
		case 'b': result += '\b'; break;
		case 'f': result += '\f'; break;
		case 'n': result += '\n'; break;
		case 'r': result += '\r'; break;
		case 't': result += '\t'; break;
		case 'u': {
			uint32_t point = HexWord();
			if (point >= 0xd800 && point <= 0xdbff) {
				Require(Consume('\\') && Consume('u'), "Incomplete Unicode surrogate pair in evidence");
				const uint32_t low = HexWord();
				Require(low >= 0xdc00 && low <= 0xdfff, "Invalid Unicode surrogate pair in evidence");
				point = 0x10000 + ((point - 0xd800) << 10) + (low - 0xdc00);
			}
			Require(point < 0xdc00 || point > 0xdfff, "Unpaired Unicode surrogate in evidence");
			AppendCodepoint(result, point);
			break;
		}
		default: throw InvalidEvidence("Invalid JSON string escape in evidence");
		}
	}
	return result;
}

std::string JsonReader::Number()
{
	const size_t start = position_;
	const auto digits = [&]() {
		const size_t first = position_;
		while (Peek() >= '0' && Peek() <= '9')
			++position_;
		Require(position_ != first, "Invalid JSON number in evidence");
	};
	Consume('-');
	if (!Consume('0'))
		digits();
	if (Consume('.'))
		digits();
	if (Consume('e') || Consume('E')) {
		if (!Consume('+'))
			Consume('-');
		digits();
	}
	return text_.substr(start, position_ - start);
}

Json JsonReader::Value(unsigned depth)
{
	Require(depth < 128, "Evidence JSON nesting exceeds the parser capacity");
	Whitespace();
	Json result;
	if (Consume('{')) {
		result.kind = JsonKind::Object;
		Whitespace();
		if (Consume('}'))
			return result;
		do {
			Whitespace();
			std::string key = String();
			Whitespace();
			Require(Consume(':'), "Invalid JSON object member in evidence");
			Require(result.object.emplace(std::move(key), Value(depth + 1)).second, "Repeated JSON object member in evidence");
			Whitespace();
		} while (Consume(','));
		Require(Consume('}'), "Unterminated JSON object in evidence");
	} else if (Consume('[')) {
		result.kind = JsonKind::Array;
		Whitespace();
		if (Consume(']'))
			return result;
		do {
			result.array.push_back(Value(depth + 1));
			Whitespace();
		} while (Consume(','));
		Require(Consume(']'), "Unterminated JSON array in evidence");
	} else if (Peek() == '"') {
		result.kind = JsonKind::String;
		result.text = String();
	} else if (Peek() == 'n') {
		Literal("null");
	} else if (Peek() == 't' || Peek() == 'f') {
		result.kind = JsonKind::Boolean;
		const bool value = Peek() == 't';
		Literal(value ? "true" : "false");
		result.text = value ? "true" : "false";
	} else {
		result.kind = JsonKind::Number;
		result.text = Number();
	}
	return result;
}

Json JsonReader::Parse()
{
	Json result = Value(0);
	Whitespace();
	Require(position_ == text_.size(), "Trailing content in evidence JSON");
	return result;
}

bool IsSha256(const std::string &digest)
{
	return digest.size() == 64 && std::all_of(digest.begin(), digest.end(), [](char c) {
		return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
	});
}

std::string RelativeFile(const std::string &directory, const std::string &name)
{
	Require(!name.empty() && name.front() != '/' && name.front() != '\\' && name.find(':') == std::string::npos &&
		name.find('\0') == std::string::npos, "Evidence artifact requires a relative file path");
	return os::CombinePaths(directory.c_str(), name.c_str());
}

std::string ReadManifest(FileStream &stream)
{
	std::string text;
	const uint64_t size = stream.Size();
	Require(size && size <= text.max_size(), "Invalid interface evidence manifest size");
	text.resize(static_cast<size_t>(size));
	for (size_t offset = 0; offset < text.size();) {
		const size_t bytes = stream.Read(&text[offset], std::min<size_t>(text.size() - offset, 64 * 1024));
		Require(bytes != 0, "Cannot read all held interface evidence manifest bytes");
		offset += bytes;
	}
#ifdef _WIN32
	Require(text.size() <= size_t(std::numeric_limits<int>::max()) &&
		MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0) > 0,
		"Evidence manifest is not valid UTF-8");
#endif
	return text;
}

void CheckDigest(AbstractStream &stream, const std::string &expected)
{
	std::string observed;
	Require(IsSha256(expected) && Sha256(stream, observed) && observed == expected, "Evidence artifact SHA-256 does not match its held bytes");
}

std::vector<InterfaceArtifactDigest> MatchReferences(const Json &references, const std::string &directory)
{
	std::set<std::pair<std::string, std::string>> seen;
	std::vector<InterfaceArtifactDigest> result;
	for (const Json &item : references.Elements()) {
		InterfaceArtifactDigest reference;
		reference.kind = item.Member("kind").String();
		reference.sha256 = item.Member("sha256").String();
		reference.version = item.Member("version").Number();
		const std::string file = RelativeFile(directory, item.Member("path").String());
		reference.resolved_path = file;
		Require(reference.version && !reference.kind.empty() && seen.emplace(reference.kind, file).second,
			"Evidence proof or fixture references are empty or repeated");
		FileStream stream;
		Require(stream.Open(file.c_str(), fmOpenRead | fmShareDenyWrite), "Cannot open a referenced evidence artifact");
		CheckDigest(stream, reference.sha256);
		result.push_back(std::move(reference));
	}
	return result;
}

struct ValueOrigin {
	SourceValueId entry;
	uint64_t offset = 0;
	uint64_t number = 0;
	bool constant = false;
	bool depends_on_address = false;

	bool Is(SourceValueId value, uint64_t displacement = 0) const { return entry == value && offset == displacement; }
};

void MergeValueOrigin(ValueOrigin &joined, const ValueOrigin &incoming)
{
	if (!incoming.Is(joined.entry, joined.offset))
		joined.entry = {};
	joined.constant &= incoming.constant && joined.number == incoming.number;
	joined.depends_on_address |= incoming.depends_on_address;
}

struct StackByteOrigin {
	ValueOrigin value;
	uint16_t width = 0;
	uint16_t index = 0;
	uint32_t definition_rva = 0;
};

using StackOrigins = std::map<int64_t, StackByteOrigin>;

struct SRetXmmOrigin {
	ValueOrigin low;
	ValueOrigin high;
};

struct SRetState {
	std::array<ValueOrigin, 16> registers;
	std::array<ValueOrigin, static_cast<size_t>(SourceFlag::Count)> flags;
	ValueOrigin rflags_rest;
	std::array<SRetXmmOrigin, 16> xmm;
	StackOrigins stack;
};

void MergeSRetState(SRetState &joined, const SRetState &incoming)
{
	for (size_t index = 0; index < joined.registers.size(); ++index)
		MergeValueOrigin(joined.registers[index], incoming.registers[index]);
	for (size_t index = 0; index < joined.flags.size(); ++index)
		MergeValueOrigin(joined.flags[index], incoming.flags[index]);
	MergeValueOrigin(joined.rflags_rest, incoming.rflags_rest);
	for (size_t index = 0; index < joined.xmm.size(); ++index) {
		MergeValueOrigin(joined.xmm[index].low, incoming.xmm[index].low);
		MergeValueOrigin(joined.xmm[index].high, incoming.xmm[index].high);
	}
	for (auto byte = joined.stack.begin(); byte != joined.stack.end();) {
		const auto other = incoming.stack.find(byte->first);
		if (other == incoming.stack.end()) {
			byte = joined.stack.erase(byte);
			continue;
		}
		auto &cell = byte->second;
		MergeValueOrigin(cell.value, other->second.value);
		if (cell.width != other->second.width || cell.index != other->second.index)
			cell.width = 0;
		if (cell.definition_rva != other->second.definition_rva)
			cell.definition_rva = 0;
		++byte;
	}
}

int64_t SignedStackOffset(uint64_t offset)
{
	return offset <= INT64_MAX ? static_cast<int64_t>(offset) : -1 - static_cast<int64_t>(~offset);
}

bool LocalStackRange(int64_t start, uint64_t bytes, int64_t rsp)
{
	return start >= rsp && start < 0 && bytes <= uint64_t(0) - uint64_t(start);
}

bool Win64OwnedStackRange(int64_t start, uint64_t bytes, int64_t rsp)
{
	// Home space belongs to the callee during the call. The return address and incoming stack arguments do not.
	return LocalStackRange(start, bytes, rsp) || (start >= 8 && start < 40 && bytes <= uint64_t(40 - start));
}

bool ReadStackOrigin(const StackOrigins &stack, int64_t start, uint64_t bytes, ValueOrigin &value, uint32_t *definition_rva = nullptr)
{
	auto byte = stack.lower_bound(start);
	for (uint64_t index = 0; index < bytes; ++index, ++byte) {
		if (byte == stack.end() || byte->first != start + static_cast<int64_t>(index))
			return false;
		const auto &cell = byte->second;
		if (definition_rva && !index)
			*definition_rva = cell.definition_rva;
		if (definition_rva && *definition_rva != cell.definition_rva)
			*definition_rva = 0;
		if (index == 0)
			value = cell.value;
		else
			MergeValueOrigin(value, cell.value);
		// A partial or overlapping access keeps the taint, but cannot reconstruct the complete stored value.
		if (cell.width != bytes || cell.index != index) {
			value.entry = {};
			value.constant = false;
			if (definition_rva)
				*definition_rva = 0;
		}
	}
	return true;
}

void WriteStackOrigin(StackOrigins &stack, int64_t start, uint16_t bytes, const ValueOrigin &value, uint32_t definition_rva = 0)
{
	for (uint16_t index = 0; index < bytes; ++index)
		stack[start + index] = {value, bytes, index, definition_rva};
}

uint64_t OriginBitMask(uint16_t width)
{
	return width == 64 ? UINT64_MAX : (uint64_t(1) << width) - 1;
}

ValueOrigin EvaluateValueOrigin(const SourceRegionIR &region, const SourceValue &node, const std::vector<ValueOrigin> &values)
{
	const auto &inputs = node.operands;
	ValueOrigin result;
	result.depends_on_address = std::any_of(inputs.begin(), inputs.end(), [&](SourceValueId id) {
		return values[id.index].depends_on_address;
	});
	if (node.bits == 64 && (node.operation == SourceOp::Add || node.operation == SourceOp::Subtract) &&
		(inputs.size() == 2 || (inputs.size() == 3 && values[inputs[2].index].constant && values[inputs[2].index].number == 0))) {
		const bool subtract = node.operation == SourceOp::Subtract;
		const size_t literal = !subtract && values[inputs[0].index].constant ? 0 : 1;
		const auto &base = values[inputs[1 - literal].index];
		const auto &displacement = values[inputs[literal].index];
		if (base.entry.valid() && displacement.constant) {
			result.entry = base.entry;
			result.offset = subtract ? base.offset - displacement.number : base.offset + displacement.number;
		}
	}
	if (node.operation == SourceOp::ImageAddress || node.operation == SourceOp::Undefined)
		return result;
	std::vector<SourceRuntimeBits> arguments;
	for (const auto id : inputs) {
		const auto &value = values[id.index];
		if (!value.constant)
			return result;
		const uint16_t width = region.values[id.index].bits;
		arguments.emplace_back(width, value.number, OriginBitMask(width));
	}
	SourceRuntimeBits calculated;
	if (EvaluateSourceValue(node, arguments, 0, 0, calculated) && calculated.defined_mask == OriginBitMask(node.bits)) {
		result.constant = true;
		result.number = calculated.value;
	}
	return result;
}

template <typename VisitEffect>
bool WalkSourceOrigins(const SourceRegionIR &region, const SourceBlock &block, std::vector<ValueOrigin> &values, VisitEffect visit_effect)
{
	size_t next_effect = 0;
	for (const SourceValueId value : block.values) {
		const auto &node = region.values[value.index];
		while (next_effect < block.effects.size() && region.effects[block.effects[next_effect].index].point.position <= node.point.position) {
			if (!visit_effect(region.effects[block.effects[next_effect++].index]))
				return false;
		}
		values[value.index] = EvaluateValueOrigin(region, node, values);
	}
	while (next_effect < block.effects.size()) {
		if (!visit_effect(region.effects[block.effects[next_effect++].index]))
			return false;
	}
	return true;
}

class SRetCalleeTrace {
public:
	SRetCalleeTrace(const SourceAnalysis &source, const SourceRegionIR &region, uint32_t size)
		: source_(source), region_(region), entry_(region.entries.front().state), buffer_(entry_.registers[regECX]),
		stack_(entry_.registers[regESP]), size_(size), values_(region.values.size()) {}
	SRetCalleeEvidence Run(const RegionOwnershipPlan &ownership);

private:
	bool Step(const SourceBlock &block, SRetState &state);
	void Effect(const SourceInstruction &instruction, const SourceEffect &effect, int64_t rsp, SRetState &state);
	bool Copy(const SourceInstruction &instruction, int64_t rsp, SRetState &state);
	bool Return(const SourceBlock &block, const SRetState &state);
	void UnprovedEffect(uint32_t rva) { if (!unproved_effect_) unproved_effect_ = rva; }

	const SourceAnalysis &source_;
	const SourceRegionIR &region_;
	const SourceState &entry_;
	const SourceValueId buffer_;
	const SourceValueId stack_;
	const uint32_t size_;
	std::vector<ValueOrigin> values_;
	SRetCalleeEvidence result_;
	uint32_t unproved_effect_ = 0;
};

void SRetCalleeTrace::Effect(const SourceInstruction &instruction, const SourceEffect &effect, int64_t rsp, SRetState &state)
{
	const auto address = effect.address.valid() ? values_[effect.address.index] : ValueOrigin();
	const uint16_t bytes = effect.contract.width / 8;
	const int64_t start = SignedStackOffset(address.offset);
	const bool pushed = instruction.opcode == cmPush && bytes == 8 && rsp >= INT64_MIN + 8 && start == rsp - 8;
	const bool on_stack = address.entry == stack_ && (pushed || Win64OwnedStackRange(start, bytes, rsp));
	if (effect.kind == SourceEffectKind::Load) {
		ValueOrigin loaded;
		const bool original_return = instruction.opcode == cmRet && bytes == 8 && address.Is(stack_);
		if (!original_return && (!on_stack || !ReadStackOrigin(state.stack, start, bytes, loaded))) {
			UnprovedEffect(instruction.rva);
			loaded.depends_on_address = true;
		}
		for (const auto &outcome : effect.outcomes) {
			if (outcome.kind == SourceOutcome::Normal)
				values_[outcome.results.front().index] = loaded;
		}
		return;
	}
	if (effect.kind == SourceEffectKind::Store && effect.arguments.size() == 1) {
		const auto &written = values_[effect.arguments.front().index];
		if (on_stack) {
			WriteStackOrigin(state.stack, start, bytes, written);
			return;
		}
		if (address.entry == buffer_ && address.offset < size_ && bytes <= size_ - address.offset && !written.depends_on_address) {
			result_.buffer_write_rvas.push_back(instruction.rva);
			return;
		}
	}
	UnprovedEffect(instruction.rva);
	state.stack.clear();
}

bool SRetCalleeTrace::Copy(const SourceInstruction &instruction, int64_t rsp, SRetState &state)
{
	const auto prefix_end = instruction.bytes.begin() + instruction.opcode_offset;
	const auto &direction = state.flags[static_cast<size_t>(SourceFlag::Direction)];
	const auto count = state.registers[regECX];
	const uint16_t width = instruction.operands[0].width;
	if (instruction.opcode != cmMovs || instruction.prefix != cmRep || !direction.constant || direction.number ||
		!count.constant || (width != 8 && width != 16 && width != 32 && width != 64) ||
		std::find(instruction.bytes.begin(), prefix_end, 0x67) != prefix_end ||
		instruction.segment == segFS || instruction.segment == segGS || count.number > size_ / (width / 8))
		return false;
	if (!count.number)
		return true;
	const uint32_t bytes = static_cast<uint32_t>(count.number * (width / 8));
	auto &from = state.registers[regESI];
	auto &to = state.registers[regEDI];
	const int64_t offset = SignedStackOffset(from.offset);
	ValueOrigin copied;
	if (from.entry != stack_ || !LocalStackRange(offset, bytes, rsp) || !ReadStackOrigin(state.stack, offset, bytes, copied) ||
		copied.depends_on_address || to.entry != buffer_ || to.offset >= size_ || bytes > size_ - to.offset)
		return false;
	result_.buffer_write_rvas.push_back(instruction.rva);
	result_.buffer_copies.push_back({instruction.rva, offset, static_cast<uint32_t>(to.offset), bytes});
	from.offset += bytes;
	to.offset += bytes;
	state.registers[regECX].number = 0;
	return true;
}

bool SRetCalleeTrace::Return(const SourceBlock &block, const SRetState &state)
{
	if (!state.registers[regEAX].Is(buffer_))
		return false;
	const uint32_t rva = block.origin.instruction_rva;
	const auto &direction = state.flags[static_cast<size_t>(SourceFlag::Direction)];
	if (!direction.constant || direction.number || !state.registers[regESP].Is(stack_, 8))
		UnprovedEffect(rva);
	for (uint8_t reg : {regEBX, regEBP, regESI, regEDI, regR12, regR13, regR14, regR15}) {
		if (!state.registers[reg].Is(entry_.registers[reg]))
			UnprovedEffect(rva);
	}
	if (region_.tracks_xmm) {
		for (size_t reg = 6; reg < state.xmm.size(); ++reg) {
			if (!state.xmm[reg].low.Is(entry_.xmm[reg].low) || !state.xmm[reg].high.Is(entry_.xmm[reg].high))
				UnprovedEffect(rva);
		}
	}
	result_.return_rvas.push_back(rva);
	return true;
}

bool SRetCalleeTrace::Step(const SourceBlock &block, SRetState &state)
{
	const SourceInstruction &instruction = source_.instructions.at(block.origin.instruction_rva);
	const auto &stack = state.registers[regESP];
	const int64_t rsp = SignedStackOffset(stack.offset);
	if (stack.entry != stack_ || rsp > 0)
		return false;
	// Source lifting represents REP as a virtual loop. Advance its native successor only after proving the whole copy.
	if (instruction.prefix == cmRep)
		return Copy(instruction, rsp, state);
	for (size_t index = 0; index < state.registers.size(); ++index)
		values_[block.input.registers[index].index] = state.registers[index];
	for (size_t index = 0; index < state.flags.size(); ++index)
		values_[block.input.flags[index].index] = state.flags[index];
	values_[block.input.rflags_rest.index] = state.rflags_rest;
	if (region_.tracks_xmm) {
		for (size_t reg = 0; reg < state.xmm.size(); ++reg) {
			values_[block.input.xmm[reg].low.index] = state.xmm[reg].low;
			values_[block.input.xmm[reg].high.index] = state.xmm[reg].high;
		}
	}
	WalkSourceOrigins(region_, block, values_, [&](const SourceEffect &effect) {
		Effect(instruction, effect, rsp, state);
		return true;
	});
	for (const SourceEdgeId edge_id : block.outgoing) {
		const auto &edge = region_.edges[edge_id.index];
		if (edge.guard.valid() && values_[edge.guard.index].depends_on_address)
			UnprovedEffect(instruction.rva);
	}
	for (size_t index = 0; index < state.registers.size(); ++index)
		state.registers[index] = values_[block.output.registers[index].index];
	for (size_t index = 0; index < state.flags.size(); ++index)
		state.flags[index] = values_[block.output.flags[index].index];
	state.rflags_rest = values_[block.output.rflags_rest.index];
	if (region_.tracks_xmm) {
		for (size_t reg = 0; reg < state.xmm.size(); ++reg) {
			state.xmm[reg].low = values_[block.output.xmm[reg].low.index];
			state.xmm[reg].high = values_[block.output.xmm[reg].high.index];
		}
	}
	if (instruction.opcode == cmRet)
		return Return(block, state);
	const auto &next_stack = state.registers[regESP];
	if (next_stack.entry != stack_ || SignedStackOffset(next_stack.offset) > 0)
		return false;
	state.stack.erase(state.stack.begin(), state.stack.lower_bound(SignedStackOffset(next_stack.offset)));
	return true;
}

SRetCalleeEvidence SRetCalleeTrace::Run(const RegionOwnershipPlan &ownership)
{
	struct BlockWork {
		const SourceBlock *block = nullptr;
		std::vector<uint32_t> successors;
		size_t pending = 0;
		bool reached = false;
		SRetState input;
	};
	std::map<uint32_t, BlockWork> blocks;
	for (const SourceBlock &block : region_.blocks) {
		if (!block.origin.substep)
			blocks[block.origin.instruction_rva].block = &block;
	}
	for (const RegionControlEdge &edge : ownership.edges) {
		if (edge.source_region == region_.region_id && edge.kind == RegionEdgeKind::PrivateControl) {
			blocks.at(edge.source.from_rva).successors.push_back(edge.source.target_rva);
			++blocks.at(edge.source.target_rva).pending;
		}
	}
	const uint32_t entry_rva = region_.entries.front().rva;
	auto &first = blocks.at(entry_rva);
	result_.unproved_rva = entry_rva;
	if (first.pending)
		return result_;
	for (size_t reg = 0; reg < first.input.registers.size(); ++reg) {
		auto &value = first.input.registers[reg];
		value.entry = entry_.registers[reg];
		value.depends_on_address = value.entry == buffer_ || value.entry == stack_;
	}
	if (region_.tracks_xmm) {
		for (size_t reg = 0; reg < first.input.xmm.size(); ++reg) {
			first.input.xmm[reg].low.entry = entry_.xmm[reg].low;
			first.input.xmm[reg].high.entry = entry_.xmm[reg].high;
		}
	}
	first.input.flags[static_cast<size_t>(SourceFlag::Direction)].constant = true;
	first.reached = true;
	std::vector<uint32_t> ready{entry_rva};
	for (size_t next = 0; next < ready.size(); ++next) {
		const uint32_t rva = ready[next];
		auto &current = blocks.at(rva);
		SRetState state = std::move(current.input);
		if (!Step(*current.block, state)) {
			result_.unproved_rva = rva;
			return result_;
		}
		for (uint32_t successor : current.successors) {
			auto &target = blocks.at(successor);
			if (target.reached)
				MergeSRetState(target.input, state);
			else
				target.input = state;
			target.reached = true;
			if (!--target.pending)
				ready.push_back(successor);
		}
	}
	result_.same_return_pointer = ready.size() == blocks.size() && !result_.return_rvas.empty();
	result_.confined_buffer_effects = result_.same_return_pointer && !unproved_effect_ && !result_.buffer_write_rvas.empty();
	result_.unproved_rva = result_.confined_buffer_effects ? 0 : unproved_effect_ ? unproved_effect_ : entry_rva;
	return result_;
}

SRetCalleeEvidence InspectSRetCallee(PEArchitecture &image, const std::string &digest, uint32_t entry_rva, uint32_t bytes)
{
	SRetCalleeEvidence result;
	result.unproved_rva = entry_rva;
	SourceImageSnapshot snapshot;
	ProjectError error;
	if (!CaptureSourceImage(image, snapshot, error) || snapshot.input_sha256 != digest)
		return result;
	// Callee evidence binds the DLL and PDB, so an adjacent MAP supplies no roots.
	snapshot.map_bytes.clear();
	snapshot.map_sha256.clear();
	SelectionPlan selection;
	SelectedMember member;
	member.rva = entry_rva;
	member.address = image.image_base() + entry_rva;
	member.region_id = "sret-callee";
	selection.members.push_back(member);
	SourceAnalysis source;
	RegionOwnershipPlan ownership;
	if (!AnalyzeSourceImage(image, snapshot, selection, std::vector<EffectiveMemberSelection>(1), source, error) ||
		!BuildRegionOwnership(source, selection, ownership, error) || !ownership.cycles.empty() || ownership.public_entries.size() != 1)
		return result;
	for (const RegionControlEdge &edge : ownership.edges) {
		if (edge.source_region == member.region_id && edge.kind != RegionEdgeKind::PrivateControl && edge.kind != RegionEdgeKind::Return) {
			result.unproved_rva = edge.source.from_rva;
			return result;
		}
	}
	std::vector<SourceRegionIR> regions;
	if (!LiftSourceRegions(source, ownership, regions, error, SourceLiftMode::ScalarXmm) || regions.size() != 1)
		return result;
	const SourceRegionIR &region = regions.front();
	if (VerifySourceStructure(region, ownership, source).status != SourceVerificationStatus::VerifiedStructure ||
		region.entries.size() != 1 || region.entries.front().rva != entry_rva)
		return result;
	return SRetCalleeTrace(source, region, bytes).Run(ownership);
}

bool CallbackFloat(InterfaceType type)
{
	return type == InterfaceType::F32 || type == InterfaceType::F64;
}

bool CallbackScalar(InterfaceType type)
{
	return CallbackFloat(type) || type == InterfaceType::I8 || type == InterfaceType::U8 ||
		type == InterfaceType::I16 || type == InterfaceType::U16 || type == InterfaceType::I32 || type == InterfaceType::U32 ||
		type == InterfaceType::I64 || type == InterfaceType::U64;
}

// The actual target is left unresolved in the source graph until the call operand is proved from the entry ABI.
bool BuildSynchronousWrapper(const SourceAnalysis &source, uint32_t entry, RegionOwnershipPlan &ownership,
	SynchronousCalleeEvidence &proof, bool needs_callback)
{
	const std::string region = "synchronous-callback-callee";
	std::map<uint32_t, std::vector<const SourceControlEdge *>> outgoing;
	for (const auto &edge : source.edges)
		outgoing[edge.from_rva].push_back(&edge);
	std::set<uint32_t> entries;
	for (const auto &root : source.roots) {
		if (root.is_code && root.function_entry)
			entries.insert(root.rva);
	}
	RegionEntry public_entry;
	public_entry.rva = entry;
	public_entry.region_id = region;
	ownership.public_entries.push_back(std::move(public_entry));
	for (uint32_t pc = entry;;) {
		const auto found = source.instructions.find(pc);
		const auto native_edges = outgoing.find(pc);
		if (found == source.instructions.end() || native_edges == outgoing.end() || (pc != entry && entries.count(pc)) ||
			!ownership.instructions.emplace(pc, OwnedSourceInstruction{region, {entry}}).second)
			return false;
		const auto &instruction = found->second;
		const uint64_t end = uint64_t(pc) + instruction.bytes.size();
		// This wrapper proof has only normal continuations. Language handlers need their own effect proof.
		for (const auto &handler : source.exception_handlers) {
			if ((pc < handler.function_end_rva && end > handler.function_begin_rva) ||
				std::any_of(handler.scopes.begin(), handler.scopes.end(), [&](const SourceExceptionScope &scope) {
					return pc == scope.filter_rva || pc == scope.handler_rva;
				})) {
				proof.exception_rva = pc;
				return false;
			}
		}
		const auto &edges = native_edges->second;
		if (instruction.opcode == cmRet) {
			if ((proof.call_rva != 0) != needs_callback || edges.size() != 1 || edges.front()->kind != SourceEdgeKind::Return ||
				instruction.operands[0].native_kind)
				return false;
			ownership.edges.push_back({*edges.front(), RegionEdgeKind::Return, region, {}, false});
			ownership.accepted = true;
			return true;
		}
		const auto continuation = std::find_if(edges.begin(), edges.end(), [&](const SourceControlEdge *edge) {
			return edge->has_target && edge->target_rva == uint64_t(pc) + instruction.bytes.size() &&
				edge->kind == (instruction.opcode == cmCall ? SourceEdgeKind::CallContinuation : SourceEdgeKind::Fallthrough);
		});
		if (continuation == edges.end())
			return false;
		if (instruction.opcode == cmCall) {
			const auto indirect = std::find_if(edges.begin(), edges.end(), [](const SourceControlEdge *edge) {
				return edge->kind == SourceEdgeKind::IndirectCall && !edge->has_target;
			});
			const auto &operand = instruction.operands[0];
			if (!needs_callback || proof.call_rva || edges.size() != 2 || indirect == edges.end() ||
				(operand.native_kind != otRegistr && !(operand.native_kind & otMemory)) ||
				operand.width != 64 || instruction.options & roFar)
				return false;
			proof.call_rva = pc;
			proof.continuation_rva = (*continuation)->target_rva;
			ownership.edges.push_back({**indirect, RegionEdgeKind::ExternalCall, region, {}, false});
		} else if (edges.size() != 1) {
			return false;
		}
		ownership.edges.push_back({**continuation, RegionEdgeKind::PrivateControl, region, region, false});
		pc = (*continuation)->target_rva;
	}
}

bool IsIncomingScalarSlot(const Win64CallShape &shape, int64_t start, uint16_t bytes)
{
	if (start < 40)
		return false;
	const auto position = uint64_t(start - 8) / 8;
	if (position >= shape.arguments.size())
		return false;
	const auto &slot = shape.arguments[position];
	const int64_t entry_offset = int64_t(slot.stack_offset) + 8;
	return slot.location == Win64ArgumentLocation::StackSlot && start >= entry_offset && start - entry_offset + bytes <= slot.width / 8;
}

bool ProveSynchronousWrapper(const SourceAnalysis &source, const SourceRegionIR &region, const Win64CallShape &shape,
	const Win64CallShape *callback, uint32_t callback_argument, SynchronousCalleeEvidence &proof)
{
	const unsigned argument_registers[] = {regECX, regEDX, regR8, regR9};
	const uint8_t nonvolatile[] = {regEBX, regEBP, regESI, regEDI, regR12, regR13, regR14, regR15};
	const auto direction = static_cast<size_t>(SourceFlag::Direction);
	const SourceState &entry = region.entries.front().state;
	const auto frame_record = std::find_if(source.function_ranges.begin(), source.function_ranges.end(), [&](const SourceFunctionRange &range) {
		return range.begin_rva == region.entries.front().rva && !range.unwind_flags && range.fixed_frame_bytes != 0;
	});
	const SourceValueId stack = entry.registers[regESP];
	const SourceValueId function = callback ? entry.registers[argument_registers[callback_argument]] : SourceValueId();
	std::vector<ValueOrigin> values(region.values.size());
	StackOrigins slots;
	std::map<SourceValueId, uint32_t> borrow_entries;
	for (uint32_t index = 0; index < shape.arguments.size(); ++index) {
		const auto &slot = shape.arguments[index];
		if (slot.type == InterfaceType::Pointer) {
			if (slot.location != Win64ArgumentLocation::IntegerRegister)
				return false;
			borrow_entries.emplace(entry.registers[argument_registers[slot.register_index]], index);
		}
		if (slot.location == Win64ArgumentLocation::StackSlot)
			WriteStackOrigin(slots, int64_t(slot.stack_offset) + 8, slot.width / 8, {});
	}
	for (SourceValueId reg : entry.registers) {
		values[reg.index].entry = reg;
		values[reg.index].depends_on_address = reg == function || reg == stack || borrow_entries.count(reg);
	}
	const auto find_borrow = [&](const ValueOrigin &value, SynchronousBorrowPointer &pointer) {
		const auto argument = borrow_entries.find(value.entry);
		if (argument == borrow_entries.end() || value.offset > UINT32_MAX)
			return false;
		pointer = {argument->second, static_cast<uint32_t>(value.offset)};
		return true;
	};
	for (const auto &reg : entry.xmm) {
		values[reg.low.index].entry = reg.low;
		values[reg.high.index].entry = reg.high;
	}
	values[entry.flags[direction].index].constant = true;
	const SourceEffect *push = nullptr;
	bool normal_return = false;
	bool preserves_nonvolatile = true;
	for (const SourceBlock &block : region.blocks) {
		const auto &instruction = source.instructions.at(block.origin.instruction_rva);
		for (const SourcePhi &phi : block.phis) {
			if (phi.incoming.size() != 1)
				return false;
			values[phi.value.index] = values[phi.incoming.front().value.index];
		}
		const auto &frame = values[block.input.registers[regESP].index];
		const int64_t frame_offset = SignedStackOffset(frame.offset);
		if (frame.entry != stack || frame_offset > 0)
			return false;
		const auto process_effect = [&](const SourceEffect &effect) {
			if (!effect.address.valid())
				return false;
			const auto &address = values[effect.address.index];
			if (!callback || effect.kind != SourceEffectKind::UnboundCall || effect.origin.instruction_rva != proof.call_rva || !push ||
				proof.effect != uint32_t(-1) || !address.Is(function))
				return false;
			const auto &rsp = values[effect.call_state.registers[regESP].index];
			const auto &df = values[effect.call_state.flags[direction].index];
			const auto offset = SignedStackOffset(rsp.offset);
			if (rsp.entry != stack || offset > -40 || offset < INT32_MIN || (offset + 8) % 16 || !df.constant || df.number ||
				!LocalStackRange(offset, callback->outgoing_bytes, frame_offset) ||
				!values[push->address.index].Is(stack, rsp.offset - 8))
				return false;
			proof.call_arguments.resize(callback->arguments.size());
			for (uint32_t index = 0; index < callback->arguments.size(); ++index) {
				const auto &slot = callback->arguments[index];
				if (slot.type == InterfaceType::Pointer) {
					SynchronousBorrowPointer pointer;
					if (slot.location != Win64ArgumentLocation::IntegerRegister ||
						!find_borrow(values[effect.call_state.registers[argument_registers[slot.register_index]].index], pointer))
						return false;
					proof.callback_borrows.emplace(index, pointer);
					continue;
				}
				if (slot.location == Win64ArgumentLocation::StackSlot) {
					ValueOrigin argument;
					auto &witness = proof.call_arguments[index];
					if (!ReadStackOrigin(slots, offset + slot.stack_offset, slot.width / 8, argument, &witness.definition_rva) ||
						!witness.definition_rva || argument.depends_on_address)
						return false;
					witness.machine_write_width = slot.width;
					continue;
				}
				const auto argument = slot.location == Win64ArgumentLocation::VectorRegister ?
					effect.call_state.xmm[slot.register_index].low : effect.call_state.registers[argument_registers[slot.register_index]];
				if (values[argument.index].depends_on_address)
					return false;
			}
			values[block.output.registers[regESP].index] = rsp;
			values[block.output.flags[direction].index] = df;
			for (uint8_t reg : nonvolatile)
				values[block.output.registers[reg].index] = values[effect.call_state.registers[reg].index];
			for (size_t reg = 6; reg < entry.xmm.size(); ++reg) {
				values[block.output.xmm[reg].low.index] = values[effect.call_state.xmm[reg].low.index];
				values[block.output.xmm[reg].high.index] = values[effect.call_state.xmm[reg].high.index];
			}
			// The inner callee owns its home space and outgoing argument copies during the call.
			slots.erase(slots.lower_bound(offset), slots.lower_bound(offset + callback->outgoing_bytes));
			proof.stack_offset = offset;
			proof.effect = effect.id.index;
			return true;
		};
		const auto process_memory = [&](const SourceEffect &effect) {
			if (effect.kind == SourceEffectKind::UnboundCall)
				return process_effect(effect);
			if (effect.kind == SourceEffectKind::IntegerDivide && !callback) {
				if (std::any_of(effect.arguments.begin(), effect.arguments.end(), [&](SourceValueId id) {
					return values[id.index].depends_on_address;
				}))
					return false;
				if (frame_record == source.function_ranges.end() || instruction.rva < frame_record->prologue_end_rva ||
					frame_offset != -static_cast<int64_t>(frame_record->fixed_frame_bytes))
					return false;
				proof.unwind_divides.insert(effect.id);
				return true;
			}
			if (!effect.address.valid())
				return false;
			const auto width = effect.contract.width;
			const uint16_t bytes = width / 8;
			if (!bytes || width > 64 || width % 8)
				return false;
			const auto &address = values[effect.address.index];
			if (address.entry != stack) {
				if (instruction.opcode == cmRet || instruction.opcode == cmCall || instruction.opcode == cmPush)
					return false;
				SynchronousBorrowPointer pointer;
				const bool read = effect.kind == SourceEffectKind::Load;
				const bool write = effect.kind == SourceEffectKind::Store && effect.arguments.size() == 1 &&
					!values[effect.arguments.front().index].depends_on_address;
				return (read || write) && find_borrow(address, pointer) &&
					proof.borrowed_accesses.emplace(effect.id, SynchronousBorrowAccess{pointer, bytes}).second;
			}
			const int64_t offset = SignedStackOffset(address.offset);
			const bool owned = Win64OwnedStackRange(offset, bytes, frame_offset);
			if (effect.kind == SourceEffectKind::Load) {
				if (instruction.opcode == cmRet) {
					if (offset || bytes != 8)
						return false;
				} else {
					ValueOrigin loaded;
					if ((!owned && !IsIncomingScalarSlot(shape, offset, bytes)) || !ReadStackOrigin(slots, offset, bytes, loaded))
						return false;
					for (const auto &outcome : effect.outcomes) {
						if (outcome.kind == SourceOutcome::Normal)
							values[outcome.results.front().index] = loaded;
					}
				}
			} else if (effect.kind == SourceEffectKind::Store && effect.arguments.size() == 1) {
				if (instruction.opcode == cmCall) {
					const auto &destination = region.values[effect.arguments.front().index];
					if (!callback || push || bytes != 8 || destination.operation != SourceOp::ImageAddress ||
						destination.immediate != proof.continuation_rva)
						return false;
					push = &effect;
				} else {
					const bool pushed = instruction.opcode == cmPush && bytes == 8 && frame_offset >= INT64_MIN + 8 && offset == frame_offset - 8;
					if (!owned && !pushed)
						return false;
					WriteStackOrigin(slots, offset, bytes, values[effect.arguments.front().index], instruction.rva);
				}
			} else {
				return false;
			}
			return proof.stack_offsets.emplace(effect.id, offset).second;
		};
		if (!WalkSourceOrigins(region, block, values, process_memory))
			return false;
		for (uint8_t reg : nonvolatile)
			preserves_nonvolatile &= values[block.output.registers[reg].index].Is(entry.registers[reg]);
		for (size_t reg = 6; reg < entry.xmm.size(); ++reg) {
			preserves_nonvolatile &= values[block.output.xmm[reg].low.index].Is(entry.xmm[reg].low) &&
				values[block.output.xmm[reg].high.index].Is(entry.xmm[reg].high);
		}
		if (instruction.opcode != cmRet) {
			const auto &next = values[block.output.registers[regESP].index];
			const auto next_offset = SignedStackOffset(next.offset);
			if (next.entry != stack || next_offset > 0)
				return false;
			slots.erase(slots.begin(), slots.lower_bound(next_offset));
		}
	}
	for (const SourceExit &exit : region.exits) {
		if (exit.kind == SourceExitKind::Fault)
			continue;
		const auto &df = values[exit.state.flags[direction].index];
		const auto returned = CallbackFloat(shape.returns) ? exit.state.xmm[0].low : exit.state.registers[regEAX];
		if (exit.kind != SourceExitKind::Return || normal_return || !df.constant || df.number ||
			!values[exit.state.registers[regESP].index].Is(stack, 8) || values[returned.index].depends_on_address)
			return false;
		for (uint8_t reg : nonvolatile) {
			if (!values[exit.state.registers[reg].index].Is(entry.registers[reg]))
				return false;
		}
		for (size_t reg = 6; reg < entry.xmm.size(); ++reg) {
			if (!values[exit.state.xmm[reg].low.index].Is(entry.xmm[reg].low) ||
				!values[exit.state.xmm[reg].high.index].Is(entry.xmm[reg].high))
				return false;
		}
		normal_return = true;
	}
	if (preserves_nonvolatile && frame_record != source.function_ranges.end() && (!callback ||
		(proof.call_rva >= frame_record->prologue_end_rva && proof.stack_offset == -static_cast<int64_t>(frame_record->fixed_frame_bytes))))
		proof.fixed_frame_bytes = frame_record->fixed_frame_bytes;
	else if (!proof.unwind_divides.empty())
		return false;
	return normal_return && (!callback || proof.effect != uint32_t(-1));
}

SynchronousCalleeEvidence InspectSynchronousCallee(PEArchitecture &image, const std::string &digest, uint32_t entry,
	const InterfaceSignature &signature, const CompilerCallbackSignature *callback)
{
	if (signature.var_args || signature.sret_bytes || !CallbackScalar(signature.returns) ||
		std::any_of(signature.arguments.begin(), signature.arguments.end(), [callback](const InterfaceArgument &arg) {
			return !(callback && arg.type == InterfaceType::FunctionPointer) && arg.type != InterfaceType::Pointer && !CallbackScalar(arg.type);
		}))
		return {};
	if (callback && (callback->argument >= 4 || callback->argument >= signature.arguments.size() ||
		callback->signature.var_args || callback->signature.sret_bytes || !CallbackScalar(callback->signature.returns) ||
		std::any_of(callback->signature.arguments.begin(), callback->signature.arguments.end(), [](const InterfaceArgument &arg) {
			return arg.type != InterfaceType::Pointer && !CallbackScalar(arg.type);
		})))
		return {};
	SourceImageSnapshot snapshot;
	ProjectError error;
	Win64CallShape shape, callback_shape;
	if (!NormalizeWin64Signature(signature, nullptr, shape, error) ||
		(callback && !NormalizeWin64Signature(callback->signature, nullptr, callback_shape, error)) ||
		!CaptureSourceImage(image, snapshot, error) || snapshot.input_sha256 != digest)
		return {};
	snapshot.map_bytes.clear();
	snapshot.map_sha256.clear();
	SourceAnalysis source;
	const SelectionPlan selection;
	RegionOwnershipPlan ownership;
	SynchronousCalleeEvidence proof;
	std::vector<SourceRegionIR> regions;
	if (!AnalyzeSourceImage(image, snapshot, selection, {}, source, error) || !BuildSynchronousWrapper(source, entry, ownership, proof, callback != nullptr))
		return proof;
	if (!LiftSourceRegions(source, ownership, regions, error, SourceLiftMode::SynchronousCallback) || regions.size() != 1 ||
		VerifySourceStructure(regions.front(), ownership, source).status == SourceVerificationStatus::InvalidStructure ||
		!ProveSynchronousWrapper(source, regions.front(), shape, callback ? &callback_shape : nullptr, callback ? callback->argument : 0, proof) ||
		(!callback && !proof.unwind_divides.empty()))
		return {};
	proof.image_size = source.image_size;
	proof.source = std::make_shared<SourceRegionIR>(std::move(regions.front()));
	return proof;
}

uint32_t MatchImportedExport(const Json &callee, const SourceImport &import, const std::string &directory, const std::string &digest,
	InterfaceEvidenceMatch &match, bool inspect_borrow)
{
	Require(NormalizeImportModule(callee.Member("module").String()) == NormalizeImportModule(import.library),
		"Evidence callee module differs from the original PE import");
	if (import.by_ordinal)
		Require(callee.Member("ordinal").Number() == import.ordinal && !callee.object.count("import_name"), "Evidence callee ordinal differs from the original PE import");
	else
		Require(callee.Member("import_name").String() == import.name && !callee.object.count("ordinal"), "Evidence callee name differs from the original PE import");
	const std::string file = RelativeFile(directory, callee.Member("path").String());
	const uint32_t expected_rva = callee.Member("export_rva").Number();
	Require(NormalizeImportModule(os::ExtractFileName(file.c_str())) == NormalizeImportModule(import.library), "Evidence callee file name differs from the original PE import");
	PEFile image;
	Require(image.Open(file.c_str(), foRead | foHeaderOnly) == osSuccess && image.count() == 1 && image.stream(), "Cannot open the evidence callee PE");
	CheckDigest(*image.stream(), digest);
	auto *architecture = static_cast<PEArchitecture *>(image.item(0));
	const auto *exports = static_cast<const PEExportList *>(architecture->export_list());
	Require(architecture->type() == IMAGE_FILE_MACHINE_AMD64 && architecture->image_type() == itLibrary && exports,
		"Evidence callee has no Win64 DLL export table");
	size_t matches = 0;
	for (size_t index = 0; index < exports->count(); ++index) {
		const PEExport &entry = *exports->item(index);
		const size_t entry_matches = import.by_ordinal ? entry.ordinal() == import.ordinal : entry.NameMatchCount(import.name);
		if (!entry_matches)
			continue;
		const ISection *code = architecture->segment_list()->GetSectionByAddress(entry.address());
		Require(entry.forwarded_name().empty() && code && (code->memory_type() & mtExecutable) &&
			entry.address() >= code->address() && entry.address() - code->address() < code->physical_size() &&
			entry.address() >= architecture->image_base() && entry.address() - architecture->image_base() == expected_rva,
			"Evidence target does not match the actual executable callee export");
		matches += entry_matches;
	}
	Require(matches == 1, "Evidence callee export is absent or ambiguous");
	const InterfaceArtifactDigest *pdb = nullptr;
	for (const InterfaceArtifactDigest &reference : match.proof_references) {
		if (reference.kind != "pdb-types")
			continue;
		Require(reference.version == 1 && !pdb, "Compiler type evidence has an unsupported or ambiguous PDB reference");
		pdb = &reference;
	}
	if (pdb && !match.has_compiler_signature) {
		std::string error;
		if (!ReadWin64PdbSignature(*architecture, pdb->resolved_path, pdb->sha256, expected_rva, match.compiler_signature, error,
			&match.compiler_callbacks))
			throw InvalidEvidence(error.c_str());
		match.has_compiler_signature = true;
		match.pdb_sha256 = pdb->sha256;
		if (match.compiler_signature.sret_bytes)
			match.sret = InspectSRetCallee(*architecture, digest, expected_rva, match.compiler_signature.sret_bytes);
		if (match.compiler_callbacks.size() == 1 || (inspect_borrow && match.compiler_callbacks.empty())) {
			const auto *callback = match.compiler_callbacks.empty() ? nullptr : &match.compiler_callbacks.front();
			match.synchronous = InspectSynchronousCallee(*architecture, digest, expected_rva, match.compiler_signature, callback);
		}
	}
	return expected_rva;
}

void MatchCallee(const Json &callee, const BoundCallTarget &target, const SourceAnalysis &source,
	const std::string &directory, InterfaceEvidenceMatch &match, bool inspect_borrow)
{
	const std::string &digest = callee.Member("sha256").String();
	if (target.transport == CallTransport::ImageRva) {
		Require(digest == source.input_sha256 && callee.Member("rva").Number() == target.edge_target_rva,
			"Evidence same-image callee does not match the original owned-code boundary");
		match.callee_rva = target.edge_target_rva;
	} else {
		match.callee_rva = MatchImportedExport(callee, target.import, directory, digest, match, inspect_borrow);
	}
	match.callee_sha256 = digest;
}

bool HasObservedCallback(const std::vector<Win64CallFrame> &frames, const BoundCallTarget &target, uint32_t call_rva, uint32_t callback_rva)
{
	return std::any_of(frames.begin(), frames.end(), [&](const Win64CallFrame &frame) {
		if (frame.call_rva != call_rva || frame.descriptor_id != target.descriptor_id)
			return false;
		return std::any_of(frame.arguments.begin(), frame.arguments.end(), [callback_rva](const Win64ArgumentWitness &argument) {
			return argument.origin == Win64ValueOrigin::PublicCodeAddress && argument.callback_entry_rva == callback_rva;
		});
	});
}

InterfaceEvidenceMatch MatchEvidence(const EvidenceReference &reference, const std::string &descriptor_id, const BoundCallback *callback,
	const std::string &project_directory, const SourceAnalysis &source, const InterfaceBindingPlan &bindings, const std::vector<Win64CallFrame> &frames)
{
	const std::string file = RelativeFile(project_directory, reference.file);
	FileStream stream;
	Require(stream.Open(file.c_str(), fmOpenRead | fmShareDenyWrite), "Cannot open the interface evidence manifest");
	const std::string text = ReadManifest(stream);
	std::string digest;
	Require(Sha256(text, digest) && digest == reference.sha256, "Interface evidence SHA-256 does not match its held bytes");
	const Json manifest = JsonReader(text).Parse();
	Require(manifest.Member("schema_version").Number() == 1, "Unsupported interface evidence schema version");
	const Json &subject = manifest.Member("subject");
	Require(subject.Member("descriptor_id").String() == descriptor_id && subject.Member("input_module_sha256").String() == source.input_sha256,
		"Evidence descriptor or input PE identity differs from the current build");
	if (callback)
		Require(subject.Member("callback_entry_rva").Number() == callback->entry_rva, "Evidence callback is not the frozen public entry");
	const auto &callsites = subject.Member("callsites").Elements();
	Require(!callsites.empty(), "Evidence has no original callsite subject");
	const std::string directory = os::ExtractFilePath(file.c_str());
	InterfaceEvidenceMatch match;
	match.descriptor_id = descriptor_id;
	match.manifest_sha256 = digest;
	match.proof_references = MatchReferences(manifest.Member("proof_refs"), directory);
	match.fixture_references = MatchReferences(manifest.Member("fixture_refs"), directory);
	const auto &claims = manifest.Member("claims").Elements();
	const bool inspect_borrow = !callback && std::any_of(claims.begin(), claims.end(), [](const Json &claim) {
		return claim.Member("field").String() == "StackBorrow";
	});
	std::set<uint32_t> seen;
	for (const Json &calls : callsites) {
		const uint32_t rva = calls.Member("source_rva").Number();
		Require(seen.insert(rva).second, "Evidence callsite subjects are repeated");
		const auto callsite = std::find_if(bindings.sites.begin(), bindings.sites.end(), [rva](const BoundCallSite &site) { return site.instruction_rva == rva; });
		const auto instruction = source.instructions.find(rva);
		Require(callsite != bindings.sites.end() && instruction != source.instructions.end() && !instruction->second.bytes.empty(),
			"Evidence does not select a bound original call instruction");
		std::string instruction_digest;
		const auto &bytes = instruction->second.bytes;
		Require(Sha256(std::string(reinterpret_cast<const char *>(bytes.data()), bytes.size()), instruction_digest) &&
			instruction_digest == calls.Member("instruction_sha256").String(), "Evidence callsite instruction digest differs from the original held PE");
		const Json &callee = subject.Member("callee");
		bool matched = false;
		for (const BoundCallTarget &target : callsite->targets) {
			if (callback ? !HasObservedCallback(frames, target, rva, callback->entry_rva) : target.descriptor_id != descriptor_id)
				continue;
			MatchCallee(callee, target, source, directory, match, inspect_borrow);
			matched = true;
		}
		Require(matched, "Evidence callsite does not use the declared interface");
		match.source_callsites.push_back(rva);
	}
	std::set<std::pair<std::string, uint32_t>> seen_claims;
	for (const Json &claim : claims) {
		const std::string &field = claim.Member("field").String();
		const std::string &value = claim.Member("value").String();
		const bool argument_claim = field == "StackBorrow" || field == "Access" || field == "Escape";
		const uint32_t index = claim.object.count("arg_index") ? claim.Member("arg_index").Number() : uint32_t(-1);
		Require(!field.empty() && !value.empty() && (!argument_claim || index != uint32_t(-1)) && seen_claims.emplace(field, index).second,
			"Evidence claim has an incomplete or ambiguous field and argument identity");
		match.claims.push_back({field, value, index});
		if (field == "StackBorrow") {
			const auto &range = claim.Member("original_range").Elements();
			Require(value == "relocatable-sync" && range.size() == 2 && range[0].Number() < range[1].Number() &&
				claim.Member("frame_base").String() == "rsp-at-call", "Evidence StackBorrow range has an invalid coordinate contract");
			const int64_t start = range[0].Number();
			const uint32_t size = range[1].Number() - range[0].Number();
			for (uint32_t rva : match.source_callsites) {
				const auto frame = std::find_if(frames.begin(), frames.end(), [&](const Win64CallFrame &candidate) {
					return candidate.call_rva == rva && candidate.descriptor_id == descriptor_id;
				});
				Require(frame != frames.end() && index < frame->arguments.size(), "Evidence StackBorrow has no matching original argument");
				const Win64ArgumentWitness &observed = frame->arguments[index];
				Require(observed.origin == Win64ValueOrigin::SourceStackAddress && observed.source_stack_extent == size &&
					observed.source_stack_offset - frame->stack_offset == start, "Evidence StackBorrow range differs from the original caller frame");
			}
		}
	}
	return match;
}

bool MatchDescriptorEvidence(const std::vector<EvidenceReference> &references, const std::string &id, const BoundCallback *callback,
	const std::string &project_directory, const SourceAnalysis &source, const InterfaceBindingPlan &bindings, const std::vector<Win64CallFrame> &frames,
	std::vector<InterfaceEvidenceMatch> &matches, ProjectError &error)
{
	for (const auto &reference : references) {
		try {
			matches.push_back(MatchEvidence(reference, id, callback, project_directory, source, bindings, frames));
		} catch (const InvalidEvidence &failure) {
			return Fail(error, reference.location, "interface-evidence-mismatch", failure.what(), id);
		} catch (const std::exception &) {
			return Fail(error, reference.location, "interface-evidence-mismatch", "Cannot read or validate interface evidence", id);
		}
	}
	return true;
}

} // namespace

SynchronousBodyEvidence InspectSynchronousCallbackEntry(const SourceAnalysis &source, uint32_t entry_rva, const Win64CallShape &shape)
{
	RegionOwnershipPlan ownership;
	std::vector<SourceRegionIR> regions;
	SynchronousCalleeEvidence proof;
	ProjectError error;
	if (!BuildSynchronousWrapper(source, entry_rva, ownership, proof, false) ||
		!LiftSourceRegions(source, ownership, regions, error, SourceLiftMode::SynchronousCallback) || regions.size() != 1 ||
		VerifySourceStructure(regions.front(), ownership, source).status != SourceVerificationStatus::VerifiedStructure ||
		!ProveSynchronousWrapper(source, regions.front(), shape, nullptr, 0, proof))
		return {};
	return {std::make_shared<SourceRegionIR>(std::move(regions.front())), std::move(proof.stack_offsets),
		proof.fixed_frame_bytes, std::move(proof.unwind_divides), std::move(proof.borrowed_accesses)};
}

bool MatchInterfaceEvidence(const ProjectConfig &project, const std::string &project_directory,
	const SourceAnalysis &source, const InterfaceBindingPlan &bindings, const std::vector<Win64CallFrame> &frames,
	std::vector<InterfaceEvidenceMatch> &matches, ProjectError &error)
{
	matches.clear();
	std::set<std::string> used_descriptors;
	for (const BoundCallSite &site : bindings.sites) {
		for (const BoundCallTarget &target : site.targets)
			used_descriptors.insert(target.descriptor_id);
	}
	for (const CallDescriptor &descriptor : project.interfaces.calls) {
		if (used_descriptors.count(descriptor.id) && !MatchDescriptorEvidence(descriptor.evidence, descriptor.id, nullptr, project_directory, source, bindings, frames, matches, error))
			return false;
	}
	for (const CallbackDescriptor &descriptor : project.interfaces.callbacks) {
		const auto callback = std::find_if(bindings.callbacks.begin(), bindings.callbacks.end(), [&](const BoundCallback &bound) { return bound.descriptor_id == descriptor.id; });
		if (callback != bindings.callbacks.end() && !MatchDescriptorEvidence(descriptor.evidence, descriptor.id, &*callback, project_directory, source, bindings, frames, matches, error))
			return false;
	}
	return true;
}

} // namespace regionvm
