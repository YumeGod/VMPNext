#include "precompiled.h"
#include "regionvm_encoding.h"
#include "regionvm_project_xml.h"
#include "regionvm_report.h"

#include <algorithm>
#include <deque>
#include <iterator>
#include <limits>
#include <numeric>
#include <set>
#include <stdexcept>
#include <utility>

namespace regionvm {
namespace {

constexpr std::array<uint8_t, 16> base_box{{12, 5, 6, 11, 9, 0, 10, 13, 3, 14, 15, 8, 4, 7, 1, 2}};

void AppendLittleEndian(std::string &bytes, uint64_t value, unsigned width)
{
	for (unsigned index = 0; index < width; ++index) {
		bytes += static_cast<char>(value & 0xff);
		value >>= 8;
	}
}

void AppendField(std::string &bytes, const std::string &text)
{
	if (text.size() > std::numeric_limits<uint32_t>::max())
		throw std::runtime_error("Encoding domain field exceeds its length representation");
	AppendLittleEndian(bytes, text.size(), 4);
	bytes += text;
}

std::string RawHash(const std::string &bytes)
{
	std::string hex;
	if (!Sha256(bytes, hex) || hex.size() != 64)
		throw std::runtime_error("Cannot derive the layout seed stream");
	const auto digit = [](char c) { return static_cast<uint8_t>(c <= '9' ? c - '0' : c - 'a' + 10); };
	std::string result(32, 0);
	for (size_t index = 0; index < result.size(); ++index)
		result[index] = static_cast<char>((digit(hex[2 * index]) << 4) | digit(hex[2 * index + 1]));
	return result;
}

class SeedStream {
public:
	SeedStream(const std::array<uint8_t, 32> &seed, const std::string &digest, const std::string &region, SourceBlockId cut,
		uint8_t phase, uint32_t candidate, const char *purpose, SourceEdgeId edge = SourceEdgeId(), SourcePoint point = {});
	uint32_t Uniform(uint32_t limit);
	uint32_t Read32();
private:
	std::string inner_pad_;
	std::string outer_pad_;
	std::string domain_;
	std::string buffer_;
	size_t offset_ = 0;
	uint64_t counter_ = 0;
};

SeedStream::SeedStream(const std::array<uint8_t, 32> &seed, const std::string &digest, const std::string &region,
	SourceBlockId cut, uint8_t phase, uint32_t candidate, const char *purpose, SourceEdgeId edge, SourcePoint point)
	: inner_pad_(64, '\x36'), outer_pad_(64, '\x5c')
{
	for (size_t index = 0; index < seed.size(); ++index) {
		inner_pad_[index] = static_cast<char>(seed[index] ^ 0x36);
		outer_pad_[index] = static_cast<char>(seed[index] ^ 0x5c);
	}
	AppendField(domain_, "regionvm-encoding-v1");
	AppendField(domain_, digest);
	AppendField(domain_, region);
	AppendLittleEndian(domain_, cut.index, 4);
	AppendLittleEndian(domain_, phase, 4);
	AppendLittleEndian(domain_, candidate, 4);
	AppendField(domain_, purpose);
	if (edge.valid())
		AppendLittleEndian(domain_, edge.index, 4);
	if (point.position) {
		AppendField(domain_, "source-position");
		AppendLittleEndian(domain_, point.block.index, 4);
		AppendLittleEndian(domain_, point.position, 4);
	}
}

uint32_t SeedStream::Read32()
{
	if (offset_ == buffer_.size()) {
		if (counter_ == std::numeric_limits<uint64_t>::max())
			throw std::runtime_error("Encoding seed stream exhausted");
		std::string message = inner_pad_ + domain_;
		AppendLittleEndian(message, counter_++, 8);
		buffer_ = RawHash(outer_pad_ + RawHash(message));
		offset_ = 0;
	}
	uint32_t word = 0;
	for (unsigned byte = 0; byte < 4; ++byte)
		word |= uint32_t(static_cast<uint8_t>(buffer_[offset_++])) << (byte * 8);
	return word;
}

uint32_t SeedStream::Uniform(uint32_t limit)
{
	const uint64_t domain = uint64_t(1) << 32;
	const uint64_t threshold = domain - domain % limit;
	for (;;) {
		const uint32_t word = Read32();
		if (word < threshold)
			return word % limit;
	}
}

void Shuffle(std::vector<uint32_t> &ordering, SeedStream &stream)
{
	for (size_t count = ordering.size(); count > 1; --count)
		std::swap(ordering[count - 1], ordering[stream.Uniform(static_cast<uint32_t>(count))]);
}

unsigned Weight(uint8_t bits)
{
	unsigned weight = 0;
	for (; bits; bits >>= 1)
		weight += bits & 1;
	return weight;
}

uint8_t ApplyMatrix(uint16_t rows, uint8_t input)
{
	uint8_t output = 0;
	for (unsigned bit = 0; bit < 4; ++bit)
		output |= static_cast<uint8_t>((Weight(static_cast<uint8_t>((rows >> (4 * bit)) & input)) & 1) << bit);
	return output;
}

bool Invertible(uint16_t rows)
{
	for (uint8_t input = 1; input < 16; ++input) {
		if (ApplyMatrix(rows, input) == 0)
			return false;
	}
	return true;
}

bool CheckCoordinates(const std::array<uint8_t, 16> &table)
{
	for (unsigned input_bit = 0; input_bit < 4; ++input_bit) {
		uint8_t changed = 0;
		for (unsigned input = 0; input < 16; ++input)
			changed |= table[input] ^ table[input ^ (1u << input_bit)];
		if (changed != 15)
			return false;
	}
	// The coefficient vectors are computed simultaneously for all outputs.
	auto coefficients = table;
	for (unsigned bit = 0; bit < 4; ++bit) {
		for (unsigned monomial = 0; monomial < 16; ++monomial) {
			if (monomial & (1u << bit))
				coefficients[monomial] ^= coefficients[monomial ^ (1u << bit)];
		}
	}
	uint8_t nonlinear = 0;
	for (uint8_t monomial = 0; monomial < 16; ++monomial) {
		if (Weight(monomial) >= 2)
			nonlinear |= coefficients[monomial];
	}
	return nonlinear == 15;
}

bool CheckCode(const TileCode &code)
{
	for (unsigned value = 0; value < 16; ++value) {
		if (code.forward[value] >= 16 || code.inverse[value] >= 16 || code.inverse[code.forward[value]] != value)
			return false;
	}
	return CheckCoordinates(code.forward) && CheckCoordinates(code.inverse);
}

uint16_t DrawMatrix(SeedStream &stream)
{
	for (;;) {
		const uint16_t rows = static_cast<uint16_t>(stream.Read32());
		if (Invertible(rows))
			return rows;
	}
}

TileCode BuildCode(SeedStream &stream)
{
	for (unsigned attempt = 0; attempt < 256; ++attempt) {
		const uint16_t inner = DrawMatrix(stream);
		const uint16_t outer = DrawMatrix(stream);
		const uint8_t offsets = static_cast<uint8_t>(stream.Read32());
		TileCode code;
		for (uint8_t input = 0; input < 16; ++input) {
			const uint8_t index = ApplyMatrix(inner, input) ^ (offsets & 15);
			const uint8_t encoded = ApplyMatrix(outer, base_box[index]) ^ (offsets >> 4);
			code.forward[input] = encoded;
			code.inverse[encoded] = input;
		}
		if (CheckCode(code))
			return code;
	}
	throw std::runtime_error("No locally invertible nonlinear tile satisfies the fixed candidate search");
}

uint8_t Mix(const CouplingPair &pair, uint8_t input)
{
	return pair.code.forward[input ^ pair.input_xor] ^ pair.output_xor;
}

void AppendStateBits(std::vector<StateBit> &bits, StateBitKind kind, unsigned width, SourceValueId source = SourceValueId())
{
	for (unsigned bit = 0; bit < width; ++bit)
		bits.push_back({kind, source, bit});
}

bool IsDigest(const std::string &digest)
{
	return digest.size() == 64 && digest.find_first_not_of("0123456789abcdef") == std::string::npos;
}

std::vector<StateBit> BuildLogicalBits(const SourceRegionIR &source, std::vector<EncodingPort> ports, size_t max_continuation)
{
	std::sort(ports.begin(), ports.end(), [](const EncodingPort &left, const EncodingPort &right) { return left.value < right.value; });
	std::vector<StateBit> bits;
	SourceValueId previous;
	for (const EncodingPort &port : ports) {
		if (!port.value.valid() || port.value.index >= source.values.size() || port.value == previous)
			throw std::runtime_error("A live encoding port is absent or repeated in the source region");
		const SourceValue &value = source.values[port.value.index];
		if (value.operation == SourceOp::RestoredStackPointer)
			throw std::runtime_error("A restored source stack pointer is available only on verified fault dispatch");
		if (value.kind != SourceValueKind::Bits || !value.bits || value.bits > 128)
			throw std::runtime_error("A live encoding port has no supported bit-vector width");
		AppendStateBits(bits, StateBitKind::Value, value.bits, port.value);
		if (port.preserve_definedness)
			AppendStateBits(bits, StateBitKind::Definedness, value.bits, port.value);
		previous = port.value;
	}
	unsigned continuation_width = 1;
	for (size_t remaining = max_continuation >> 1; remaining; remaining >>= 1)
		++continuation_width;
	AppendStateBits(bits, StateBitKind::Continuation, continuation_width);
	AppendStateBits(bits, StateBitKind::Phase, 2);
	AppendStateBits(bits, StateBitKind::Rolling, 32);
	AppendStateBits(bits, StateBitKind::Padding, static_cast<unsigned>((4 - bits.size() % 4) % 4));
	return bits;
}

EncodingPlan BuildLayout(const SourceRegionIR &source, SourcePoint cut, LayoutId identity, const std::array<uint8_t, 32> &seed,
	const std::string &digest, uint32_t candidate, uint8_t phase, const std::vector<StateBit> &bits)
{
	EncodingPlan layout;
	layout.id = identity;
	layout.cut = cut.block;
	layout.source_position = cut.position;
	layout.phase = phase;
	layout.logical_bits = bits;
	layout.packing.resize(bits.size());
	std::iota(layout.packing.begin(), layout.packing.end(), uint32_t(0));
	const SourceBlockId stream_id(identity.index / 4);
	SeedStream packing(seed, digest, source.region_id, stream_id, phase, candidate, "packing", {}, cut);
	Shuffle(layout.packing, packing);

	const uint32_t groups = static_cast<uint32_t>(bits.size() / 4);
	SeedStream codes(seed, digest, source.region_id, stream_id, phase, candidate, "tile-substitution", {}, cut);
	for (uint32_t group = 0; group < groups; ++group)
		layout.tiles.push_back(BuildCode(codes));

	SeedStream matchings(seed, digest, source.region_id, stream_id, phase, candidate, "layer-pairing", {}, cut);
	SeedStream coupling(seed, digest, source.region_id, stream_id, phase, candidate, "layer-substitution", {}, cut);
	for (size_t layer = 0; layer < layout.coupling.size(); ++layer) {
		std::vector<uint32_t> pairing(groups);
		std::iota(pairing.begin(), pairing.end(), uint32_t(0));
		if (groups % 2)
			pairing.erase(pairing.begin() + (phase + layer) % groups);
		Shuffle(pairing, matchings);
		for (size_t position = 0; position < pairing.size(); position += 2) {
			const uint8_t offsets = static_cast<uint8_t>(coupling.Read32());
			CouplingPair pair;
			pair.first = pairing[position];
			pair.second = pairing[position + 1];
			pair.code = BuildCode(coupling);
			pair.input_xor = offsets & 15;
			pair.output_xor = offsets >> 4;
			layout.coupling[layer].push_back(pair);
		}
	}
	return layout;
}

bool PreservesRegister(const SourceRegionIR &source, size_t reg)
{
	for (const SourceBlock &block : source.blocks) {
		if (!block.input.registers[reg].valid() || block.input.registers[reg] != block.output.registers[reg])
			return false;
		const auto phi = std::find_if(block.phis.begin(), block.phis.end(), [&](const SourcePhi &node) { return node.value == block.input.registers[reg]; });
		if (phi == block.phis.end())
			return false;
		for (const SourcePhiInput &incoming : phi->incoming) {
			if (incoming.edge.index >= source.edges.size())
				return false;
			const SourceEdge &edge = source.edges[incoming.edge.index];
			if (edge.from.block.valid()) {
				if (edge.from.block.index >= source.blocks.size() ||
					source.blocks[edge.from.block.index].output.registers[reg] != incoming.value)
					return false;
			} else {
				const auto entry = std::find_if(source.entries.begin(), source.entries.end(), [&](const SourceEntry &root) { return root.edge == edge.id; });
				if (entry == source.entries.end() || entry->state.registers[reg] != incoming.value)
					return false;
			}
		}
	}
	for (const SourceEdge &edge : source.edges) {
		if (edge.to.exit.index < source.exits.size() && (edge.from.block.index >= source.blocks.size() ||
			source.exits[edge.to.exit.index].state.registers[reg] != source.blocks[edge.from.block.index].input.registers[reg]))
			return false;
	}
	return true;
}

bool CollectLiveValues(const SourceRegionIR &source, std::vector<bool> &needed)
{
	std::array<bool, 16> unchanged{};
	// The Win64 native fragment leaves these registers in their original ABI locations.
	for (unsigned reg : {3u, 5u, 6u, 7u, 12u, 13u, 14u, 15u})
		unchanged[reg] = PreservesRegister(source, reg);
	std::vector<std::vector<SourceValueId>> predecessors(source.values.size());
	for (const SourceBlock &block : source.blocks) {
		for (const SourcePhi &phi : block.phis) {
			if (!phi.value.valid() || phi.value.index >= predecessors.size())
				return false;
			for (const SourcePhiInput &row : phi.incoming)
				predecessors[phi.value.index].push_back(row.value);
		}
	}
	std::deque<SourceValueId> pending;
	for (const SourceEdge &edge : source.edges) {
		if (edge.guard.valid())
			pending.push_back(edge.guard);
	}
	for (const SourceEffect &effect : source.effects) {
		if (effect.address.valid())
			pending.push_back(effect.address);
		pending.insert(pending.end(), effect.arguments.begin(), effect.arguments.end());
		for (const SourceEffectOutcome &outcome : effect.outcomes) {
			if (outcome.condition.valid())
				pending.push_back(outcome.condition);
		}
	}
	for (const SourceExit &exit : source.exits) {
		for (size_t reg = 0; reg < exit.state.registers.size(); ++reg) {
			if (!unchanged[reg])
				pending.push_back(exit.state.registers[reg]);
		}
		pending.insert(pending.end(), exit.state.flags.begin(), exit.state.flags.end());
		pending.push_back(exit.state.rflags_rest);
		if (exit.destination.valid())
			pending.push_back(exit.destination);
	}
	needed.assign(source.values.size(), false);
	while (!pending.empty()) {
		const SourceValueId value = pending.front();
		pending.pop_front();
		if (!value.valid() || value.index >= source.values.size())
			return false;
		if (needed[value.index])
			continue;
		needed[value.index] = true;
		const auto &inputs = source.values[value.index].operands;
		pending.insert(pending.end(), inputs.begin(), inputs.end());
		const auto &edge_inputs = predecessors[value.index];
		pending.insert(pending.end(), edge_inputs.begin(), edge_inputs.end());
	}
	return true;
}

std::vector<EncodingPort> LivePorts(const SourceRegionIR &source, const SourceState &state, const std::vector<bool> &needed)
{
	std::vector<SourceValueId> values(state.registers.begin(), state.registers.end());
	values.insert(values.end(), state.flags.begin(), state.flags.end());
	values.push_back(state.rflags_rest);
	std::sort(values.begin(), values.end());
	values.erase(std::unique(values.begin(), values.end()), values.end());
	std::vector<EncodingPort> ports;
	for (SourceValueId id : values) {
		if (id.index >= needed.size() || !needed[id.index])
			continue;
		const SourceValue &value = source.values[id.index];
		if (value.kind != SourceValueKind::Bits || value.operation == SourceOp::Constant)
			continue;
		ports.push_back({id, value.operation != SourceOp::ImageAddress});
	}
	return ports;
}

bool IsPositionedCut(const SourceRegionIR &source, const PositionedEncodingCut &cut)
{
	if (cut.point.block.index >= source.blocks.size() || source.blocks[cut.point.block.index].id != cut.point.block ||
		cut.continuation < source.blocks.size() + source.exits.size() || cut.continuation >= std::numeric_limits<uint32_t>::max() / 4)
		return false;
	const auto &block = source.blocks[cut.point.block.index];
	if (!cut.point.position || cut.point.position > block.values.size() + block.effects.size())
		return false;
	return std::all_of(cut.live_ports.begin(), cut.live_ports.end(), [&](const EncodingPort &port) {
		if (port.value.index >= source.values.size())
			return false;
		const auto &value = source.values[port.value.index];
		return value.point.block != block.id || value.operation == SourceOp::Phi || value.point.position < cut.point.position;
	});
}

bool BuildLayoutPhases(const SourceRegionIR &source, SourcePoint point, uint32_t identity,
	const std::vector<EncodingPort> &live_ports, size_t max_continuation, const std::array<uint8_t, 32> &seed,
	const std::string &input_sha256, uint32_t candidate, std::array<EncodingPlan, 4> &layouts, ProjectError &error)
{
	try {
		const auto bits = BuildLogicalBits(source, live_ports, max_continuation);
		if (bits.size() > std::numeric_limits<uint32_t>::max())
			return project_xml::Fail(error, SourceLocation(), "invalid-encoding-input", "The protected state exceeds the representable bit index range");
		std::array<EncodingPlan, 4> result;
		for (uint8_t phase = 0; phase < result.size(); ++phase) {
			result[phase] = BuildLayout(source, point, LayoutId(identity * 4 + phase), seed, input_sha256, candidate, phase, bits);
			if (!VerifyEncodingPlan(result[phase]))
				return project_xml::Fail(error, SourceLocation(), "invalid-encoding-layout", "Generated tile or coupling proof does not match its layout");
		}
		layouts = std::move(result);
	} catch (const std::runtime_error &failure) {
		return project_xml::Fail(error, SourceLocation(), "encoding-plan-failed", failure.what(), source.region_id);
	}
	return true;
}

} // namespace

bool BuildEncodingPlans(const SourceRegionIR &source, SourceBlockId cut, const std::vector<EncodingPort> &live_ports,
	const std::array<uint8_t, 32> &seed, const std::string &input_sha256, uint32_t candidate,
	std::array<EncodingPlan, 4> &layouts, ProjectError &error)
{
	if (!IsDigest(input_sha256) || !cut.valid() || cut.index >= source.blocks.size() || source.blocks[cut.index].id != cut ||
		cut.index >= std::numeric_limits<uint32_t>::max() / 4 || source.region_id.empty())
		return project_xml::Fail(error, SourceLocation(), "invalid-encoding-input", "The layout requires the held source digest and an original region cut");
	return BuildLayoutPhases(source, {cut, 0}, cut.index, live_ports, source.blocks.size() - 1,
		seed, input_sha256, candidate, layouts, error);
}

bool BuildPositionEncodingPlans(const SourceRegionIR &source, const PositionedEncodingCut &cut,
	const std::array<uint8_t, 32> &seed, const std::string &input_sha256, uint32_t candidate,
	std::array<EncodingPlan, 4> &layouts, ProjectError &error)
{
	if (!IsDigest(input_sha256) || source.region_id.empty() || !IsPositionedCut(source, cut))
		return project_xml::Fail(error, SourceLocation(), "invalid-encoding-position", "The layout needs an available original source position and a unique continuation", source.region_id);
	return BuildLayoutPhases(source, cut.point, cut.continuation, cut.live_ports, cut.continuation,
		seed, input_sha256, candidate, layouts, error);
}

bool BuildRegionLayouts(const SourceRegionIR &source, const std::vector<SourceBlockId> &cuts,
	const std::array<uint8_t, 32> &seed, const std::string &input_sha256, uint32_t candidate,
	std::vector<EncodingPlan> &layouts, ProjectError &error)
{
	return BuildRegionLayouts(source, cuts, {}, seed, input_sha256, candidate, layouts, error);
}

bool BuildRegionLayouts(const SourceRegionIR &source, const std::vector<SourceBlockId> &cuts,
	const std::vector<PositionedEncodingCut> &positioned, const std::array<uint8_t, 32> &seed,
	const std::string &input_sha256, uint32_t candidate, std::vector<EncodingPlan> &layouts, ProjectError &error)
{
	std::vector<bool> needed;
	if (source.blocks.empty() || source.region_id.empty() || !IsDigest(input_sha256) || cuts.empty() ||
		source.blocks.size() + source.exits.size() >= std::numeric_limits<uint32_t>::max() / 4 || !CollectLiveValues(source, needed))
		return project_xml::Fail(error, SourceLocation(), "invalid-encoding-source", "Cannot resolve data dependencies of the complete source region", source.region_id);
	struct Cut {
		uint32_t identity;
		SourcePoint original;
		std::vector<StateBit> bits;
	};
	size_t max_continuation = source.blocks.size() - 1;
	std::set<uint32_t> positioned_ids;
	for (const auto &cut : positioned) {
		if (!IsPositionedCut(source, cut) || !positioned_ids.insert(cut.continuation).second)
			return project_xml::Fail(error, SourceLocation(), "invalid-encoding-position", "A positioned layout must name an available original point and a unique continuation", source.region_id);
		max_continuation = std::max(max_continuation, static_cast<size_t>(cut.continuation));
	}
	try {
		std::vector<Cut> ports;
		std::set<SourceBlockId> unique;
		for (SourceBlockId cut : cuts) {
			if (cut.index >= source.blocks.size() || source.blocks[cut.index].id != cut || !unique.insert(cut).second)
				return project_xml::Fail(error, SourceLocation(), "invalid-encoding-cut", "A region layout cut must uniquely name an original source block", source.region_id);
			ports.push_back({cut.index, {cut, 0}, BuildLogicalBits(source, LivePorts(source, source.blocks[cut.index].input, needed), max_continuation)});
		}
		std::vector<SourceBlockId> exiting(source.exits.size());
		for (const SourceEdge &edge : source.edges) {
			if (edge.to.exit.index < exiting.size())
				exiting[edge.to.exit.index] = edge.from.block;
		}
		for (size_t index = 0; index < source.exits.size(); ++index) {
			if (!exiting[index].valid())
				return project_xml::Fail(error, SourceLocation(), "invalid-encoding-exit", "A source exit layout requires its original edge", source.region_id);
			ports.push_back({static_cast<uint32_t>(source.blocks.size() + index), {exiting[index], 0},
				BuildLogicalBits(source, LivePorts(source, source.exits[index].state, needed), max_continuation)});
		}
		for (const auto &cut : positioned)
			ports.push_back({cut.continuation, cut.point, BuildLogicalBits(source, cut.live_ports, max_continuation)});
		size_t width = 0;
		for (const Cut &cut : ports)
			width = std::max(width, cut.bits.size());
		std::vector<EncodingPlan> result;
		for (Cut &cut : ports) {
			while (cut.bits.size() < width)
				cut.bits.push_back({StateBitKind::Padding, {}, 0});
			for (uint8_t phase = 0; phase < 4; ++phase) {
				EncodingPlan layout = BuildLayout(source, cut.original, LayoutId(cut.identity * 4 + phase), seed, input_sha256, candidate, phase, cut.bits);
				if (!VerifyEncodingPlan(layout))
					return project_xml::Fail(error, SourceLocation(), "invalid-encoding-layout", "Generated tile or coupling proof does not match its cut", source.region_id);
				result.push_back(std::move(layout));
			}
		}
		std::sort(result.begin(), result.end(), [](const EncodingPlan &left, const EncodingPlan &right) { return left.id < right.id; });
		layouts = std::move(result);
	} catch (const std::runtime_error &failure) {
		return project_xml::Fail(error, SourceLocation(), "encoding-plan-failed", failure.what(), source.region_id);
	}
	return true;
}

bool BuildTransitionCodes(const SourceRegionIR &source, SourceEdgeId edge, uint8_t phase, uint32_t candidate,
	const std::array<uint8_t, 32> &seed, const std::string &input_sha256, size_t count, std::vector<TileCode> &codes,
	ProjectError &error)
{
	if (edge.index >= source.edges.size() || source.edges[edge.index].id != edge || !IsDigest(input_sha256) || phase >= 4)
		return project_xml::Fail(error, SourceLocation(), "invalid-transition-code", "Local scratch codes require the original edge and entry phase", source.region_id);
	const SourceBlockId cut = source.edges[edge.index].from.block;
	try {
		SeedStream stream(seed, input_sha256, source.region_id, cut, phase, candidate, "local-scratch", edge);
		std::vector<TileCode> result;
		result.reserve(count);
		for (size_t index = 0; index < count; ++index)
			result.push_back(BuildCode(stream));
		codes = std::move(result);
	} catch (const std::runtime_error &failure) {
		return project_xml::Fail(error, SourceLocation(), "encoding-plan-failed", failure.what(), source.region_id);
	}
	return true;
}

bool VerifyEncodingPlan(const EncodingPlan &layout)
{
	const size_t bits = layout.logical_bits.size();
	const size_t groups = layout.tiles.size();
	if (!layout.id.valid() || !layout.cut.valid() || layout.phase >= 4 || !groups || bits % 4 ||
		groups != bits / 4 || layout.packing.size() != bits)
		return false;
	std::vector<bool> source_bits(bits, false);
	for (uint32_t index : layout.packing) {
		if (index >= bits || source_bits[index])
			return false;
		source_bits[index] = true;
	}
	for (const auto &tile : layout.tiles) {
		if (!CheckCode(tile))
			return false;
	}
	for (const auto &layer : layout.coupling) {
		if (layer.size() != groups / 2)
			return false;
		std::vector<bool> used(groups, false);
		for (const CouplingPair &pair : layer) {
			if (pair.first >= groups || pair.second >= groups || pair.first == pair.second || used[pair.first] || used[pair.second] ||
				pair.input_xor >= 16 || pair.output_xor >= 16 || !CheckCode(pair.code))
				return false;
			used[pair.first] = true;
			used[pair.second] = true;
		}
	}
	return true;
}

bool VerifyTileCode(const TileCode &code)
{
	return CheckCode(code);
}

bool SameEncodingPlan(const EncodingPlan &left, const EncodingPlan &right)
{
	if (left.id != right.id || left.cut != right.cut || left.source_position != right.source_position ||
		left.phase != right.phase || left.packing != right.packing)
		return false;
	const auto same_tile = [](const TileCode &a, const TileCode &b) { return a.forward == b.forward && a.inverse == b.inverse; };
	if (!std::equal(left.logical_bits.begin(), left.logical_bits.end(), right.logical_bits.begin(), right.logical_bits.end(),
		[](const StateBit &a, const StateBit &b) { return a.kind == b.kind && a.source == b.source && a.bit == b.bit; }) ||
		!std::equal(left.tiles.begin(), left.tiles.end(), right.tiles.begin(), right.tiles.end(), same_tile))
		return false;
	for (size_t layer = 0; layer < left.coupling.size(); ++layer) {
		const auto &a = left.coupling[layer];
		const auto &b = right.coupling[layer];
		if (!std::equal(a.begin(), a.end(), b.begin(), b.end(), [&](const CouplingPair &first, const CouplingPair &second) {
			return first.first == second.first && first.second == second.second && first.input_xor == second.input_xor &&
				first.output_xor == second.output_xor && same_tile(first.code, second.code);
		}))
			return false;
	}
	return true;
}

bool EncodeLayout(const EncodingPlan &layout, const std::vector<uint8_t> &logical_bits, std::vector<uint8_t> &encoded)
{
	if (!VerifyEncodingPlan(layout) || logical_bits.size() != layout.logical_bits.size() ||
		std::any_of(logical_bits.begin(), logical_bits.end(), [](uint8_t value) { return value > 1; }))
		return false;
	std::vector<uint8_t> result(layout.tiles.size(), 0);
	for (size_t group = 0; group < result.size(); ++group) {
		uint8_t word = 0;
		for (unsigned bit = 0; bit < 4; ++bit)
			word |= static_cast<uint8_t>(logical_bits[layout.packing[group * 4 + bit]] << bit);
		result[group] = layout.tiles[group].forward[word];
	}
	for (const auto &layer : layout.coupling) {
		for (const CouplingPair &pair : layer) {
			const uint8_t first = result[pair.first];
			const uint8_t second = result[pair.second];
			result[pair.first] = second;
			result[pair.second] = first ^ Mix(pair, second);
		}
	}
	encoded = std::move(result);
	return true;
}

bool DecodeLayoutForVerification(const EncodingPlan &layout, const std::vector<uint8_t> &encoded, std::vector<uint8_t> &logical_bits)
{
	if (!VerifyEncodingPlan(layout) || encoded.size() != layout.tiles.size() ||
		std::any_of(encoded.begin(), encoded.end(), [](uint8_t value) { return value >= 16; }))
		return false;
	std::vector<uint8_t> words = encoded;
	for (auto layer = layout.coupling.rbegin(); layer != layout.coupling.rend(); ++layer) {
		for (const CouplingPair &pair : *layer) {
			const uint8_t first = words[pair.first];
			const uint8_t second = words[pair.second];
			words[pair.first] = second ^ Mix(pair, first);
			words[pair.second] = first;
		}
	}
	std::vector<uint8_t> result(layout.logical_bits.size(), 0);
	for (size_t group = 0; group < words.size(); ++group) {
		const uint8_t word = layout.tiles[group].inverse[words[group]];
		for (unsigned bit = 0; bit < 4; ++bit)
			result[layout.packing[group * 4 + bit]] = (word >> bit) & 1;
	}
	logical_bits = std::move(result);
	return true;
}

std::vector<std::vector<uint32_t>> LayoutDependencyGroups(const EncodingPlan &layout)
{
	if (!VerifyEncodingPlan(layout))
		return {};
	std::vector<std::vector<uint32_t>> dependencies(layout.tiles.size());
	for (size_t group = 0; group < dependencies.size(); ++group)
		dependencies[group].push_back(static_cast<uint32_t>(group));
	for (const auto &layer : layout.coupling) {
		for (const CouplingPair &pair : layer) {
			const auto &first = dependencies[pair.first];
			const auto &second = dependencies[pair.second];
			std::vector<uint32_t> combined;
			std::set_union(first.begin(), first.end(), second.begin(), second.end(), std::back_inserter(combined));
			dependencies[pair.first] = second;
			dependencies[pair.second] = std::move(combined);
		}
	}
	return dependencies;
}

bool BuildLayoutRoll(const SourceRegionIR &source, SourceEdgeId edge, uint8_t phase, uint32_t candidate,
	const std::array<uint8_t, 32> &seed, const std::string &input_sha256, LayoutRoll &roll, ProjectError &error)
{
	if (!edge.valid() || edge.index >= source.edges.size() || source.edges[edge.index].id != edge ||
		phase >= 4 || !IsDigest(input_sha256) || source.region_id.empty())
		return project_xml::Fail(error, SourceLocation(), "invalid-layout-edge", "A rolling state update requires a source edge and valid input digest");
	const SourceBlockId block = source.edges[edge.index].from.block;
	if (!block.valid() || block.index >= source.blocks.size() || source.blocks[block.index].id != block)
		return project_xml::Fail(error, SourceLocation(), "invalid-layout-edge", "Rolling state updates apply to edges from an original source block");
	try {
		SeedStream stream(seed, input_sha256, source.region_id, block, phase, candidate, "edge-roll", edge);
		LayoutRoll result;
		result.source_edge = edge;
		result.phase_step = static_cast<uint8_t>(2 * stream.Uniform(2) + 1);
		result.addend = stream.Read32();
		result.xor_mask = stream.Read32();
		roll = result;
	} catch (const std::runtime_error &failure) {
		return project_xml::Fail(error, SourceLocation(), "layout-roll-failed", failure.what(), source.region_id);
	}
	return true;
}

bool ApplyLayoutRoll(const LayoutRoll &roll, uint8_t phase, uint32_t rolling, const std::vector<SourceRuntimeBits> &source_values,
	uint8_t &next_phase, uint32_t &next_rolling)
{
	if (phase >= 4 || !roll.source_edge.valid() || (roll.phase_step != 1 && roll.phase_step != 3))
		return false;
	uint32_t fold = 0;
	unsigned position = 0;
	for (const SourceRuntimeBits &value : source_values) {
		if (!value.bits || value.bits > 64)
			return false;
		const uint64_t mask = value.bits == 64 ? std::numeric_limits<uint64_t>::max() : (uint64_t(1) << value.bits) - 1;
		if ((value.defined_mask & mask) != mask)
			return false;
		for (unsigned bit = 0; bit < value.bits; ++bit) {
			fold ^= static_cast<uint32_t>((value.value >> bit) & 1) << position;
			position = (position + 1) % 32;
		}
	}
	const uint32_t sum = rolling + roll.addend;
	next_phase = static_cast<uint8_t>((phase + roll.phase_step) % 4);
	next_rolling = ((sum << 7) | (sum >> 25)) ^ fold ^ roll.xor_mask;
	return true;
}
} // namespace regionvm
