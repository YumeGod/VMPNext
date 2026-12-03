#include "precompiled.h"
#include "regionvm_host_win64.h"
#include "regionvm_call_binding.h"
#include "regionvm_native.h"
#include "regionvm_rewrite.h"
#include "regionvm_selection.h"

#include "../runtime/common.h"
#include "../runtime/crypto.h"
#include "objects.h"
#include "osutils.h"
#include "streams.h"
#include "files.h"
#include "processors.h"
#include "intel.h"

#include <algorithm>
#include <limits>
#include <map>
#include <set>

namespace regionvm {
namespace {

template <typename T, typename Id>
const T *Get(const std::vector<T> &entries, Id id)
{
	return id.index < entries.size() ? &entries[id.index] : nullptr;
}

bool BoundaryError(const SourceRegionIR &region, uint32_t rva, const char *detail, ProjectError &error)
{
	return project_xml::Fail(error, SourceLocation(), "unsupported-win64-return-boundary", detail,
		"Region=" + region.region_id + ", RVA=" + project_xml::FormatRva(rva));
}

bool SameRegistersAndFlags(const SourceState &left, const SourceState &right)
{
	return left.registers == right.registers && left.flags == right.flags && left.rflags_rest == right.rflags_rest;
}

bool IsConstant(const SourceRegionIR &region, SourceValueId id, uint16_t bits, uint64_t value)
{
	const auto *node = Get(region.values, id);
	return node && node->operation == SourceOp::Constant && node->bits == bits && node->immediate == value;
}

bool IsAlways(const SourceRegionIR &region, SourceValueId id)
{
	if (!id.valid() || IsConstant(region, id, 1, 1))
		return true;
	const auto *node = Get(region.values, id);
	return node && node->operation == SourceOp::Not && node->bits == 1 && node->operands.size() == 1 &&
		IsConstant(region, node->operands.front(), 1, 0);
}

bool StackIncrement(const SourceRegionIR &region, SourceValueId input, SourceValueId output)
{
	const auto *value = Get(region.values, output);
	return value && value->operation == SourceOp::Add && value->bits == 64 && value->operands.size() == 2 &&
		value->operands.front() == input && IsConstant(region, value->operands.back(), 64, 8);
}

bool SelectReturnLayouts(const RegionCandidate &candidate, Win64ReturnBoundary &boundary)
{
	std::set<LayoutId> seen;
	for (const EncodingPlan &layout : candidate.layouts) {
		if (layout.cut != boundary.cut || layout.id.index / 4 != boundary.cut.index)
			continue;
		if (layout.phase >= boundary.layouts.size() || !layout.id.valid() || !seen.insert(layout.id).second ||
			boundary.layouts[layout.phase].valid() || !VerifyEncodingPlan(layout))
			return false;
		boundary.layouts[layout.phase] = layout.id;
	}
	return seen.size() == boundary.layouts.size();
}

bool ProveReturnEffect(const SourceRegionIR &region, const SourceBlock &block, Win64ReturnBoundary &boundary)
{
	if (block.effects.size() != 1 || block.outgoing.size() != 3)
		return false;
	const auto *effect = Get(region.effects, block.effects.front());
	if (!effect || effect->kind != SourceEffectKind::Load || effect->origin.instruction_rva != block.origin.instruction_rva ||
		effect->point.block != block.id || effect->point.position != 0 || effect->address != block.input.registers[regESP] ||
		effect->input_token != block.input.token || !effect->arguments.empty() || effect->outcomes.size() != 2)
		return false;
	const SourceEffectContract &contract = effect->contract;
	if (contract.width != 64 || contract.required_alignment != 1 || contract.order != SourceMemoryOrder::ProgramOrder ||
		!contract.reads_memory || contract.writes_memory || contract.requires_write_access || contract.conditional_byte_replacement ||
		!contract.may_fault || contract.may_reenter || contract.fault != SourceFaultKind::Memory)
		return false;
	const auto &normal = effect->outcomes[0];
	const auto &fault = effect->outcomes[1];
	if (normal.kind != SourceOutcome::Normal || normal.results.size() != 1 || normal.condition.valid() ||
		fault.kind != SourceOutcome::Fault || !fault.results.empty() || fault.condition.valid())
		return false;
	const auto *normal_edge = Get(region.edges, normal.edge);
	const auto *fault_edge = Get(region.edges, fault.edge);
	if (!normal_edge || normal_edge->role != SourceEdgeRole::EffectNormal || normal_edge->effect != effect->id ||
		normal_edge->from.block != block.id || normal_edge->from.position != effect->point.position || normal_edge->guard.valid() ||
		normal_edge->to.block != block.id || normal_edge->to.position != 1 || normal_edge->to.exit.valid() ||
		!fault_edge || fault_edge->role != SourceEdgeRole::Fault || fault_edge->effect != effect->id ||
		fault_edge->from.block != block.id || fault_edge->from.position != effect->point.position || fault_edge->guard.valid() ||
		fault_edge->to.block.valid())
		return false;
	const auto *fault_exit = Get(region.exits, fault_edge->to.exit);
	const auto *loaded = Get(region.values, normal.results.front());
	if (!fault_exit || fault_exit->kind != SourceExitKind::Fault || fault_exit->state.token != fault.token ||
		!SameRegistersAndFlags(fault_exit->state, block.input) || !loaded || loaded->operation != SourceOp::EffectResult || loaded->bits != 64)
		return false;
	const SourceEdge *normal_return = nullptr;
	for (SourceEdgeId id : block.outgoing) {
		if (id == normal.edge || id == fault.edge)
			continue;
		if (normal_return)
			return false;
		normal_return = Get(region.edges, id);
	}
	if (!normal_return || normal_return->role != SourceEdgeRole::Exit || normal_return->from.block != block.id ||
		normal_return->from.position < normal_edge->to.position || normal_return->to.block.valid() ||
		!IsAlways(region, normal_return->guard))
		return false;
	const auto *returned = Get(region.exits, normal_return->to.exit);
	if (!returned || returned->kind != SourceExitKind::Return || returned->destination != normal.results.front() ||
		returned->state.token != normal.token || !SameRegistersAndFlags(returned->state, block.output) ||
		!StackIncrement(region, effect->address, returned->state.registers[regESP]))
		return false;
	SourceState restored = returned->state;
	restored.registers[regESP] = effect->address;
	if (!SameRegistersAndFlags(restored, block.input))
		return false;
	boundary.cut = block.id;
	boundary.original_rva = block.origin.instruction_rva;
	boundary.effect = effect->id;
	boundary.normal = normal.edge;
	boundary.fault = fault.edge;
	boundary.exit = normal_return->id;
	boundary.rax = block.input.registers[regEAX];
	return true;
}

using Word = std::array<BooleanValueId, 4>;
constexpr uint8_t flag_field = 16;
const std::array<uint8_t, 7> volatile_gprs{{regEAX, regECX, regEDX, regR8, regR9, regR10, regR11}};
const std::array<uint8_t, 7> flag_positions{{0, 2, 4, 6, 7, 11, 10}};

struct HostInputBit {
	uint8_t field = 0;
	uint8_t bit = 0;
};

struct HostProjection {
	NativeBooleanFragment entry;
	std::vector<HostInputBit> capture;
	std::map<LayoutId, NativeBooleanFragment> finish;
};

Word Substitute(const Word &word, std::array<uint8_t, 16> truth, BooleanBuilder &builder)
{
	for (unsigned bit = 1; bit < 16; bit <<= 1) {
		for (unsigned mask = 0; mask < 16; ++mask) {
			if (mask & bit)
				truth[mask] ^= truth[mask ^ bit];
		}
	}
	std::array<BooleanValueId, 16> terms;
	terms[0] = builder.One();
	for (unsigned mask = 1; mask < 16; ++mask) {
		unsigned bit = 0;
		while (!(mask & (1u << bit)))
			++bit;
		terms[mask] = builder.And(word[bit], terms[mask ^ (1u << bit)]);
	}
	Word output;
	output.fill(builder.Zero());
	for (unsigned mask = 0; mask < 16; ++mask) {
		for (unsigned bit = 0; bit < 4; ++bit) {
			if (truth[mask] & (1u << bit))
				output[bit] = builder.Xor(output[bit], terms[mask]);
		}
	}
	return output;
}

Word Couple(const Word &fixed, const Word &added, const CouplingPair &pair, BooleanBuilder &builder)
{
	std::array<uint8_t, 16> substitution;
	for (unsigned value = 0; value < 16; ++value)
		substitution[value] = pair.code.forward[value ^ pair.input_xor] ^ pair.output_xor;
	Word output = Substitute(fixed, substitution, builder);
	for (unsigned bit = 0; bit < 4; ++bit)
		output[bit] = builder.Xor(output[bit], added[bit]);
	return output;
}

bool BindEntryBit(const SourceBlock &block, const SourceEntry &entry, const StateBit &logical, HostInputBit &where)
{
	const auto phi = std::find_if(block.phis.begin(), block.phis.end(), [&](const SourcePhi &item) { return item.value == logical.source; });
	if (phi == block.phis.end())
		return false;
	const auto incoming = std::find_if(phi->incoming.begin(), phi->incoming.end(), [&](const SourcePhiInput &item) { return item.edge == entry.edge; });
	if (incoming == phi->incoming.end())
		return false;
	const auto original = std::find(entry.state.registers.begin(), entry.state.registers.end(), incoming->value);
	if (original != entry.state.registers.end() && logical.bit < 64) {
		where = {static_cast<uint8_t>(original - entry.state.registers.begin()), static_cast<uint8_t>(logical.bit)};
		return true;
	}
	if (incoming->value == entry.state.rflags_rest && logical.bit < 64) {
		where = {flag_field, static_cast<uint8_t>(logical.bit)};
		return true;
	}
	const auto flag = std::find(entry.state.flags.begin(), entry.state.flags.end(), incoming->value);
	if (flag == entry.state.flags.end() || logical.bit)
		return false;
	where = {flag_field, flag_positions[flag - entry.state.flags.begin()]};
	return true;
}

bool CompileEntryProjection(const SourceBlock &block, const SourceEntry &entry, const EncodingPlan &layout,
	HostProjection &projected, ProjectError &error)
{
	std::vector<int> bindings;
	std::map<std::pair<uint8_t, uint8_t>, int> primary;
	for (const StateBit &bit : layout.logical_bits) {
		if (bit.kind == StateBitKind::Value || bit.kind == StateBitKind::Definedness) {
			HostInputBit position;
			if (!BindEntryBit(block, entry, bit, position))
				return false;
			if (bit.kind == StateBitKind::Definedness) {
				bindings.push_back(-2);
				continue;
			}
			const auto key = primary.emplace(std::make_pair(position.field, position.bit), static_cast<int>(projected.capture.size()));
			if (key.second)
				projected.capture.push_back(position);
			bindings.push_back(key.first->second);
		} else {
			const bool set = bit.kind == StateBitKind::Continuation && bit.bit < 32 && (block.id.index & (1u << bit.bit));
			bindings.push_back(set ? -2 : -1);
		}
	}
	BooleanBuilder builder(static_cast<unsigned>(projected.capture.size()));
	std::vector<Word> words(layout.tiles.size());
	for (size_t group = 0; group < words.size(); ++group) {
		Word input;
		for (unsigned bit = 0; bit < 4; ++bit) {
			const int source = bindings[layout.packing[group * 4 + bit]];
			input[bit] = source >= 0 ? builder.Input(source) : (source == -2 ? builder.One() : builder.Zero());
		}
		words[group] = Substitute(input, layout.tiles[group].forward, builder);
	}
	for (const auto &layer : layout.coupling) {
		for (const CouplingPair &pair : layer) {
			const Word second = words[pair.second];
			words[pair.second] = Couple(second, words[pair.first], pair, builder);
			words[pair.first] = second;
		}
	}
	std::vector<BooleanValueId> output;
	for (const Word &word : words)
		output.insert(output.end(), word.begin(), word.end());
	const BooleanNetwork network = builder.Finish(std::move(output));
	std::vector<NativeBooleanInstruction> checked;
	return EmitNativeBooleanFragment(network, projected.entry, error) && VerifyNativeBooleanFragment(network, projected.entry, checked, error);
}

bool CompileExitProjection(const SourceBlock &block, const EncodingPlan &layout,
	NativeBooleanFragment &fragment, ProjectError &error)
{
	BooleanBuilder builder(static_cast<unsigned>(layout.logical_bits.size()));
	std::vector<Word> words(layout.tiles.size());
	for (unsigned group = 0; group < words.size(); ++group) {
		for (unsigned bit = 0; bit < 4; ++bit)
			words[group][bit] = builder.Input(group * 4 + bit);
	}
	for (auto layer = layout.coupling.rbegin(); layer != layout.coupling.rend(); ++layer) {
		for (const CouplingPair &pair : *layer) {
			const Word first = words[pair.first];
			words[pair.first] = Couple(first, words[pair.second], pair, builder);
			words[pair.second] = first;
		}
	}
	std::vector<BooleanValueId> logical(layout.logical_bits.size());
	for (size_t group = 0; group < words.size(); ++group) {
		const Word word = Substitute(words[group], layout.tiles[group].inverse, builder);
		for (unsigned bit = 0; bit < 4; ++bit)
			logical[layout.packing[group * 4 + bit]] = word[bit];
	}
	const auto project = [&](SourceValueId value, unsigned bit) {
		BooleanValueId data, defined;
		for (size_t i = 0; i < layout.logical_bits.size(); ++i) {
			const StateBit &item = layout.logical_bits[i];
			if (item.source == value && item.bit == bit) {
				if (item.kind == StateBitKind::Value)
					data = logical[i];
				if (item.kind == StateBitKind::Definedness)
					defined = logical[i];
			}
		}
		return data.valid() && defined.valid() ? builder.And(data, defined) : data;
	};
	std::vector<BooleanValueId> output;
	for (uint8_t reg : volatile_gprs) {
		for (unsigned bit = 0; bit < 64; ++bit)
			output.push_back(project(block.input.registers[reg], bit));
	}
	for (SourceValueId flag : block.input.flags)
		output.push_back(project(flag, 0));
	if (std::any_of(output.begin(), output.end(), [](BooleanValueId value) { return !value.valid(); }))
		return false;
	const BooleanNetwork network = builder.Finish(std::move(output));
	std::vector<NativeBooleanInstruction> checked;
	return EmitNativeBooleanFragment(network, fragment, error) && VerifyNativeBooleanFragment(network, fragment, checked, error);
}

class HostCode {
public:
	explicit HostCode(Win64HostRoutine &routine) : routine_(routine) {}
	uint32_t offset() const { return static_cast<uint32_t>(routine_.code.size()); }
	void Emit(std::initializer_list<uint8_t> bytes) { routine_.code.insert(routine_.code.end(), bytes); }
	void Dword(uint32_t value);
	void Memory(uint8_t opcode, uint8_t reg, uint8_t base, int32_t displacement, bool word = true);
	void ByteLoad(uint8_t reg, uint8_t base, int32_t displacement);
	void Xmm(uint8_t opcode, uint8_t reg, int32_t displacement);
	void Immediate(uint8_t reg, uint32_t value);
	uint32_t Jump(std::initializer_list<uint8_t> opcode);
	bool Bind(uint32_t displacement, uint32_t destination);
	void ImportedCall(uint32_t iat);
	void Append(const std::vector<uint8_t> &bytes) { routine_.code.insert(routine_.code.end(), bytes.begin(), bytes.end()); }

private:
	void Addressing(uint8_t reg, uint8_t base, int32_t displacement);
	Win64HostRoutine &routine_;
};

void HostCode::Dword(uint32_t value)
{
	for (unsigned byte = 0; byte < 4; ++byte)
		routine_.code.push_back(static_cast<uint8_t>(value >> (byte * 8)));
}

void HostCode::Addressing(uint8_t reg, uint8_t base, int32_t displacement)
{
	Emit({static_cast<uint8_t>(0x80 | ((reg & 7) << 3) | (base & 7))});
	if ((base & 7) == 4)
		Emit({0x24});
	Dword(static_cast<uint32_t>(displacement));
}

void HostCode::Memory(uint8_t opcode, uint8_t reg, uint8_t base, int32_t displacement, bool word)
{
	Emit({static_cast<uint8_t>((word ? 0x48 : 0x40) | (reg >= 8 ? 4 : 0) | (base >= 8 ? 1 : 0)), opcode});
	Addressing(reg, base, displacement);
}

void HostCode::ByteLoad(uint8_t reg, uint8_t base, int32_t displacement)
{
	Emit({static_cast<uint8_t>(0x40 | (reg >= 8 ? 4 : 0) | (base >= 8 ? 1 : 0)), 0x0f, 0xb6});
	Addressing(reg, base, displacement);
}

void HostCode::Xmm(uint8_t opcode, uint8_t reg, int32_t displacement)
{
	Emit({0xf3, 0x0f, opcode});
	Addressing(reg, regEBP, displacement);
}

void HostCode::Immediate(uint8_t reg, uint32_t value)
{
	if (reg >= 8)
		Emit({0x41});
	Emit({static_cast<uint8_t>(0xb8 | (reg & 7))});
	Dword(value);
}

uint32_t HostCode::Jump(std::initializer_list<uint8_t> opcode)
{
	Emit(opcode);
	const uint32_t displacement = offset();
	Dword(0);
	return displacement;
}

bool HostCode::Bind(uint32_t displacement, uint32_t destination)
{
	const int64_t delta = int64_t(destination) - int64_t(displacement) - 4;
	if (uint64_t(displacement) + 4 > routine_.code.size() || delta < INT32_MIN || delta > INT32_MAX)
		return false;
	for (unsigned byte = 0; byte < 4; ++byte)
		routine_.code[displacement + byte] = static_cast<uint8_t>(static_cast<uint32_t>(delta) >> (byte * 8));
	return true;
}

void HostCode::ImportedCall(uint32_t iat)
{
	const uint32_t displacement = Jump({0xff, 0x15});
	routine_.image_references.push_back({displacement, iat});
}

constexpr int32_t frame_bytes = 224;
constexpr int32_t frame_pointer_distance = 64;
constexpr int32_t saved_flags = 88 - frame_pointer_distance;
constexpr int32_t arena_pointer = 96 - frame_pointer_distance;
constexpr int32_t saved_xmm = 112 - frame_pointer_distance;

int32_t SavedRegister(uint8_t reg)
{
	const auto found = std::find(volatile_gprs.begin(), volatile_gprs.end(), reg);
	return 32 + static_cast<int32_t>(found - volatile_gprs.begin()) * 8 - frame_pointer_distance;
}

Win64HostUnwind BeginHostFrame(HostCode &code)
{
	code.Emit({0x55});
	const uint8_t pushed = static_cast<uint8_t>(code.offset());
	code.Memory(0x8d, regESP, regESP, -frame_bytes);
	const uint8_t allocated = static_cast<uint8_t>(code.offset());
	code.Memory(0x8d, regEBP, regESP, frame_pointer_distance);
	const uint8_t frame = static_cast<uint8_t>(code.offset());
	Win64HostUnwind metadata;
	metadata.unwind_info = {1, frame, 4, 0x45, frame, 0x03, allocated, 0x01,
		static_cast<uint8_t>(frame_bytes / 8), 0, pushed, 0x50};
	for (uint8_t reg : volatile_gprs)
		code.Memory(0x89, reg, regEBP, SavedRegister(reg));
	for (uint8_t i = 0; i < 6; ++i)
		code.Xmm(0x7f, i, saved_xmm + i * 16);
	code.Emit({0x9c, 0x41, 0x5a}); // pushfq; pop r10
	code.Memory(0x89, regR10, regEBP, saved_flags);
	return metadata;
}

uint32_t RestoreHostFrame(HostCode &code)
{
	for (uint8_t i = 0; i < 6; ++i)
		code.Xmm(0x6f, i, saved_xmm + i * 16);
	for (uint8_t reg : volatile_gprs)
		code.Memory(0x8b, reg, regEBP, SavedRegister(reg));
	code.Memory(0xff, 6, regEBP, saved_flags, false); // push qword ptr [rbp+saved_flags]
	code.Emit({0x9d});
	code.Memory(0x8d, regESP, regEBP, frame_bytes - frame_pointer_distance);
	code.Emit({0x5d});
	const uint32_t ret = code.offset();
	code.Emit({0xc3});
	return ret;
}

uint32_t FindArenaImport(const SourceAnalysis &analysis, const char *name)
{
	uint32_t rva = 0;
	for (const auto &entry : analysis.imports_by_slot) {
		const SourceImport &import = entry.second;
		if (import.name != name || import.by_ordinal || NormalizeImportModule(import.library) != "kernel32")
			continue;
		if (rva || entry.first != import.iat_rva)
			return 0;
		rva = entry.first;
	}
	return rva;
}

void EmitCapture(HostCode &code, const std::vector<HostInputBit> &input)
{
	code.Memory(0x8b, regR11, regEBP, arena_pointer);
	for (size_t i = 0; i < input.size(); ++i) {
		const HostInputBit &bit = input[i];
		if (bit.field == flag_field) {
			code.Memory(0x8b, regR10, regEBP, saved_flags);
		} else if (bit.field == regESP || bit.field == regEBP) {
			code.Memory(bit.field == regESP ? 0x8d : 0x8b, regR10, regEBP,
				frame_bytes - frame_pointer_distance + (bit.field == regESP ? 8 : 0));
		} else if (std::find(volatile_gprs.begin(), volatile_gprs.end(), bit.field) != volatile_gprs.end()) {
			code.Memory(0x8b, regR10, regEBP, SavedRegister(bit.field));
		} else {
			code.Emit({static_cast<uint8_t>(0x49 | (bit.field >= 8 ? 4 : 0)), 0x89,
				static_cast<uint8_t>(0xc2 | ((bit.field & 7) << 3))}); // mov r10, nonvolatile GPR
		}
		if (bit.bit)
			code.Emit({0x49, 0xc1, 0xea, bit.bit});
		code.Emit({0x41, 0x83, 0xe2, 0x01});
		code.Memory(0x88, regR10, regR11, static_cast<int32_t>(i), false);
	}
}

uint32_t ModeledFlagMask()
{
	uint32_t mask = 0;
	for (uint8_t position : flag_positions)
		mask |= 1u << position;
	return mask;
}

void ClearEntryProjection(HostCode &code, uint32_t capture_bytes, uint32_t scratch_area, uint32_t scratch_bytes)
{
	code.Memory(0x8b, regR11, regEBP, arena_pointer);
	code.Emit({0x31, 0xc0});
	const auto erase = [&](uint32_t start, uint32_t size) {
		uint32_t offset = 0;
		for (; offset + 8 <= size; offset += 8)
			code.Memory(0x89, regEAX, regR11, start + offset);
		for (; offset < size; ++offset)
			code.Memory(0x88, regEAX, regR11, start + offset, false);
	};
	erase(0, capture_bytes);
	erase(scratch_area, scratch_bytes);
	for (uint8_t reg : volatile_gprs)
		code.Memory(0x89, regEAX, regEBP, SavedRegister(reg));
	code.Memory(0x8b, regR10, regEBP, saved_flags);
	code.Emit({0x49, 0x81, 0xe2});
	code.Dword(~ModeledFlagMask());
	code.Memory(0x89, regR10, regEBP, saved_flags);
	for (uint8_t reg : volatile_gprs) {
		if (reg >= 8)
			code.Emit({0x45});
		code.Emit({0x31, static_cast<uint8_t>(0xc0 | ((reg & 7) << 3) | (reg & 7))});
	}
}

void PackProjection(HostCode &code)
{
	code.Memory(0x8b, regR11, regEBP, arena_pointer);
	const auto bit = [&](int32_t index, uint8_t position) {
		code.ByteLoad(regEAX, regR11, index);
		if (position)
			code.Emit({0x48, 0xc1, 0xe0, position});
		code.Emit({0x49, 0x09, 0xc2}); // or r10, rax
	};
	int32_t index = 0;
	for (uint8_t reg : volatile_gprs) {
		code.Emit({0x45, 0x31, 0xd2}); // xor r10d, r10d
		for (uint8_t i = 0; i < 64; ++i)
			bit(index++, i);
		code.Memory(0x89, regR10, regEBP, SavedRegister(reg));
	}
	code.Memory(0x8b, regR10, regEBP, saved_flags);
	code.Emit({0x49, 0x81, 0xe2});
	code.Dword(~ModeledFlagMask());
	for (uint8_t position : flag_positions)
		bit(index++, position);
	code.Memory(0x89, regR10, regEBP, saved_flags);
}

void FreeArena(HostCode &code, uint32_t release_iat)
{
	code.Memory(0x8b, regECX, regEBP, arena_pointer);
	code.Emit({0x31, 0xd2}); // dwSize=0 for MEM_RELEASE
	code.Immediate(regR8, 0x8000);
	code.ImportedCall(release_iat);
}

void ProjectionArguments(HostCode &code, uint32_t input, uint32_t output, uint32_t scratch)
{
	code.Memory(0x8b, regR11, regEBP, arena_pointer);
	code.Memory(0x8d, regECX, regR11, input);
	code.Memory(0x8d, regEDX, regR11, output);
	code.Memory(0x8d, regR8, regR11, scratch);
}

} // namespace

bool ProveWin64ReturnBoundaries(const SourceAnalysis &analysis, const SourceRegionIR &source,
	const RegionCandidate &candidate, std::vector<Win64ReturnBoundary> &boundaries, ProjectError &error)
{
	boundaries.clear();
	if (source.entries.size() != 1)
		return BoundaryError(source, source.entries.empty() ? 0 : source.entries.front().rva,
			"The Win64 leaf return requires one original callable entry", error);
	const SourceEntry &entry = source.entries.front();
	const auto *ingress = Get(source.edges, entry.edge);
	if (!ingress || ingress->role != SourceEdgeRole::Entry || !ingress->to.block.valid() || ingress->from.block.valid())
		return BoundaryError(source, entry.rva, "The original public entry has no callable stack origin", error);
	const auto *first = Get(source.blocks, ingress->to.block);
	if (!first || first->origin.instruction_rva != entry.rva)
		return BoundaryError(source, entry.rva, "The original public entry does not resolve to an instruction", error);
	std::vector<Win64ReturnBoundary> proved;
	std::set<SourceBlockId> visited;
	std::vector<SourceBlockId> pending{ingress->to.block};
	while (!pending.empty()) {
		const SourceBlockId id = pending.back();
		pending.pop_back();
		if (!visited.insert(id).second)
			continue;
		const auto *block = Get(source.blocks, id);
		if (!block || block->id != id)
			return BoundaryError(source, entry.rva, "The callable path has an invalid source block", error);
		const uint32_t rva = block->origin.instruction_rva;
		const auto instruction = analysis.instructions.find(rva);
		if (instruction == analysis.instructions.end() || block->origin.unwind_rva)
			return BoundaryError(source, rva, "The source range lacks a known leaf instruction or has original unwind scopes", error);
		if (instruction->second.opcode == cmRet) {
			Win64ReturnBoundary boundary;
			if (instruction->second.bytes.size() != 1 || instruction->second.bytes.front() != 0xc3 ||
				!ProveReturnEffect(source, *block, boundary) || !SelectReturnLayouts(candidate, boundary))
				return BoundaryError(source, rva, "The plain RET needs its original 64-bit stack read, fault, exit and four layouts", error);
			proved.push_back(boundary);
			continue;
		}
		if (!block->effects.empty() || block->outgoing.empty())
			return BoundaryError(source, rva, "An earlier observable effect or nonlocal transfer needs its own Win64 bridge", error);
		for (uint8_t reg : { regESP, regEBX, regEBP, regESI, regEDI, regR12, regR13, regR14, regR15 }) {
			if (block->input.registers[reg] != block->output.registers[reg])
				return BoundaryError(source, rva, "The original path changes the stack pointer or a Win64 nonvolatile register", error);
		}
		const size_t direction = static_cast<size_t>(SourceFlag::Direction);
		if (block->input.flags[direction] != block->output.flags[direction] || block->input.rflags_rest != block->output.rflags_rest)
			return BoundaryError(source, rva, "The original path changes Win64 direction flag state", error);
		for (SourceEdgeId edge_id : block->outgoing) {
			const auto *edge = Get(source.edges, edge_id);
			if (!edge || edge->from.block != id || !edge->to.block.valid() || edge->to.position != 0 || edge->to.exit.valid() ||
				(edge->role != SourceEdgeRole::Direct && edge->role != SourceEdgeRole::Taken && edge->role != SourceEdgeRole::NotTaken))
				return BoundaryError(source, rva, "The original path is not an owned control edge in this Win64 frame", error);
			pending.push_back(edge->to.block);
		}
	}
	if (proved.empty() || visited.size() != source.blocks.size())
		return BoundaryError(source, entry.rva, "The callable paths do not cover the selected leaf and its return", error);
	std::sort(proved.begin(), proved.end(), [](const Win64ReturnBoundary &left, const Win64ReturnBoundary &right) {
		return left.original_rva < right.original_rva;
	});
	boundaries = std::move(proved);
	return true;
}

bool HasWin64HostImports(const SourceAnalysis &analysis)
{
	return FindArenaImport(analysis, "VirtualAlloc") && FindArenaImport(analysis, "VirtualFree");
}

bool EmitWin64HostRoutine(const SourceAnalysis &analysis, const SourceRegionIR &source, const RegionCandidate &candidate,
	const NativeRegionBundle &bundle, const std::vector<Win64ReturnBoundary> &boundaries, Win64HostRoutine &routine, ProjectError &error)
{
	routine = {};
	std::vector<Win64ReturnBoundary> proved;
	if (!ProveWin64ReturnBoundaries(analysis, source, candidate, proved, error))
		return false;
	const uint32_t entry_rva = source.entries.front().rva;
	if (proved.size() != boundaries.size() || !std::equal(proved.begin(), proved.end(), boundaries.begin(),
		[](const Win64ReturnBoundary &left, const Win64ReturnBoundary &right) {
			return left.cut == right.cut && left.original_rva == right.original_rva && left.effect == right.effect &&
				left.normal == right.normal && left.fault == right.fault && left.exit == right.exit && left.layouts == right.layouts && left.rax == right.rax;
		}))
		return BoundaryError(source, entry_rva, "The original RET proofs changed before host emission", error);
	const uint32_t allocate = FindArenaImport(analysis, "VirtualAlloc");
	const uint32_t release = FindArenaImport(analysis, "VirtualFree");
	if (!allocate || !release)
		return BoundaryError(source, entry_rva, "The Win64 arena requires verified original VirtualAlloc and VirtualFree import slots", error);
	const SourceEntry &entry = source.entries.front();
	const SourceBlock &entry_block = source.blocks.at(source.edges.at(entry.edge.index).to.block.index);
	const auto inlet = std::find_if(bundle.spans.begin(), bundle.spans.end(), [&](const NativeRegionSpan &span) {
		return span.entry.index == entry_block.id.index * 4;
	});
	if (inlet == bundle.spans.end() || !bundle.state_bytes || !bundle.scratch_bytes || bundle.bytes.size() >= INT32_MAX ||
		uint64_t(inlet->offset) + inlet->size > bundle.bytes.size())
		return BoundaryError(source, entry_rva, "The native region has no verified callable phase-zero entry", error);
	const EncodingPlan *input = FindCandidateLayout(candidate, inlet->entry);
	HostProjection projected;
	if (!input || input->cut != entry_block.id || input->phase || !VerifyEncodingPlan(*input) ||
		!CompileEntryProjection(entry_block, entry, *input, projected, error) || projected.entry.output_bits != inlet->input_bits)
		return BoundaryError(source, entry_rva, "The native entry does not encode the projected Win64 source state", error);
	uint32_t temporary = projected.entry.input_bits;
	uint32_t scratch = std::max(projected.entry.frame_bytes, bundle.scratch_bytes);
	for (const Win64ReturnBoundary &boundary : boundaries) {
		for (LayoutId id : boundary.layouts) {
			const auto *layout = FindCandidateLayout(candidate, id);
			const SourceBlock &block = source.blocks.at(boundary.cut.index);
			NativeBooleanFragment fragment;
			if (!layout || layout->logical_bits.size() > bundle.state_bytes ||
				!CompileExitProjection(block, *layout, fragment, error))
				return BoundaryError(source, boundary.original_rva, "The native return cannot project its original registers and flags", error);
			temporary = std::max(temporary, fragment.output_bits);
			scratch = std::max(scratch, fragment.frame_bytes);
			projected.finish.emplace(id, std::move(fragment));
		}
	}
	const uint64_t needed = uint64_t(temporary) + projected.entry.output_bits + bundle.state_bytes + scratch;
	if (needed > INT32_MAX)
		return BoundaryError(source, entry_rva, "The projected Win64 arena cannot fit its physical displacements", error);
	const uint32_t initial_state = temporary;
	const uint32_t live_state = initial_state + projected.entry.output_bits;
	const uint32_t scratch_area = live_state + bundle.state_bytes;
	Win64HostRoutine result;
	result.region_id = source.region_id;
	result.source_entry_rva = entry_rva;
	result.host_frame_bytes = frame_bytes + 8;
	result.arena_bytes = static_cast<uint32_t>(needed);
	HostCode code(result);
	Win64HostInspection &inspection = result.inspection;
	inspection.arena_zeroes = {{0, temporary}, {scratch_area, projected.entry.frame_bytes}};
	inspection.retained_abi_slots = {{arena_pointer, 8}, {saved_xmm, 6 * 16}, {frame_bytes - frame_pointer_distance, 8}};
	inspection.saved_flags_rbp_offset = saved_flags;
	inspection.cleared_flags_mask = ModeledFlagMask();
	inspection.arena_pointer_rbp_offset = arena_pointer;
	inspection.arena_bytes = result.arena_bytes;
	for (uint8_t reg : volatile_gprs)
		inspection.cleared_volatile_slots.push_back({SavedRegister(reg), 8});
	const auto record = [&](Win64HostPcKind kind, uint32_t begin, LayoutId layout = LayoutId()) {
		inspection.ranges.push_back({kind, begin, code.offset(), layout});
	};
	Win64HostUnwind unwind = BeginHostFrame(code);
	code.Emit({0x31, 0xc9}); // lpAddress=nullptr
	code.Immediate(regEDX, result.arena_bytes);
	code.Immediate(regR8, 0x3000); // MEM_COMMIT | MEM_RESERVE
	code.Immediate(regR9, 0x04); // PAGE_READWRITE
	code.ImportedCall(allocate);
	code.Emit({0x48, 0x85, 0xc0});
	std::vector<uint32_t> failed{code.Jump({0x0f, 0x84})};
	code.Memory(0x89, regEAX, regEBP, arena_pointer);
	EmitCapture(code, projected.capture);
	ProjectionArguments(code, 0, initial_state, scratch_area);
	record(Win64HostPcKind::EntryCapture, 0);
	const uint32_t encode_begin = code.offset();
	const uint32_t encode = code.Jump({0xe8});
	record(Win64HostPcKind::EntryProjectionCall, encode_begin, inlet->entry);
	const uint32_t wipe_begin = code.offset();
	ClearEntryProjection(code, temporary, scratch_area, projected.entry.frame_bytes);
	record(Win64HostPcKind::EntryWipe, wipe_begin);
	const uint32_t invoke_begin = code.offset();
	ProjectionArguments(code, initial_state, live_state, scratch_area);
	const uint32_t compute = code.Jump({0xe8});
	record(Win64HostPcKind::RegionCall, invoke_begin, inlet->entry);
	const uint32_t dispatch_begin = code.offset();
	std::map<LayoutId, uint32_t> dispatch;
	for (const auto &plan : projected.finish) {
		code.Emit({0x3d}); // cmp eax, terminal LayoutId
		code.Dword(plan.first.index);
		dispatch.emplace(plan.first, code.Jump({0x0f, 0x84}));
	}
	const uint32_t impossible_route = code.Jump({0xe9});
	record(Win64HostPcKind::ReturnDispatch, dispatch_begin);
	std::map<LayoutId, uint32_t> decode;
	for (const Win64ReturnBoundary &boundary : boundaries) {
		std::vector<uint32_t> finish;
		const uint32_t project_return = code.offset();
		for (LayoutId id : boundary.layouts) {
			if (!code.Bind(dispatch.at(id), code.offset()))
				return BoundaryError(source, boundary.original_rva, "A native terminal dispatch exceeds rel32", error);
			ProjectionArguments(code, live_state, 0, scratch_area);
			decode.emplace(id, code.Jump({0xe8}));
			finish.push_back(code.Jump({0xe9}));
		}
		for (uint32_t branch : finish) {
			if (!code.Bind(branch, code.offset()))
				return BoundaryError(source, boundary.original_rva, "A projected return continuation exceeds rel32", error);
		}
		PackProjection(code);
		FreeArena(code, release);
		code.Emit({0x85, 0xc0});
		failed.push_back(code.Jump({0x0f, 0x84}));
		record(Win64HostPcKind::ReturnProjection, project_return);
		const uint32_t restore = code.offset();
		const uint32_t native_ret = RestoreHostFrame(code);
		record(Win64HostPcKind::RestoreCaller, restore);
		result.returns.push_back({native_ret, boundary.original_rva, boundary.effect, boundary.normal, boundary.fault});
	}
	if (!code.Bind(impossible_route, code.offset()))
		return BoundaryError(source, entry_rva, "A native failure branch exceeds rel32", error);
	const uint32_t failure_begin = code.offset();
	FreeArena(code, release);
	for (uint32_t branch : failed) {
		if (!code.Bind(branch, code.offset()))
			return BoundaryError(source, entry_rva, "A native allocation failure branch exceeds rel32", error);
	}
	code.Emit({0x0f, 0x0b}); // protection failure cannot return a source result
	record(Win64HostPcKind::ProtectionFailure, failure_begin);
	unwind.end_offset = code.offset();
	result.unwind.push_back(std::move(unwind));
	if (!code.Bind(encode, code.offset()))
		return BoundaryError(source, entry_rva, "The initial projection call exceeds rel32", error);
	const uint32_t encode_code = code.offset();
	code.Append(projected.entry.bytes);
	record(Win64HostPcKind::EntryProjectionCode, encode_code, inlet->entry);
	for (const auto &plan : projected.finish) {
		if (!code.Bind(decode.at(plan.first), code.offset()))
			return BoundaryError(source, entry_rva, "A final projection call exceeds rel32", error);
		const uint32_t decode_code = code.offset();
		code.Append(plan.second.bytes);
		record(Win64HostPcKind::ReturnProjectionCode, decode_code, plan.first);
	}
	if (uint64_t(code.offset()) + bundle.bytes.size() >= INT32_MAX || !code.Bind(compute, code.offset() + inlet->offset))
		return BoundaryError(source, entry_rva, "The native region call exceeds rel32", error);
	result.bundle_offset = code.offset();
	result.bundle_size = static_cast<uint32_t>(bundle.bytes.size());
	code.Append(bundle.bytes);
	record(Win64HostPcKind::RegionCode, result.bundle_offset, inlet->entry);
	inspection.region_call_target = result.bundle_offset + inlet->offset;
	if (!VerifyWin64HostInspection(result.code.data(), result.code.size(), inspection))
		return BoundaryError(source, entry_rva, "The emitted host projection and zeroing instructions could not be replayed", error);
	routine = std::move(result);
	return true;
}

bool VerifyWin64HostInspection(const uint8_t *code, size_t size, const Win64HostInspection &inspection)
{
	if (!code || !size || inspection.arena_zeroes.size() != 2 || inspection.cleared_volatile_slots.size() != volatile_gprs.size() ||
		inspection.saved_flags_rbp_offset != saved_flags || inspection.cleared_flags_mask != ModeledFlagMask() ||
		inspection.arena_pointer_rbp_offset != arena_pointer || inspection.retained_abi_slots.size() != 3)
		return false;
	const Win64HostPcRange *wipe = nullptr, *invoke = nullptr, *region = nullptr, *projection_call = nullptr, *projection_code = nullptr;
	uint32_t previous = 0;
	for (const Win64HostPcRange &range : inspection.ranges) {
		if (range.begin != previous || range.end <= range.begin || range.end > size)
			return false;
		previous = range.end;
		const Win64HostPcRange **one = nullptr;
		switch (range.kind) {
		case Win64HostPcKind::EntryWipe: one = &wipe; break;
		case Win64HostPcKind::RegionCall: one = &invoke; break;
		case Win64HostPcKind::RegionCode: one = &region; break;
		case Win64HostPcKind::EntryProjectionCall: one = &projection_call; break;
		case Win64HostPcKind::EntryProjectionCode: one = &projection_code; break;
		case Win64HostPcKind::ReturnProjectionCode:
		case Win64HostPcKind::RestoreCaller:
			if (code[range.end - 1] != 0xc3)
				return false;
			break;
		default: break;
		}
		if (one) {
			if (*one)
				return false;
			*one = &range;
		}
	}
	if (previous != size || !wipe || !invoke || !region || !projection_call || !projection_code ||
		projection_call->end != wipe->begin || wipe->end != invoke->begin || inspection.region_call_target < region->begin ||
		inspection.region_call_target >= region->end || inspection.ranges.front().kind != Win64HostPcKind::EntryCapture)
		return false;
	uint32_t pc = wipe->begin;
	uint32_t limit = wipe->end;
	const auto bytes = [&](std::initializer_list<uint8_t> literal) {
		if (literal.size() > limit - pc || !std::equal(literal.begin(), literal.end(), code + pc))
			return false;
		pc += static_cast<uint32_t>(literal.size());
		return true;
	};
	const auto dword = [&](uint32_t &value) {
		if (limit - pc < 4)
			return false;
		value = 0;
		for (unsigned byte = 0; byte < 4; ++byte)
			value |= uint32_t(code[pc++]) << (8 * byte);
		return true;
	};
	const auto immediate = [&](uint32_t wanted) {
		uint32_t value = 0;
		return dword(value) && value == wanted;
	};
	const auto &retained = inspection.retained_abi_slots;
	pc = 0;
	limit = inspection.ranges.front().end;
	if (retained[0].rbp_offset != arena_pointer || retained[0].size != 8 || retained[1].rbp_offset != saved_xmm ||
		retained[1].size != 96 || retained[2].rbp_offset != frame_bytes - frame_pointer_distance || retained[2].size != 8 ||
		!bytes({0x55, 0x48, 0x8d, 0xa4, 0x24}) || !immediate(static_cast<uint32_t>(-frame_bytes)) ||
		!bytes({0x48, 0x8d, 0xac, 0x24}) || !immediate(frame_pointer_distance))
		return false;
	for (uint8_t reg : volatile_gprs) {
		if (!bytes({static_cast<uint8_t>(reg >= 8 ? 0x4c : 0x48), 0x89, static_cast<uint8_t>(0x85 | ((reg & 7) << 3))}) ||
			!immediate(static_cast<uint32_t>(SavedRegister(reg))))
			return false;
	}
	for (uint8_t reg = 0; reg < 6; ++reg) {
		if (!bytes({0xf3, 0x0f, 0x7f, static_cast<uint8_t>(0x85 | (reg << 3))}) || !immediate(saved_xmm + reg * 16))
			return false;
	}
	if (!bytes({0x9c, 0x41, 0x5a, 0x4c, 0x89, 0x95}) || !immediate(saved_flags))
		return false;
	pc = wipe->begin;
	limit = wipe->end;
	if (!bytes({0x4c, 0x8b, 0x9d}) || !immediate(arena_pointer) || !bytes({0x31, 0xc0}))
		return false;
	uint32_t arena_end = 0;
	for (const Win64ArenaRange &range : inspection.arena_zeroes) {
		if (range.offset < arena_end || uint64_t(range.offset) + range.size > inspection.arena_bytes)
			return false;
		arena_end = range.offset + range.size;
		uint32_t i = range.offset;
		for (; arena_end - i >= 8; i += 8) {
			if (!bytes({0x49, 0x89, 0x83}) || !immediate(i))
				return false;
		}
		for (; i < arena_end; ++i) {
			if (!bytes({0x41, 0x88, 0x83}) || !immediate(i))
				return false;
		}
	}
	for (size_t i = 0; i < volatile_gprs.size(); ++i) {
		const auto &slot = inspection.cleared_volatile_slots[i];
		if (slot.size != 8 || slot.rbp_offset != SavedRegister(volatile_gprs[i]) || !bytes({0x48, 0x89, 0x85}) ||
			!immediate(static_cast<uint32_t>(slot.rbp_offset)))
			return false;
	}
	if (!bytes({0x4c, 0x8b, 0x95}) || !immediate(saved_flags) || !bytes({0x49, 0x81, 0xe2}) ||
		!immediate(~inspection.cleared_flags_mask) || !bytes({0x4c, 0x89, 0x95}) || !immediate(saved_flags))
		return false;
	for (uint8_t reg : volatile_gprs) {
		if ((reg >= 8 && !bytes({0x45})) || !bytes({0x31, static_cast<uint8_t>(0xc0 | ((reg & 7) << 3) | (reg & 7))}))
			return false;
	}
	if (pc != wipe->end)
		return false;
	pc = invoke->begin;
	limit = invoke->end;
	uint32_t live_state = 0;
	if (!bytes({0x4c, 0x8b, 0x9d}) || !immediate(arena_pointer) || !bytes({0x49, 0x8d, 0x8b}) ||
		!immediate(inspection.arena_zeroes.front().size) || !bytes({0x49, 0x8d, 0x93}) || !dword(live_state) ||
		live_state <= inspection.arena_zeroes.front().size || live_state >= inspection.arena_zeroes.back().offset ||
		!bytes({0x4d, 0x8d, 0x83}) || !immediate(inspection.arena_zeroes.back().offset))
		return false;
	const auto call = [&](uint32_t target) {
		uint32_t encoded = 0;
		if (!bytes({0xe8}) || !dword(encoded) || pc != limit)
			return false;
		const int64_t rel = encoded <= INT32_MAX ? encoded : int64_t(encoded) - (int64_t(1) << 32);
		return int64_t(pc) + rel == target;
	};
	if (!call(inspection.region_call_target))
		return false;
	pc = projection_call->begin;
	limit = projection_call->end;
	return call(projection_code->begin);
}

} // namespace regionvm
