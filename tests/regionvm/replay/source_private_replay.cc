#include "../../../core/regionvm_encoding.h"
#include "../../../core/regionvm_private_object.h"
#include "../../../core/regionvm_project_xml.h"
#include "../../../core/regionvm_reference.h"
#include "../../../core/regionvm_regions.h"
#include "../../../core/regionvm_report.h"
#include "../../../core/regionvm_transition.h"
#include "private_machine_trace.h"

#include <iomanip>
#include <iostream>
#include <deque>
#include <map>
#include <sstream>

namespace {

using namespace regionvm;

constexpr uint64_t original_stack = 0x8000;
constexpr uint64_t return_address = 0x4b0000;
constexpr uint32_t original_rolling = 0x13579bdf;

struct MachineAccess {
	PrivateObjectAccess source;
	Win64PrivateEffectBoundary boundary;
	PrivateObjectFragment native;
	std::vector<NativeBooleanInstruction> instructions;
	std::unique_ptr<private_machine::ExecutableAccess> executable;
	EncodingPlan entry_layout;
	Win64PrivateEffectProjection projection;
	std::unique_ptr<private_machine::ExecutableAccess> projector;
	EncodingPlan resume_layout;
	Win64PrivateEffectResume resume;
	uint32_t continuation = 0;
	std::unique_ptr<private_machine::ExecutableAccess> resume_code;
};

std::vector<uint8_t> Encode(const PrivateObjectByteCode &code, const SourceRuntimeBits &value)
{
	std::vector<uint8_t> bytes;
	for (unsigned shift = 0; shift < value.bits; shift += 8) {
		for (const uint64_t field : {value.value, value.defined_mask}) {
			const std::array<uint8_t, 2> words{code.low.forward[(field >> shift) & 15],
				code.high.forward[(field >> (shift + 4)) & 15]};
			for (uint8_t word : words) {
				for (unsigned bit = 0; bit < 4; ++bit)
					bytes.push_back((word >> bit) & 1);
			}
		}
	}
	return bytes;
}

SourceRuntimeBits Decode(const PrivateObjectByteCode &code, const std::vector<uint8_t> &bytes)
{
	SourceRuntimeBits bits(static_cast<uint16_t>(bytes.size() / 2), 0, 0);
	for (size_t start = 0; start < bytes.size(); start += 16) {
		unsigned fields[4]{};
		for (size_t index = 0; index < 16; ++index) {
			if (bytes[start + index] > 1)
				throw std::runtime_error("An emitted private object returned a non-Boolean bit");
			fields[index / 4] |= bytes[start + index] << (index % 4);
		}
		const uint64_t value = code.low.inverse[fields[0]] | (code.high.inverse[fields[1]] << 4);
		const uint64_t defined = code.low.inverse[fields[2]] | (code.high.inverse[fields[3]] << 4);
		bits.value |= value << (start / 2);
		bits.defined_mask |= defined << (start / 2);
	}
	return bits;
}

std::vector<uint8_t> StateBytes(const MachineAccess &access, const EncodingPlan &layout, const SourceEffectRequest &request,
	uint32_t offset, const SourceRuntimeBits &loaded, uint32_t continuation, uint32_t rolling)
{
	const SourceRuntimeBits index(64, offset, UINT64_MAX);
	std::vector<uint8_t> logical;
	for (const auto &bit : layout.logical_bits) {
		if (bit.kind == StateBitKind::Value || bit.kind == StateBitKind::Definedness) {
			const auto &value = bit.source == access.boundary.store_value ? request.arguments.at(0) :
				(bit.source == access.boundary.load_result ? loaded : index);
			const auto data = bit.kind == StateBitKind::Value ? value.value : value.defined_mask;
			logical.push_back((data >> bit.bit) & 1);
		} else if (bit.kind == StateBitKind::Continuation && bit.bit < 32) {
			logical.push_back((continuation >> bit.bit) & 1);
		} else if (bit.kind == StateBitKind::Rolling && bit.bit < 32) {
			logical.push_back((rolling >> bit.bit) & 1);
		} else if (bit.kind == StateBitKind::Phase && bit.bit < 2) {
			logical.push_back((layout.phase >> bit.bit) & 1);
		} else {
			logical.push_back(0);
		}
	}
	std::vector<uint8_t> words, physical;
	if (!EncodeLayout(layout, logical, words))
		throw std::runtime_error("Cannot encode the private boundary state of the original access");
	for (const auto word : words) {
		for (unsigned bit = 0; bit < 4; ++bit)
			physical.push_back((word >> bit) & 1);
	}
	return physical;
}

std::vector<uint8_t> Execute(const private_machine::ExecutableAccess &executable, const NativeBooleanFragment &fragment,
	const std::vector<uint8_t> &state, const std::vector<uint8_t> &auxiliary = {})
{
	std::vector<uint8_t> result(fragment.output_bits), scratch(fragment.frame_bytes);
	using Entry = void (*)(const uint8_t *, uint8_t *, uint8_t *, const uint8_t *);
	reinterpret_cast<Entry>(executable.address())(state.data(), result.data(), scratch.data(), auxiliary.data());
	return result;
}

class PrivateEnvironment final : public SourceEnvironment {
public:
	PrivateEnvironment(const PrivateObjectPlan &plan, const PrivateObjectByteCode &code, const std::map<SourceEffectId, MachineAccess> &accesses,
		PrivateObjectAccessMode mode, uint32_t length, uint32_t index, std::vector<uint8_t> &storage)
		: plan_(plan), code_(code), accesses_(accesses), mode_(mode), length_(length), index_(index), storage_(storage)
	{
		const std::vector<uint8_t> zero = Encode(code, {8, 0, 0});
		storage_.resize(plan.capacity_bytes * zero.size());
		for (uint32_t byte = 0; byte < plan.capacity_bytes; ++byte)
			std::copy(zero.begin(), zero.end(), storage_.begin() + byte * zero.size());
	}

	SourceEffectReply Perform(const SourceEffectRequest &request) override;
	void Print(const std::string &id) const;

private:
	struct AddressRecord {
		uint32_t rva, offset;
		uintptr_t backing_base, code_base;
		uint32_t return_offset;
		std::vector<private_machine::MemoryEvent> events;
	};
	const PrivateObjectPlan &plan_;
	const PrivateObjectByteCode &code_;
	const std::map<SourceEffectId, MachineAccess> &accesses_;
	PrivateObjectAccessMode mode_;
	uint32_t length_;
	uint32_t index_;
	std::vector<uint8_t> &storage_;
	std::vector<AddressRecord> records_;
};

SourceEffectReply PrivateEnvironment::Perform(const SourceEffectRequest &request)
{
	SourceEffectReply reply;
	const auto found = accesses_.find(request.effect->id);
	if (found == accesses_.end()) {
		if (request.has_address && request.address == original_stack && request.effect->kind == SourceEffectKind::Load &&
			request.effect->contract.width == 64) {
			reply.outcome = SourceOutcome::Normal;
			reply.results.push_back({64, return_address, UINT64_MAX});
		}
		return reply;
	}
	const auto &access = found->second;
	const uint32_t offset = access.source.dynamic_offset ? index_ : access.source.fixed_offset;
	const uint32_t admitted = access.source.dynamic_offset ? length_ : plan_.capacity_bytes;
	if (!request.has_address || request.address != original_stack - plan_.frame_bytes + offset ||
		admitted > plan_.capacity_bytes || offset > admitted || access.source.bytes > admitted - offset ||
		access.source.source_rva != request.effect->origin.instruction_rva)
		throw std::runtime_error("The original private memory effect violates its verified stack and bounds witness");
	const auto entry = StateBytes(access, access.entry_layout, request, offset, {}, access.entry_layout.cut.index, original_rolling);
	const auto projected = access.projector ? Execute(*access.projector, access.projection.native, entry) : std::vector<uint8_t>();
	uint32_t selected = access.projection.offset_bits ? 0 : offset;
	for (uint32_t bit = 0; bit < access.projection.offset_bits; ++bit) {
		if (projected[bit] > 1)
			throw std::runtime_error("The native private offset projection returned a non-Boolean bit");
		selected |= uint32_t(projected[bit]) << bit;
	}
	std::vector<uint8_t> replacement, input(projected.begin() + access.projection.auxiliary_start, projected.end());
	if (selected != offset || input.size() != access.native.code.auxiliary_bits)
		throw std::runtime_error("The actual boundary projection differs from the admitted original byte offset and input shape");
	if (access.source.write) {
		const auto expected = Encode(code_, request.arguments.at(0));
		if (!std::equal(expected.begin(), expected.end(), input.begin() + access.native.offset_bits, input.end()))
			throw std::runtime_error("The actual projection does not encode the original store argument and definition bits");
	} else {
		replacement.resize(access.native.value_bits);
	}
	const uint32_t start = mode_ == PrivateObjectAccessMode::Scan ? 0 : selected * 16;
	auto observation = private_machine::RunPrivateAccess(*access.executable, access.native, access.instructions, storage_, start, replacement, input);
	if (!observation.entered || !observation.complete || observation.unexpected)
		throw std::runtime_error("Cannot account for the emitted private memory addresses");
	const auto loaded = access.source.write ? SourceRuntimeBits() : Decode(code_, replacement);
	const auto &fold = access.source.write ? request.arguments.at(0) : loaded;
	const auto full_mask = fold.bits == 64 ? UINT64_MAX : (uint64_t(1) << fold.bits) - 1;
	const std::vector<SourceRuntimeBits> rolling_input = fold.defined_mask == full_mask ? std::vector<SourceRuntimeBits>{fold} :
		std::vector<SourceRuntimeBits>();
	uint8_t phase = 0;
	uint32_t rolling = 0;
	if (!ApplyLayoutRoll(access.resume.roll, access.entry_layout.phase, original_rolling, rolling_input, phase, rolling) ||
		phase != access.resume_layout.phase ||
		Execute(*access.resume_code, access.resume.native, entry, replacement) !=
			StateBytes(access, access.resume_layout, request, offset, loaded, access.continuation, rolling))
		throw std::runtime_error("The emitted normal resume does not publish the post-effect value, definitions and rolling layout");
	records_.push_back({access.source.source_rva, offset, observation.backing, observation.first_instruction,
		observation.return_offset, std::move(observation.events)});
	reply.outcome = SourceOutcome::Normal;
	if (!access.source.write)
		reply.results.push_back(loaded);
	return reply;
}

void PrivateEnvironment::Print(const std::string &id) const
{
	const char *mode = mode_ == PrivateObjectAccessMode::Scan ? "scan" : "direct";
	std::ostringstream values, defined;
	values << std::hex << std::setfill('0');
	defined << std::hex << std::setfill('0');
	for (size_t start = 0; start < storage_.size(); start += 16) {
		const auto first = storage_.begin() + start;
		const auto byte = Decode(code_, std::vector<uint8_t>(first, first + 16));
		values << std::setw(2) << byte.value;
		defined << std::setw(2) << byte.defined_mask;
	}
	std::cout << id << " storage " << mode << ' ' << values.str() << ' ' << defined.str() << '\n';
	for (const auto &record : records_) {
		std::cout << id << " access " << mode << ' ' << record.rva << ' ' << record.offset << ' '
			<< record.backing_base << ' ' << record.code_base << ' ' << record.return_offset << ' ';
		if (record.events.empty())
			std::cout << '-';
		for (size_t index = 0; index < record.events.size(); ++index) {
			const auto &event = record.events[index];
			std::cout << (index ? "," : "") << (event.write ? 'W' : 'R') << ':' << event.instruction_offset << ':' << event.backing_offset;
		}
		std::cout << '\n';
	}
}

std::map<SourceEffectId, MachineAccess> BuildMachine(const SourceRegionIR &region, const PrivateObjectPlan &plan, PrivateObjectAccessMode mode,
	const PrivateObjectByteCode &code, const std::string &source_sha256)
{
	std::map<SourceEffectId, MachineAccess> accesses;
	bool checked_negative = false;
	for (const auto &source : plan.accesses) {
		MachineAccess item;
		item.source = source;
		ProjectError error;
		Win64PrivateEffectThunk thunk;
		if (!BuildWin64PrivateEffectThunk(region, plan, source.effect, mode, code, thunk, error) ||
			!VerifyWin64PrivateEffectThunk(region, plan, thunk, error) ||
			!VerifyPrivateObjectAccess(plan, source.effect, mode, thunk.native, item.instructions, error))
			throw std::runtime_error(error.reason + " " + error.detail);
		std::vector<EncodingPort> ports;
		if (thunk.boundary.byte_offset.valid() && thunk.boundary.byte_offset != thunk.boundary.store_value)
			ports.push_back({thunk.boundary.byte_offset, false});
		if (thunk.boundary.store_value.valid())
			ports.push_back({thunk.boundary.store_value, true});
		std::array<EncodingPlan, 4> boundaries;
		if (!BuildEncodingPlans(region, thunk.boundary.point.block, ports, {}, source_sha256, 0, boundaries, error) ||
			!BuildWin64PrivateEffectProjection(region, plan, thunk, boundaries[0], CircuitFamily::AlgebraicNormalForm, item.projection, error) ||
			!VerifyWin64PrivateEffectProjection(region, plan, thunk, boundaries[0], CircuitFamily::AlgebraicNormalForm, item.projection, error))
			throw std::runtime_error(error.reason + " " + error.detail);
		if (mode == PrivateObjectAccessMode::Scan && source.dynamic_offset && source.write && !checked_negative) {
			checked_negative = true;
			auto rewound = thunk;
			rewound.boundary.normal_resume = rewound.boundary.point;
			if (VerifyWin64PrivateEffectThunk(region, plan, rewound, error) || error.reason != "private-object-boundary")
				throw std::runtime_error("The private thunk verifier accepted a continuation that reruns the original effect");
			auto incomplete = ports;
			incomplete.back().preserve_definedness = false;
			std::array<EncodingPlan, 4> missing;
			Win64PrivateEffectProjection projection;
			if (!BuildEncodingPlans(region, thunk.boundary.point.block, incomplete, {}, source_sha256, 0, missing, error) ||
				BuildWin64PrivateEffectProjection(region, plan, thunk, missing[0], CircuitFamily::AlgebraicNormalForm, projection, error) ||
				error.reason != "private-object-projection")
				throw std::runtime_error("The private projection accepted an original store without its definition bits");
			std::cout << "mutations rewind-source-step missing-store-definedness\n";
		}
		item.entry_layout = std::move(boundaries[0]);
		if (!item.projection.native.bytes.empty())
			item.projector.reset(new private_machine::ExecutableAccess(item.projection.native));
		if (thunk.boundary.load_result.valid())
			ports.push_back({thunk.boundary.load_result, true});
		LayoutRoll roll;
		std::array<EncodingPlan, 4> outcomes;
		if (!BuildLayoutRoll(region, thunk.boundary.normal_edge, item.entry_layout.phase, 0, {}, source_sha256, roll, error) ||
			!BuildEncodingPlans(region, thunk.boundary.normal_resume.block, ports, {}, source_sha256, 0, outcomes, error))
			throw std::runtime_error(error.reason + " " + error.detail);
		item.continuation = static_cast<uint32_t>(region.blocks.size() + region.exits.size() + source.effect.index);
		item.resume_layout = std::move(outcomes[roll.phase_step]);
		item.resume_layout.id = LayoutId(item.continuation * 4 + roll.phase_step);
		const Win64PrivateResumePlan resume_plan{&item.entry_layout, &item.resume_layout, thunk.boundary.normal_resume,
			item.continuation, thunk.boundary.load_result.valid() ? thunk.boundary.load_result : thunk.boundary.store_value};
		if (!BuildWin64PrivateEffectResume(region, plan, thunk, resume_plan, {}, source_sha256, 0, CircuitFamily::AlgebraicNormalForm, item.resume, error) ||
			!VerifyWin64PrivateEffectResume(region, plan, thunk, resume_plan, {}, source_sha256, 0, CircuitFamily::AlgebraicNormalForm, item.resume, error))
			throw std::runtime_error(error.reason + " " + error.detail);
		item.resume_code.reset(new private_machine::ExecutableAccess(item.resume.native));
		item.native = std::move(thunk.native);
		item.boundary = thunk.boundary;
		item.executable.reset(new private_machine::ExecutableAccess(item.native.code));
		accesses.emplace(source.effect, std::move(item));
	}
	return accesses;
}

} // namespace

int RunPrivateReplay(const regionvm::SourceAnalysis &image, const regionvm::RegionOwnershipPlan &owner,
	const regionvm::SourceRegionIR &source, bool fixed_backing)
{
	try {
		PrivateObjectPlan plan;
		ProjectError error;
		if (!ProvePrivateStackObject(image, owner, source, plan, error))
			throw std::runtime_error(error.reason + " " + error.selector + " " + error.detail);
		std::array<EncodingPlan, 4> layouts;
		if (!BuildEncodingPlans(source, source.edges.at(source.entries.front().edge.index).to.block, {}, {},
			image.input_sha256, 0, layouts, error) || layouts[0].tiles.size() < 2)
			throw std::runtime_error("Cannot derive the private storage tile encoding");
		const PrivateObjectByteCode code{layouts[0].tiles[0], layouts[0].tiles[1]};
		const auto direct = BuildMachine(source, plan, PrivateObjectAccessMode::Direct, code, image.input_sha256);
		const auto scan = BuildMachine(source, plan, PrivateObjectAccessMode::Scan, code, image.input_sha256);
		private_machine::TraceHandler handler;
		if (!handler.handle)
			throw std::runtime_error("Cannot record private memory instruction addresses");
		std::cout << "thread " << GetCurrentThreadId() << ' ' << (fixed_backing ? "fixed" : "fresh") << '\n';
		std::cout << "plan " << plan.entry_rva << ' ' << plan.frame_bytes << ' ' << plan.capacity_bytes << '\n';
		for (const auto &access : plan.accesses)
			std::cout << "effect " << access.source_rva << ' ' << access.effect.index << ' ' << unsigned(access.bytes) << ' '
				<< access.dynamic_offset << ' ' << access.write << ' ' << access.fixed_offset << '\n';
		for (const auto rva : plan.range_guard_rvas)
			std::cout << "guard " << rva << '\n';
		for (const auto &item : direct) {
			const auto &point = item.second.boundary;
			std::cout << "boundary " << point.original_rva << ' ' << point.point.block.index << ' ' << point.point.position
				<< ' ' << point.normal_resume.block.index << ' ' << point.normal_resume.position << ' ' << point.normal_edge.index
				<< ' ' << point.fault_edge.index << ' ' << point.fault_exit.index << '\n';
		}
		for (const auto mode : {PrivateObjectAccessMode::Direct, PrivateObjectAccessMode::Scan}) {
			const bool scanning = mode == PrivateObjectAccessMode::Scan;
			for (const auto &item : scanning ? scan : direct) {
				const auto &bytes = item.second.native.code.bytes;
				std::string digest;
				if (!Sha256(std::string(reinterpret_cast<const char *>(bytes.data()), bytes.size()), digest))
					throw std::runtime_error("Cannot identify the emitted private memory code");
				std::cout << "fragment " << (scanning ? "scan" : "direct") << ' ' << item.second.source.source_rva
					<< ' ' << bytes.size() << ' ' << digest << '\n';
				const auto &projection = item.second.projection;
				const auto &out = projection.native.bytes;
				if (!out.empty() && !Sha256(std::string(reinterpret_cast<const char *>(out.data()), out.size()), digest))
					throw std::runtime_error("Cannot identify the emitted private input projection code");
				std::cout << "projector " << (scanning ? "scan" : "direct") << ' ' << item.second.source.source_rva
					<< ' ' << out.size() << ' ' << (out.empty() ? "-" : digest) << ' ' << projection.offset_bits
					<< ' ' << projection.auxiliary_start << '\n';
				const auto &resume = item.second.resume.native.bytes;
				if (!Sha256(std::string(reinterpret_cast<const char *>(resume.data()), resume.size()), digest))
					throw std::runtime_error("Cannot identify the emitted post-effect layout code");
				std::cout << "resume " << (scanning ? "scan" : "direct") << ' ' << item.second.source.source_rva
					<< ' ' << resume.size() << ' ' << digest << ' ' << item.second.continuation << ' '
					<< unsigned(item.second.resume_layout.phase) << '\n';
			}
		}
		std::string id;
		std::array<uint64_t, 4> args{};
		std::vector<uint8_t> reusable_backing;
		std::deque<std::vector<uint8_t>> live_backings;
		while (std::cin >> id >> args[0] >> args[1] >> args[2] >> args[3]) {
			if (args[0] > UINT32_MAX || args[1] > UINT32_MAX || args[3] > UINT32_MAX)
				return 2;
			SourceExecutionInput input;
			input.entry_rva = plan.entry_rva;
			input.image_base = image.preferred_image_base;
			for (auto &reg : input.state.registers)
				reg = {64, 0, UINT64_MAX};
			for (auto &flag : input.state.flags)
				flag = {1, 0, 1};
			input.state.rflags_rest = {64, 0x202, UINT64_MAX};
			input.state.registers[4].value = original_stack;
			const unsigned registers[]{1, 2, 8, 9};
			for (size_t index = 0; index < args.size(); ++index)
				input.state.registers[registers[index]].value = args[index];
			for (const auto mode : {PrivateObjectAccessMode::Direct, PrivateObjectAccessMode::Scan}) {
				const bool scanning = mode == PrivateObjectAccessMode::Scan;
				const auto logical_length = plan.logical_length_register < input.state.registers.size() ?
					static_cast<uint32_t>(input.state.registers[plan.logical_length_register].value) : plan.capacity_bytes;
				const auto logical_index = plan.offset_register < input.state.registers.size() ?
					static_cast<uint32_t>(input.state.registers[plan.offset_register].value) : 0;
				if (!fixed_backing)
					live_backings.emplace_back();
				auto &storage = fixed_backing ? reusable_backing : live_backings.back();
				PrivateEnvironment environment(plan, code, scanning ? scan : direct, mode,
					logical_length, logical_index, storage);
				const auto result = ExecuteSourceRegion(source, input, environment);
				if (result.status != SourceExecutionStatus::Returned || result.destination.value != return_address ||
					result.state.registers[0].defined_mask != UINT64_MAX)
					throw std::runtime_error(id + " " + result.detail);
				std::cout << id << " result " << (scanning ? "scan" : "direct") << ' ' << result.state.registers[0].value << '\n';
				environment.Print(id);
			}
		}
		return std::cin.eof() ? 0 : 2;
	} catch (const std::exception &failure) {
		std::cerr << failure.what() << '\n';
		return 4;
	}
}
