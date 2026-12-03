#include "../../../core/precompiled.h"
#include "../../../core/regionvm_frontend.h"
#include "../../../core/regionvm_host_win64.h"
#include "../../../core/regionvm_native.h"
#include "../../../core/regionvm_report.h"
#include "../../../core/regionvm_rewrite.h"
#include "../../../core/regionvm_selection.h"

#include <algorithm>
#include <cstring>
#include <iostream>
#include <memory>

namespace {

using namespace regionvm;

struct FreeCode {
	void operator()(void *address) const { VirtualFree(address, 0, MEM_RELEASE); }
};

struct CloseHandleOnExit {
	void operator()(void *handle) const { CloseHandle(handle); }
};

using CodeMapping = std::unique_ptr<void, FreeCode>;

bool MapCode(const Win64HostRoutine &host, const SourceAnalysis &image, CodeMapping &allocation)
{
	SYSTEM_INFO system{};
	GetSystemInfo(&system);
	const auto rounded = (host.code.size() + system.dwPageSize - 1) & ~(size_t(system.dwPageSize) - 1);
	auto *base = static_cast<uint8_t *>(VirtualAlloc(nullptr, rounded + system.dwPageSize,
		MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
	if (!base)
		return false;
	allocation.reset(base);
	std::memcpy(base, host.code.data(), host.code.size());
	size_t slot = rounded;
	for (const auto &site : host.image_references) {
		const auto &import = image.imports_by_slot.at(site.target_rva);
		if ((import.name != "VirtualAlloc" && import.name != "VirtualFree") || slot + sizeof(FARPROC) > rounded + system.dwPageSize)
			return false;
		const auto address = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), import.name.c_str());
		const auto displacement = static_cast<int64_t>(slot) - site.displacement_offset - 4;
		if (!address || displacement < INT32_MIN || displacement > INT32_MAX)
			return false;
		const int32_t rel32 = static_cast<int32_t>(displacement);
		std::memcpy(base + slot, &address, sizeof(address));
		std::memcpy(base + site.displacement_offset, &rel32, sizeof(rel32));
		slot += sizeof(address);
	}
	DWORD previous = 0;
	return VirtualProtect(base, rounded, PAGE_EXECUTE_READ, &previous) &&
		VirtualProtect(base + rounded, system.dwPageSize, PAGE_READONLY, &previous) &&
		FlushInstructionCache(GetCurrentProcess(), base, rounded);
}

struct MachineRoute {
	LayoutId layout;
	SourceBlockId source;
	uint32_t entry = 0;
	uint32_t tail = 0;
	std::array<uint32_t, 2> last_compute{};
	std::array<uint32_t, 2> unique_operations{};
	uint32_t first_publication = 0;
	std::vector<LayoutId> next;
	std::vector<SourceEdgeId> original_edges;
};

std::vector<uint8_t> OutputDependencies(const TransitionNetwork &network, const TransitionArm &arm)
{
	std::vector<uint8_t> needed(network.boolean.nodes.size());
	for (const auto output : arm.temporary_output) {
		for (const auto bit : network.words.at(output.index).bits)
			needed.at(bit.index) = 1;
	}
	for (auto index = needed.size(); index--;) {
		const auto &node = network.boolean.nodes[index];
		if (needed[index] && (node.operation == BooleanOperation::And || node.operation == BooleanOperation::Xor)) {
			needed.at(node.left.index) = 1;
			needed.at(node.right.index) = 1;
		}
	}
	return needed;
}

bool FindArmInstructions(const RegionCandidate &candidate, const RegionTransition &transition, const NativeRegionBundle &bundle,
	const NativeRegionSpan &span, MachineRoute &route, ProjectError &error)
{
	const auto &network = transition.network;
	const auto *entry = FindCandidateLayout(candidate, transition.entry);
	std::vector<TransitionArmPlan> arms;
	TransitionSchedule schedule;
	if (!entry || network.arms.size() != 2 || !ResolveTransitionArms(candidate, transition, arms) ||
		!BuildTransitionSchedule(network, schedule))
		return false;
	NativeBooleanFragment leaf;
	leaf.input_bits = span.input_bits;
	leaf.output_bits = span.output_bits;
	leaf.frame_bytes = span.scratch_bytes;
	leaf.bytes.assign(bundle.bytes.begin() + span.offset, bundle.bytes.begin() + span.offset + span.body_bytes);
	leaf.bytes.push_back(0xc3);
	std::vector<NativeBooleanInstruction> decoded;
	if (!VerifyNativeTransitionNetwork(*entry, arms, network, leaf, decoded, error))
		return false;
	const auto left = OutputDependencies(network, network.arms[0]);
	const auto right = OutputDependencies(network, network.arms[1]);
	size_t step = 0;
	for (const auto &instruction : decoded) {
		if (instruction.operation == NativeBooleanOperation::SaveFrame) {
			const auto value = schedule.evaluation.at(step++).value.index;
			const auto operation = network.boolean.nodes.at(value).operation;
			if ((operation == BooleanOperation::And || operation == BooleanOperation::Xor) && left[value] != right[value]) {
				const size_t arm = right[value];
				++route.unique_operations[arm];
				route.last_compute[arm] = route.entry + instruction.offset;
			}
		} else if (instruction.operation == NativeBooleanOperation::Publish && !route.first_publication) {
			route.first_publication = route.entry + instruction.offset;
		}
	}
	return route.unique_operations[0] && route.unique_operations[1] && route.first_publication &&
		step == schedule.evaluation.size();
}

bool CollectRoutes(const RegionCandidate &candidate, const NativeRegionBundle &bundle,
	const Win64HostRoutine &host, std::map<LayoutId, MachineRoute> &routes, ProjectError &error)
{
	for (const auto &span : bundle.spans) {
		const auto found = std::find_if(candidate.transitions.begin(), candidate.transitions.end(), [&](const auto &transition) {
			return transition.entry == span.entry;
		});
		if (found == candidate.transitions.end())
			return false;
		MachineRoute route;
		route.layout = span.entry;
		route.source = found->source;
		route.entry = host.bundle_offset + span.offset;
		route.tail = route.entry + span.body_bytes;
		for (const auto &arm : found->arms) {
			route.next.push_back(arm.target);
			route.original_edges.push_back(arm.witness.edge);
		}
		if (found->predication.decision.valid() && !FindArmInstructions(candidate, *found, bundle, span, route, error))
			return false;
		routes.emplace(route.layout, std::move(route));
	}
	return true;
}

struct TraceEvent {
	const MachineRoute *route = nullptr;
	uintptr_t pc = 0;
	uint8_t stage = 0;
	uint8_t selected = 0;
	size_t join_slot = size_t(-1);
};

struct Trace {
	uintptr_t base = 0;
	const std::map<LayoutId, MachineRoute> *routes = nullptr;
	const MachineRoute *next = nullptr;
	SourceBlockId join;
	std::vector<TraceEvent> events;
	std::vector<uint8_t> join_memory;
	size_t state_bytes = 0;
	size_t join_count = 0;
	std::array<uint32_t, 3> arguments{};
	uint64_t result = 0;
	DWORD failure = 0;
	bool entered = false;
	bool complete = false;
	bool mismatch = false;
};

thread_local Trace *active_trace = nullptr;

void Watch(CONTEXT &context, uintptr_t base, const std::array<uint32_t, 4> &offsets)
{
	const DWORD64 address[] = {offsets[0] ? base + offsets[0] : 0, offsets[1] ? base + offsets[1] : 0,
		offsets[2] ? base + offsets[2] : 0, offsets[3] ? base + offsets[3] : 0};
	context.Dr0 = address[0];
	context.Dr1 = address[1];
	context.Dr2 = address[2];
	context.Dr3 = address[3];
	context.Dr6 = 0;
	context.Dr7 = 0;
	for (unsigned index = 0; index < 4; ++index) {
		if (address[index])
			context.Dr7 |= DWORD64(1) << (2 * index);
	}
}

LONG CALLBACK Record(EXCEPTION_POINTERS *exception)
{
	if (!active_trace || exception->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP)
		return EXCEPTION_CONTINUE_SEARCH;
	auto &state = *active_trace;
	auto &cpu = *exception->ContextRecord;
	const auto &route = *state.next;
	const auto pc = cpu.Rip - state.base;
	uint8_t stage = 0;
	uint8_t selected = 0;
	size_t join_slot = size_t(-1);
	if (!state.entered && pc == route.entry) {
		state.entered = true;
		if (route.source == state.join) {
			join_slot = state.join_count++;
			if (join_slot >= state.arguments[2]) {
				state.mismatch = true;
			} else {
				std::memcpy(state.join_memory.data() + join_slot * state.state_bytes,
					reinterpret_cast<const void *>(cpu.Rcx), state.state_bytes);
			}
		}
		Watch(cpu, state.base, {route.last_compute[0], route.last_compute[1], route.first_publication, route.tail});
	} else if (state.entered && pc == route.tail) {
		stage = 4;
		selected = route.next.size() == 1 ? 0 : static_cast<uint8_t>(cpu.Rax);
		if (selected < route.next.size()) {
			const auto next = state.routes->find(route.next[selected]);
			state.entered = false;
			state.complete = next == state.routes->end();
			if (state.complete) {
				Watch(cpu, state.base, {});
				active_trace = nullptr;
			} else {
				state.next = &next->second;
				Watch(cpu, state.base, {state.next->entry, 0, 0, 0});
			}
		} else {
			state.mismatch = true;
		}
	} else if (state.entered && pc == route.last_compute[0]) {
		stage = 1;
	} else if (state.entered && pc == route.last_compute[1]) {
		stage = 2;
	} else if (state.entered && pc == route.first_publication) {
		stage = 3;
	} else {
		state.mismatch = true;
	}
	if (state.events.size() < state.events.capacity())
		state.events.push_back({&route, cpu.Rip, stage, selected, join_slot});
	else
		state.mismatch = true;
	if (state.mismatch) {
		Watch(cpu, state.base, {});
		active_trace = nullptr;
	}
	cpu.EFlags |= 0x10000u;
	return EXCEPTION_CONTINUE_EXECUTION;
}

DWORD WINAPI Execute(void *parameter)
{
	using Entry = uint64_t (*)(uint32_t, uint32_t, uint32_t);
	auto &state = *static_cast<Trace *>(parameter);
	active_trace = &state;
	__try {
		state.result = reinterpret_cast<Entry>(state.base)(state.arguments[0], state.arguments[1], state.arguments[2]);
	} __except(EXCEPTION_EXECUTE_HANDLER) {
		state.failure = GetExceptionCode();
	}
	active_trace = nullptr;
	return 0;
}

bool ObserveExecution(Trace &trace)
{
	const auto handler = AddVectoredExceptionHandler(1, Record);
	if (!handler)
		return false;
	trace.events.reserve(64 + trace.arguments[2] * 128);
	trace.join_memory.resize(trace.arguments[2] * trace.state_bytes);
	std::unique_ptr<void, CloseHandleOnExit> thread(CreateThread(nullptr, 0, Execute, &trace, CREATE_SUSPENDED, nullptr));
	CONTEXT context{};
	context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
	Watch(context, trace.base, {trace.next->entry, 0, 0, 0});
	const bool armed = thread && SetThreadContext(thread.get(), &context);
	if (thread) {
		ResumeThread(thread.get());
		WaitForSingleObject(thread.get(), INFINITE);
	}
	RemoveVectoredExceptionHandler(handler);
	return armed && trace.complete && !trace.mismatch && !trace.failure;
}

bool JoinValues(const SourceRegionIR &source, const RegionCandidate &candidate, const Trace &trace,
	const TraceEvent &event, std::array<uint32_t, 2> &values)
{
	const auto *layout = FindCandidateLayout(candidate, event.route->layout);
	if (!layout || layout->logical_bits.size() > trace.state_bytes || event.join_slot >= trace.join_count)
		return false;
	const auto start = trace.join_memory.begin() + event.join_slot * trace.state_bytes;
	std::vector<uint8_t> encoded(layout->tiles.size());
	for (size_t tile = 0; tile < encoded.size(); ++tile) {
		for (unsigned bit = 0; bit < 4; ++bit) {
			const auto stored = start[tile * 4 + bit];
			if (stored > 1)
				return false;
			encoded[tile] |= static_cast<uint8_t>(stored << bit);
		}
	}
	std::vector<uint8_t> logical;
	if (!DecodeLayoutForVerification(*layout, encoded, logical))
		return false;
	const auto &join = source.blocks.at(trace.join.index);
	std::array<uint32_t, 2> masks{};
	for (size_t index = 0; index < logical.size(); ++index) {
		const auto &bit = layout->logical_bits[index];
		if (bit.kind != StateBitKind::Value || bit.bit >= 32)
			continue;
		for (size_t reg = 0; reg < values.size(); ++reg) {
			if (bit.source == join.input.registers[reg + 1]) {
				masks[reg] |= uint32_t(1) << bit.bit;
				values[reg] |= uint32_t(logical[index]) << bit.bit;
			}
		}
	}
	return masks[0] == UINT32_MAX && masks[1] == UINT32_MAX;
}

bool PrintExecution(const SourceRegionIR &source, const RegionCandidate &candidate, const PredicationPlan &proof,
	const Trace &trace)
{
	std::cout << "result " << trace.result << ' ' << trace.arguments[2] << '\n';
	for (const auto &event : trace.events) {
		const auto &route = *event.route;
		const auto rva = source.blocks[route.source.index].origin.instruction_rva;
		std::cout << "cpu " << route.layout.index << ' ' << rva << ' ' << event.pc << ' ' << unsigned(event.stage);
		if (event.stage == 4) {
			const auto edge = route.original_edges.at(event.selected);
			uint32_t logical_arm = uint32_t(-1);
			for (uint32_t arm = 0; arm < proof.arms.size(); ++arm) {
				if (edge == proof.arms[arm].edges.front() || (candidate.predication_enabled && edge == proof.arms[arm].edges.back()))
					logical_arm = arm;
			}
			std::cout << ' ' << edge.index << ' ' << logical_arm;
		}
		std::cout << '\n';
		if (event.join_slot != size_t(-1)) {
			std::array<uint32_t, 2> values{};
			if (!JoinValues(source, candidate, trace, event, values))
				return false;
			std::cout << "join " << rva << ' ' << values[0] << ' ' << values[1] << '\n';
		}
	}
	return true;
}

} // namespace

int RunPredicationReplay(const regionvm::SourceAnalysis &image, const regionvm::SourceRegionIR &source, bool enabled)
{
	ProjectError error;
	std::vector<RegionCandidate> candidates;
	PredicationPlan proof;
	for (const auto &block : source.blocks) {
		PredicationPlan option;
		if (ProvePredication(source, block.id, option, error) &&
			!option.arms[0].blocks.empty() && !option.arms[1].blocks.empty()) {
			if (proof.decision.valid())
				return 2;
			proof = std::move(option);
		}
	}
	if (!proof.decision.valid() || !PlanRegionCandidates(source, candidates, error) || candidates.size() < 5)
		return 2;
	auto &candidate = candidates[enabled ? 4 : 0];
	if (std::any_of(candidate.windows.begin(), candidate.windows.end(), [&](const RegionWindow &window) {
		return SamePredication(window.predication, proof);
	}) != enabled)
		return 2;
	std::cout << "plan " << candidate.ordinal << ' ' << source.blocks[proof.decision.index].origin.instruction_rva << ' '
		<< source.blocks[proof.join.index].origin.instruction_rva << ' ' << proof.phis.size() << '\n';
	for (size_t arm = 0; arm < proof.arms.size(); ++arm) {
		std::cout << "arm " << arm;
		for (const auto id : proof.arms[arm].blocks)
			std::cout << ' ' << source.blocks[id.index].origin.instruction_rva;
		std::cout << '\n';
	}
	std::cout << std::flush;
	NativeRegionBindings bindings;
	bindings.candidate = &candidate;
	bindings.input_sha256 = image.input_sha256;
	std::vector<Win64ReturnBoundary> returns;
	if (!LowerRegionCandidate(source, bindings.seed, bindings.input_sha256, candidate, error, PhaseCoverage::Reachable) ||
		!ProveWin64ReturnBoundaries(image, source, candidate, returns, error)) {
		std::cerr << error.reason << ' ' << error.selector << ' ' << error.detail << '\n';
		return 3;
	}
	for (const auto &boundary : returns) {
		for (const auto layout : boundary.layouts)
			bindings.return_handoffs.push_back({layout, boundary.cut, boundary.effect});
	}
	NativeRegionBundle bundle;
	Win64HostRoutine host;
	std::map<LayoutId, MachineRoute> routes;
	if (!EmitCandidateNativeRegion(source, bindings, bundle, error) ||
		!EmitWin64HostRoutine(image, source, candidate, bundle, returns, host, error) ||
		!CollectRoutes(candidate, bundle, host, routes, error)) {
		std::cerr << error.reason << ' ' << error.selector << ' ' << error.detail << '\n';
		return 4;
	}
	CodeMapping allocation;
	if (!MapCode(host, image, allocation))
		return 5;
	std::string code_sha256;
	if (!Sha256(std::string(reinterpret_cast<const char *>(host.code.data()), host.code.size()), code_sha256))
		return 5;
	const auto base = reinterpret_cast<uintptr_t>(allocation.get());
	std::cout << "code " << host.code.size() << ' ' << bundle.state_bytes << ' ' << base << ' ' << code_sha256 << '\n';
	for (const auto &item : routes) {
		const auto &route = item.second;
		if (route.first_publication) {
			std::cout << "computations " << route.layout.index << ' ' << route.unique_operations[0] << ' '
				<< route.unique_operations[1] << '\n';
		}
	}
	const auto entry = std::find_if(routes.begin(), routes.end(), [&](const auto &route) {
		return route.second.entry == host.inspection.region_call_target;
	});
	if (entry == routes.end())
		return 5;
	std::array<uint32_t, 3> args{};
	while (std::cin >> args[0]) {
		if (!(std::cin >> args[1] >> args[2]) || args[2] > 128)
			return 6;
		Trace trace;
		trace.base = base;
		trace.next = &entry->second;
		trace.routes = &routes;
		trace.arguments = args;
		trace.join = proof.join;
		trace.state_bytes = bundle.state_bytes;
		if (!ObserveExecution(trace) || !PrintExecution(source, candidate, proof, trace)) {
			std::cerr << "machine-trace " << trace.complete << ' ' << trace.mismatch << ' ' << trace.failure << ' '
				<< trace.events.size() << '\n';
			return 7;
		}
	}
	return std::cin.eof() ? 0 : 6;
}
