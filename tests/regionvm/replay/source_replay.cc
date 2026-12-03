#include "../../../core/precompiled.h"
#include "../../../core/objects.h"
#include "../../../core/osutils.h"
#include "../../../core/streams.h"
#include "../../../core/files.h"
#include "../../../core/pefile.h"
#include "../../../core/regionvm_project_xml.h"
#include "../../../core/regionvm_reference.h"
#include "../../../core/regionvm_selection.h"
#include "../../../core/regionvm_verify.h"

#include <algorithm>
#include <iomanip>
#include <iostream>
#include <set>
#include <stdexcept>

int RunAbiReplay(int argc, char **argv);
int RunPrivateReplay(const regionvm::SourceAnalysis &image, const regionvm::RegionOwnershipPlan &owner,
	const regionvm::SourceRegionIR &source, bool fixed_backing);
int RunPredicationReplay(const regionvm::SourceAnalysis &image, const regionvm::SourceRegionIR &source, bool enabled);

namespace {

using namespace regionvm;

constexpr uint64_t input_buffer = 0x6000;
constexpr uint64_t output_buffer = 0x5000;
constexpr uint64_t stack_pointer = 0x8000;
constexpr unsigned flag_positions[] = {0, 2, 4, 6, 7, 11, 10};

uint64_t Mask(uint16_t width)
{
	return width == 64 ? ~uint64_t(0) : (uint64_t(1) << width) - 1;
}

SourceRuntimeBits Known(uint16_t width, uint64_t value)
{
	return {width, value & Mask(width), Mask(width)};
}

class FixtureEnvironment : public SourceEnvironment {
public:
	FixtureEnvironment(const std::string &mode, const std::string &bytes, const std::string &initial_output)
		: mode_(mode)
	{
		for (uint64_t address = output_buffer; address < output_buffer + 64; ++address)
			memory_[address] = Known(8, 0);
		for (uint64_t address = stack_pointer - 512; address < stack_pointer + 256; ++address)
			memory_[address] = Known(8, 0);
		Store(stack_pointer, Known(64, 0x4b0000));
		if (mode == "stock" || mode == "mini-na")
			Store(stack_pointer + 40, Known(64, output_buffer));
		Install(input_buffer, bytes);
		Install(output_buffer, initial_output);
	}

	SourceRuntimeBits Read(uint64_t address, uint16_t width) const
	{
		SourceRuntimeBits result(width, 0, 0);
		for (unsigned i = 0; i < static_cast<unsigned>(width) / 8; ++i) {
			const auto &byte = memory_.at(address + i);
			result.value |= byte.value << (8 * i);
			result.defined_mask |= byte.defined_mask << (8 * i);
		}
		return result;
	}

	SourceEffectReply Perform(const SourceEffectRequest &request) override
	{
		SourceEffectReply reply;
		const auto &effect = *request.effect;
		const auto &contract = effect.contract;
		if (!request.permits_normal) {
			reply.outcome = SourceOutcome::Fault;
			fault_ = contract.fault == SourceFaultKind::DivideError ? "divide" : "unsupported";
			return reply;
		}
		reply.outcome = SourceOutcome::Normal;
		if (!request.has_address)
			return reply;
		const uint64_t address = request.address;
		const uint16_t width = contract.width;
		const bool guarded = address >= input_buffer && address < input_buffer + 32;
		const bool rep_read_fault = guarded && ((mode_ == "rep-read" && address >= input_buffer + 2) ||
			(mode_ == "rep-backward" && address < input_buffer + 3));
		const bool rep_write_fault = mode_ == "rep-write" && contract.requires_write_access &&
			address >= output_buffer + 2 && address < output_buffer + 8;
		if ((guarded && (mode_ == "na" || mode_ == "mini-na" || (mode_ == "ro" && contract.requires_write_access))) ||
			rep_read_fault || rep_write_fault) {
			reply.outcome = SourceOutcome::Fault;
			fault_ = contract.requires_write_access ? "write" : "read";
			return reply;
		}
		if (contract.reads_memory)
			reply.results.push_back(Read(address, width));
		if (!contract.writes_memory)
			return reply;
		const auto &first = request.arguments.at(0);
		switch (effect.kind) {
		case SourceEffectKind::Store:
		case SourceEffectKind::AtomicExchange:
			Store(address, first);
			break;
		case SourceEffectKind::AtomicAdd: {
			const auto &old = reply.results.front();
			SourceValue arithmetic;
			arithmetic.operation = SourceOp::Add;
			arithmetic.bits = width;
			SourceRuntimeBits result;
			if (!EvaluateSourceValue(arithmetic, {old, first}, 0, 0, result))
				throw std::runtime_error("Invalid atomic add fixture operands");
			Store(address, result);
			break;
		}
		case SourceEffectKind::AtomicCompareExchange: {
			const auto &old = reply.results.front();
			if (old.defined_mask != Mask(width) || first.defined_mask != Mask(width))
				throw std::runtime_error("Undefined compare-exchange fixture input");
			if (old.value == first.value)
				Store(address, request.arguments.at(1));
			break;
		}
		default:
			throw std::runtime_error("Unmodeled fixture effect");
		}
		return reply;
	}

	const std::string &fault() const { return fault_; }

private:
	void Install(uint64_t address, const std::string &bytes)
	{
		for (size_t index = 0; index < bytes.size() / 2; ++index)
			Store(address + index, Known(8, std::stoul(bytes.substr(index * 2, 2), nullptr, 16)));
	}
	void Store(uint64_t address, const SourceRuntimeBits &bits)
	{
		for (unsigned i = 0; i < static_cast<unsigned>(bits.bits) / 8; ++i)
			memory_[address + i] = {8, (bits.value >> (i * 8)) & 255, (bits.defined_mask >> (i * 8)) & 255};
	}

	std::map<uint64_t, SourceRuntimeBits> memory_;
	std::string mode_;
	std::string fault_ = "none";
};

SourceMachineState InitialState(const std::array<uint64_t, 4> &args, uint64_t flags)
{
	SourceMachineState state;
	for (auto &reg : state.registers)
		reg = Known(64, 0);
	const unsigned args_registers[] = {1, 2, 8, 9};
	for (size_t index = 0; index < args.size(); ++index)
		state.registers[args_registers[index]] = Known(64, args[index]);
	state.registers[4] = Known(64, stack_pointer);
	for (size_t index = 0; index < state.flags.size(); ++index)
		state.flags[index] = Known(1, (flags >> flag_positions[index]) & 1);
	state.rflags_rest = Known(64, flags);
	return state;
}

void PrintCase(const std::string &case_id, const SourceExecutionResult &result, const FixtureEnvironment &environment, size_t bytes,
	bool repeat_registers, bool divide_context)
{
	uint64_t flags = 0, defined = 0;
	for (size_t index = 0; index < result.state.flags.size(); ++index) {
		flags |= result.state.flags[index].value << flag_positions[index];
		defined |= result.state.flags[index].defined_mask << flag_positions[index];
	}
	std::string terminal = environment.fault();
	if (divide_context) {
		switch (ClassifySourceDivideFault(result)) {
		case SourceDivisionFault::ZeroDivisor: terminal = "zero-divisor"; break;
		case SourceDivisionFault::QuotientOverflow: terminal = "quotient-overflow"; break;
		case SourceDivisionFault::None: break;
		}
	}
	std::cout << case_id << ' ' << terminal << ' ' << std::hex << result.origin.instruction_rva << ' '
		<< result.state.registers[0].value << ' ' << flags << ' ' << defined;
	for (size_t index = 0; index < 8; ++index) {
		auto slot = environment.Read(output_buffer + index * 8, 64);
		std::cout << ' ' << slot.value << ' ' << slot.defined_mask;
	}
	if (repeat_registers)
		std::cout << ' ' << result.state.registers[1].value << ' ' << result.state.registers[6].value << ' ' << result.state.registers[7].value;
	if (divide_context) {
		const auto &rdx = result.state.registers[2];
		std::cout << ' ' << rdx.value << ' ' << rdx.defined_mask;
	}
	std::cout << ' ';
	for (size_t index = 0; index < bytes; ++index)
		std::cout << std::setw(2) << std::setfill('0') << environment.Read(input_buffer + index, 8).value;
	for (const auto &effect : result.effects) {
		std::cout << " | " << effect.origin.instruction_rva << ':' << effect.origin.substep << ':'
			<< static_cast<unsigned>(effect.kind) << ':' << effect.contract.width << ':' << effect.address << ':'
			<< static_cast<unsigned>(effect.outcome) << ':' << effect.input_token << ':' << effect.output_token;
	}
	std::cout << '\n';
}

SourceRegionIR InjectAuxiliaryDefinedness(const SourceRegionIR &source)
{
	SourceRegionIR mutation = source;
	const uint64_t specification = (static_cast<uint64_t>(SourceArithmetic::Logic) << 8) |
		static_cast<uint64_t>(SourceFlag::Auxiliary);
	for (auto &value : mutation.values) {
		if (value.operation == SourceOp::ArithmeticFlag && value.immediate == specification) {
			value.operation = SourceOp::Constant;
			value.immediate = 0;
			value.operands.clear();
		}
	}
	return mutation;
}

bool ValidBytes(const std::string &bytes, size_t limit)
{
	return !bytes.empty() && !(bytes.size() & 1) && bytes.size() <= limit &&
		std::all_of(bytes.begin(), bytes.end(), [](char byte) {
			return (byte >= '0' && byte <= '9') || (byte >= 'a' && byte <= 'f');
		});
}

void PrintPrivateReturns(const SourceRegionIR &source)
{
	for (const auto &edge : source.edges) {
		if (edge.role != SourceEdgeRole::PrivateReturn)
			continue;
		const auto &from = source.blocks.at(edge.from.block.index);
		const auto &target = source.blocks.at(edge.to.block.index);
		const auto &condition = source.values.at(edge.guard.index);
		for (const auto id : condition.operands) {
			const auto &operand = source.values.at(id.index);
			if (operand.operation == SourceOp::ImageAddress) {
				std::cout << from.origin.instruction_rva << ' ' << operand.immediate << ' '
					<< target.origin.instruction_rva << '\n';
			}
		}
	}
}

bool StackMotion(const SourceRegionIR &source, const SourceBlock &block, SourceOp operation, SourceValueId result)
{
	const auto &value = source.values.at(result.index);
	if (value.operation != operation || value.bits != 64 || value.operands.size() != 2 ||
		value.operands.front() != block.input.registers[4])
		return false;
	const auto &bytes = source.values.at(value.operands.back().index);
	return bytes.bits == 64 && bytes.operation == SourceOp::Constant && bytes.immediate == 8;
}

const SourceBlock *StackPreservingLeafReturn(const SourceRegionIR &source, SourceBlockId entry)
{
	std::set<SourceBlockId> seen;
	while (seen.insert(entry).second) {
		const auto &block = source.blocks.at(entry.index);
		unsigned private_returns = 0;
		SourceBlockId successor;
		for (const auto id : block.outgoing) {
			const auto &edge = source.edges.at(id.index);
			if (edge.role == SourceEdgeRole::PrivateReturn)
				++private_returns;
			if (edge.role == SourceEdgeRole::Direct) {
				if (successor.valid() || edge.guard.valid())
					return nullptr;
				successor = edge.to.block;
			}
		}
		if (private_returns) {
			if (block.effects.size() != 1 ||
				!StackMotion(source, block, SourceOp::Add, block.output.registers[4]))
				return nullptr;
			const auto &load = source.effects.at(block.effects.front().index);
			return load.kind == SourceEffectKind::Load && load.contract.width == 64 &&
				load.address == block.input.registers[4] ? &block : nullptr;
		}
		if (!successor.valid() || block.outgoing.size() != 1 || !block.effects.empty() ||
			block.input.registers[4] != block.output.registers[4])
			return nullptr;
		entry = successor;
	}
	return nullptr;
}

void PrintLeafFrames(const SourceRegionIR &source)
{
	for (const auto &edge : source.edges) {
		if (edge.role != SourceEdgeRole::PrivateCall)
			continue;
		const auto &caller = source.blocks.at(edge.from.block.index);
		if (caller.effects.size() != 1)
			continue;
		const auto &store = source.effects.at(caller.effects.front().index);
		if (store.kind != SourceEffectKind::Store || store.contract.width != 64 ||
			store.arguments.size() != 1 || store.address != caller.output.registers[4] ||
			!StackMotion(source, caller, SourceOp::Subtract, store.address))
			continue;
		const auto &saved = source.values.at(store.arguments.front().index);
		const auto *leaf = StackPreservingLeafReturn(source, edge.to.block);
		if (saved.operation != SourceOp::ImageAddress || saved.bits != 64 || !leaf)
			continue;
		const auto &callee = source.blocks.at(edge.to.block.index);
		std::cout << "leaf " << caller.origin.instruction_rva << ' ' << callee.origin.instruction_rva << ' '
			<< leaf->origin.instruction_rva << ' ' << saved.immediate << " 8 8\n";
	}
}

void PrintProofState(const SourceState &state)
{
	for (const auto id : state.registers)
		std::cout << ' ' << id.index;
	std::cout << ' ' << state.flags[static_cast<size_t>(SourceFlag::Zero)].index << ' ' << state.token.index;
}

// This is the checked source graph, including its phi bindings and memory
// outcomes. The proof consumes these records separately from the native bytes.
bool PrintSourceProofGraph(const SourceAnalysis &image, const SourceRegionIR &source, bool allow_checked_multiple_entries)
{
	const bool multiple = source.entries.size() > 1;
	if (source.entries.empty() || (multiple && !allow_checked_multiple_entries) || image.input_sha256.empty() ||
		image.map_sha256.empty())
		return false;
	std::vector<const SourceFunctionRange *> entry_ranges;
	for (const auto &entry : source.entries) {
		const auto span = std::find_if(image.function_ranges.begin(), image.function_ranges.end(),
			[&entry](const SourceFunctionRange &row) { return row.begin_rva == entry.rva; });
		if (span != image.function_ranges.end())
			entry_ranges.push_back(&*span);
	}
	if (entry_ranges.empty())
		return false;
	std::cout << (multiple ? "source-proof-v2 " : "source-proof-v1 ") << image.input_sha256 << ' ' << image.map_sha256
		<< ' ' << image.preferred_image_base << '\n';
	for (const auto *span : entry_ranges) {
		std::cout << "range " << span->begin_rva << ' ' << span->end_rva << ' ' << span->record_rva << ' '
			<< span->unwind_rva << ' ' << static_cast<unsigned>(span->unwind_flags) << '\n';
	}
	for (const auto &entry : source.entries) {
		std::cout << "entry " << entry.rva << ' ' << entry.edge.index;
		PrintProofState(entry.state);
		std::cout << '\n';
	}
	for (const auto &block : source.blocks) {
		const auto &instruction = image.instructions.at(block.origin.instruction_rva);
		std::cout << "block " << block.id.index << ' ' << instruction.rva << ' ' << instruction.file_offset << ' ' << std::hex;
		for (uint8_t byte : instruction.bytes)
			std::cout << std::setw(2) << std::setfill('0') << static_cast<unsigned>(byte);
		std::cout << std::dec;
		PrintProofState(block.input);
		PrintProofState(block.output);
		std::cout << '\n';
		for (const auto &phi : block.phis) {
			for (const auto &incoming : phi.incoming)
				std::cout << "phi " << block.id.index << ' ' << phi.value.index << ' ' << incoming.edge.index << ' '
					<< incoming.value.index << '\n';
		}
	}
	for (size_t index = 0; index < source.values.size(); ++index) {
		const auto &node = source.values[index];
		std::cout << "value " << index << ' ' << static_cast<unsigned>(node.operation) << ' ' << node.bits << ' '
			<< node.immediate << ' ' << node.point.block.index << ' ' << node.point.position;
		for (const auto operand : node.operands)
			std::cout << ' ' << operand.index;
		std::cout << '\n';
	}
	for (const auto &effect : source.effects) {
		const auto &contract = effect.contract;
		std::cout << "effect " << effect.id.index << ' ' << effect.point.block.index << ' ' << effect.point.position << ' '
			<< effect.origin.instruction_rva << ' ' << static_cast<unsigned>(effect.kind) << ' ' << contract.width << ' '
			<< contract.required_alignment << ' ' << static_cast<unsigned>(contract.order) << ' ' << contract.reads_memory << ' '
			<< contract.writes_memory << ' ' << contract.requires_write_access << ' ' << contract.may_fault << ' '
			<< static_cast<unsigned>(contract.fault) << ' ' << effect.address.index << ' ' << effect.input_token.index;
		for (const auto argument : effect.arguments)
			std::cout << ' ' << argument.index;
		std::cout << '\n';
		for (const auto &outcome : effect.outcomes) {
			std::cout << "outcome " << effect.id.index << ' ' << static_cast<unsigned>(outcome.kind) << ' '
				<< outcome.condition.index << ' ' << outcome.token.index << ' ' << outcome.edge.index;
			for (const auto value : outcome.results)
				std::cout << ' ' << value.index;
			std::cout << '\n';
		}
	}
	for (const auto &edge : source.edges) {
		std::cout << "edge " << edge.id.index << ' ' << edge.from.block.index << ' ' << edge.from.position << ' '
			<< edge.to.block.index << ' ' << edge.to.exit.index << ' ' << edge.to.position << ' '
			<< static_cast<unsigned>(edge.role) << ' ' << edge.guard.index << ' ' << edge.effect.index << '\n';
	}
	for (size_t index = 0; index < source.exits.size(); ++index) {
		const auto &exit = source.exits[index];
		std::cout << "exit " << index << ' ' << static_cast<unsigned>(exit.kind) << ' ' << exit.destination.index;
		PrintProofState(exit.state);
		std::cout << '\n';
	}
	return true;
}

} // namespace

int main(int argc, char **argv)
{
	if (argc > 1 && std::string(argv[1]) == "--reviewed")
		return RunAbiReplay(argc, argv);
	const bool describe_returns = argc > 1 && std::string(argv[1]) == "--describe-returns";
	const bool describe_graph = argc > 1 && std::string(argv[1]) == "--describe-source-graph";
	const bool describe_control_loop = argc > 1 && std::string(argv[1]) == "--describe-control-loop-graph";
	const bool private_replay_fixed = argc > 1 && std::string(argv[1]) == "--private-object";
	const bool private_replay = private_replay_fixed || (argc > 1 && std::string(argv[1]) == "--private-object-fresh");
	const bool predication_enabled = argc > 1 && std::string(argv[1]) == "--predication-enabled";
	const bool predication_replay = predication_enabled || (argc > 1 && std::string(argv[1]) == "--predication-disabled");
	const int input_index = describe_returns || describe_graph || describe_control_loop || private_replay || predication_replay ? 2 : 1;
	PEFile image;
	if (argc < input_index + 2 || image.Open(argv[input_index], foRead) != osSuccess || !image.arch_pe())
		return 2;
	auto &architecture = *image.arch_pe();
	const uint64_t image_base = architecture.image_base();
	SelectionPlan selection;
	std::map<std::string, uint32_t> symbols;
	for (int index = input_index + 1; index < argc; ++index) {
		const bool explicit_rva = std::string(argv[index]) == "--symbol-rva";
		uint32_t requested_rva = 0;
		if (explicit_rva) {
			if (argc - index < 3 || !project_xml::ParseRva(argv[index + 2], requested_rva)) {
				std::cerr << "Expected --symbol-rva <name> <0xRVA>.\n";
				return 2;
			}
			++index;
		}
		const std::string symbol = argv[index];
		if (explicit_rva)
			++index;
		const auto matches = architecture.map_function_list()->GetAddressListByName(symbol, true);
		const std::set<uint64_t> addresses(matches.begin(), matches.end());
		if (addresses.empty()) {
			std::cerr << "No code symbol named '" << symbol << "' in the input image.\n";
			return 2;
		}
		const auto selected = explicit_rva ? addresses.find(image_base + requested_rva) : addresses.begin();
		if (selected == addresses.end() || (!explicit_rva && addresses.size() > 1)) {
			if (explicit_rva)
				std::cerr << "RVA " << project_xml::FormatRva(requested_rva) << " does not match code symbol '" << symbol << "'.";
			else
				std::cerr << "Ambiguous code symbol '" << symbol << "'.";
			std::cerr << " Use --symbol-rva \"" << symbol << "\" <RVA> with one of";
			for (uint64_t address : addresses)
				std::cerr << ' ' << project_xml::FormatRva(static_cast<uint32_t>(address - image_base));
			std::cerr << ".\n";
			return 2;
		}
		SelectedMember member;
		member.region_id = "reference";
		member.address = *selected;
		member.rva = static_cast<uint32_t>(member.address - image_base);
		member.selector.raw = symbol;
		const auto binding = symbols.emplace(symbol, member.rva);
		if (!binding.second && binding.first->second != member.rva) {
			std::cerr << "Use one RVA per fixture symbol '" << symbol << "'.\n";
			return 2;
		}
		selection.members.push_back(std::move(member));
	}
	SourceAnalysis source;
	RegionOwnershipPlan ownership;
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	const std::vector<EffectiveMemberSelection> effective(selection.members.size());
	if (!AnalyzeSourceImage(architecture, selection, effective, source, error) ||
		!BuildRegionOwnership(source, selection, ownership, error) || !LiftSourceRegions(source, ownership, regions, error)) {
		std::cerr << error.reason << ' ' << error.selector << ' ' << error.detail << '\n';
		return 3;
	}
	const auto verification = VerifySourceStructure(regions.front(), ownership);
	if (verification.status == SourceVerificationStatus::InvalidStructure) {
		std::cerr << verification.reason << ' ' << std::hex << verification.rva << ' ' << verification.detail << '\n';
		return 3;
	}
	if (describe_returns) {
		PrintPrivateReturns(regions.front());
		PrintLeafFrames(regions.front());
		return 0;
	}
	if (describe_graph || describe_control_loop) {
		// The loop proof checks the guarded private return alternatives against
		// original caller slots. Export them without treating them as proved.
		if ((!describe_control_loop && verification.status != SourceVerificationStatus::VerifiedStructure) ||
			!PrintSourceProofGraph(source, regions.front(), describe_control_loop)) {
			std::cerr << "The proof requires one checked source function with original range and identities\n";
			return 3;
		}
		return 0;
	}
	if (private_replay)
		return RunPrivateReplay(source, ownership, regions.front(), private_replay_fixed);
	if (predication_replay)
		return RunPredicationReplay(source, regions.front(), predication_enabled);
	std::string case_id, symbol, mode, bytes, initial_output;
	std::array<uint64_t, 4> arguments;
	uint64_t flags = 0;
	const std::string divide_context_suffix = "+divide-kind";
	while (std::cin >> case_id) {
		std::cin >> symbol >> std::hex;
		for (auto &argument : arguments)
			std::cin >> argument;
		if (!(std::cin >> mode >> bytes >> flags >> initial_output) || !symbols.count(symbol) ||
			!ValidBytes(bytes, 64) || !ValidBytes(initial_output, 128))
			return 4;
		try {
			const bool divide_context = mode.size() > divide_context_suffix.size() &&
				mode.compare(mode.size() - divide_context_suffix.size(), divide_context_suffix.size(), divide_context_suffix) == 0;
			if (divide_context)
				mode.resize(mode.size() - divide_context_suffix.size());
			const bool inject = mode.size() > 3 && mode.compare(mode.size() - 3, 3, "+af") == 0;
			if (inject)
				mode.erase(mode.size() - 3);
			FixtureEnvironment environment(mode, bytes, initial_output);
			SourceExecutionInput input;
			input.image_base = image_base;
			input.entry_rva = symbols.at(symbol);
			input.state = InitialState(arguments, flags);
			const auto result = inject ? ExecuteSourceRegion(InjectAuxiliaryDefinedness(regions.front()), input, environment) :
				ExecuteSourceRegion(regions.front(), input, environment);
			if (result.status != SourceExecutionStatus::Returned && result.status != SourceExecutionStatus::Fault) {
				std::cerr << case_id << ' ' << std::hex << result.origin.instruction_rva << ' ' << result.detail << '\n';
				return 5;
			}
			PrintCase(case_id, result, environment, bytes.size() / 2, mode.compare(0, 4, "rep-") == 0, divide_context);
		} catch (const std::exception &failure) {
			std::cerr << case_id << ' ' << failure.what() << '\n';
			return 5;
		}
	}
	return 0;
}
