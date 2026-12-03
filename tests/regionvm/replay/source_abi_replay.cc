#include "../../../core/precompiled.h"
#include "../../../core/objects.h"
#include "../../../core/osutils.h"
#include "../../../core/streams.h"
#include "../../../core/files.h"
#include "../../../core/core.h"
#include "../../../core/regionvm_reference.h"
#include "../../../core/regionvm_report.h"
#include "../../../core/regionvm_reviewed_contracts.h"

#include <algorithm>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>

namespace {

using namespace regionvm;

constexpr uint64_t fixture_stack = 0xa008;
constexpr uint64_t cell = 0x6000;
constexpr uint64_t inaccessible = 0x6100;
constexpr uint64_t external_base = 0x300000000;

SourceRuntimeBits Known(uint16_t width, uint64_t value)
{
	const uint64_t mask = width == 64 ? ~uint64_t(0) : (uint64_t(1) << width) - 1;
	return {width, value & mask, mask};
}

class AbiEnvironment final : public SourceEnvironment {
public:
	AbiEnvironment(const BuildResult &build, IArchitecture &image, uint32_t fault_rva, bool supply_proofs);
	SourceExecutionResult Execute(const SourceRegionIR &region, uint32_t entry, uint64_t stack, std::vector<uint64_t> args);
	uint32_t ReadCell() const { return static_cast<uint32_t>(Read(cell, 32).value); }
	std::string CallerStorage() const;
	uint32_t ReadGlobal(const char *symbol) const;
	SourceEffectReply Perform(const SourceEffectRequest &request) override;
	bool InspectCallStack(uint64_t address, uint16_t width, SourceRuntimeBits &value) const override;

	size_t calls = 0, callbacks = 0, max_depth = 0;
	std::vector<uint64_t> borrowed_frames;
	std::vector<uint32_t> callback_values;
	std::vector<std::string> events;

private:
	SourceRuntimeBits Read(uint64_t address, uint16_t width) const;
	void Write(uint64_t address, SourceRuntimeBits value);
	SourceEffectReply Call(const SourceEffectRequest &request);
	SourceExecutionResult Reenter(const SourceEffectRequest &request, std::vector<uint64_t> args);
	const BuildResult &build_;
	std::map<uint64_t, SourceRuntimeBits> memory_;
	std::map<std::string, uint64_t> globals_;
	uint32_t fault_rva_;
	uint64_t image_base_;
	size_t depth_ = 0;
	bool supply_proofs_;
};

AbiEnvironment::AbiEnvironment(const BuildResult &build, IArchitecture &image, uint32_t fault_rva, bool supply_proofs)
	: build_(build), fault_rva_(fault_rva), image_base_(build.source_analysis->preferred_image_base), supply_proofs_(supply_proofs)
{
	for (uint64_t address = 0x6000; address < 0xa800; ++address)
		memory_.emplace(address, Known(8, 0));
	for (const auto &proof : *build_.verified_contracts) {
		Write(image_base_ + proof.iat_rva, Known(64, external_base + proof.callee_rva));
		if (build_.source_analysis->imports_by_slot.at(proof.iat_rva).name == "WriteCaller") {
			Write(cell - 4, Known(32, 0x44443333));
			Write(cell, Known(32, 0xffffffa8));
			Write(cell + 4, Known(32, 0x77776666));
		}
	}
	for (const auto &root : build_.source_analysis->roots) {
		if (root.kind != SourceRootKind::MapSymbol || root.is_code ||
			(root.name != "M23InnerResult" && root.name != "M23CallbackCount" && root.name != "M23Depth"))
			continue;
		const uint64_t address = image_base_ + root.rva;
		if (!image.AddressSeek(address))
			throw std::runtime_error("A fixture global lacks original image backing");
		globals_.emplace(root.name, address);
		Write(address, Known(32, image.ReadDWord()));
	}
}

std::string AbiEnvironment::CallerStorage() const
{
	std::ostringstream bytes;
	bytes << std::hex << std::setfill('0');
	for (uint64_t pos = cell - 4; pos < cell + 8; ++pos)
		bytes << std::setw(2) << Read(pos, 8).value;
	return bytes.str();
}

uint32_t AbiEnvironment::ReadGlobal(const char *symbol) const
{
	return static_cast<uint32_t>(Read(globals_.at(symbol), 32).value);
}

SourceRuntimeBits AbiEnvironment::Read(uint64_t address, uint16_t width) const
{
	SourceRuntimeBits result(width, 0, 0);
	for (unsigned i = 0; i < static_cast<unsigned>(width) / 8; ++i) {
		const auto &part = memory_.at(address + i);
		result.value |= part.value << (8 * i);
		result.defined_mask |= part.defined_mask << (8 * i);
	}
	return result;
}

void AbiEnvironment::Write(uint64_t address, SourceRuntimeBits value)
{
	for (unsigned i = 0; i < static_cast<unsigned>(value.bits) / 8; ++i)
		memory_[address + i] = {8, (value.value >> (8 * i)) & 255, (value.defined_mask >> (8 * i)) & 255};
}

bool AbiEnvironment::InspectCallStack(uint64_t address, uint16_t width, SourceRuntimeBits &value) const
{
	try {
		value = Read(address, width);
		return true;
	} catch (const std::out_of_range &) {
		return false;
	}
}

SourceExecutionResult AbiEnvironment::Execute(const SourceRegionIR &region, uint32_t entry, uint64_t stack, std::vector<uint64_t> args)
{
	const uint64_t outside_return = 0x400001000 + depth_ * 16;
	Write(stack, Known(64, outside_return));
	SourceExecutionInput input;
	input.entry_rva = entry;
	input.image_base = image_base_;
	input.call_bindings = build_.interface_bindings.get();
	input.verified_calls = supply_proofs_ ? build_.verified_contracts.get() : nullptr;
	input.call_frames = build_.call_frames.get();
	for (auto &reg : input.state.registers)
		reg = Known(64, 0);
	for (auto &flag : input.state.flags)
		flag = Known(1, 0);
	input.state.rflags_rest = Known(64, 0x202);
	input.state.registers[4] = Known(64, stack);
	const unsigned argument_registers[] = {1, 2, 8, 9};
	for (size_t i = 0; i < args.size(); ++i)
		input.state.registers[argument_registers[i]] = Known(64, args[i]);
	++depth_;
	max_depth = std::max(max_depth, depth_);
	const auto outcome = ExecuteSourceRegion(region, input, *this);
	--depth_;
	if (outcome.status == SourceExecutionStatus::Returned && outcome.destination.value != outside_return)
		throw std::runtime_error("Source activation resumed a different host return port");
	return outcome;
}

SourceExecutionResult AbiEnvironment::Reenter(const SourceEffectRequest &request, std::vector<uint64_t> args)
{
	const auto &proof = *request.reviewed_call;
	const auto &regions = *build_.source_regions;
	const auto region = std::find_if(regions.begin(), regions.end(), [&](const SourceRegionIR &item) {
		return std::any_of(item.entries.begin(), item.entries.end(),
			[&](const SourceEntry &entry) { return entry.rva == proof.callback_rva; });
	});
	if (!proof.synchronous_callback || region == regions.end() || depth_ >= 4)
		throw std::runtime_error("A synchronous fixture callback has no admitted source activation");
	++callbacks;
	events.push_back("callback-enter");
	const auto result = Execute(*region, proof.callback_rva, request.callee_stack - 0x100, std::move(args));
	events.push_back("callback-exit");
	return result;
}

SourceEffectReply AbiEnvironment::Call(const SourceEffectRequest &request)
{
	const auto &proof = *request.reviewed_call;
	const auto &import = build_.source_analysis->imports_by_slot.at(proof.iat_rva);
	if (!request.has_address || request.address != external_base + proof.callee_rva)
		throw std::runtime_error("The source call disagrees with the selected callee address");
	++calls;
	events.push_back("external-enter");
	SourceEffectReply reply;
	reply.outcome = SourceOutcome::Normal;
	const auto value = [&](size_t i) { return request.arguments.at(i).value; };
	if (import.name == "WriteAndReenter") {
		if (request.borrowed_windows.size() != 2 || request.borrowed_windows[0].bytes != 4 ||
			request.borrowed_windows[1].bytes != 2 || value(0) + 2 != value(1))
			throw std::runtime_error("Stack borrow callback did not share the reviewed backing bytes");
		borrowed_frames.push_back(value(0));
		const auto low = Read(value(0), 8).value;
		const uint32_t checkpoint = static_cast<uint32_t>((low & 15) + 0x50);
		Write(value(0), Known(16, 0x3344));
		Write(value(1), Known(16, 0x6600 | checkpoint));
		callback_values.push_back(static_cast<uint32_t>(Read(value(0), 32).value));
		const auto callback = Reenter(request, {});
		if (callback.status != SourceExecutionStatus::Returned || Read(value(1), 16).value != (0x6600 | checkpoint))
			throw std::runtime_error("Callback reentry did not retain the suspended borrow");
		Write(value(1), Known(8, 0x77));
	} else if (import.name == "WriteCaller") {
		Write(value(1), Known(32, value(0) + value(3)));
		const auto callback = Reenter(request, {value(0), value(1)});
		if (callback.status != SourceExecutionStatus::Returned || (callback.state.registers[0].defined_mask & 0xffffffff) != 0xffffffff)
			throw std::runtime_error("The scalar callback failed to return an observable value");
		reply.results.push_back(Known(32, callback.state.registers[0].value + value(4)));
	} else if (import.name == "WriteThenRead" && value(1) == inaccessible && fault_rva_) {
		Write(value(0), Known(32, 0x201e1a17));
		events.push_back("external-write");
		reply.outcome = SourceOutcome::Fault;
		reply.fault.exception_code = 0xc0000005;
		reply.fault.callee_instruction_rva = fault_rva_;
		reply.fault.address = value(1);
		events.push_back("external-fault");
		return reply;
	} else {
		reply.outcome = SourceOutcome::Unbound;
	}
	events.push_back("external-exit");
	return reply;
}

SourceEffectReply AbiEnvironment::Perform(const SourceEffectRequest &request)
{
	if (request.reviewed_call)
		return Call(request);
	SourceEffectReply reply;
	const auto &effect = *request.effect;
	if (!request.has_address)
		return reply;
	if (effect.kind == SourceEffectKind::Load) {
		reply.outcome = SourceOutcome::Normal;
		reply.results.push_back(Read(request.address, effect.contract.width));
	} else if (effect.kind == SourceEffectKind::Store) {
		reply.outcome = SourceOutcome::Normal;
		Write(request.address, request.arguments.at(0));
	}
	return reply;
}

} // namespace

int RunAbiReplay(int argc, char **argv)
{
	if (argc != 5)
		return 2;
	Core core;
	core.SetRegionVMReportRoot(argv[3]);
	if (!core.Open(argv[2]))
		return 3;
	if (core.Compile())
		return 3;
	const auto &build = core.regionvm_result();
	if (!build.interface_contracts_verified || !build.verified_contracts || !build.source_regions ||
		build.source_regions->size() != 1 || !build.call_frames || !build.interface_bindings) {
		std::cerr << build.stage << ' ' << build.reason << ' ' << build.diagnostic_selector << '\n';
		return 3;
	}
	uint64_t supplied = 0;
	const std::string mode = argv[4];
	if (mode != "borrow" && mode != "caller" && mode != "fault" && mode != "unreviewed")
		return 2;
	while (std::cin >> std::hex >> supplied) {
		try {
			const auto &region = build.source_regions->front();
			const uint32_t entry = build.call_frames->front().entry_rva;
			AbiEnvironment environment(build, *core.input_file()->item(0),
				mode == "fault" ? static_cast<uint32_t>(supplied) : 0, mode != "unreviewed");
			const std::string before = mode == "caller" || mode == "unreviewed" ? environment.CallerStorage() : std::string();
			std::vector<uint64_t> args{supplied, cell};
			if (mode == "fault")
				args = {cell, inaccessible};
			const auto result = environment.Execute(region, entry, fixture_stack, std::move(args));
			const auto expected = mode == "fault" ? SourceExecutionStatus::Fault :
				(mode == "unreviewed" ? SourceExecutionStatus::Unmodeled : SourceExecutionStatus::Returned);
			if (result.status != expected) {
				std::cerr << std::hex << result.origin.instruction_rva << ' ' << result.detail << '\n';
				return 4;
			}
			if (mode == "unreviewed") {
				if (environment.calls || environment.CallerStorage() != before)
					return 4;
				std::cout << "unreviewed 0 " << before << '\n';
				continue;
			}
			std::cout << std::hex << supplied << ' ' << static_cast<uint32_t>(result.state.registers[0].value)
				<< ' ' << environment.ReadCell() << ' ' << environment.calls << ' ' << environment.callbacks << ' '
				<< environment.max_depth << ' ' << result.external_fault.exception_code << ' '
				<< result.external_fault.callee_instruction_rva << ' ' << result.external_fault.address;
			if (mode == "borrow") {
				std::cout << ' ' << environment.ReadGlobal("M23InnerResult") << ' ' << environment.ReadGlobal("M23CallbackCount")
					<< ' ' << environment.ReadGlobal("M23Depth");
				for (uint64_t frame : environment.borrowed_frames)
					std::cout << ' ' << frame;
				for (uint32_t snapshot : environment.callback_values)
					std::cout << ' ' << snapshot;
			}
			if (mode == "caller")
				std::cout << ' ' << before << ' ' << environment.CallerStorage();
			for (const auto &event : environment.events)
				std::cout << ' ' << event;
			std::cout << '\n';
		} catch (const std::exception &failure) {
			std::cerr << failure.what() << '\n';
			return 4;
		}
	}
	return 0;
}
