#include "../../../core/precompiled.h"
#include "../../../core/objects.h"
#include "../../../core/osutils.h"
#include "../../../core/streams.h"
#include "../../../core/files.h"
#include "../../../core/pefile.h"
#include "../../../core/regionvm_call_binding.h"
#include "../../../core/regionvm_project_xml.h"
#include "../../../core/regionvm_reference.h"
#include "../../../core/regionvm_report.h"
#include "../../../core/regionvm_reviewed_contracts.h"
#include "../../../core/regionvm_selection.h"
#include "../../../core/regionvm_verify.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <iomanip>
#include <iostream>
#include <limits>
#include <mutex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <thread>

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

struct AddressRange {
	uint64_t begin;
	uint64_t size;

	bool Contains(uint64_t address, uint64_t length) const
	{
		return address >= begin && length <= size && address - begin <= size - length;
	}

	bool Overlaps(uint64_t address, uint64_t length) const
	{
		return size && length && (address < begin ? begin - address < length : address - begin < size);
	}
};

std::map<uint64_t, uint32_t> ReviewedCallSlots(const SourceAnalysis &source, const InterfaceBindingPlan &bindings)
{
	std::map<uint64_t, uint32_t> slots;
	for (const auto &table : source.complete_target_sets) {
		if (!table.index_mask || table.slot_size != 8)
			continue;
		const auto site = std::find_if(bindings.sites.begin(), bindings.sites.end(), [&](const BoundCallSite &site) {
			return site.instruction_rva == table.dispatch_rva;
		});
		if (site == bindings.sites.end() || !std::all_of(table.targets.begin(), table.targets.end(), [&](uint32_t rva) {
			return std::any_of(site->targets.begin(), site->targets.end(), [rva](const BoundCallTarget &target) {
				return target.has_table_slot && target.transport == CallTransport::ImportThunk && target.edge_target_rva == rva;
			});
		}))
			continue;
		for (size_t index = 0; index < table.targets.size(); ++index) {
			const uint64_t address = source.preferred_image_base + table.table_rva + index * table.slot_size;
			const auto entry = slots.emplace(address, table.targets[index]);
			if (!entry.second && entry.first->second != table.targets[index])
				throw std::runtime_error("The same original call table slot has conflicting targets");
		}
	}
	return slots;
}

class FixtureImageMemory {
public:
	FixtureImageMemory(const PEArchitecture &image, const SourceImageSnapshot &snapshot, const SourceAnalysis &source,
		const InterfaceBindingPlan *finite_calls = nullptr)
		: bytes_(snapshot.bytes)
	{
		auto *segments = image.segment_list();
		for (size_t index = 0; index < segments->count(); ++index) {
			const auto *segment = segments->item(index);
			const uint64_t virtual_size = segment->size() ? segment->size() : segment->physical_size();
			regions_.push_back({{segment->address(), virtual_size}, segment->physical_offset(),
				std::min<uint64_t>(virtual_size, segment->physical_size()), segment->flags()});
		}
		if (const auto *header = segments->header_segment())
			regions_.push_back({{image.image_base(), header->physical_size()}, 0, 0, 0});

		// Do not expose file representations of metadata or slots whose values
		// have to be established by the loader. Nearby data stays readable.
		auto *directories = image.command_list();
		for (size_t index = 0; index < directories->count(); ++index) {
			const auto *directory = directories->item(index);
			if (directory->type() != IMAGE_DIRECTORY_ENTRY_SECURITY)
				Exclude(directory->address(), directory->size());
		}
		for (const auto &slot : source.imports_by_slot)
			Exclude(image.image_base() + slot.first, 8);
		auto *delay_imports = image.delay_import_list();
		for (size_t index = 0; index < delay_imports->count(); ++index) {
			const auto *library = delay_imports->item(index);
			const uint64_t table_bytes = (uint64_t(library->count()) + 1) * 8;
			Exclude(library->module(), 8);
			Exclude(library->iat(), table_bytes);
			Exclude(library->bound_iat(), table_bytes);
			Exclude(library->unload_iat(), table_bytes);
		}
		Exclude(image.tls_directory()->address_of_index(), 4);
		Exclude(image.load_config_directory()->security_cookie(), 8);
		Exclude(image.load_config_directory()->cfg_check_function(), 8);

		const auto call_slots = finite_calls ? ReviewedCallSlots(source, *finite_calls) : std::map<uint64_t, uint32_t>();
		std::set<uint64_t> call_relocations;
		auto *fixups = image.fixup_list();
		for (size_t index = 0; index < fixups->count(); ++index) {
			const auto *fixup = fixups->item(index);
			if (fixup->type() == ftHighLow && fixup->size() == osQWord && call_slots.count(fixup->address()) &&
				call_relocations.insert(fixup->address()).second)
				continue;
			const bool word = fixup->type() == ftHigh || fixup->type() == ftLow;
			Exclude(fixup->address(), word ? 2 : OperandSizeToValue(fixup->size()));
		}
		for (const auto &slot : call_slots) {
			SourceRuntimeBits raw;
			if (!call_relocations.count(slot.first) || !Read(slot.first, 64, raw) ||
				raw.value < source.preferred_image_base || raw.value - source.preferred_image_base != slot.second)
				throw std::runtime_error("The captured read-only call table differs from the original relocation proof");
			// The source image runs at its preferred base. Preserve the original
			// DIR64 value for this pointer load while excluding partial reads.
			reviewed_slots_.emplace(slot.first, raw);
			Exclude(slot.first, 8);
		}
	}

	bool Read(uint64_t address, uint16_t width, SourceRuntimeBits &result) const
	{
		if (width == 64) {
			const auto slot = reviewed_slots_.find(address);
			if (slot != reviewed_slots_.end()) {
				result = slot->second;
				return true;
			}
		}
		const uint64_t length = width / 8;
		constexpr uint32_t readable_data = IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_INITIALIZED_DATA;
		constexpr uint32_t unsuitable = IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_DISCARDABLE;
		for (const auto &region : regions_) {
			if (!region.memory.Contains(address, length) || (region.flags & readable_data) != readable_data ||
				(region.flags & unsuitable))
				continue;
			const uint64_t delta = address - region.memory.begin;
			if (delta > region.file_size || length > region.file_size - delta)
				return false;
			const uint64_t offset = region.file_offset + delta;
			if (offset > bytes_.size() || length > bytes_.size() - offset ||
				std::any_of(excluded_.begin(), excluded_.end(), [=](const AddressRange &range) { return range.Overlaps(address, length); }))
				return false;
			uint64_t value = 0;
			for (uint64_t index = 0; index < length; ++index)
				value |= uint64_t(bytes_[size_t(offset + index)]) << (8 * index);
			result = Known(width, value);
			return true;
		}
		return false;
	}

	bool TouchesImage(uint64_t address, uint64_t length, bool read_only) const
	{
		return std::any_of(regions_.begin(), regions_.end(), [=](const Region &region) {
			return (!read_only || !(region.flags & IMAGE_SCN_MEM_WRITE)) && region.memory.Overlaps(address, length);
		});
	}

private:
	struct Region {
		AddressRange memory;
		uint64_t file_offset;
		uint64_t file_size;
		uint32_t flags;
	};

	void Exclude(uint64_t address, uint64_t length)
	{
		if (address && length)
			excluded_.push_back({address, length});
	}

	const std::vector<uint8_t> &bytes_;
	std::vector<Region> regions_;
	std::vector<AddressRange> excluded_;
	std::map<uint64_t, SourceRuntimeBits> reviewed_slots_;
};

class FixtureEnvironment : public SourceEnvironment {
public:
	explicit FixtureEnvironment(const FixtureImageMemory &image) : image_(image) {}
	FixtureEnvironment(const FixtureImageMemory &image, const std::string &mode, const std::string &bytes, const std::string &initial_output)
		: image_(image), mode_(mode)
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

	bool InspectCallStack(uint64_t address, uint16_t width, SourceRuntimeBits &value) const override
	{
		if (width != 64 || !HasFixtureBytes(address, width / 8) || FindAccessFault(address, width / 8, false).has_address)
			return false;
		value = Read(address, width);
		return true;
	}

	SourceRuntimeBits Read(uint64_t address, uint16_t width) const
	{
		if (!width || width > 64 || width % 8)
			throw std::runtime_error("Unsupported fixture memory read width");
		SourceRuntimeBits result;
		if (!TryRead(address, width, result))
			throw std::runtime_error("Fixture read has no initialized read-only PE bytes or explicit input");
		return result;
	}

	SourceEffectReply Perform(const SourceEffectRequest &request) override
	{
		SourceEffectReply reply;
		const auto &effect = *request.effect;
		const auto &contract = effect.contract;
		if (!request.permits_normal) {
			reply.outcome = SourceOutcome::Fault;
			return reply;
		}
		reply.outcome = SourceOutcome::Normal;
		if (!request.has_address)
			return reply;
		const uint64_t address = request.address;
		const uint16_t width = contract.width;
		const bool write_access = contract.requires_write_access || contract.writes_memory;
		reply.memory_fault = FindAccessFault(address, width / 8, write_access);
		if (reply.memory_fault.has_address) {
			reply.outcome = SourceOutcome::Fault;
			return reply;
		}
		if (write_access && !HasFixtureBytes(address, width / 8) && image_.TouchesImage(address, width / 8, false))
			throw std::runtime_error("Fixture write requires explicit runtime state for mutable PE bytes");
		if (contract.reads_memory)
			reply.results.push_back(Read(address, width));
		if (!contract.writes_memory)
			return reply;
		const auto &first = request.arguments.at(0);
		const auto atomic_operation = SourceAtomicBinaryOp(effect.kind);
		if (atomic_operation != SourceOp::Undefined) {
			SourceValue arithmetic;
			arithmetic.operation = atomic_operation;
			arithmetic.bits = width;
			SourceRuntimeBits result;
			if (!EvaluateSourceValue(arithmetic, {reply.results.front(), first}, 0, 0, result))
				throw std::runtime_error("Invalid locked arithmetic fixture operands");
			Store(address, result);
			return reply;
		}
		switch (effect.kind) {
		case SourceEffectKind::Store:
		case SourceEffectKind::AtomicExchange:
			Store(address, first);
			break;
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

private:
	SourceMemoryFault FindAccessFault(uint64_t address, uint16_t length, bool write_access) const
	{
		const auto access = write_access ? SourceMemoryAccess::Write : SourceMemoryAccess::Read;
		const bool deny_input = mode_ == "na" || mode_ == "mini-na" || (mode_ == "ro" && write_access);
		for (uint16_t index = 0; index < length && index <= std::numeric_limits<uint64_t>::max() - address; ++index) {
			const uint64_t byte = address + index;
			if (byte >= input_buffer && byte < input_buffer + 32 &&
				(deny_input || (mode_ == "rep-read" && byte >= input_buffer + 2) || (mode_ == "rep-backward" && byte < input_buffer + 3)))
				return {access, true, byte};
			if (write_access && ((mode_ == "rep-write" && byte >= output_buffer + 2 && byte < output_buffer + 8) ||
				(!memory_.count(byte) && image_.TouchesImage(byte, 1, true))))
				return {access, true, byte};
		}
		return {};
	}

	bool HasFixtureBytes(uint64_t address, uint16_t length) const
	{
		for (uint16_t index = 0; index < length; ++index) {
			if (index > std::numeric_limits<uint64_t>::max() - address || !memory_.count(address + index))
				return false;
		}
		return true;
	}

protected:
	void Install(uint64_t address, const std::string &bytes)
	{
		for (size_t index = 0; index < bytes.size() / 2; ++index)
			Store(address + index, Known(8, std::stoul(bytes.substr(index * 2, 2), nullptr, 16)));
	}
	bool TryRead(uint64_t address, uint16_t width, SourceRuntimeBits &result) const
	{
		if (!HasFixtureBytes(address, width / 8))
			return image_.Read(address, width, result);
		result = SourceRuntimeBits(width, 0, 0);
		for (unsigned i = 0; i < static_cast<unsigned>(width) / 8; ++i) {
			const auto &byte = memory_.at(address + i);
			result.value |= byte.value << (8 * i);
			result.defined_mask |= byte.defined_mask << (8 * i);
		}
		return true;
	}

	void Store(uint64_t address, const SourceRuntimeBits &bits)
	{
		for (unsigned i = 0; i < static_cast<unsigned>(bits.bits) / 8; ++i)
			memory_[address + i] = {8, (bits.value >> (i * 8)) & 255, (bits.defined_mask >> (i * 8)) & 255};
	}

private:
	const FixtureImageMemory &image_;
	std::map<uint64_t, SourceRuntimeBits> memory_;
	std::string mode_;
};

struct CallbackReplayImport {
	SourceImportMapping image;
	uint64_t target = 0;
};

struct ReviewedReplayLayout {
	ReviewedReplayLayout(const BuildResult &build, bool explicit_returns)
		: finite_calls(explicit_returns ? build.interface_bindings.get() : nullptr)
	{
		const SourceAnalysis &original = *build.source_analysis;
		const AddressRange source{original.preferred_image_base, original.image_size};
		if (!source.size || source.begin >= address_limit || source.size > address_limit - source.begin)
			throw std::runtime_error("Original image has no bounded AMD64 replay range");
		const auto reserve = [&](uint32_t bytes) {
			const uint64_t span = Align(bytes);
			if (source.Overlaps(next, span))
				next = Align(source.begin + source.size);
			if (!span || next >= address_limit || span > address_limit - next)
				throw std::runtime_error("Reviewed callback images exceed the available replay address range");
			const uint64_t base = next;
			next += span;
			return base;
		};
		std::map<std::string, std::pair<SourceImportMapping, uint32_t>> modules;
		for (const auto &proof : *build.verified_contracts) {
			if (!proof.synchronous_callee.source)
				continue;
			const uint32_t image_size = proof.synchronous_callee.image_size;
			const auto slot = original.imports_by_slot.find(proof.iat_rva);
			if (slot == original.imports_by_slot.end() || (proof.synchronous_callback && !proof.source_target_is_iat) ||
				(proof.source_target_is_iat && proof.source_target_rva != proof.iat_rva) || !source.Contains(source.begin + proof.iat_rva, 8) ||
				proof.callee_sha256.empty() || proof.callee_rva >= image_size)
				throw std::runtime_error("Reviewed callee does not identify a bounded source IAT slot and export");
			const std::string name = NormalizeImportModule(slot->second.library);
			auto module = modules.find(name);
			if (module == modules.end()) {
				SourceImportMapping mapping{reserve(image_size), proof.callee_sha256};
				module = modules.emplace(name, std::make_pair(std::move(mapping), image_size)).first;
			}
			const auto &mapping = module->second.first;
			if (mapping.image_sha256 != proof.callee_sha256 || module->second.second != image_size)
				throw std::runtime_error("The same replay import module has conflicting authenticated images");
			const CallbackReplayImport binding{mapping, mapping.image_base + proof.callee_rva};
			const auto installed = imports.emplace(source.begin + proof.iat_rva, binding);
			if (!installed.second && (installed.first->second.target != binding.target ||
				installed.first->second.image.image_sha256 != binding.image.image_sha256))
				throw std::runtime_error("The same replay IAT slot has conflicting authenticated targets");
		}
		if (imports.empty() && !finite_calls)
			throw std::runtime_error("The project has no reviewed scalar synchronous callback import");
		stack = {reserve(0x10000), 0x10000};
		entry_stack = stack.begin + 0xc008;
		return_port = reserve(1);
	}

	std::map<uint64_t, CallbackReplayImport> imports;
	const InterfaceBindingPlan *finite_calls;
	AddressRange stack{};
	uint64_t entry_stack = 0;
	uint64_t return_port = 0;

private:
	static constexpr uint64_t address_limit = UINT64_C(0x800000000000);
	static uint64_t Align(uint64_t address) { return (address + 0xffff) & ~UINT64_C(0xffff); }
	uint64_t next = 0x10000;
};

struct ReplayCallResponse {
	uint32_t call_rva;
	std::string descriptor_id;
	uint64_t value;
	const VerifiedInterfaceContract *contract = nullptr;
	SourceRuntimeBits returned;
};

bool IsReplayInteger(InterfaceType type)
{
	return type >= InterfaceType::I8 && type <= InterfaceType::U64;
}

class ReviewedReplayEnvironment final : public FixtureEnvironment {
public:
	ReviewedReplayEnvironment(const FixtureImageMemory &image, const ReviewedReplayLayout &layout)
		: FixtureEnvironment(image), layout_(layout)
	{
		for (uint64_t offset = 0; offset < layout_.stack.size; ++offset)
			Store(layout_.stack.begin + offset, {8, 0, 0});
		Store(layout_.entry_stack, Known(64, layout_.return_port));
		// Seed loader-owned slots separately from the independently reserved module ranges.
		for (const auto &entry : layout_.imports)
			Store(entry.first, Known(64, entry.second.target));
	}

	void SetStackArgument(size_t index, uint64_t value)
	{
		Store(layout_.entry_stack + 40 + index * 8, Known(64, value));
	}

	bool InspectCallStack(uint64_t address, uint16_t width, SourceRuntimeBits &value) const override
	{
		return width && width <= 64 && !(width % 8) && layout_.stack.Contains(address, width / 8) &&
			TryRead(address, width, value);
	}

	bool InspectImportMapping(uint64_t address, SourceImportMapping &mapping) const override
	{
		const auto entry = layout_.imports.find(address);
		if (entry == layout_.imports.end())
			return false;
		mapping = entry->second.image;
		return true;
	}

	SourceEffectReply Perform(const SourceEffectRequest &request) override
	{
		if (request.reviewed_call)
			return ReplyToCall(request);
		if (!request.has_address)
			return FixtureEnvironment::Perform(request);
		const uint16_t width = request.effect->contract.width;
		if (!width || width > 64 || width % 8)
			return {};
		if (layout_.stack.Contains(request.address, width / 8))
			return FixtureEnvironment::Perform(request);
		SourceRuntimeBits value;
		if (request.effect->kind != SourceEffectKind::Load || request.effect->contract.requires_write_access ||
			!TryRead(request.address, width, value))
			return {};
		SourceEffectReply reply;
		reply.outcome = SourceOutcome::Normal;
		reply.results.push_back(value);
		return reply;
	}

	std::vector<ReplayCallResponse> responses;
	size_t used_responses = 0;

private:
	SourceEffectReply ReplyToCall(const SourceEffectRequest &request)
	{
		const auto &proof = *request.reviewed_call;
		if (!layout_.finite_calls || request.effect->binding_targets.empty() || proof.synchronous_callback ||
			!proof.borrowed_stack.empty())
			return {};
		const auto &sites = layout_.finite_calls->sites;
		const auto site = std::find_if(sites.begin(), sites.end(), [&](const BoundCallSite &site) {
			return site.instruction_rva == proof.call_rva && site.region_id == proof.source_region;
		});
		if (site == sites.end())
			return {};
		const auto target = std::find_if(site->targets.begin(), site->targets.end(), [&](const BoundCallTarget &target) {
			return target.edge_target_rva == proof.source_target_rva && target.descriptor_id == proof.descriptor_id;
		});
		if (target == site->targets.end() || target->transport != CallTransport::ImportThunk)
			return {};
		const auto &shape = target->shape;
		if (shape.variadic || !IsReplayInteger(shape.returns) ||
			!std::all_of(shape.arguments.begin(), shape.arguments.end(), [](const Win64Argument &argument) {
				return IsReplayInteger(argument.type);
			}))
			throw std::runtime_error("Explicit returns require fixed integer arguments and an integer result");
		if (used_responses == responses.size())
			throw std::runtime_error("Missing explicit return for the selected finite call target");
		auto &response = responses[used_responses];
		if (response.call_rva != proof.call_rva || response.descriptor_id != proof.descriptor_id)
			throw std::runtime_error("Explicit return does not match the selected finite call target");
		const auto width = shape.return_width;
		if (response.value & ~Mask(width))
			throw std::runtime_error("Explicit return exceeds the selected call's reviewed return width");
		response.contract = &proof;
		response.returned = Known(width, response.value);
		++used_responses;
		SourceEffectReply reply;
		reply.outcome = SourceOutcome::Normal;
		reply.results.push_back(response.returned);
		return reply;
	}

	const ReviewedReplayLayout &layout_;
};

bool ParseReplayWord(const std::string &text, uint64_t &value)
{
	const size_t offset = text.size() > 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X') ? 2 : 0;
	if (text.size() == offset || text.size() - offset > 16 || text.find_first_not_of("0123456789abcdefABCDEF", offset) != std::string::npos)
		return false;
	value = std::stoull(text, nullptr, 16);
	return true;
}

void PrintReplayValue(const SourceRuntimeBits &value)
{
	std::cout << "{\"bits\":" << value.bits << ",\"value\":\"0x" << std::hex << value.value
		<< "\",\"defined_mask\":\"0x" << value.defined_mask << "\"}" << std::dec;
}

void PrintReplayString(const std::string &value)
{
	const char hex[] = "0123456789abcdef";
	std::cout << '"';
	for (unsigned char byte : value) {
		if (byte < 0x20)
			std::cout << "\\u00" << hex[byte >> 4] << hex[byte & 15];
		else {
			if (byte == '"' || byte == '\\')
				std::cout << '\\';
			std::cout << static_cast<char>(byte);
		}
	}
	std::cout << '"';
}

bool ReadReplayCallResponses(std::istringstream &row, std::vector<ReplayCallResponse> &responses)
{
	std::string site, descriptor, result;
	while (row >> site) {
		uint64_t rva, value;
		if (!(row >> descriptor >> result) || !ParseReplayWord(site, rva) || rva > UINT32_MAX ||
			!ParseReplayWord(result, value) || std::any_of(descriptor.begin(), descriptor.end(), [](unsigned char byte) { return byte < 0x20; }))
			return false;
		responses.push_back({static_cast<uint32_t>(rva), descriptor, value});
	}
	return !responses.empty();
}

void PrintReplayCallResponses(const std::vector<ReplayCallResponse> &responses)
{
	const char *separator = "";
	std::cout << '[';
	for (const auto &response : responses) {
		const auto &proof = *response.contract;
		std::cout << separator << "{\"call_rva\":" << proof.call_rva << ",\"descriptor_id\":";
		PrintReplayString(proof.descriptor_id);
		std::cout << ",\"source_target_rva\":" << proof.source_target_rva << ",\"callee_sha256\":\"" << proof.callee_sha256
			<< "\",\"return\":";
		PrintReplayValue(response.returned);
		std::cout << '}';
		separator = ",";
	}
	std::cout << ']';
}

void PrintReplayValues(const std::vector<SourceRuntimeBits> &values)
{
	const char *separator = "";
	std::cout << '[';
	for (const auto &value : values) {
		std::cout << separator;
		PrintReplayValue(value);
		separator = ",";
	}
	std::cout << ']';
}

void PrintReplayBorrowWindows(const std::vector<SourceCallWindow> &windows)
{
	if (windows.empty())
		return;
	const char *separator = "";
	std::cout << ",\"borrowed_windows\":[";
	for (const auto &window : windows) {
		std::cout << separator << "{\"argument\":" << window.argument << ",\"address\":\"0x" << std::hex << window.address
			<< "\",\"bytes\":" << std::dec << window.bytes << '}';
		separator = ",";
	}
	std::cout << ']';
}

void PrintCallbackReplayEffects(const std::vector<SourceTraceEffect> &effects)
{
	enum class Stage { Effect, AfterWrapper, AfterBody };
	struct Frame {
		const std::vector<SourceTraceEffect> &effects;
		size_t index = 0;
		Stage stage = Stage::Effect;
	};
	std::vector<Frame> frames{{effects}};
	std::cout << '[';
	while (!frames.empty()) {
		auto &frame = frames.back();
		if (frame.index == frame.effects.size()) {
			std::cout << ']';
			frames.pop_back();
			continue;
		}
		const auto &effect = frame.effects[frame.index];
		const auto &callback = effect.callback;
		if (frame.stage == Stage::AfterWrapper) {
			frame.stage = Stage::AfterBody;
			std::cout << ",\"body_effects\":[";
			frames.push_back({callback.body->effects});
			continue;
		}
		if (frame.stage == Stage::AfterBody) {
			frame.stage = Stage::Effect;
			++frame.index;
			std::cout << "}}";
			continue;
		}
		if (frame.index)
			std::cout << ',';
		std::cout << "{\"rva\":" << effect.origin.instruction_rva << ",\"substep\":" << effect.origin.substep
			<< ",\"kind\":" << static_cast<unsigned>(effect.kind) << ",\"outcome\":" << static_cast<unsigned>(effect.outcome)
			<< ",\"width\":" << effect.contract.width << ",\"input_token\":" << effect.input_token
			<< ",\"output_token\":" << effect.output_token << ",\"replay_address\":";
		if (effect.has_address)
			std::cout << "\"0x" << std::hex << effect.address << '"' << std::dec;
		else
			std::cout << "null";
		std::cout << ",\"arguments\":";
		PrintReplayValues(effect.arguments);
		std::cout << ",\"results\":";
		PrintReplayValues(effect.results);
		PrintReplayBorrowWindows(effect.borrowed_windows);
		if (callback.borrowed_callee.execution) {
			const auto &callee = callback.borrowed_callee;
			std::cout << ",\"borrowed_callee\":{\"descriptor_id\":";
			PrintReplayString(callee.descriptor_id);
			std::cout << ",\"entry_rva\":" << callee.entry_rva
				<< ",\"image_sha256\":\"" << callee.image.image_sha256
				<< "\",\"image_base\":\"0x" << std::hex << callee.image.image_base << std::dec << "\",\"effects\":[";
			frame.stage = Stage::AfterBody;
			frames.push_back({callee.execution->effects});
			continue;
		} else if (callback.wrapper && callback.body) {
			std::cout << ",\"callback\":{\"entry_rva\":" << callback.entry_rva
				<< ",\"wrapper_call_rva\":" << callback.callee_call_rva
				<< ",\"wrapper_continuation_rva\":" << callback.callee_continuation_rva << ",\"arguments\":";
			PrintReplayValues(callback.arguments);
			PrintReplayBorrowWindows(callback.borrowed_windows);
			if (callback.reentered_entry) {
				std::cout << ",\"reentered_entry\":true,\"entry_stack\":\"0x" << std::hex << callback.entry_stack << '"' << std::dec;
				if (callback.body->status == SourceExecutionStatus::Returned) {
					std::cout << ",\"callback_return\":";
					PrintReplayValue(callback.body->destination);
				}
				if (callback.wrapper->status == SourceExecutionStatus::Returned) {
					std::cout << ",\"wrapper_return\":";
					PrintReplayValue(callback.wrapper->destination);
				}
			}
			std::cout << ",\"result\":";
			if (callback.body->status == SourceExecutionStatus::Returned)
				PrintReplayValue(callback.result);
			else
				std::cout << "null";
			if (callback.fault_unwound) {
				std::cout << ",\"fault\":{\"image_sha256\":\"" << callback.fault_image_sha256 << "\",\"rva\":"
					<< callback.body->origin.instruction_rva << ",\"exception_code\":\"0x" << std::hex
					<< callback.wrapper->external_fault.exception_code << "\",\"image_base\":\"0x" << callback.fault_image_base
					<< "\",\"wrapper_image_sha256\":\"" << callback.wrapper_image_sha256 << "\",\"wrapper_image_base\":\"0x"
					<< callback.wrapper_image_base << "\"}" << std::dec;
			}
			frame.stage = Stage::AfterWrapper;
			std::cout << ",\"wrapper_effects\":[";
			frames.push_back({callback.wrapper->effects});
			continue;
		}
		std::cout << '}';
		++frame.index;
	}
}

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
	bool repeat_registers, bool divide_context, bool fault_details, bool report_rax_mask)
{
	uint64_t flags = 0, defined = 0;
	for (size_t index = 0; index < result.state.flags.size(); ++index) {
		flags |= result.state.flags[index].value << flag_positions[index];
		defined |= result.state.flags[index].defined_mask << flag_positions[index];
	}
	const char *terminal = "none";
	switch (result.fault) {
	case SourceFaultKind::Memory:
		terminal = result.memory_fault.access == SourceMemoryAccess::Read ? "read" :
			(result.memory_fault.access == SourceMemoryAccess::Write ? "write" : "memory");
		break;
	case SourceFaultKind::DivideError: terminal = "divide"; break;
	case SourceFaultKind::External: terminal = "unsupported"; break;
	case SourceFaultKind::None: break;
	}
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
	if (fault_details) {
		std::cout << ' ';
		if (result.memory_fault.has_address)
			std::cout << result.memory_fault.address;
		else
			std::cout << '-';
	}
	std::cout << ' ';
	for (size_t index = 0; index < bytes; ++index)
		std::cout << std::setw(2) << std::setfill('0') << environment.Read(input_buffer + index, 8).value;
	if (report_rax_mask)
		std::cout << " rax-mask=" << result.state.registers[0].defined_mask;
	for (const auto &effect : result.effects) {
		std::cout << " | " << effect.origin.instruction_rva << ':' << effect.origin.substep << ':'
			<< static_cast<unsigned>(effect.kind) << ':' << effect.contract.width << ':' << effect.address << ':'
			<< static_cast<unsigned>(effect.outcome) << ':' << effect.input_token << ':' << effect.output_token;
		if (effect.cleanup_scope_rva)
			std::cout << ":finally-" << (effect.exceptional_cleanup ? "exceptional" : "normal") << ':' << effect.cleanup_scope_rva;
	}
	for (const auto &caught : result.caught_faults) {
		std::cout << " | catch:" << caught.origin.instruction_rva << ':' << caught.origin.substep << ':' << caught.handler_rva
			<< ':' << caught.scope_rva << ':' << static_cast<unsigned>(caught.fault);
		if (caught.private_call_rva)
			std::cout << ":private:" << caught.private_call_rva << ':' << caught.private_continuation_rva;
		if (fault_details && caught.fault == SourceFaultKind::Memory) {
			std::cout << ':' << static_cast<unsigned>(caught.memory_fault.access) << ':';
			if (caught.memory_fault.has_address)
				std::cout << caught.memory_fault.address;
			else
				std::cout << '-';
		}
		if (caught.private_frames.size() > 1) {
			std::cout << ":frames";
			for (const auto &frame : caught.private_frames)
				std::cout << ':' << frame.call_rva << '/' << frame.continuation_rva;
		}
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

bool RemoveModeSuffix(std::string &mode, const std::string &suffix)
{
	if (mode.size() <= suffix.size() || mode.compare(mode.size() - suffix.size(), suffix.size(), suffix) != 0)
		return false;
	mode.resize(mode.size() - suffix.size());
	return true;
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

int RunReviewedEntryReplay(IArchitecture &architecture, const regionvm::BuildResult &build, bool explicit_returns)
{
	try {
		const auto *caller = dynamic_cast<const PEArchitecture *>(&architecture);
		SourceImageSnapshot snapshot;
		ProjectError error;
		if (!caller || !build.source_analysis || caller->image_base() != build.source_analysis->preferred_image_base ||
			!CaptureSourceImage(architecture, snapshot, error) ||
			snapshot.input_sha256 != build.source_analysis->input_sha256)
			throw std::runtime_error("Cannot bind the replay memory to the original caller PE");
		const ReviewedReplayLayout layout(build, explicit_returns);
		const FixtureImageMemory memory(*caller, snapshot, *build.source_analysis, layout.finite_calls);

		std::string line;
		while (std::getline(std::cin, line)) {
			std::istringstream row(line);
			std::string word;
			uint64_t rva;
			if (!(row >> word) || !ParseReplayWord(word, rva) || rva > UINT32_MAX) {
				std::cerr << "Expected a hexadecimal entry RVA followed by hexadecimal Win64 argument words\n";
				return 2;
			}
			const SourceRegionIR *region = nullptr;
			for (const auto &candidate : *build.source_regions) {
				for (const auto &entry : candidate.entries) {
					if (entry.rva != rva)
						continue;
					if (region)
						throw std::runtime_error("The reviewed replay entry RVA is ambiguous");
					region = &candidate;
				}
			}
			if (!region)
				throw std::runtime_error("The reviewed replay RVA is not an admitted source entry");

			ReviewedReplayEnvironment environment(memory, layout);
			SourceExecutionInput input;
			input.entry_rva = static_cast<uint32_t>(rva);
			input.image_base = build.source_analysis->preferred_image_base;
			input.call_bindings = build.interface_bindings.get();
			input.verified_calls = build.verified_contracts.get();
			input.call_frames = build.call_frames.get();
			for (auto &reg : input.state.registers)
				reg = {64, 0, 0};
			for (auto &flag : input.state.flags)
				flag = {1, 0, 0};
			input.state.rflags_rest = {64, 0, 0};
			input.state.flags[static_cast<size_t>(SourceFlag::Direction)] = Known(1, 0);
			input.state.registers[4] = Known(64, layout.entry_stack);
			const unsigned argument_registers[] = {1, 2, 8, 9};
			for (size_t index = 0; row >> word; ++index) {
				if (explicit_returns && word == "->") {
					if (!ReadReplayCallResponses(row, environment.responses)) {
						std::cerr << "Expected -> followed by hexadecimal call RVA, descriptor ID, and hexadecimal return value triples\n";
						return 2;
					}
					break;
				}
				uint64_t value;
				if (!ParseReplayWord(word, value) || (index >= 4 &&
					!layout.stack.Contains(layout.entry_stack + 40 + (index - 4) * 8, 8))) {
					std::cerr << "Invalid or out-of-range hexadecimal Win64 argument word\n";
					return 2;
				}
				if (index < 4)
					input.state.registers[argument_registers[index]] = Known(64, value);
				else
					environment.SetStackArgument(index - 4, value);
			}
			const auto result = ExecuteSourceRegion(*region, input, environment);
			if (result.status != SourceExecutionStatus::Returned || result.destination.value != layout.return_port) {
				std::cerr << std::hex << result.origin.instruction_rva << " Reviewed " << (explicit_returns ? "call" : "callback")
					<< " did not return to the replay caller";
				if (!result.detail.empty())
					std::cerr << ": " << result.detail;
				std::cerr << '\n';
				return 4;
			}
			if (environment.used_responses != environment.responses.size())
				throw std::runtime_error("The reviewed replay did not consume every explicit return");
			std::cout << "{\"entry_rva\":" << rva << ",\"caller_sha256\":\"" << snapshot.input_sha256 << "\",\"rax\":";
			PrintReplayValue(result.state.registers[0]);
			std::cout << ",\"replay_imports\":[";
			const char *separator = "";
			for (const auto &entry : layout.imports) {
				std::cout << separator << "{\"image_sha256\":\"" << entry.second.image.image_sha256
					<< "\",\"replay_image_base\":\"0x" << std::hex << entry.second.image.image_base
					<< "\",\"replay_iat_address\":\"0x" << entry.first << "\",\"initial_replay_iat_value\":\"0x"
					<< entry.second.target << "\"}" << std::dec;
				separator = ",";
			}
			std::cout << "],\"effects\":";
			PrintCallbackReplayEffects(result.effects);
			if (explicit_returns) {
				std::cout << ",\"external_responses\":";
				PrintReplayCallResponses(environment.responses);
			}
			if (!result.caught_faults.empty()) {
				std::cout << ",\"caught_faults\":[";
				const char *separator = "";
				for (const auto &caught : result.caught_faults) {
					std::cout << separator << "{\"rva\":" << caught.origin.instruction_rva << ",\"substep\":" << caught.origin.substep
						<< ",\"handler_rva\":" << caught.handler_rva << ",\"scope_rva\":" << caught.scope_rva;
					if (caught.callback_call_rva)
						std::cout << ",\"caller_call_rva\":" << caught.callback_call_rva << ",\"image_sha256\":\"" << caught.fault_image_sha256
							<< "\",\"image_base\":\"0x" << std::hex << caught.fault_image_base << '"' << std::dec;
					std::cout << '}';
					separator = ",";
				}
				std::cout << ']';
			}
			std::cout << "}\n";
		}
		return 0;
	} catch (const std::exception &failure) {
		std::cerr << failure.what() << '\n';
		return 4;
	}
}

namespace {

constexpr std::array<AddressRange, 2> worker_stacks{{{0x8000, 0x1000}, {0x9000, 0x1000}}};

struct SharedTurn {
	unsigned worker;
	uint32_t rva;
};

struct SharedEvent {
	unsigned worker;
	const SourceEffect *effect;
	bool has_address;
	uint64_t address;
	uint64_t input_token;
	std::vector<SourceRuntimeBits> arguments;
	SourceEffectReply reply;
	SourceRuntimeBits after;
};

class ScheduledMemory final : public FixtureEnvironment {
public:
	ScheduledMemory(const FixtureImageMemory &image, const std::string &initial, std::vector<SharedTurn> turns)
		: FixtureEnvironment(image), shared_{input_buffer, initial.size() / 2}, turns_(std::move(turns))
	{
		Install(shared_.begin, initial);
		events.reserve(turns_.size());
		for (unsigned worker = 0; worker < worker_stacks.size(); ++worker) {
			const auto &stack = worker_stacks[worker];
			for (uint64_t offset = 0; offset < stack.size; ++offset)
				Store(stack.begin + offset, {8, 0, 0});
			Store(EntryStack(worker), Known(64, ReturnPort(worker)));
		}
	}

	static uint64_t EntryStack(unsigned worker) { return worker_stacks[worker].begin + worker_stacks[worker].size - 0x48; }
	static uint64_t ReturnPort(unsigned worker) { return 0x4b0000 + worker * 8; }
	bool cancelled() const { return cancelled_.load(std::memory_order_relaxed); }

	SourceEffectReply PerformFor(unsigned worker, const SourceEffectRequest &request)
	{
		std::unique_lock<std::mutex> lock(mutex_);
		if (cancelled())
			return {};
		const auto &effect = *request.effect;
		const auto width = effect.contract.width;
		if (request.has_address) {
			if (!width || width > 64 || width % 8) {
				Fail("Worker memory effect has an unavailable width");
				return {};
			}
			if (worker_stacks[worker].Contains(request.address, width / 8))
				return FixtureEnvironment::Perform(request);
			if (!shared_.Contains(request.address, width / 8)) {
				Fail("Worker " + std::to_string(worker) + " at " + project_xml::FormatRva(effect.origin.instruction_rva) +
					" accesses outside its stack and the shared fixture bytes");
				return {};
			}
		} else if (effect.kind != SourceEffectKind::Fence) {
			return FixtureEnvironment::Perform(request);
		}
		if (!ready_.wait_for(lock, std::chrono::seconds(10), [&] {
			return cancelled() || next_ == turns_.size() || turns_[next_].worker == worker;
		})) {
			Fail("Timed out waiting for worker " + std::to_string(turns_[next_].worker) + " at " +
				project_xml::FormatRva(turns_[next_].rva));
			return {};
		}
		if (cancelled())
			return {};
		if (next_ == turns_.size() || turns_[next_].rva != effect.origin.instruction_rva) {
			Fail("Unexpected shared effect from worker " + std::to_string(worker) + " at " +
				project_xml::FormatRva(effect.origin.instruction_rva));
			return {};
		}
		auto reply = FixtureEnvironment::Perform(request);
		events.push_back({worker, &effect, request.has_address, request.address, request.input_token, request.arguments, reply,
			request.has_address ? Read(request.address, width) : SourceRuntimeBits()});
		++next_;
		CheckNextWorker();
		ready_.notify_all();
		return reply;
	}

	void Finish(unsigned worker, const std::string &failure)
	{
		std::lock_guard<std::mutex> lock(mutex_);
		finished_[worker] = true;
		if (!failure.empty())
			Fail("Worker " + std::to_string(worker) + ": " + failure);
		CheckNextWorker();
		ready_.notify_all();
	}

	std::string error;
	std::vector<SharedEvent> events;

private:
	void Fail(const std::string &reason)
	{
		if (!cancelled())
			error = reason;
		cancelled_.store(true, std::memory_order_relaxed);
		ready_.notify_all();
	}

	void CheckNextWorker()
	{
		if (next_ < turns_.size() && finished_[turns_[next_].worker])
			Fail("Worker " + std::to_string(turns_[next_].worker) + " returned before shared effect " +
				project_xml::FormatRva(turns_[next_].rva));
	}

	AddressRange shared_;
	const std::vector<SharedTurn> turns_;
	size_t next_ = 0;
	std::array<bool, 2> finished_{};
	std::atomic<bool> cancelled_{false};
	std::mutex mutex_;
	std::condition_variable ready_;
};

class ScheduledWorker final : public SourceEnvironment {
public:
	ScheduledWorker(ScheduledMemory &memory, unsigned worker) : memory_(memory), worker_(worker) {}
	SourceEffectReply Perform(const SourceEffectRequest &request) override { return memory_.PerformFor(worker_, request); }

private:
	ScheduledMemory &memory_;
	unsigned worker_;
};

int RunScheduledPair(const FixtureImageMemory &image, const SourceAnalysis &source, const SourceRegionIR &region,
	const std::map<std::string, uint32_t> &symbols)
{
	std::string line, bytes, turn;
	std::getline(std::cin, line);
	std::istringstream schedule(line);
	std::vector<SharedTurn> turns;
	if (!(schedule >> bytes) || bytes.empty() || !ValidBytes(bytes, 0x2000))
		return 2;
	while (schedule >> turn) {
		uint64_t rva;
		if (turn.size() < 3 || (turn[0] != '0' && turn[0] != '1') || turn[1] != '@' ||
			!ParseReplayWord(turn.substr(2), rva) || rva > UINT32_MAX)
			return 2;
		turns.push_back({static_cast<unsigned>(turn[0] - '0'), static_cast<uint32_t>(rva)});
	}
	if (turns.empty())
		return 2;
	const AddressRange pe{source.preferred_image_base, source.image_size};
	if (pe.Overlaps(input_buffer, bytes.size() / 2) ||
		std::any_of(worker_stacks.begin(), worker_stacks.end(), [&](AddressRange stack) { return pe.Overlaps(stack.begin, stack.size); }))
		return 2;
	std::array<SourceExecutionInput, 2> inputs;
	for (unsigned worker = 0; worker < inputs.size(); ++worker) {
		std::getline(std::cin, line);
		std::istringstream row(line);
		std::string symbol, word;
		std::array<uint64_t, 4> args;
		if (!(row >> symbol) || !symbols.count(symbol))
			return 2;
		for (auto &arg : args) {
			if (!(row >> word) || !ParseReplayWord(word, arg))
				return 2;
		}
		if (row >> word)
			return 2;
		inputs[worker].entry_rva = symbols.at(symbol);
		inputs[worker].image_base = source.preferred_image_base;
		inputs[worker].state = InitialState(args, 0x202);
		inputs[worker].state.registers[4] = Known(64, ScheduledMemory::EntryStack(worker));
	}
	ScheduledMemory memory(image, bytes, std::move(turns));
	std::array<SourceExecutionResult, 2> results;
	const auto run = [&](unsigned worker) {
		std::string failure;
		try {
			inputs[worker].observe_stage = [&](SourcePoint, SourceEdgeId, const SourceStageQuery &) {
				if (memory.cancelled())
					throw std::runtime_error("Shared replay was cancelled");
			};
			ScheduledWorker environment(memory, worker);
			auto &result = results[worker];
			result = ExecuteSourceRegion(region, inputs[worker], environment);
			const auto &rsp = result.state.registers[4];
			if (result.status != SourceExecutionStatus::Returned || result.destination.value != ScheduledMemory::ReturnPort(worker) ||
				rsp.defined_mask != UINT64_MAX || rsp.value != ScheduledMemory::EntryStack(worker) + 8)
				failure = project_xml::FormatRva(result.origin.instruction_rva) + " did not return to its own stack: " + result.detail;
		} catch (const std::exception &exception) {
			failure = exception.what();
		} catch (...) {
			failure = "Unexpected execution exception";
		}
		memory.Finish(worker, failure);
	};
	try {
		std::thread second(run, 1);
		run(0);
		second.join();
	} catch (const std::exception &exception) {
		std::cerr << exception.what() << '\n';
		return 5;
	}
	if (!memory.error.empty()) {
		std::cerr << memory.error << '\n';
		return 5;
	}
	std::cout << "{\"input_sha256\":\"" << source.input_sha256 << "\",\"workers\":[";
	for (unsigned worker = 0; worker < inputs.size(); ++worker) {
		if (worker)
			std::cout << ',';
		std::cout << "{\"entry_rva\":" << inputs[worker].entry_rva << ",\"stack\":" << ScheduledMemory::EntryStack(worker) << ",\"rax\":";
		PrintReplayValue(results[worker].state.registers[0]);
		std::cout << '}';
	}
	std::cout << "],\"shared_effects\":[";
	for (size_t index = 0; index < memory.events.size(); ++index) {
		const auto &event = memory.events[index];
		if (index)
			std::cout << ',';
		std::cout << "{\"sequence\":" << index << ",\"worker\":" << event.worker << ",\"rva\":" << event.effect->origin.instruction_rva
			<< ",\"substep\":" << event.effect->origin.substep << ",\"kind\":\"" << SourceEffectName(event.effect->kind)
			<< "\",\"width\":" << event.effect->contract.width << ",\"order\":" << static_cast<unsigned>(event.effect->contract.order)
			<< ",\"outcome\":" << static_cast<unsigned>(event.reply.outcome)
			<< ",\"input_token\":" << event.input_token << ",\"arguments\":";
		PrintReplayValues(event.arguments);
		std::cout << ",\"results\":";
		PrintReplayValues(event.reply.results);
		if (event.has_address) {
			std::cout << ",\"address\":" << event.address << ",\"after\":";
			PrintReplayValue(event.after);
		}
		std::cout << '}';
	}
	std::cout << "],\"shared_bytes\":[";
	for (size_t index = 0; index < bytes.size() / 2; ++index) {
		if (index)
			std::cout << ',';
		PrintReplayValue(memory.Read(input_buffer + index, 8));
	}
	std::cout << "]}\n";
	return 0;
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
	const bool scheduled_pair = argc > 1 && std::string(argv[1]) == "--scheduled-pair";
	const bool ordinary_replay = !(describe_returns || describe_graph || describe_control_loop || private_replay || predication_replay || scheduled_pair);
	const int input_index = ordinary_replay ? 1 : 2;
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
	SourceImageSnapshot snapshot;
	SourceAnalysis source;
	RegionOwnershipPlan ownership;
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	const std::vector<EffectiveMemberSelection> effective(selection.members.size());
	const auto lift_mode = ordinary_replay || scheduled_pair ? SourceLiftMode::ScalarXmm : SourceLiftMode::Integer;
	const auto exceptions = ordinary_replay ? SourceExceptionMode::LocalReplay : SourceExceptionMode::MetadataOnly;
	if (!CaptureSourceImage(architecture, snapshot, error) ||
		!AnalyzeSourceImage(architecture, snapshot, selection, effective, source, error, exceptions) ||
		!BuildRegionOwnership(source, selection, ownership, error, exceptions) || !LiftSourceRegions(source, ownership, regions, error, lift_mode)) {
		std::cerr << error.reason << ' ' << error.selector << ' ' << error.detail << '\n';
		return 3;
	}
	const auto verification = VerifySourceStructure(regions.front(), ownership, source);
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
	const FixtureImageMemory fixture_image(architecture, snapshot, source);
	if (scheduled_pair) {
		if (verification.status != SourceVerificationStatus::VerifiedStructure) {
			std::cerr << "Scheduled pair needs original source with no unresolved effect boundaries\n";
			return 3;
		}
		const int status = RunScheduledPair(fixture_image, source, regions.front(), symbols);
		if (status == 2) {
			std::cerr << "Supply shared bytes at 0x6000 followed by worker@RVA turns, then two symbol/RCX/RDX/R8/R9 rows\n";
		}
		return status;
	}
	std::string case_id, symbol, mode, bytes, initial_output;
	std::array<uint64_t, 4> arguments;
	uint64_t flags = 0;
	while (std::cin >> case_id) {
		std::cin >> symbol >> std::hex;
		for (auto &argument : arguments)
			std::cin >> argument;
		if (!(std::cin >> mode >> bytes >> flags >> initial_output) || !symbols.count(symbol) ||
			!ValidBytes(bytes, 64) || !ValidBytes(initial_output, 128))
			return 4;
		try {
			const bool report_rax_mask = RemoveModeSuffix(mode, "+rax-mask");
			const bool fault_details = RemoveModeSuffix(mode, "+fault-details");
			const bool divide_context = RemoveModeSuffix(mode, "+divide-kind");
			const bool inject = RemoveModeSuffix(mode, "+af");
			FixtureEnvironment environment(fixture_image, mode, bytes, initial_output);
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
			PrintCase(case_id, result, environment, bytes.size() / 2, mode.compare(0, 4, "rep-") == 0, divide_context,
				fault_details, report_rax_mask);
		} catch (const std::exception &failure) {
			std::cerr << case_id << ' ' << failure.what() << '\n';
			return 5;
		}
	}
	return 0;
}
