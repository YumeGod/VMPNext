#include "regionvm_report.h"

#ifdef _WIN32

#include "objects.h"
#include "osutils.h"
#include "streams.h"
#include "regionvm_abi_win64.h"
#include "regionvm_interface_evidence.h"
#include "regionvm_regions.h"
#include "regionvm_reviewed_contracts.h"
#include "regionvm_rewrite.h"
#include "regionvm_source_ir.h"
#include "regionvm_verify.h"

#include <bcrypt.h>
#include <sddl.h>
#include <shlobj_core.h>

#include <algorithm>
#include <limits>
#include <memory>
#include <tuple>
#include <utility>

#pragma comment(lib, "bcrypt.lib")

namespace regionvm {
namespace {

const char hex_digits[] = "0123456789abcdef";

std::string Hex(const uint8_t *bytes, size_t size)
{
	std::string result;
	result.reserve(size * 2);
	for (size_t i = 0; i < size; ++i) {
		result += hex_digits[bytes[i] >> 4];
		result += hex_digits[bytes[i] & 0x0f];
	}
	return result;
}

class Hash {
public:
	~Hash()
	{
		if (hash_)
			BCryptDestroyHash(hash_);
		if (provider_)
			BCryptCloseAlgorithmProvider(provider_, 0);
	}

	bool Open()
	{
		ULONG length = 0;
		ULONG returned = 0;
		if (BCryptOpenAlgorithmProvider(&provider_, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0 ||
			BCryptGetProperty(provider_, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&length), sizeof(length), &returned, 0) < 0 ||
			returned != sizeof(length) || !length)
			return false;
		object_.resize(length);
		return BCryptCreateHash(provider_, &hash_, object_.data(), length, nullptr, 0, 0) >= 0;
	}

	bool Add(const uint8_t *data, ULONG size)
	{
		return BCryptHashData(hash_, const_cast<PUCHAR>(data), size, 0) >= 0;
	}

	bool Finish(std::string &hex)
	{
		uint8_t bytes[32];
		if (BCryptFinishHash(hash_, bytes, sizeof(bytes), 0) < 0)
			return false;
		hex = Hex(bytes, sizeof(bytes));
		return true;
	}

private:
	BCRYPT_ALG_HANDLE provider_ = nullptr;
	BCRYPT_HASH_HANDLE hash_ = nullptr;
	std::vector<uint8_t> object_;
};

template <typename Read>
bool HashExact(uint64_t size, Read read, std::string &hex)
{
	Hash hash;
	if (!hash.Open())
		return false;
	uint8_t buffer[64 * 1024];
	while (size) {
		const ULONG chunk = static_cast<ULONG>(std::min<uint64_t>(size, sizeof(buffer)));
		const size_t read_size = read(buffer, chunk);
		if (!read_size || read_size > chunk || !hash.Add(buffer, static_cast<ULONG>(read_size)))
			return false;
		size -= read_size;
	}
	return hash.Finish(hex);
}

bool Fail(std::string &error, const char *stage, DWORD status = ERROR_SUCCESS)
{
	error = stage;
	if (status != ERROR_SUCCESS)
		error += " (Win32 " + std::to_string(status) + ")";
	return false;
}

bool ValidUtf8(const std::string &value)
{
	return value.empty() || (value.size() <= size_t(std::numeric_limits<int>::max()) &&
		MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), nullptr, 0) > 0);
}

bool ValidDigest(const std::string &value)
{
	return value.empty() || (value.size() == 64 && value.find_first_not_of("0123456789abcdef") == std::string::npos);
}

bool ValidText(const BuildResult &result)
{
	for (const std::string *value : { &result.status, &result.stage, &result.reason, &result.detail, &result.diagnostic_selector,
		&result.diagnostic_source.region_id, &result.diagnostic_source.effect }) {
		if (!ValidUtf8(*value))
			return false;
	}
	for (const std::string *digest : { &result.project_sha256, &result.input_sha256, &result.configuration_sha256,
		&result.script_sha256, &result.output_sha256 }) {
		if (!ValidDigest(*digest))
			return false;
	}
	for (const auto &member : result.members) {
		if (!ValidUtf8(member.region_id) || !ValidUtf8(member.input_selector) || !ValidUtf8(member.member))
			return false;
	}
	return std::all_of(result.observed_hooks.begin(), result.observed_hooks.end(), ValidUtf8);
}

std::string JsonString(const std::string &value)
{
	std::string result(1, '"');
	for (unsigned char byte : value) {
		if (byte == '"' || byte == '\\') {
			result += '\\';
			result += static_cast<char>(byte);
		} else if (byte < 0x20) {
			result += "\\u00";
			result += hex_digits[byte >> 4];
			result += hex_digits[byte & 0x0f];
		} else {
			result += static_cast<char>(byte);
		}
	}
	result += '"';
	return result;
}

std::string StringValue(const std::string &value)
{
	return value.empty() ? "null" : JsonString(value);
}

std::string DiagnosticSourceFields(const ProjectDiagnosticSource &source)
{
	return "\"region_id\": " + StringValue(source.region_id) +
		", \"source_rva\": " + (source.has_rva ? std::to_string(source.rva) : "null") +
		", \"source_effect\": " + StringValue(source.effect) +
		", \"source_effect_width\": " + (source.width ? std::to_string(source.width) : "null");
}

std::string PublicationFailureFields(const BuildResult &result)
{
	const TransactionFailure &failure = result.transaction_failure;
	const TargetState &target = result.original_target;
	std::string fields;
	if (failure.operation) {
		fields = ",\n  \"operation\": " + JsonString(failure.operation) +
			",\n  \"win32_error\": " + (failure.win32_error ? std::to_string(failure.win32_error) : "null") +
			",\n  \"source_rva\": null";
	}
	if (target.exists()) {
		const auto &file_id = target.identity.FileId.Identifier;
		fields += ",\n  \"original_target\": {\"state\": \"present\", \"volume_serial_number\": " +
			JsonString(std::to_string(target.identity.VolumeSerialNumber)) + ", \"file_id\": " + JsonString(Hex(file_id, sizeof(file_id))) +
			", \"size_bytes\": " + JsonString(std::to_string(target.size.QuadPart)) +
			", \"last_write_time_100ns\": " + JsonString(std::to_string(target.write_time.QuadPart)) +
			", \"change_time_100ns\": " + JsonString(std::to_string(target.change_time.QuadPart)) + "}";
	} else if (target.observation == TargetState::Observation::Absent) {
		fields += ",\n  \"original_target\": {\"state\": \"absent\"}";
	} else if (failure.operation) {
		fields += ",\n  \"original_target\": {\"state\": \"unobserved\"}";
	}
	return fields;
}

const char *PackSectionModeName(PackSectionMode mode)
{
	switch (mode) {
	case PackSectionMode::Packed: return "packed";
	case PackSectionMode::Excluded: return "excluded";
	case PackSectionMode::SharedWritable: return "shared-writable";
	case PackSectionMode::NoFileData: return "no-file-data";
	}
	return "unknown";
}

std::string EvidenceJson(const BuildResult &result, const std::string &id)
{
	std::string policy = "null";
	if (result.effective_policy_captured) {
		policy = "{\"flags\":" + std::to_string(result.effective_flags) + ",\"vm_flags\":" + std::to_string(result.effective_vm_flags) +
			",\"sdk_flags\":" + std::to_string(result.effective_sdk_flags) + ",\"code_section_name\":" + StringValue(result.effective_section_name) +
			",\"registration\":" + JsonString(result.effective_registered ? "registered" : "unregistered") + ",\"pack_sections\":[";
		const char *separator = "";
		for (const PackSectionRecord &section : result.packing.sections) {
			const std::string name = ValidUtf8(section.name) ? JsonString(section.name) : "null";
			policy += separator + std::string("{\"name\":") + name + ",\"name_hex\":" +
				JsonString(Hex(reinterpret_cast<const uint8_t *>(section.name.data()), section.name.size())) +
				",\"rva\":" + std::to_string(section.rva) + ",\"mode\":" + JsonString(PackSectionModeName(section.mode)) +
				",\"original_bytes\":" + std::to_string(section.original_bytes) + ",\"stored_bytes\":" + std::to_string(section.stored_bytes) + "}";
			separator = ",";
		}
		policy += "]}";
	}
	std::string json = "{\n  \"schema_version\": 1,\n  \"scope\": \"build\",\n  \"schema_kind\": \"regionvm-build-result\",\n  \"run_id\": " + JsonString(id) +
		",\n  \"backend\": \"regionvm\",\n  \"requested\": " + (result.requested ? "true" : "false") +
		",\n  \"declarations_captured\": " + (result.declarations_captured ? "true" : "false") +
		",\n  \"stage\": " + StringValue(result.stage) +
		",\n  \"status\": " + StringValue(result.status) +
		",\n  \"reason\": " + StringValue(result.reason) +
		",\n  \"detail\": " + StringValue(result.detail) +
		",\n  \"diagnostic_selector\": " + StringValue(result.diagnostic_selector) +
		",\n  \"diagnostic_source\": " + (result.diagnostic_source.region_id.empty() && !result.diagnostic_source.has_rva ?
			"null" : "{" + DiagnosticSourceFields(result.diagnostic_source) + "}") +
		",\n  \"project_sha256\": " + StringValue(result.project_sha256) +
		",\n  \"input_sha256\": " + StringValue(result.input_sha256) +
		",\n  \"input_pe_sha256\": " + StringValue(result.input_sha256) +
		",\n  \"configuration_sha256\": " + StringValue(result.configuration_sha256) +
		",\n  \"effective_policy\": " + policy +
		",\n  \"script_sha256\": " + StringValue(result.script_sha256) +
		",\n  \"output_sha256\": " + StringValue(result.status == "published" ? result.output_sha256 : std::string()) +
		",\n  \"product_pe_sha256\": " + StringValue(result.status == "published" ? result.output_sha256 : std::string()) +
		",\n  \"verified_staged_pe_sha256\": " + StringValue(result.staged_image_verified ? result.output_sha256 : std::string()) +
		",\n  \"publication_file\": " + (result.max_profile_verified ? "\"publication.json\"" : "null") +
		",\n  \"source_analysis_file\": " + (result.source_analysis ? "\"source-analysis.json\"" : "null") +
		",\n  \"source_lift_file\": " + (result.source_regions ? "\"source-lift.json\"" : "null") +
		",\n  \"call_binding_file\": " + (result.interface_bindings ? "\"call-binding.json\"" : "null") +
		",\n  \"region_rewrite_file\": " + (result.region_rewrites ? "\"region-rewrite.json\"" : "null") +
		",\n  \"observed_hooks\": [";
	const char *separator = "";
	for (const auto &hook : result.observed_hooks) {
		json += separator + JsonString(hook);
		separator = ", ";
	}
	json += "]";
	if (result.status == "error" || result.status == "unsupported")
		json += PublicationFailureFields(result);
	json += "\n}\n";
	return json;
}

const ReportMember *FindDiagnosticMember(const BuildResult &result)
{
	const auto find_unique = [&](const auto &matches) -> const ReportMember * {
		const ReportMember *match = nullptr;
		for (const ReportMember &member : result.members) {
			if (matches(member)) {
				if (match)
					return nullptr;
				match = &member;
			}
		}
		return match;
	};
	const SourceLocation &declaration = result.diagnostic_member_declaration;
	if (declaration.row > 0 && declaration.column > 0) {
		return find_unique([&](const ReportMember &member) {
			return member.declaration.row == declaration.row && member.declaration.column == declaration.column &&
				member.declaration.path == declaration.path;
		});
	}
	const ProjectDiagnosticSource &source = result.diagnostic_source;
	if (!source.has_rva || !result.ownership_plan || !result.ownership_plan->accepted)
		return nullptr;
	const auto owner = result.ownership_plan->instructions.find(source.rva);
	if (owner == result.ownership_plan->instructions.end() || owner->second.member_rvas.size() != 1 ||
		(!source.region_id.empty() && source.region_id != owner->second.region_id))
		return nullptr;
	return find_unique([&](const ReportMember &member) {
		return member.resolved && member.region_id == owner->second.region_id && member.source_rva == owner->second.member_rvas.front();
	});
}

std::string CoverageJson(const BuildResult &result, const std::string &id)
{
	const size_t parsed = std::count_if(result.members.begin(), result.members.end(), [](const ReportMember &member) { return member.parsed; });
	const size_t resolved = std::count_if(result.members.begin(), result.members.end(), [](const ReportMember &member) { return member.resolved; });
	const size_t frozen = std::count_if(result.members.begin(), result.members.end(), [](const ReportMember &member) { return member.frozen; });
	const auto quantity = [&result](size_t count) { return result.declarations_captured ? std::to_string(count) : "null"; };
	const auto has_staged_layout = [&result](const ReportMember &member) {
		return result.staged_image_verified && member.native.entry_rva != 0;
	};
	const std::string staged_layout = result.staged_image_verified ?
		quantity(std::count_if(result.members.begin(), result.members.end(), has_staged_layout)) : "null";
	const std::string verified = result.max_profile_verified ? staged_layout : "null";
	const BuildSeed &seed = result.build_seed;
	const bool seed_available = seed.mode != BuildSeedMode::Unavailable;
	const ReportMember *failed_member = result.reason.empty() ? nullptr : FindDiagnosticMember(result);
	std::string json = "{\n  \"schema_version\": 1,\n  \"scope\": \"build\",\n  \"schema_kind\": \"regionvm-build-request-coverage\",\n  \"run_id\": " + JsonString(id) +
		",\n  \"requested_profile\": " + (result.requested && result.declarations_captured ? "\"max\"" : "null") +
		",\n  \"actual_profile\": " + (result.max_profile_verified ? "\"max\"" : "null") +
		",\n  \"build_seed\": " + (seed_available ? JsonString(Hex(seed.value.data(), seed.value.size())) : "null") +
		",\n  \"build_seed_mode\": " + (seed_available ? JsonString(seed.mode == BuildSeedMode::Fixed ? "fixed" : "random") : "null") +
		",\n  \"product_pe_sha256\": " + StringValue(result.status == "published" ? result.output_sha256 : std::string()) +
		",\n  \"verified_staged_pe_sha256\": " + StringValue(result.staged_image_verified ? result.output_sha256 : std::string()) +
		",\n  \"publication_file\": " + (result.max_profile_verified ? "\"publication.json\"" : "null") +
		",\n  \"requested_regions\": " + quantity(result.requested_regions) +
		",\n  \"denominator\": {\"requested\": " + quantity(result.members.size()) +
		", \"parsed\": " + quantity(parsed) +
		", \"resolved\": " + quantity(resolved) +
		", \"frozen\": " + quantity(frozen) +
		", \"materialized\": " + staged_layout + ", \"linked\": " + staged_layout +
		", \"staged_layout_verified\": " + staged_layout + ", \"verified\": " + verified + "},\n  \"records\": [";
	const char *separator = "";
	for (const auto &member : result.members) {
		const bool staged = has_staged_layout(member);
		json += std::string(separator) + "\n    {\"region_id\": " + StringValue(member.region_id) +
			", \"input_selector\": " + StringValue(member.input_selector) +
			", \"member\": " + StringValue(member.member) +
			", \"parsed\": " + (member.parsed ? "true" : "false") +
			", \"source_rva\": " + (member.resolved ? std::to_string(member.source_rva) : "null") +
			", \"stage\": " + (staged ? "\"verification\"" : (member.frozen ? "\"freeze\"" : (member.resolved ? "\"resolve\"" : "\"request\""))) +
			", \"status\": " + (staged ? (result.max_profile_verified ? "\"verified\"" : "\"staged-layout-verified\"") :
				(member.frozen ? "\"frozen\"" : (member.resolved ? "\"resolved\"" : "\"requested\""))) +
			", \"execution_status\": \"not_run\", \"selected_backend\": " + (staged ? "\"regionvm\"" : "null") +
			", \"installed_entry_rva\": " + (staged ? std::to_string(member.native.entry_rva) : "null") +
			", \"native_code\": [";
		const char *range_separator = "";
		for (const VerifiedCodeRange &range : member.native.code) {
			json += std::string(range_separator) + "{\"rva\":" + std::to_string(range.rva) + ",\"size\":" + std::to_string(range.size) + "}";
			range_separator = ",";
		}
		json += "]";
		if (member.declaration.row > 0 && member.declaration.column > 0) {
			json += ", \"declaration\": {\"row\": " + std::to_string(member.declaration.row) +
				", \"column\": " + std::to_string(member.declaration.column) + "}";
		}
		if (&member == failed_member) {
			json += ", \"reason\": " + JsonString(result.reason) + ", \"detail\": " + StringValue(result.detail) +
				", \"failure_stage\": " + StringValue(result.stage) + ", \"failure_status\": " + StringValue(result.status);
			if (result.diagnostic_source.has_rva)
				json += ", \"diagnostic_source\": {" + DiagnosticSourceFields(result.diagnostic_source) + "}";
		} else {
			json += ", \"reason\": null, \"detail\": null";
		}
		json += "}";
		separator = ",";
	}
	if (!result.reason.empty() && !failed_member) {
		ProjectDiagnosticSource project_source = result.diagnostic_source;
		project_source.region_id.clear();
		json += std::string(separator) + "\n    {" + DiagnosticSourceFields(project_source) +
			", \"diagnostic_region_id\": " + StringValue(result.diagnostic_source.region_id) +
			", \"input_selector\": " + StringValue(result.diagnostic_selector) + ", \"member\": null, \"stage\": " + StringValue(result.stage) +
			", \"status\": " + StringValue(result.status) + ", \"reason\": " + JsonString(result.reason) +
			", \"detail\": " + StringValue(result.detail) + "}";
	}
	json += "\n  ]\n}\n";
	return json;
}

const char *SourceRootName(SourceRootKind kind)
{
	switch (kind) {
	case SourceRootKind::ImageEntry: return "image-entry";
	case SourceRootKind::CoffSymbol: return "coff-symbol";
	case SourceRootKind::MapSymbol: return "map-symbol";
	case SourceRootKind::LoadedSymbol: return "loaded-symbol";
	case SourceRootKind::Export: return "export";
	case SourceRootKind::ExportData: return "export-data";
	case SourceRootKind::ExportForwarder: return "export-forwarder";
	case SourceRootKind::BaseRelocation: return "base-relocation";
	case SourceRootKind::GuardCf: return "guard-cf";
	case SourceRootKind::TlsCallback: return "tls-callback";
	case SourceRootKind::UnwindFunction: return "unwind-function";
	case SourceRootKind::UnwindHandler: return "unwind-handler";
	case SourceRootKind::UnwindChained: return "unwind-chained";
	case SourceRootKind::Member: return "member";
	case SourceRootKind::ExplicitExternalEntry: return "explicit-external-entry";
	case SourceRootKind::RipCodeAddress: return "rip-code-address";
	}
	return "unknown";
}

const char *SourceEdgeName(SourceEdgeKind kind)
{
	switch (kind) {
	case SourceEdgeKind::Fallthrough: return "fallthrough";
	case SourceEdgeKind::BranchTaken: return "branch-taken";
	case SourceEdgeKind::BranchNotTaken: return "branch-not-taken";
	case SourceEdgeKind::DirectJump: return "direct-jump";
	case SourceEdgeKind::DirectCall: return "direct-call";
	case SourceEdgeKind::CallContinuation: return "call-continuation";
	case SourceEdgeKind::IndirectJump: return "indirect-jump";
	case SourceEdgeKind::IndirectCall: return "indirect-call";
	case SourceEdgeKind::ImportCall: return "import-call";
	case SourceEdgeKind::ImportJump: return "import-jump";
	case SourceEdgeKind::Return: return "return";
	}
	return "unknown";
}

template <typename Items, typename Encode>
void AppendArray(std::string &json, const Items &items, Encode encode)
{
	json += '[';
	const char *separator = "";
	for (const auto &item : items) {
		json += separator;
		encode(json, item);
		separator = ",";
	}
	json += ']';
}

const char *CleanupAccessName(SourceCleanupAccess access)
{
	if (access == SourceCleanupAccess::Read)
		return "read";
	if (access == SourceCleanupAccess::Write)
		return "write";
	return "none";
}

void AppendRvas(std::string &json, const std::vector<uint32_t> &rvas)
{
	AppendArray(json, rvas, [](std::string &text, uint32_t rva) { text += std::to_string(rva); });
}

std::string SourceText(const std::string &text)
{
	if (ValidUtf8(text))
		return StringValue(text);
	return JsonString("hex:" + Hex(reinterpret_cast<const uint8_t *>(text.data()), text.size()));
}

void AppendSourceRoot(std::string &json, const SourceRoot &root)
{
	json += "{\"rva\":" + std::to_string(root.rva) + ",\"kind\":" + JsonString(SourceRootName(root.kind)) +
		",\"origin_rva\":" + std::to_string(root.origin_rva) + ",\"origin_file_offset\":" +
		(root.has_origin_file_offset ? std::to_string(root.origin_file_offset) : "null") +
		",\"is_code\":" + (root.is_code ? "true" : "false") +
		",\"function_entry\":" + (root.function_entry ? "true" : "false") +
		",\"external_ingress\":" + (root.external_ingress ? "true" : "false") + ",\"name\":" + SourceText(root.name) + "}";
}

using SourceEdgeIdentity = std::tuple<uint32_t, SourceEdgeKind, bool, uint32_t, bool, uint32_t>;

SourceEdgeIdentity EdgeIdentity(const SourceControlEdge &edge)
{
	return std::make_tuple(edge.from_rva, edge.kind, edge.has_target, edge.target_rva, edge.has_table_slot, edge.table_slot_rva);
}

std::string SourceOwnershipJson(const BuildResult &result, const std::string &id)
{
	const SourceAnalysis &source = *result.source_analysis;
	const RegionOwnershipPlan empty;
	const RegionOwnershipPlan &plan = result.ownership_plan ? *result.ownership_plan : empty;
	std::map<SourceEdgeIdentity, const RegionControlEdge *> classifications;
	size_t unresolved_outside = 0;
	for (const RegionControlEdge &edge : plan.edges) {
		classifications.emplace(EdgeIdentity(edge.source), &edge);
		if (edge.kind == RegionEdgeKind::UnresolvedOutside)
			++unresolved_outside;
	}
	std::string json = "{\n  \"schema_version\":1,\n  \"scope\":\"build\",\n  \"schema_kind\":\"regionvm-source-ownership\",\n  \"run_id\":" + JsonString(id) +
		",\n  \"input_sha256\":" + StringValue(source.input_sha256) + ",\n  \"map_sha256\":" + StringValue(source.map_sha256) +
		",\n  \"source_analysis_complete\":" + (result.source_analysis_complete ? "true" : "false") +
		",\n  \"accepted\":" + (plan.accepted ? "true" : "false") +
		",\n  \"unproved_outside_transfers\":" + (plan.accepted ? std::to_string(unresolved_outside) : "null") +
		",\n  \"ingress_rule\":\"Outside control transfers, exposed code addresses, and relocated pointers into owned code require an approved entry. Exact slots of an exclusively local proved table are internal. An unresolved outside transfer has an unknown target, with or without selected functions nearby.\"" +
		",\n  \"instructions\":";
	AppendArray(json, source.instructions, [&plan](std::string &text, const std::pair<const uint32_t, SourceInstruction> &item) {
		const SourceInstruction &instruction = item.second;
		const auto owner = plan.instructions.find(item.first);
		text += "{\"rva\":" + std::to_string(item.first) + ",\"file_offset\":" + std::to_string(instruction.file_offset) +
			",\"bytes\":" + JsonString(Hex(instruction.bytes.data(), instruction.bytes.size())) + ",\"opcode\":" + std::to_string(instruction.opcode) +
			",\"region_id\":" + (owner == plan.instructions.end() ? "null" : StringValue(owner->second.region_id)) + ",\"member_rvas\":";
		if (owner == plan.instructions.end())
			text += "[]";
		else
			AppendRvas(text, owner->second.member_rvas);
		if (owner != plan.instructions.end()) {
			text += ",\"opcode_offset\":" + std::to_string(instruction.opcode_offset) + ",\"flags\":" + std::to_string(instruction.flags) +
				",\"prefix\":" + std::to_string(instruction.prefix) + ",\"segment\":" + std::to_string(instruction.segment) +
				",\"options\":" + std::to_string(instruction.options) + ",\"operands\":";
			AppendArray(text, instruction.operands, [](std::string &output, const SourceOperand &operand) {
				output += "{\"kind\":" + std::to_string(operand.native_kind) + ",\"width\":" + std::to_string(operand.width) +
					",\"address_width\":" + std::to_string(operand.address_width) + ",\"value_width\":" + std::to_string(operand.value_width) +
					",\"reg\":" + std::to_string(operand.reg) + ",\"base_reg\":" + std::to_string(operand.base_reg) +
					",\"scale_shift\":" + std::to_string(operand.scale_shift) + ",\"value\":" + JsonString(std::to_string(operand.value)) +
					",\"absolute\":" + (operand.has_absolute_address ? "true" : "false") +
					",\"encoded_value\":" + (operand.has_encoded_value ? "true" : "false") +
					",\"relocated\":" + (operand.has_relocation ? "true" : "false") +
					",\"image_base_relocation_width\":" + std::to_string(operand.image_base_relocation_width) + "}";
			});
		}
		text += '}';
	});
	json += ",\n  \"roots\":";
	AppendArray(json, source.roots, AppendSourceRoot);
	json += ",\n  \"edges\":";
	AppendArray(json, source.edges, [&classifications](std::string &text, const SourceControlEdge &edge) {
		const auto found = classifications.find(EdgeIdentity(edge));
		const RegionControlEdge *classified = found == classifications.end() ? nullptr : found->second;
		text += "{\"from_rva\":" + std::to_string(edge.from_rva) + ",\"target_rva\":" +
			(edge.has_target ? std::to_string(edge.target_rva) : "null") + ",\"kind\":" + JsonString(SourceEdgeName(edge.kind)) +
			",\"table_slot_rva\":" + (edge.has_table_slot ? std::to_string(edge.table_slot_rva) : "null") +
			",\"classification\":" + (classified ? JsonString(RegionEdgeKindName(classified->kind)) : "null") +
			",\"source_region\":" + (classified ? StringValue(classified->source_region) : "null") +
			",\"target_region\":" + (classified ? StringValue(classified->target_region) : "null") +
			",\"within_cycle\":" + (classified ? (classified->within_cycle ? "true" : "false") : "null") + "}";
	});
	json += ",\n  \"public_entries\":";
	AppendArray(json, plan.public_entries, [](std::string &text, const RegionEntry &entry) {
		text += "{\"rva\":" + std::to_string(entry.rva) + ",\"region_id\":" + StringValue(entry.region_id) + ",\"sources\":";
		AppendArray(text, entry.sources, AppendSourceRoot);
		text += ",\"outside_predecessors\":";
		AppendRvas(text, entry.outside_predecessors);
		text += '}';
	});
	json += ",\n  \"function_ranges\":";
	AppendArray(json, source.function_ranges, [](std::string &text, const SourceFunctionRange &range) {
		text += "{\"begin_rva\":" + std::to_string(range.begin_rva) + ",\"end_rva\":" + std::to_string(range.end_rva) +
			",\"unwind_rva\":" + std::to_string(range.unwind_rva) + ",\"record_rva\":" + std::to_string(range.record_rva) +
			",\"unwind_flags\":" + (range.unwind_flags != 0xff ? std::to_string(range.unwind_flags) : "null");
		if (range.fixed_frame_bytes)
			text += ",\"fixed_frame_bytes\":" + std::to_string(range.fixed_frame_bytes) +
				",\"prologue_end_rva\":" + std::to_string(range.prologue_end_rva);
		const auto &saved = range.fixed_saved_gpr_frame;
		if (!saved.slots.empty()) {
			text += ",\"fixed_saved_gpr_frame\":{\"stack_bytes\":" + std::to_string(saved.stack_bytes) +
				",\"prologue_end_rva\":" + std::to_string(saved.prologue_end_rva) + ",\"slots\":";
			AppendArray(text, saved.slots, [](std::string &row, const SavedGprSlot &slot) {
				row += "{\"register_index\":" + std::to_string(slot.reg) + ",\"offset_from_final_rsp\":" +
					std::to_string(slot.offset) + ",\"save_rva\":" + std::to_string(slot.save_rva) + "}";
			});
			text += '}';
		}
		text += '}';
	});
	if (!source.exception_handlers.empty()) {
		json += ",\n  \"exception_handlers\":";
		AppendArray(json, source.exception_handlers, [](std::string &text, const SourceExceptionHandler &handler) {
			const auto optional_rva = [](uint32_t rva) { return rva ? std::to_string(rva) : "null"; };
			text += "{\"function_begin_rva\":" + std::to_string(handler.function_begin_rva) + ",\"function_end_rva\":" +
				std::to_string(handler.function_end_rva) + ",\"unwind_rva\":" + std::to_string(handler.unwind_rva) +
				",\"unwind_version\":" + std::to_string(handler.unwind_version) + ",\"unwind_flags\":" + std::to_string(handler.unwind_flags) +
				",\"language_handler_rva\":" + optional_rva(handler.language_handler_rva) +
				",\"handler_data_rva\":" + optional_rva(handler.handler_data_rva) + ",\"import_slot_rva\":" + optional_rva(handler.import_slot_rva) +
				",\"library\":" + SourceText(handler.library) + ",\"name\":" + SourceText(handler.name) +
				",\"scopes_known\":" + (handler.scopes_known ? "true" : "false");
			if (handler.fixed_frame_bytes)
				text += ",\"fixed_frame_bytes\":" + std::to_string(handler.fixed_frame_bytes);
			text += ",\"scopes\":";
			AppendArray(text, handler.scopes, [&](std::string &row, const SourceExceptionScope &scope) {
				const char *kind = scope.kind == SourceExceptionScopeKind::Finally ? "finally" :
					(scope.kind == SourceExceptionScopeKind::CatchAll ? "catch-all" : "filter");
				row += "{\"kind\":" + JsonString(kind) + ",\"begin_rva\":" + std::to_string(scope.begin_rva) +
					",\"end_rva\":" + std::to_string(scope.end_rva) + ",\"record_rva\":" + std::to_string(scope.record_rva) +
					",\"filter_rva\":" + optional_rva(scope.filter_rva) + ",\"handler_rva\":" + std::to_string(scope.handler_rva);
				if (scope.constant_accept)
					row += ",\"constant_accept\":true";
				if (!scope.cleanup_copies.empty()) {
					row += ",\"cleanup_writes\":";
					AppendArray(row, scope.cleanup_copies, [&](std::string &write, const SourceCleanupCopy &copy) {
						write += "{\"normal_rva\":" + optional_rva(copy.normal_rva) + ",\"exceptional_rva\":" +
							std::to_string(copy.exceptional_rva) + ",\"frame_offset\":" + std::to_string(copy.frame_offset) +
							",\"value\":" + std::to_string(copy.value) + "}";
					});
				}
				if (!scope.cleanup_body.empty()) {
					row += ",\"cleanup_body\":";
					AppendArray(row, scope.cleanup_body, [](std::string &step, const SourceCleanupStep &item) {
						step += "{\"rva\":" + std::to_string(item.rva) + ",\"access\":" + JsonString(CleanupAccessName(item.access)) +
							",\"completes\":" + (item.completes ? "true" : "false") + "}";
					});
				}
				row += '}';
			});
			text += '}';
		});
	}
	json += ",\n  \"imports\":";
	AppendArray(json, source.imports_by_slot, [](std::string &text, const std::pair<const uint32_t, SourceImport> &item) {
		const SourceImport &import = item.second;
		text += "{\"iat_rva\":" + std::to_string(import.iat_rva) + ",\"lookup_rva\":" + std::to_string(import.lookup_rva) +
			",\"descriptor_rva\":" + std::to_string(import.descriptor_rva) + ",\"library_name_rva\":" + std::to_string(import.library_name_rva) +
			",\"iat_file_offset\":" + std::to_string(import.iat_file_offset) + ",\"library\":" + SourceText(import.library) +
			",\"name\":" + SourceText(import.name) + ",\"member_name_rva\":" + (import.by_ordinal ? "null" : std::to_string(import.member_name_rva)) +
			",\"ordinal\":" + (import.by_ordinal ? std::to_string(import.ordinal) : "null") + "}";
	});
	json += ",\n  \"complete_target_sets\":";
	AppendArray(json, source.complete_target_sets, [](std::string &text, const SourceTargetSet &set) {
		text += "{\"dispatch_rva\":" + std::to_string(set.dispatch_rva) + ",\"guard_rva\":" + std::to_string(set.guard_rva) +
			",\"index_definition_rva\":" + std::to_string(set.index_definition_rva) + ",\"table_rva\":" + std::to_string(set.table_rva) +
			",\"slot_size\":" + std::to_string(set.slot_size) + ",\"slots_only_proven_local\":" +
			(set.slots_only_proven_local ? "true" : "false") + ",\"targets\":";
		AppendRvas(text, set.targets);
		if (set.table_base_definition_rva)
			text += ",\"table_base_definition_rva\":" + std::to_string(set.table_base_definition_rva) +
				",\"index_mask\":" + std::to_string(set.index_mask);
		text += '}';
	});
	json += ",\n  \"cycles\":";
	AppendArray(json, plan.cycles, [](std::string &text, const RegionCycle &cycle) {
		text += "{\"region_id\":" + StringValue(cycle.region_id) + ",\"instruction_rvas\":";
		AppendRvas(text, cycle.instruction_rvas);
		text += '}';
	});
	json += ",\n  \"diagnostics\":";
	std::vector<SourceDiagnostic> diagnostics = source.diagnostics;
	diagnostics.insert(diagnostics.end(), plan.diagnostics.begin(), plan.diagnostics.end());
	AppendArray(json, diagnostics, [](std::string &text, const SourceDiagnostic &diagnostic) {
		text += "{\"source_rva\":" + (diagnostic.has_source_rva ? std::to_string(diagnostic.source_rva) : "null") +
			",\"conflicting_rva\":" + (diagnostic.has_conflicting_rva ? std::to_string(diagnostic.conflicting_rva) : "null") +
			",\"reason\":" + SourceText(diagnostic.reason) + ",\"detail\":" + SourceText(diagnostic.detail) + "}";
	});
	json += "\n}\n";
	return json;
}

template <typename Tag>
std::string SourceIdJson(SourceId<Tag> id)
{
	return id.valid() ? std::to_string(id.index) : "null";
}

template <typename Items>
void AppendSourceIds(std::string &json, const Items &items)
{
	AppendArray(json, items, [](std::string &text, typename Items::value_type item) { text += SourceIdJson(item); });
}

void AppendSourceState(std::string &json, const SourceState &state)
{
	json += "{\"registers\":";
	AppendSourceIds(json, state.registers);
	json += ",\"flags\":";
	AppendSourceIds(json, state.flags);
	json += ",\"rflags_rest\":" + SourceIdJson(state.rflags_rest) + ",\"token\":" + SourceIdJson(state.token);
	if (state.xmm.front().low.valid()) {
		json += ",\"xmm\":";
		AppendArray(json, state.xmm, [](std::string &text, const SourceXmmRegister &reg) {
			text += "{\"low\":" + SourceIdJson(reg.low) + ",\"high\":" + SourceIdJson(reg.high) + "}";
		});
	}
	json += '}';
}

void AppendSourceEffect(std::string &json, const SourceEffect &effect)
{
	json += "{\"id\":" + SourceIdJson(effect.id) + ",\"kind\":" + JsonString(SourceEffectName(effect.kind)) +
		",\"rva\":" + std::to_string(effect.origin.instruction_rva) + ",\"substep\":" + std::to_string(effect.origin.substep) +
		",\"unwind_rva\":" + (effect.origin.unwind_rva ? std::to_string(effect.origin.unwind_rva) : "null") +
		",\"block\":" + SourceIdJson(effect.point.block) + ",\"position\":" + std::to_string(effect.point.position) +
		",\"address\":" + SourceIdJson(effect.address) + ",\"input_token\":" + SourceIdJson(effect.input_token) +
		",\"width\":" + std::to_string(effect.contract.width) + ",\"required_alignment\":" + std::to_string(effect.contract.required_alignment) +
		",\"ordering\":" + std::to_string(static_cast<unsigned>(effect.contract.order)) +
		",\"reads_memory\":" + (effect.contract.reads_memory ? "true" : "false") +
		",\"writes_memory\":" + (effect.contract.writes_memory ? "true" : "false") +
		",\"requires_write_access\":" + (effect.contract.requires_write_access ? "true" : "false") +
		",\"conditional_byte_replacement\":" + (effect.contract.conditional_byte_replacement ? "true" : "false") +
		",\"may_fault\":" + (effect.contract.may_fault ? "true" : "false") +
		",\"fault_kind\":" + std::to_string(static_cast<unsigned>(effect.contract.fault)) +
		",\"may_reenter\":" + (effect.contract.may_reenter ? "true" : "false") +
		",\"native_binding_rva\":" + (effect.kind == SourceEffectKind::UnboundCall && effect.binding_targets.empty() ? std::to_string(effect.binding_rva) : "null") +
		",\"native_binding_is_iat\":" + (effect.kind == SourceEffectKind::UnboundCall ? (effect.binding_is_iat ? "true" : "false") : "null") +
		",\"arguments\":";
	AppendSourceIds(json, effect.arguments);
	if (!effect.binding_targets.empty()) {
		json += ",\"native_binding_targets\":";
		AppendRvas(json, effect.binding_targets);
	}
	if (effect.kind == SourceEffectKind::UnboundCall && effect.call_state.xmm.front().low.valid()) {
		json += ",\"call_state\":";
		AppendSourceState(json, effect.call_state);
	}
	json += ",\"outcomes\":";
	AppendArray(json, effect.outcomes, [](std::string &text, const SourceEffectOutcome &outcome) {
		text += "{\"kind\":" + std::to_string(static_cast<unsigned>(outcome.kind)) + ",\"token\":" + SourceIdJson(outcome.token) +
			",\"condition\":" + SourceIdJson(outcome.condition) + ",\"edge\":" + SourceIdJson(outcome.edge) + ",\"results\":";
		AppendSourceIds(text, outcome.results);
		text += '}';
	});
	json += '}';
}

struct OperandForm {
	uint16_t kind;
	uint16_t width;
	uint16_t address_width;
	uint16_t value_width;
	bool absolute;
	bool encoded_value;

	bool operator<(const OperandForm &other) const
	{
		return std::tie(kind, width, address_width, value_width, absolute, encoded_value) <
			std::tie(other.kind, other.width, other.address_width, other.value_width, other.absolute, other.encoded_value);
	}
};

struct InstructionForm {
	uint16_t opcode;
	uint16_t prefix;
	uint8_t segment;
	uint32_t flags;
	uint32_t options;
	std::vector<uint8_t> normalized_prefixes;
	std::array<OperandForm, 3> operands;

	bool operator<(const InstructionForm &other) const
	{
		return std::tie(opcode, prefix, segment, flags, options, normalized_prefixes, operands) <
			std::tie(other.opcode, other.prefix, other.segment, other.flags, other.options, other.normalized_prefixes, other.operands);
	}
};

InstructionForm OriginalForm(const SourceInstruction &instruction)
{
	InstructionForm form{instruction.opcode, instruction.prefix, instruction.segment, instruction.flags,
		instruction.FormOptions(), instruction.FormPrefixes(), {}};
	for (size_t i = 0; i < form.operands.size(); ++i) {
		const SourceOperand &operand = instruction.operands[i];
		form.operands[i] = {operand.native_kind, operand.width, operand.address_width, operand.value_width,
			operand.has_absolute_address, operand.has_encoded_value};
	}
	return form;
}

struct InstructionLiftProgress {
	bool attempted = false;
	bool complete = true;
};

struct FormCoverage {
	std::vector<uint32_t> lifted;
	std::vector<uint32_t> not_lifted;
	std::vector<uint32_t> not_reached;
};

std::string InstructionFormCoverageJson(const BuildResult &result, const std::map<uint32_t, InstructionLiftProgress> &progress)
{
	if (!result.source_analysis || !result.ownership_plan || !result.ownership_plan->accepted)
		return "null";
	const auto &owned = result.ownership_plan->instructions;
	std::map<InstructionForm, FormCoverage> forms;
	size_t lifted = 0;
	size_t not_lifted = 0;
	size_t not_reached = 0;
	for (const auto &entry : owned) {
		const uint32_t rva = entry.first;
		const auto lift = progress.find(rva);
		auto &form = forms[OriginalForm(result.source_analysis->instructions.at(rva))];
		if (lift != progress.end() && lift->second.complete) {
			form.lifted.push_back(rva);
			++lifted;
		} else if (lift != progress.end() && lift->second.attempted) {
			form.not_lifted.push_back(rva);
			++not_lifted;
		} else {
			form.not_reached.push_back(rva);
			++not_reached;
		}
	}
	std::string json = "{\"owned_count\":" + std::to_string(owned.size()) +
		",\"lifted_count\":" + std::to_string(lifted) + ",\"not_lifted_count\":" + std::to_string(not_lifted) +
		",\"not_reached_count\":" + std::to_string(not_reached) + ",\"forms\":";
	AppendArray(json, forms, [](std::string &row, const auto &entry) {
		const InstructionForm &form = entry.first;
		const FormCoverage &coverage = entry.second;
		row += "{\"opcode\":" + std::to_string(form.opcode) + ",\"prefix\":" + std::to_string(form.prefix) +
			",\"segment\":" + std::to_string(form.segment) + ",\"flags\":" + std::to_string(form.flags) +
			",\"options\":" + std::to_string(form.options) +
			",\"normalized_prefixes\":" + JsonString(Hex(form.normalized_prefixes.data(), form.normalized_prefixes.size())) + ",\"operands\":[";
		const char *separator = "";
		for (const auto &operand : form.operands) {
			if (!operand.kind)
				break;
			row += std::string(separator) + "{\"kind\":" + std::to_string(operand.kind) + ",\"width\":" + std::to_string(operand.width) +
				",\"address_width\":" + std::to_string(operand.address_width) + ",\"value_width\":" + std::to_string(operand.value_width) +
				",\"absolute\":" + (operand.absolute ? "true" : "false") +
				",\"encoded_value\":" + (operand.encoded_value ? "true" : "false") + "}";
			separator = ",";
		}
		row += "],\"owned_count\":" + std::to_string(coverage.lifted.size() + coverage.not_lifted.size() + coverage.not_reached.size()) +
			",\"lifted_count\":" + std::to_string(coverage.lifted.size()) + ",\"not_lifted_count\":" + std::to_string(coverage.not_lifted.size()) +
			",\"not_reached_count\":" + std::to_string(coverage.not_reached.size()) + ",\"lifted_rvas\":";
		AppendRvas(row, coverage.lifted);
		row += ",\"not_lifted_rvas\":";
		AppendRvas(row, coverage.not_lifted);
		row += ",\"not_reached_rvas\":";
		AppendRvas(row, coverage.not_reached);
		row += '}';
	});
	return json + '}';
}

std::string SourceLiftJson(const BuildResult &result, const std::string &id)
{
	const size_t instruction_count = result.ownership_plan ? result.ownership_plan->instructions.size() : 0;
	std::map<uint32_t, InstructionLiftProgress> progress;
	size_t unbound_count = 0;
	for (const SourceRegionIR &region : *result.source_regions) {
		for (const SourceBlock &block : region.blocks) {
			auto &lift = progress[block.origin.instruction_rva];
			lift.attempted |= block.lift_attempted;
			lift.complete &= block.output.token.valid();
		}
		unbound_count += std::count_if(region.effects.begin(), region.effects.end(), [](const SourceEffect &effect) { return effect.kind == SourceEffectKind::UnboundCall; });
	}
	const size_t lifted_count = std::count_if(progress.begin(), progress.end(), [](const auto &entry) { return entry.second.complete; });
	std::string json = "{\n  \"schema_version\":1,\n  \"scope\":\"build\",\n  \"schema_kind\":\"regionvm-source-lift\",\n  \"run_id\":" + JsonString(id) +
		",\n  \"input_sha256\":" + StringValue(result.input_sha256) + ",\n  \"complete\":" + (result.source_lift_complete ? "true" : "false") +
		",\n  \"owned_instruction_count\":" + std::to_string(instruction_count) +
		",\n  \"lifted_instruction_count\":" + std::to_string(lifted_count) +
		",\n  \"instruction_form_coverage\":" + InstructionFormCoverageJson(result, progress) +
		",\n  \"unbound_external_effect_count\":" + std::to_string(unbound_count) + ",\n  \"regions\":";
	AppendArray(json, *result.source_regions, [](std::string &text, const SourceRegionIR &region) {
		text += "{\"id\":" + StringValue(region.region_id) + ",\"blocks\":";
		AppendArray(text, region.blocks, [](std::string &entry, const SourceBlock &block) {
			entry += "{\"id\":" + SourceIdJson(block.id) + ",\"rva\":" + std::to_string(block.origin.instruction_rva) +
				",\"substep\":" + std::to_string(block.origin.substep) + ",\"lift_attempted\":" + (block.lift_attempted ? "true" : "false") +
				",\"unwind_rva\":" + (block.origin.unwind_rva ? std::to_string(block.origin.unwind_rva) : "null") + ",\"member_rvas\":";
			AppendRvas(entry, block.origin.member_rvas);
			entry += ",\"input\":";
			AppendSourceState(entry, block.input);
			entry += ",\"output\":";
			AppendSourceState(entry, block.output);
			entry += ",\"values\":";
			AppendSourceIds(entry, block.values);
			entry += ",\"phis\":";
			AppendArray(entry, block.phis, [](std::string &text, const SourcePhi &phi) {
				text += "{\"id\":" + SourceIdJson(phi.value) + ",\"incoming\":";
				AppendArray(text, phi.incoming, [](std::string &item, const SourcePhiInput &incoming) {
					item += "{\"edge\":" + SourceIdJson(incoming.edge) + ",\"value\":" + SourceIdJson(incoming.value) + "}";
				});
				text += '}';
			});
			entry += ",\"effects\":";
			AppendSourceIds(entry, block.effects);
			entry += ",\"outgoing\":";
			AppendSourceIds(entry, block.outgoing);
			entry += '}';
		});
		text += ",\"values\":";
		AppendArray(text, region.values, [](std::string &entry, const SourceValue &value) {
			entry += "{\"kind\":" + std::to_string(static_cast<unsigned>(value.kind)) + ",\"bits\":" + std::to_string(value.bits) +
				",\"operation\":" + std::to_string(static_cast<unsigned>(value.operation));
			if (value.operation == SourceOp::RestoredStackPointer)
				entry += ",\"operation_name\":\"RestoredStackPointer\"";
			entry += ",\"immediate\":" + JsonString(std::to_string(value.immediate)) +
				",\"block\":" + SourceIdJson(value.point.block) + ",\"position\":" + std::to_string(value.point.position) + ",\"operands\":";
			AppendSourceIds(entry, value.operands);
			entry += '}';
		});
		text += ",\"edges\":";
		AppendArray(text, region.edges, [](std::string &entry, const SourceEdge &edge) {
			entry += "{\"id\":" + SourceIdJson(edge.id) + ",\"role\":" + std::to_string(static_cast<unsigned>(edge.role)) +
				",\"from_block\":" + SourceIdJson(edge.from.block) + ",\"from_position\":" + std::to_string(edge.from.position) +
				",\"to_block\":" + SourceIdJson(edge.to.block) + ",\"to_exit\":" + SourceIdJson(edge.to.exit) +
				",\"to_position\":" + std::to_string(edge.to.position) + ",\"guard\":" + SourceIdJson(edge.guard) +
				",\"effect\":" + SourceIdJson(edge.effect) + "}";
		});
		if (!region.local_catches.empty()) {
			std::map<uint32_t, SourceBlockId> blocks;
			std::map<uint32_t, uint32_t> unique_callee_call;
			for (const auto &call : region.private_unwind_calls) {
				const auto item = unique_callee_call.emplace(call.second.callee_rva, call.first);
				if (!item.second)
					item.first->second = 0;
			}
			for (const auto &block : region.blocks) {
				if (!block.origin.substep)
					blocks.emplace(block.origin.instruction_rva, block.id);
			}
			text += ",\"local_catches\":";
			AppendArray(text, region.local_catches, [&region, &blocks, &unique_callee_call](std::string &entry, const auto &item) {
				const auto &edge = region.edges.at(item.first.index);
				const auto &effect = region.effects.at(edge.effect.index);
				const auto &witness = item.second.witness;
				entry += "{\"edge\":" + SourceIdJson(item.first) + ",\"fault_rva\":" + std::to_string(effect.origin.instruction_rva) +
					",\"fault_substep\":" + std::to_string(effect.origin.substep) + ",\"handler_rva\":" + std::to_string(witness.handler_rva) +
					",\"handler_block\":" + SourceIdJson(blocks.at(witness.handler_rva)) + ",\"scope_rva\":" + std::to_string(witness.scope_rva) +
					",\"frame_bytes\":" + std::to_string(witness.frame_bytes) + ",\"state\":";
				AppendSourceState(entry, item.second.state);
				if (witness.first_cleanup_rva)
					entry += ",\"cleanup_entry_rva\":" + std::to_string(witness.first_cleanup_rva) +
						",\"cleanup_entry_block\":" + SourceIdJson(edge.to.block) + ",\"abnormal_termination\":true";
				if (witness.callee_rva) {
					entry += ",\"callee_rva\":" + std::to_string(witness.callee_rva) +
						",\"callee_stack_bytes_at_fault\":" + std::to_string(witness.callee_stack_bytes);
					const auto found = unique_callee_call.find(witness.callee_rva);
					if (found != unique_callee_call.end() && found->second &&
						region.private_unwind_calls.at(found->second).caller_rva == witness.function_rva) {
						entry += ",\"private_call_rva\":" + std::to_string(found->second) + ",\"private_continuation_rva\":" +
							std::to_string(region.private_unwind_calls.at(found->second).continuation_rva);
					}
				}
				entry += '}';
			});
		}
		if (!region.private_unwind_calls.empty()) {
			text += ",\"private_unwind_calls\":";
			AppendArray(text, region.private_unwind_calls, [](std::string &entry, const auto &item) {
				const auto &call = item.second;
				entry += "{\"call_rva\":" + std::to_string(item.first) + ",\"caller_rva\":" + std::to_string(call.caller_rva) +
					",\"callee_rva\":" + std::to_string(call.callee_rva) + ",\"continuation_rva\":" + std::to_string(call.continuation_rva) +
					",\"caller_frame_bytes\":" + std::to_string(call.caller_frame_bytes) + "}";
			});
		}
		if (!region.local_cleanups.empty()) {
			text += ",\"local_cleanups\":";
			AppendArray(text, region.local_cleanups, [](std::string &entry, const auto &item) {
				const auto &cleanup = item.second;
				entry += "{\"rva\":" + std::to_string(item.first) + ",\"scope_rva\":" + std::to_string(cleanup.scope_rva) +
					",\"access\":" + JsonString(CleanupAccessName(cleanup.access)) + ",\"width\":" + std::to_string(cleanup.width) +
					",\"frame_offset\":" + std::to_string(cleanup.frame_offset) +
					",\"value\":" + (cleanup.known_value ? std::to_string(cleanup.value) : "null") +
					",\"exceptional\":" + (cleanup.exceptional ? "true" : "false") +
					",\"completes\":" + (cleanup.last ? "true" : "false") +
					",\"next_rva\":" + (cleanup.next_rva ? std::to_string(cleanup.next_rva) : "null") + "}";
			});
		}
		text += ",\"effects\":";
		AppendArray(text, region.effects, AppendSourceEffect);
		text += ",\"entries\":";
		AppendArray(text, region.entries, [](std::string &entry, const SourceEntry &root) {
			entry += "{\"rva\":" + std::to_string(root.rva) + ",\"edge\":" + SourceIdJson(root.edge) + ",\"state\":";
			AppendSourceState(entry, root.state);
			entry += '}';
		});
		text += ",\"exits\":";
		AppendArray(text, region.exits, [](std::string &entry, const SourceExit &exit) {
			entry += "{\"rva\":" + std::to_string(exit.origin.instruction_rva) + ",\"kind\":" + std::to_string(static_cast<unsigned>(exit.kind)) +
				",\"unwind_rva\":" + (exit.origin.unwind_rva ? std::to_string(exit.origin.unwind_rva) : "null") +
				",\"substep\":" + std::to_string(exit.origin.substep) +
				",\"destination\":" + SourceIdJson(exit.destination) + ",\"state\":";
			AppendSourceState(entry, exit.state);
			entry += '}';
		});
		text += ",\"diagnostics\":";
		AppendArray(text, region.diagnostics, [](std::string &entry, const SourceDiagnostic &issue) {
			entry += "{\"rva\":" + (issue.has_source_rva ? std::to_string(issue.source_rva) : "null") +
				",\"reason\":" + SourceText(issue.reason) + ",\"detail\":" + SourceText(issue.detail) + "}";
		});
		text += '}';
	});
	json += ",\n  \"structural_verification\":";
	if (result.source_verifications) {
		size_t region_index = 0;
		AppendArray(json, *result.source_verifications, [&](std::string &text, const SourceVerification &verification) {
			const char *status = "invalid-structure";
			switch (verification.status) {
			case SourceVerificationStatus::VerifiedStructure: status = "verified-structure"; break;
			case SourceVerificationStatus::UnresolvedBoundary: status = "unresolved-boundary"; break;
			case SourceVerificationStatus::UnprovedSemantics: status = "unproved-semantics"; break;
			case SourceVerificationStatus::InvalidStructure: break;
			}
			text += "{\"region\":" + StringValue(result.source_regions->at(region_index++).region_id) +
				",\"scope\":\"original-ssa-and-control-flow\",\"status\":" + JsonString(status) +
				",\"rva\":" + (verification.rva ? std::to_string(verification.rva) : "null") +
				",\"reason\":" + StringValue(verification.reason) + ",\"detail\":" + StringValue(verification.detail) +
				",\"checked_blocks\":" + std::to_string(verification.checked_blocks) +
				",\"checked_edges\":" + std::to_string(verification.checked_edges) +
				",\"checked_effects\":" + std::to_string(verification.checked_effects) +
				",\"owned_instructions\":" + std::to_string(verification.owned_instructions) +
				",\"checked_instructions\":" + std::to_string(verification.checked_instructions) +
				",\"declared_effects\":" + std::to_string(verification.declared_effects) + ",\"checked_scalar_move_rvas\":";
			AppendRvas(text, verification.checked_scalar_move_rvas);
			text += '}';
		});
	} else {
		json += "null";
	}
	json += "\n}\n";
	return json;
}

std::string RegionRewriteJson(const BuildResult &result, const std::string &id)
{
	std::string json = "{\n  \"schema_version\": 1,\n  \"scope\": \"build\",\n  \"schema_kind\": \"regionvm-build-region-rewrite\",\n"
		"  \"candidate_selection_policy\": \"source-structure-v1\",\n  \"run_id\": " +
		JsonString(id) + ",\n  \"input_pe_sha256\": " + StringValue(result.input_sha256) + ",\n  \"regions\": ";
	AppendArray(json, *result.region_rewrites, [](std::string &text, const RegionRewrite &rewrite) {
		text += "{\"region_id\":" + JsonString(rewrite.region_id) + ",\"selected_candidate\":" +
			(rewrite.selected_candidate == uint32_t(-1) ? "null" : std::to_string(rewrite.selected_candidate)) + ",\"candidates\":";
		AppendArray(text, rewrite.candidates, [](std::string &out, const RegionCandidate &candidate) {
			out += "{\"ordinal\":" + std::to_string(candidate.ordinal) +
				",\"carry_circuit\":" + JsonString(candidate.carry_circuit == CarryCircuit::Ripple ? "ripple" : "grouped") +
				",\"local_circuit\":" + JsonString(candidate.local_circuit == CircuitFamily::AlgebraicNormalForm ? "anf" : "shannon") +
				",\"native_result\":" + JsonString(!candidate.result.attempted ? "not-run" : candidate.result.native_verified ? "verified" : "rejected") +
				",\"native_sha256\":" + StringValue(candidate.result.native_sha256) +
				",\"native_bytes\":" + (candidate.result.native_verified ? std::to_string(candidate.result.native_bytes) : "null") +
				",\"native_scratch_bytes\":" + (candidate.result.native_verified ? std::to_string(candidate.result.scratch_bytes) : "null") +
				",\"lowered_transition_count\":" + (candidate.result.attempted ? std::to_string(candidate.result.transition_count) : "null") +
				",\"source_arithmetic_count\":" + (candidate.result.native_verified ? std::to_string(candidate.result.source_arithmetic_count) : "null") +
				",\"rejection\":" + StringValue(candidate.result.rejection) +
				",\"consumer_cuts\":";
			AppendArray(out, candidate.consumer_cuts, [](std::string &item, const ConsumerCut &cut) {
				item += "{\"kind\":" + JsonString(cut.kind == CutConsumer::Data ? "data" : "guard") +
					",\"edge\":" + SourceIdJson(cut.edge) + ",\"producer\":" + SourceIdJson(cut.producer) +
					",\"incoming\":" + SourceIdJson(cut.incoming) + ",\"consumer\":" + SourceIdJson(cut.consumer) +
					",\"observation_roots\":[";
				const std::pair<DataObservation, const char *> kinds[] = {
					{DataObservation::ReturnRax, "return-rax"}, {DataObservation::EffectAddress, "effect-address"},
					{DataObservation::EffectArgument, "effect-argument"}
				};
				const char *separator = "";
				for (const auto &kind : kinds) {
					if (cut.observation_roots & static_cast<uint8_t>(kind.first)) {
						item += separator + JsonString(kind.second);
						separator = ",";
					}
				}
				item += "]}";
			});
			std::string window_graph;
			AppendArray(window_graph, candidate.windows, [](std::string &item, const RegionWindow &window) {
				item += "{\"blocks\":";
				AppendSourceIds(item, window.blocks);
				item += ",\"internal_edges\":";
				AppendSourceIds(item, window.internal_edges);
				item += ",\"outgoing_edges\":";
				AppendSourceIds(item, window.outgoing);
				item += std::string(",\"has_effects\":") + (window.has_effects ? "true" : "false") + "}";
			});
			std::string digest;
			if (!Sha256(window_graph, digest))
				throw std::runtime_error("Cannot hash the planned source window graph");
			out += ",\"window_graph_sha256\":" + JsonString(digest) + ",\"windows\":" + window_graph;
			out += ",\"lowered_transitions\":";
			AppendArray(out, candidate.transitions, [](std::string &item, const RegionTransition &transition) {
				item += "{\"cut\":" + SourceIdJson(transition.source) + ",\"entry_layout\":" + SourceIdJson(transition.entry) +
					",\"boolean_nodes\":" + std::to_string(transition.network.boolean.nodes.size()) + ",\"arms\":";
				AppendArray(item, transition.arms, [](std::string &row, const OwnedTransitionArm &arm) {
					row += "{\"source_edge\":" + SourceIdJson(arm.witness.edge) + ",\"guard\":" + SourceIdJson(arm.witness.guard) +
						",\"target_layout\":" + SourceIdJson(arm.target) + ",\"phase_step\":" + std::to_string(arm.witness.rolling.phase_step) +
						",\"rolling_input\":" + SourceIdJson(arm.witness.rolling_input) + ",\"preceding_edges\":";
					AppendSourceIds(row, arm.witness.preceding_edges);
					row += "}";
				});
				item += "}";
			});
			out += ",\"pending_windows\":";
			AppendArray(out, candidate.pending_windows, [](std::string &item, const PendingWindow &window) {
				item += "{\"cut\":" + SourceIdJson(window.source) + ",\"reason\":" + JsonString(window.reason) + "}";
			});
			out += "}";
		});
		text += "}";
	});
	return json + "\n}\n";
}

const char *CallTransportName(CallTransport transport)
{
	switch (transport) {
	case CallTransport::ImageRva: return "image-rva";
	case CallTransport::ImportSlot: return "iat-slot";
	case CallTransport::ImportThunk: return "iat-thunk";
	}
	return "unknown";
}

const char *ArgumentLocationName(Win64ArgumentLocation location)
{
	switch (location) {
	case Win64ArgumentLocation::IntegerRegister: return "integer-register";
	case Win64ArgumentLocation::VectorRegister: return "vector-register";
	case Win64ArgumentLocation::StackSlot: return "stack-slot";
	}
	return "unknown";
}

const char *InterfaceTypeName(InterfaceType type)
{
	switch (type) {
	case InterfaceType::Void: return "void";
	case InterfaceType::I8: return "i8";
	case InterfaceType::U8: return "u8";
	case InterfaceType::I16: return "i16";
	case InterfaceType::U16: return "u16";
	case InterfaceType::I32: return "i32";
	case InterfaceType::U32: return "u32";
	case InterfaceType::I64: return "i64";
	case InterfaceType::U64: return "u64";
	case InterfaceType::F32: return "f32";
	case InterfaceType::F64: return "f64";
	case InterfaceType::Pointer: return "ptr";
	case InterfaceType::FunctionPointer: return "fnptr";
	}
	return "unknown";
}

const char *FrameValueOriginName(Win64ValueOrigin origin)
{
	switch (origin) {
	case Win64ValueOrigin::RegisterValue: return "register-value";
	case Win64ValueOrigin::IncomingRegister: return "incoming-register";
	case Win64ValueOrigin::SourceStackAddress: return "source-stack-address";
	case Win64ValueOrigin::PublicCodeAddress: return "public-code-address";
	case Win64ValueOrigin::CallerAddress: return "caller-address";
	case Win64ValueOrigin::NullAddress: return "null-address";
	case Win64ValueOrigin::IncomingStackValue: return "incoming-stack-value";
	}
	return "unknown";
}

void AppendCallShape(std::string &json, const Win64CallShape &shape)
{
	json += "{\"abi\":\"win64\",\"return_type\":" + std::to_string(static_cast<unsigned>(shape.returns)) +
		",\"return_width\":" + std::to_string(shape.return_width) + ",\"outgoing_bytes\":" + std::to_string(shape.outgoing_bytes) +
		",\"return_buffer_bytes\":" + std::to_string(shape.return_buffer_bytes) + ",\"variadic\":" + (shape.variadic ? "true" : "false") +
		",\"arguments\":";
	AppendArray(json, shape.arguments, [](std::string &text, const Win64Argument &argument) {
		const bool on_stack = argument.location == Win64ArgumentLocation::StackSlot;
		text += "{\"type\":" + std::to_string(static_cast<unsigned>(argument.type)) + ",\"width\":" + std::to_string(argument.width) +
			",\"location\":" + JsonString(ArgumentLocationName(argument.location)) +
			",\"register_index\":" + (on_stack ? "null" : std::to_string(argument.register_index)) +
			",\"stack_offset\":" + (on_stack ? std::to_string(argument.stack_offset) : "null") +
			",\"duplicate_integer_register\":" + (argument.duplicate_to_integer_register ? "true" : "false") +
			",\"hidden_return_buffer\":" + (argument.hidden_return_buffer ? "true" : "false") + "}";
	});
	json += '}';
}

void AppendCallFrame(std::string &json, const Win64CallFrame &frame)
{
	json += "{\"entry_rva\":" + std::to_string(frame.entry_rva) + ",\"call_rva\":" + std::to_string(frame.call_rva) +
		",\"descriptor_id\":" + StringValue(frame.descriptor_id) + ",\"rsp_offset_from_entry\":" + std::to_string(frame.stack_offset) +
		",\"original_path_rvas\":";
	AppendRvas(json, frame.original_path);
	json += ",\"original_frame_rvas\":";
	AppendRvas(json, frame.original_frame_rvas);
	json += ",\"merge_rvas\":";
	AppendRvas(json, frame.merge_rvas);
	json += ",\"arguments\":";
	AppendArray(json, frame.arguments, [&frame](std::string &text, const Win64ArgumentWitness &argument) {
		const bool stack = argument.origin == Win64ValueOrigin::SourceStackAddress;
		text += "{\"origin\":" + JsonString(FrameValueOriginName(argument.origin)) +
			",\"definition_rva\":" + (argument.definition_rva ? std::to_string(argument.definition_rva) : "null") +
			",\"machine_write_width\":" + (argument.machine_write_width ? std::to_string(argument.machine_write_width) : "null") +
			",\"incoming_register\":" + (argument.incoming_register != uint8_t(-1) ? std::to_string(argument.incoming_register) : "null") +
			",\"incoming_stack_offset_from_entry_rsp\":" + (argument.origin == Win64ValueOrigin::IncomingStackValue ? std::to_string(argument.incoming_stack_offset) : "null") +
			",\"may_be_null\":" + (argument.may_be_null ? "true" : "false") +
			",\"object_offset_from_entry_rsp\":" + (stack ? std::to_string(argument.source_stack_offset) : "null") +
			",\"object_offset_from_call_rsp\":" + (stack ? std::to_string(argument.source_stack_offset - frame.stack_offset) : "null") +
			",\"object_extent\":" + (stack ? std::to_string(argument.source_stack_extent) : "null") +
			",\"callback_entry_rva\":" + (argument.origin == Win64ValueOrigin::PublicCodeAddress ? std::to_string(argument.callback_entry_rva) : "null");
		if (argument.integer_duplicate_proved) {
			text += ",\"integer_duplicate_proved\":true,\"integer_duplicate_definition_rva\":" +
				(argument.integer_duplicate_definition_rva ? std::to_string(argument.integer_duplicate_definition_rva) : "null");
		}
		text += '}';
	});
	json += ",\"original_stack_aliases\":[";
	const char *separator = "";
	for (size_t left = 0; left < frame.arguments.size(); ++left) {
		const Win64ArgumentWitness &first = frame.arguments[left];
		if (!first.source_stack_extent)
			continue;
		for (size_t right = left + 1; right < frame.arguments.size(); ++right) {
			const Win64ArgumentWitness &second = frame.arguments[right];
			const int64_t start = std::max(first.source_stack_offset, second.source_stack_offset);
			const int64_t end = std::min(first.source_stack_offset + first.source_stack_extent, second.source_stack_offset + second.source_stack_extent);
			if (second.source_stack_extent && end > start) {
				json += std::string(separator) + "{\"first_argument\":" + std::to_string(left) + ",\"second_argument\":" + std::to_string(right) +
					",\"intersection_offset_from_entry_rsp\":" + std::to_string(start) + ",\"intersection_bytes\":" + std::to_string(end - start) + "}";
				separator = ",";
			}
		}
	}
	json += "]}";
}

std::string CallBindingJson(const BuildResult &result, const std::string &id)
{
	const InterfaceBindingPlan &plan = *result.interface_bindings;
	const bool verified = result.interface_contracts_verified && result.verified_contracts && !result.verified_contracts->empty();
	const bool effects_reviewed = verified && std::all_of(result.verified_contracts->begin(), result.verified_contracts->end(),
		[](const VerifiedInterfaceContract &contract) { return contract.reviewed_effects; });
	std::string json = "{\n  \"schema_version\":1,\n  \"scope\":\"build\",\n  \"schema_kind\":\"regionvm-original-call-binding\",\n  \"run_id\":" + JsonString(id) +
		",\n  \"input_sha256\":" + StringValue(result.input_sha256) + ",\n  \"project_sha256\":" + StringValue(result.project_sha256) +
		",\n  \"targets_matched\":" + (plan.matched ? "true" : "false") +
		",\n  \"caller_frames_complete\":" + (result.call_frames ? (result.call_frames_complete ? "true" : "false") : "null") +
		",\n  \"declared_evidence_inputs_matched\":" + (result.interface_evidence ? (result.interface_evidence_matched ? "true" : "false") : "null") +
		",\n  \"callee_signatures_verified\":" + (verified ? "true" : "null") +
		",\n  \"effect_claims_verified\":" + (effects_reviewed ? "true" : "null") + ",\n  \"calls\":";
	AppendArray(json, plan.sites, [](std::string &text, const BoundCallSite &site) {
		text += "{\"region\":" + StringValue(site.region_id) + ",\"instruction_rva\":" + std::to_string(site.instruction_rva) +
			",\"continuation_rva\":" + (site.has_continuation ? std::to_string(site.continuation_rva) : "null") + ",\"targets\":";
		AppendArray(text, site.targets, [](std::string &entry, const BoundCallTarget &target) {
			const bool imported = target.transport != CallTransport::ImageRva;
			entry += "{\"descriptor_id\":" + StringValue(target.descriptor_id) + ",\"transport\":" + JsonString(CallTransportName(target.transport)) +
				",\"edge_target_rva\":" + std::to_string(target.edge_target_rva) +
				",\"table_slot_rva\":" + (target.has_table_slot ? std::to_string(target.table_slot_rva) : "null") +
				",\"iat_rva\":" + (imported ? std::to_string(target.import.iat_rva) : "null") +
				",\"iat_file_offset\":" + (imported ? std::to_string(target.import.iat_file_offset) : "null") +
				",\"import_dll\":" + (imported ? SourceText(target.import.library) : "null") +
				",\"import_name\":" + (imported && !target.import.by_ordinal ? SourceText(target.import.name) : "null") +
				",\"ordinal\":" + (imported && target.import.by_ordinal ? std::to_string(target.import.ordinal) : "null") + ",\"shape\":";
			AppendCallShape(entry, target.shape);
			entry += '}';
		});
		text += '}';
	});
	json += ",\n  \"callbacks\":";
	AppendArray(json, plan.callbacks, [](std::string &text, const BoundCallback &callback) {
		text += "{\"descriptor_id\":" + StringValue(callback.descriptor_id) + ",\"region\":" + StringValue(callback.region_id) +
			",\"entry_rva\":" + std::to_string(callback.entry_rva) + ",\"lifetime\":" + std::to_string(static_cast<unsigned>(callback.lifetime)) + ",\"shape\":";
		AppendCallShape(text, callback.shape);
		text += '}';
	});
	json += ",\n  \"caller_frames\":";
	if (result.call_frames)
		AppendArray(json, *result.call_frames, AppendCallFrame);
	else
		json += "null";
	json += ",\n  \"evidence_inputs\":";
	if (result.interface_evidence) {
		AppendArray(json, *result.interface_evidence, [](std::string &text, const InterfaceEvidenceMatch &match) {
			text += "{\"descriptor_id\":" + StringValue(match.descriptor_id) + ",\"manifest_sha256\":" + StringValue(match.manifest_sha256) +
				",\"callee_sha256\":" + StringValue(match.callee_sha256) + ",\"callee_rva\":" + std::to_string(match.callee_rva) +
				",\"compiler_pdb_sha256\":" + StringValue(match.pdb_sha256) + ",\"source_callsites\":";
			AppendRvas(text, match.source_callsites);
			text += ",\"compiler_signature\":";
			if (match.has_compiler_signature) {
				const InterfaceSignature &signature = match.compiler_signature;
				text += "{\"return_type\":" + JsonString(InterfaceTypeName(signature.returns)) +
					",\"variadic\":" + (signature.var_args ? "true" : "false") +
					",\"return_buffer_bytes\":" + std::to_string(signature.sret_bytes) +
					",\"fixed_count\":" + std::to_string(signature.var_args ? signature.fixed_count : signature.arguments.size()) + ",\"argument_types\":";
				AppendArray(text, signature.arguments, [](std::string &entry, const InterfaceArgument &argument) {
					entry += JsonString(InterfaceTypeName(argument.type));
				});
				text += '}';
			} else {
				text += "null";
			}
			if (match.compiler_signature.sret_bytes) {
				text += std::string(",\"sret_callee\":{\"same_return_pointer\":") + (match.sret.same_return_pointer ? "true" : "false") +
					",\"confined_buffer_effects\":" + (match.sret.confined_buffer_effects ? "true" : "false") +
					",\"unproved_rva\":" + (match.sret.unproved_rva ? std::to_string(match.sret.unproved_rva) : "null") +
					",\"return_rvas\":";
				AppendRvas(text, match.sret.return_rvas);
				text += ",\"buffer_write_rvas\":";
				AppendRvas(text, match.sret.buffer_write_rvas);
				text += ",\"buffer_copies\":";
				AppendArray(text, match.sret.buffer_copies, [](std::string &entry, const SRetBufferCopy &copy) {
					entry += "{\"rva\":" + std::to_string(copy.rva) + ",\"source_stack_offset\":" + std::to_string(copy.source_stack_offset) +
						",\"destination_offset\":" + std::to_string(copy.destination_offset) + ",\"bytes\":" + std::to_string(copy.bytes) + "}";
				});
				text += '}';
			}
			const auto artifact = [](std::string &entry, const InterfaceArtifactDigest &digest) {
				entry += "{\"kind\":" + SourceText(digest.kind) + ",\"sha256\":" + StringValue(digest.sha256) +
					",\"version\":" + std::to_string(digest.version) + "}";
			};
			text += ",\"proof_references\":";
			AppendArray(text, match.proof_references, artifact);
			text += ",\"fixture_references\":";
			AppendArray(text, match.fixture_references, artifact);
			text += '}';
		});
	} else {
		json += "null";
	}
	json += ",\n  \"verified_contracts\":";
	if (result.verified_contracts) {
		AppendArray(json, *result.verified_contracts, [](std::string &text, const VerifiedInterfaceContract &contract) {
			text += "{\"id\":" + StringValue(contract.id) + ",\"version\":" + std::to_string(contract.version) +
				",\"scope\":" + JsonString(contract.reviewed_effects ? "original-abi-and-effect" : "original-abi") +
				",\"descriptor_id\":" + StringValue(contract.descriptor_id) +
				",\"call_rva\":" + std::to_string(contract.call_rva) + ",\"iat_rva\":" + std::to_string(contract.iat_rva) +
				",\"callee_rva\":" + std::to_string(contract.callee_rva) + ",\"callback_rva\":" + (contract.callback_rva ? std::to_string(contract.callback_rva) : "null") +
				",\"callee_sha256\":" + StringValue(contract.callee_sha256) + ",\"compiler_pdb_sha256\":" + StringValue(contract.pdb_sha256) +
				",\"callback_argument\":" + (contract.callback_argument != uint32_t(-1) ? std::to_string(contract.callback_argument) : "null") +
				",\"callback_pdb_sha256\":" + StringValue(contract.callback_pdb_sha256) +
				",\"source_region\":" + StringValue(contract.source_region) +
				",\"return_buffer_bytes\":" + std::to_string(contract.sret_bytes) +
				",\"source_effect\":" + (contract.source_effect != uint32_t(-1) ? std::to_string(contract.source_effect) : "null") +
				",\"synchronous_callback\":" + (contract.synchronous_callback ? "true" : "false") +
				",\"requires_single_stack_backing\":" + (!contract.borrowed_stack.empty() ? "true" : "false");
			if (contract.synchronous_callee.source && !contract.synchronous_callback) {
				text += ",\"synchronous_borrow_callee\":{\"entry_rva\":" + std::to_string(contract.callee_rva) + "}";
			} else if (contract.synchronous_callee.source) {
				text += ",\"synchronous_callee\":{\"call_rva\":" + std::to_string(contract.synchronous_callee.call_rva) +
					",\"continuation_rva\":" + std::to_string(contract.synchronous_callee.continuation_rva) +
					",\"rsp_offset_from_entry\":" + std::to_string(contract.synchronous_callee.stack_offset) + "}";
			}
			if (contract.synchronous_reentry_frame_bytes)
				text += ",\"source_reentry_frame_bytes\":" + std::to_string(contract.synchronous_reentry_frame_bytes);
			if (contract.synchronous_exception)
				text += ",\"synchronous_callback_unwind\":{\"wrapper_frame_bytes\":" +
					std::to_string(contract.synchronous_callee.fixed_frame_bytes) + ",\"callback_frame_bytes\":" +
					std::to_string(contract.synchronous_body.fixed_frame_bytes) + ",\"callback_image_sha256\":" +
					JsonString(contract.callback_image_sha256) + "}";
			text += ",\"borrowed_stack\":";
			AppendArray(text, contract.borrowed_stack, [](std::string &entry, const ReviewedBorrowWindow &window) {
				entry += "{\"argument\":" + std::to_string(window.argument) + ",\"offset_from_entry_rsp\":" + std::to_string(window.original_stack_offset) +
					",\"bytes\":" + std::to_string(window.bytes) + "}";
			});
			text += '}';
		});
	} else {
		json += "null";
	}
	json += "\n}\n";
	return json;
}

struct CloseHandleOnExit {
	void operator()(void *handle) const { CloseHandle(handle); }
};

struct LocalFreeOnExit {
	void operator()(void *memory) const { LocalFree(memory); }
};

using SecurityDescriptor = std::unique_ptr<void, LocalFreeOnExit>;

bool CurrentUserDescriptor(SecurityDescriptor &descriptor, std::string &error)
{
	HANDLE token = nullptr;
	if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
		return Fail(error, "report-current-user-token", GetLastError());
	const std::unique_ptr<void, CloseHandleOnExit> close_token(token);
	DWORD required = 0;
	if (GetTokenInformation(token, TokenUser, nullptr, 0, &required) || GetLastError() != ERROR_INSUFFICIENT_BUFFER || !required)
		return Fail(error, "report-current-user-size", GetLastError());
	std::vector<uint8_t> buffer(required);
	if (!GetTokenInformation(token, TokenUser, buffer.data(), required, &required))
		return Fail(error, "report-current-user-sid", GetLastError());
	const TOKEN_USER *user = reinterpret_cast<const TOKEN_USER *>(buffer.data());
	LPWSTR text = nullptr;
	if (!ConvertSidToStringSidW(user->User.Sid, &text))
		return Fail(error, "report-current-user-sid", GetLastError());
	const SecurityDescriptor free_sid(text);
	const std::wstring acl = std::wstring(L"D:P(A;OICI;FA;;;") + text + L")";
	PSECURITY_DESCRIPTOR security = nullptr;
	if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(acl.c_str(), SDDL_REVISION_1, &security, nullptr))
		return Fail(error, "report-private-acl", GetLastError());
	descriptor.reset(security);
	return true;
}

std::wstring DirectoryRoot(const std::string &root)
{
	if (root.empty()) {
		WCHAR local[MAX_PATH];
		if (FAILED(SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, SHGFP_TYPE_CURRENT, local)))
			return {};
		return std::wstring(local) + L"\\VMProtect\\RegionVM\\builds";
	}
	if (!ValidUtf8(root) || root.find('\0') != std::string::npos)
		return {};
	const std::wstring requested = os::FromUTF8(root);
	const DWORD length = GetFullPathNameW(requested.c_str(), 0, nullptr, nullptr);
	if (!length)
		return {};
	std::wstring absolute(length, L'\0');
	const DWORD written = GetFullPathNameW(requested.c_str(), length, &absolute[0], nullptr);
	if (!written || written >= length)
		return {};
	absolute.resize(written);
	return absolute;
}

std::wstring Child(const std::wstring &directory, const std::wstring &filename)
{
	return directory.back() == L'\\' ? directory + filename : directory + L'\\' + filename;
}

bool AllocateRunDirectory(const std::wstring &root, std::string &id, std::wstring &directory, std::string &error)
{
	if (!os::PathCreate(os::ToUTF8(root).c_str()))
		return Fail(error, "report-root-create", GetLastError());
	const DWORD attributes = GetFileAttributesW(root.c_str());
	if (attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_DIRECTORY))
		return Fail(error, "report-root-not-directory");
	SecurityDescriptor descriptor;
	if (!CurrentUserDescriptor(descriptor, error))
		return false;
	SECURITY_ATTRIBUTES security = { sizeof(security), descriptor.get(), FALSE };
	for (unsigned int attempt = 0; attempt < 16; ++attempt) {
		uint8_t random[16];
		if (BCryptGenRandom(nullptr, random, sizeof(random), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
			return Fail(error, "report-run-id-random");
		id = Hex(random, sizeof(random));
		directory = Child(root, std::wstring(id.begin(), id.end()));
		if (CreateDirectoryW(directory.c_str(), &security))
			return true;
		const DWORD status = GetLastError();
		if (status != ERROR_ALREADY_EXISTS)
			return Fail(error, "report-run-directory-create", status);
	}
	return Fail(error, "report-run-id-collision");
}

bool WriteJson(const std::wstring &path, const std::string &data, std::string &error)
{
	const HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
	if (file == INVALID_HANDLE_VALUE)
		return Fail(error, "report-file-create", GetLastError());
	size_t done = 0;
	DWORD write_error = ERROR_SUCCESS;
	while (done < data.size()) {
		const DWORD chunk = static_cast<DWORD>(std::min<size_t>(data.size() - done, 64 * 1024));
		DWORD written = 0;
		if (!WriteFile(file, data.data() + done, chunk, &written, nullptr)) {
			write_error = GetLastError();
			break;
		}
		if (!written) {
			write_error = ERROR_WRITE_FAULT;
			break;
		}
		done += written;
	}
	if (write_error == ERROR_SUCCESS && !FlushFileBuffers(file))
		write_error = GetLastError();
	if (!CloseHandle(file) && write_error == ERROR_SUCCESS)
		write_error = GetLastError();
	if (write_error != ERROR_SUCCESS) {
		DeleteFileW(path.c_str());
		return Fail(error, "report-file-write", write_error);
	}
	return true;
}

} // namespace

bool Sha256(const std::string &data, std::string &hex)
{
	Hash hash;
	if (!hash.Open())
		return false;
	for (size_t offset = 0; offset < data.size();) {
		const ULONG chunk = static_cast<ULONG>(std::min<size_t>(data.size() - offset, 64 * 1024));
		if (!hash.Add(reinterpret_cast<const uint8_t *>(data.data() + offset), chunk))
			return false;
		offset += chunk;
	}
	return hash.Finish(hex);
}

bool Sha256(AbstractStream &stream, std::string &hex)
{
	uint64_t saved;
	try {
		saved = stream.Tell();
	} catch (const std::exception &) {
		return false;
	}
	const auto max_position = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
	if (saved > max_position)
		return false;
	std::string candidate;
	bool ok;
	try {
		const uint64_t size = stream.Seek(0, soEnd);
		ok = size <= max_position && stream.Seek(0, soBeginning) == 0 &&
			HashExact(size, [&stream](uint8_t *buffer, ULONG length) { return stream.Read(buffer, length); }, candidate);
	} catch (const std::exception &) {
		ok = false;
	}
	try {
		if (stream.Seek(static_cast<int64_t>(saved), soBeginning) != saved)
			return false;
	} catch (const std::exception &) {
		return false;
	}
	if (ok)
		hex = std::move(candidate);
	return ok;
}

bool Sha256(HANDLE file, std::string &hex)
{
	LARGE_INTEGER zero{};
	LARGE_INTEGER saved{};
	LARGE_INTEGER size{};
	if (!SetFilePointerEx(file, zero, &saved, FILE_CURRENT) || !GetFileSizeEx(file, &size) || size.QuadPart < 0 ||
		!SetFilePointerEx(file, zero, nullptr, FILE_BEGIN))
		return false;
	std::string candidate;
	bool ok;
	try {
		ok = HashExact(static_cast<uint64_t>(size.QuadPart), [file](uint8_t *buffer, ULONG length) {
			DWORD read = 0;
			return ReadFile(file, buffer, length, &read, nullptr) ? read : 0;
		}, candidate);
	} catch (const std::exception &) {
		ok = false;
	}
	if (!SetFilePointerEx(file, saved, nullptr, FILE_BEGIN))
		return false;
	if (ok)
		hex = std::move(candidate);
	return ok;
}

bool WriteBuildResult(BuildResult &result, const std::string &root, std::string &error)
{
	error.clear();
	if (!ValidText(result))
		return Fail(error, "report-invalid-data");
	const std::wstring base = DirectoryRoot(root);
	if (base.empty())
		return Fail(error, "report-root-path");
	std::string id;
	std::wstring directory;
	if (!AllocateRunDirectory(base, id, directory, error))
		return false;
	std::string directory_utf8;
	std::vector<std::pair<std::wstring, std::string>> files;
	try {
		directory_utf8 = os::ToUTF8(directory);
		files.emplace_back(Child(directory, L"evidence.json"), EvidenceJson(result, id));
		files.emplace_back(Child(directory, L"coverage.json"), CoverageJson(result, id));
		if (result.source_analysis)
			files.emplace_back(Child(directory, L"source-analysis.json"), SourceOwnershipJson(result, id));
		if (result.source_regions)
			files.emplace_back(Child(directory, L"source-lift.json"), SourceLiftJson(result, id));
		if (result.interface_bindings)
			files.emplace_back(Child(directory, L"call-binding.json"), CallBindingJson(result, id));
		if (result.region_rewrites)
			files.emplace_back(Child(directory, L"region-rewrite.json"), RegionRewriteJson(result, id));
	} catch (const std::exception &) {
		RemoveDirectoryW(directory.c_str());
		return Fail(error, "report-json-create");
	}
	for (auto file = files.begin(); file != files.end(); ++file) {
		if (!WriteJson(file->first, file->second, error)) {
			for (auto written = files.begin(); written != file; ++written)
				DeleteFileW(written->first.c_str());
			RemoveDirectoryW(directory.c_str());
			return false;
		}
	}
	result.run_id = std::move(id);
	result.directory = std::move(directory_utf8);
	return true;
}

bool WritePublicationReceipt(const BuildResult &result, std::string &error)
{
	const bool published = result.status == "published";
	const bool rejected = result.stage == "publication" && result.status == "error" &&
		(result.reason == "regionvm-publish-failed" || result.reason == "regionvm-cancelled") &&
		!result.detail.empty();
	if ((!published && !rejected) || !result.staged_image_verified || !result.max_profile_verified ||
		result.directory.empty() || result.run_id.empty() ||
		result.output_sha256.empty())
		return Fail(error, "report-publication-state");
	if (!ValidText(result))
		return Fail(error, "report-invalid-data");
	try {
		const std::wstring directory = os::FromUTF8(result.directory);
		if (directory.empty())
			return Fail(error, "report-publication-directory");
		const std::wstring staged = Child(directory, L"publication.tmp");
		const std::wstring target = Child(directory, L"publication.json");
		std::string json = "{\n  \"schema_version\": 1,\n  \"scope\": \"build\",\n  \"schema_kind\": \"regionvm-build-publication\",\n"
			"  \"run_id\": " + JsonString(result.run_id) + ",\n  \"stage\": \"publication\",\n  \"status\": " + JsonString(result.status) +
			",\n  \"product_pe_sha256\": " + (published ? JsonString(result.output_sha256) : "null");
		if (rejected) {
			json += ",\n  \"verified_staged_pe_sha256\": " + JsonString(result.output_sha256) +
				",\n  \"reason\": " + JsonString(result.reason) + ",\n  \"detail\": " + JsonString(result.detail) +
				PublicationFailureFields(result);
		}
		json += "\n}\n";
		if (!WriteJson(staged, json, error))
			return false;
		if (!MoveFileExW(staged.c_str(), target.c_str(), MOVEFILE_WRITE_THROUGH)) {
			const DWORD status = GetLastError();
			DeleteFileW(staged.c_str());
			return Fail(error, "report-publication-rename", status);
		}
		return true;
	} catch (const std::exception &) {
		return Fail(error, "report-publication-json");
	}
}

} // namespace regionvm

#else

namespace regionvm {

bool Sha256(const std::string &, std::string &) { return false; }
bool Sha256(AbstractStream &, std::string &) { return false; }

bool WriteBuildResult(BuildResult &, const std::string &, std::string &error)
{
	error = "unsupported-regionvm-host";
	return false;
}

} // namespace regionvm

#endif
