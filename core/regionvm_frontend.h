#ifndef REGIONVM_FRONTEND_H
#define REGIONVM_FRONTEND_H

#include <array>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

class IArchitecture;

namespace regionvm {

struct EffectiveMemberSelection;
struct ProjectError;
struct SelectionPlan;

enum class SourceRootKind {
	ImageEntry, CoffSymbol, MapSymbol, LoadedSymbol, Export, ExportData, ExportForwarder,
	BaseRelocation, GuardCf, TlsCallback, UnwindFunction, UnwindHandler, UnwindChained,
	Member, ExplicitExternalEntry, RipCodeAddress
};

enum class SourceEdgeKind {
	Fallthrough, BranchTaken, BranchNotTaken, DirectJump, DirectCall, CallContinuation,
	IndirectJump, IndirectCall, ImportCall, ImportJump, Return
};

struct SourceRoot {
	uint32_t rva = 0;
	SourceRootKind kind = SourceRootKind::LoadedSymbol;
	uint32_t origin_rva = 0;
	uint64_t origin_file_offset = 0;
	bool has_origin_file_offset = false;
	bool is_code = true;
	bool external_ingress = false;
	bool function_entry = false;
	std::string name;
};

struct SourceControlEdge {
	uint32_t from_rva = 0;
	uint32_t target_rva = 0;
	bool has_target = false;
	SourceEdgeKind kind = SourceEdgeKind::Fallthrough;
	uint32_t table_slot_rva = 0;
	bool has_table_slot = false;
};

struct SourceOperand {
	uint64_t value = 0;
	uint16_t native_kind = 0;
	uint16_t width = 0;
	uint16_t address_width = 0;
	uint16_t value_width = 0;
	uint8_t reg = 0;
	uint8_t base_reg = 0;
	uint8_t scale_shift = 0;
	bool has_absolute_address = false; // An IP-relative operand stores the preferred VA before address-size truncation.
	bool has_relocation = false;
	bool has_encoded_value = false;
	uint16_t image_base_relocation_width = 0;
};

struct SourceInstruction {
	uint32_t rva = 0;
	uint64_t file_offset = 0;
	std::vector<uint8_t> bytes;
	uint16_t opcode = 0;
	uint8_t opcode_offset = 0;
	uint16_t prefix = 0;
	uint32_t flags = 0;
	uint32_t options = 0;
	uint8_t segment = 0xff;
	std::array<SourceOperand, 3> operands;

	uint32_t FormOptions() const;
	std::vector<uint8_t> FormPrefixes() const;
};

struct SavedGprSlot {
	uint8_t reg = 0;
	uint32_t offset = 0; // Relative to the original RSP at the end of the prologue.
	uint32_t save_rva = 0;
};

struct SavedGprFrame {
	uint32_t stack_bytes = 0;
	uint32_t prologue_end_rva = 0;
	std::vector<SavedGprSlot> slots;
};

struct SourceFunctionRange {
	uint32_t begin_rva = 0;
	uint32_t end_rva = 0;
	uint32_t unwind_rva = 0;
	uint32_t record_rva = 0;
	uint8_t unwind_flags = 0xff;
	uint32_t chained_unwind_rva = 0;
	uint32_t fixed_frame_bytes = 0;
	uint32_t prologue_end_rva = 0;
	SavedGprFrame fixed_saved_gpr_frame;
};

enum class SourceExceptionScopeKind { Filter, CatchAll, Finally };
enum class SourceExceptionMode { MetadataOnly, LocalReplay };

struct SourceCleanupCopy {
	uint32_t normal_rva = 0;
	uint32_t exceptional_rva = 0;
	uint32_t frame_offset = 0;
	uint32_t value = 0;
};

enum class SourceCleanupAccess { None, Read, Write };

struct SourceCleanupStep {
	uint32_t rva = 0;
	uint32_t frame_offset = 0;
	uint16_t width = 0;
	SourceCleanupAccess access = SourceCleanupAccess::None;
	bool completes = false;
};

struct SourceExceptionScope {
	uint32_t begin_rva = 0;
	uint32_t end_rva = 0;
	uint32_t record_rva = 0;
	uint32_t filter_rva = 0;
	uint32_t handler_rva = 0;
	SourceExceptionScopeKind kind = SourceExceptionScopeKind::Filter;
	bool constant_accept = false;
	std::vector<SourceCleanupCopy> cleanup_copies;
	std::vector<SourceCleanupStep> cleanup_body;
	uint32_t cleanup_setup_rva = 0;
};

// Original unwind metadata with optional evidence for a fixed-frame local catch.
// The ownership planner must still admit any exception transfer explicitly.
struct SourceExceptionHandler {
	uint32_t function_begin_rva = 0;
	uint32_t function_end_rva = 0;
	uint32_t unwind_rva = 0;
	uint8_t unwind_version = 0;
	uint8_t unwind_flags = 0;
	uint32_t language_handler_rva = 0;
	uint32_t handler_data_rva = 0;
	uint32_t import_slot_rva = 0;
	std::string library;
	std::string name;
	bool scopes_known = false;
	std::vector<SourceExceptionScope> scopes;
	uint32_t fixed_frame_bytes = 0;
};

struct SourceTargetSet {
	uint32_t dispatch_rva = 0;
	uint32_t guard_rva = 0;
	uint32_t index_definition_rva = 0;
	uint32_t table_base_definition_rva = 0;
	uint32_t index_mask = 0;
	uint32_t table_rva = 0;
	uint32_t slot_size = 0;
	bool slots_only_proven_local = false;
	std::vector<uint32_t> targets;
};

struct SourceImport {
	uint32_t iat_rva = 0;
	uint32_t lookup_rva = 0;
	uint32_t descriptor_rva = 0;
	uint32_t library_name_rva = 0;
	uint32_t member_name_rva = 0;
	uint64_t iat_file_offset = 0;
	bool by_ordinal = false;
	uint16_t ordinal = 0;
	std::string library;
	std::string name;
};

struct SourceDiagnostic {
	uint32_t source_rva = 0;
	bool has_source_rva = false;
	uint32_t conflicting_rva = 0;
	bool has_conflicting_rva = false;
	std::string reason;
	std::string detail;
};

struct SourceImageSnapshot {
	std::vector<uint8_t> bytes;
	std::string input_sha256;
	std::vector<uint8_t> map_bytes;
	std::string map_sha256;
};

struct SourceAnalysis {
	uint64_t preferred_image_base = 0;
	uint32_t image_size = 0;
	std::string input_sha256;
	std::string map_sha256;
	std::map<uint32_t, SourceInstruction> instructions;
	std::vector<SourceRoot> roots;
	std::vector<SourceControlEdge> edges;
	std::vector<SourceTargetSet> complete_target_sets;
	std::vector<SourceFunctionRange> function_ranges;
	std::vector<SourceExceptionHandler> exception_handlers;
	std::map<uint32_t, SourceImport> imports_by_slot;
	std::vector<SourceDiagnostic> diagnostics;
};

bool CaptureSourceImage(IArchitecture &source, SourceImageSnapshot &snapshot, ProjectError &error);
bool AnalyzeSourceImage(IArchitecture &source, const SourceImageSnapshot &snapshot, const SelectionPlan &selection,
	const std::vector<EffectiveMemberSelection> &effective, SourceAnalysis &analysis, ProjectError &error,
	SourceExceptionMode exceptions = SourceExceptionMode::MetadataOnly);
bool AnalyzeSourceImage(IArchitecture &source, const SelectionPlan &selection,
	const std::vector<EffectiveMemberSelection> &effective, SourceAnalysis &analysis, ProjectError &error);

} // namespace regionvm

#endif
