#include "precompiled.h"
#include "regionvm_reviewed_contracts.h"
#include "regionvm_report.h"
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
#include <initializer_list>
#include <set>
#include <utility>

namespace regionvm {
namespace {

using project_xml::Fail;

enum class ReviewedEffect { BorrowAndReenter, WriteCallerAndReenter, PostLedger, MiniFinalize };

struct ReviewedVersion {
	const char *id;
	const char *import_name;
	const char *callee_sha256;
	uint32_t callee_entry;
	uint32_t callback_argument;
	const char *callback_sha256;
	uint32_t callback_bytes;
	ReviewedEffect effect;
};

// The external implementation is bound to its reviewed PE version. Caller
// sites and frame layouts are checked against each original caller image.
constexpr char stack_borrow_callee[] = "e15603e85f839acfcaf501b4f39d169b0cb4f9648cf19c3e1f9efe6f1988ceaa";
constexpr char business_ledger_callee[] = "b80cbc8782dfefae65b114314f390809e2437394d213b2fc1f3999698d9b7ede";

const ReviewedVersion reviewed_versions[] = {
	{"stack-borrow-fixture/WriteAndReenter", "WriteAndReenter", stack_borrow_callee, 0x1000, 2,
		"5164720cfdb61f59ae01d125959cfbbef89655bb89c3d3fd296472f13672b526", 52, ReviewedEffect::BorrowAndReenter},
	{"stack-borrow-fixture/WriteCaller", "WriteCaller", stack_borrow_callee, 0x1120, 2,
		"bfb998ea4963eba333d7920d809e417e1b3cd7cdef6fa36e0fa8622e1205a9e8", 8, ReviewedEffect::WriteCallerAndReenter},
	{"business-ledger/FixturePostLedger", "FixturePostLedger", business_ledger_callee, 0x1050, 3,
		nullptr, 0, ReviewedEffect::PostLedger},
	{"business-ledger/FixtureMiniFinalize", "FixtureMiniFinalize", business_ledger_callee, 0x1240, 3,
		nullptr, 0, ReviewedEffect::MiniFinalize},
};

bool IsBusinessLedger(const ReviewedVersion &version)
{
	return version.effect == ReviewedEffect::PostLedger || version.effect == ReviewedEffect::MiniFinalize;
}

bool HasImplementationDigest(const InterfaceEvidenceMatch &manifest, const char *digest)
{
	return std::any_of(manifest.proof_references.begin(), manifest.proof_references.end(), [digest](const InterfaceArtifactDigest &reference) {
		return reference.kind == "source-implementation" && reference.version == 1 && reference.sha256 == digest;
	});
}

bool HasReviewedCalleeSource(const InterfaceEvidenceMatch &manifest, const ReviewedVersion &version)
{
	if (IsBusinessLedger(version)) {
		return HasImplementationDigest(manifest, "7ea6ef6e05ca3515835abbf7b5f5d667d00d3558c30c0faa29fbf73b0caf9aed") &&
			HasImplementationDigest(manifest, "a9161f0fe0dbdc24199f6e68d89fe5a3e8f5321ee814e703c14daa731325ec31");
	}
	return HasImplementationDigest(manifest, "9acea4f7c35bee535331333489ce464127e53556e45cc47d93a7654026b94ae5") ||
		HasImplementationDigest(manifest, "05a317a56c9bf03428eb70c7f31251c56884147df722b63fb33e9faa810c52dd");
}

const InterfaceEvidenceMatch *FindManifest(const std::vector<InterfaceEvidenceMatch> &matches, const std::string &descriptor, uint32_t call_rva,
	const ReviewedVersion &version)
{
	const auto candidate = std::find_if(matches.begin(), matches.end(), [&](const InterfaceEvidenceMatch &manifest) {
		return manifest.descriptor_id == descriptor && manifest.callee_sha256 == version.callee_sha256 && manifest.callee_rva == version.callee_entry &&
			std::find(manifest.source_callsites.begin(), manifest.source_callsites.end(), call_rva) != manifest.source_callsites.end() &&
			HasReviewedCalleeSource(manifest, version);
	});
	return candidate == matches.end() ? nullptr : &*candidate;
}

bool HasClaim(const InterfaceEvidenceMatch &manifest, const char *field, const char *value, uint32_t argument = uint32_t(-1))
{
	return std::any_of(manifest.claims.begin(), manifest.claims.end(), [&](const InterfaceEvidenceClaim &claim) {
		return claim.field == field && claim.value == value && claim.argument == argument;
	});
}

bool MatchesSignature(const Win64CallShape &shape, InterfaceType returns, std::initializer_list<InterfaceType> parameters)
{
	return !shape.variadic && !shape.return_buffer_bytes && shape.returns == returns &&
		shape.arguments.size() == parameters.size() && std::equal(parameters.begin(), parameters.end(), shape.arguments.begin(),
			[](InterfaceType expected, const Win64Argument &argument) { return expected == argument.type; });
}

bool HasUnprovedNarrowing(const CallDescriptor &descriptor)
{
	return descriptor.memory != MemoryAccess::Unknown || descriptor.fault == EffectPossibility::Never ||
		descriptor.unwind == EffectPossibility::Never || descriptor.reenter == EffectPossibility::Never;
}

bool IsBorrowArgument(const InterfaceArgument &argument, const Win64ArgumentWitness &observed, const InterfaceEvidenceMatch &manifest,
	uint32_t index, uint32_t extent)
{
	return argument.relocatable_sync_borrow && argument.access == MemoryAccess::ReadWrite && argument.escape == EffectPossibility::Never &&
		argument.bytes == extent && observed.origin == Win64ValueOrigin::SourceStackAddress && observed.source_stack_extent == extent &&
		HasClaim(manifest, "StackBorrow", "relocatable-sync", index) && HasClaim(manifest, "Access", "readwrite", index) &&
		HasClaim(manifest, "Escape", "never", index);
}

bool CheckBorrowVersion(const ReviewedVersion &version, const CallDescriptor &call, const BoundCallTarget &target, const BoundCallback &callback,
	const Win64CallFrame &frame, const std::vector<InterfaceEvidenceMatch> &evidence, VerifiedInterfaceContract &contract)
{
	if (!MatchesSignature(target.shape, InterfaceType::Void, {InterfaceType::Pointer, InterfaceType::Pointer, InterfaceType::FunctionPointer}) ||
		!MatchesSignature(callback.shape, InterfaceType::Void, {}) || frame.arguments.size() != 3)
		return false;
	const InterfaceEvidenceMatch *manifest = FindManifest(evidence, call.id, frame.call_rva, version);
	if (!manifest)
		return false;
	const Win64ArgumentWitness &whole = frame.arguments[0];
	const Win64ArgumentWitness &tail = frame.arguments[1];
	if (!IsBorrowArgument(call.signature.arguments[0], whole, *manifest, 0, 4) ||
		!IsBorrowArgument(call.signature.arguments[1], tail, *manifest, 1, 2) ||
		tail.source_stack_offset != whole.source_stack_offset + 2)
		return false;

	// The reviewed export compares addresses within the borrowed object and
	// calls the saved callback synchronously through CFG at RVA 0x10b1. It
	// reads and writes the same object after the callback returns. The reviewed
	// callback takes no borrowed pointer and recurses with its own frame.
	contract.borrowed_stack = {{0, whole.source_stack_offset, 4}, {1, tail.source_stack_offset, 2}};
	return true;
}

bool CheckWriteCallerVersion(const CallDescriptor &call, const BoundCallTarget &target, const BoundCallback &callback,
	const Win64CallFrame &frame)
{
	const auto integer = InterfaceType::I32;
	const auto pointer = InterfaceType::Pointer;
	return MatchesSignature(target.shape, integer, {integer, pointer, InterfaceType::FunctionPointer, integer, integer}) &&
		MatchesSignature(callback.shape, integer, {integer, pointer}) && frame.arguments.size() == 5 &&
		frame.arguments[1].origin == Win64ValueOrigin::IncomingRegister && !call.signature.arguments[1].relocatable_sync_borrow &&
		(!call.signature.arguments[1].bytes || call.signature.arguments[1].bytes == 4) && !call.signature.arguments[1].alignment &&
		call.signature.arguments[1].access == MemoryAccess::Unknown && call.signature.arguments[1].escape != EffectPossibility::Never;
}

const ReviewedVersion *FindVersion(const BoundCallTarget &target)
{
	if (target.transport == CallTransport::ImageRva || target.import.by_ordinal)
		return nullptr;
	for (const ReviewedVersion &version : reviewed_versions) {
		if (target.import.name == version.import_name)
			return &version;
	}
	return nullptr;
}

bool IsPrivateCallbackCell(const IArchitecture &image, const SourceAnalysis &source, uint64_t address)
{
	const ISection *section = image.segment_list()->GetSectionByAddress(address);
	if (!section || (section->memory_type() & (mtWritable | mtExecutable)) != mtWritable ||
		address < section->address() || address - section->address() + 4 > section->physical_size() || address < image.image_base())
		return false;
	const uint64_t rva = address - image.image_base();
	for (const auto &import : source.imports_by_slot) {
		if (rva < uint64_t(import.first) + 8 && import.first < rva + 4)
			return false;
	}
	return true;
}

bool VerifyCallbackBytes(const IArchitecture &image, const SourceAnalysis &source, const RegionOwnershipPlan &ownership,
	const ReviewedVersion &version, const BoundCallback &callback, const Win64CallFrame &frame)
{
	const uint64_t end = uint64_t(callback.entry_rva) + version.callback_bytes;
	const auto entry = source.instructions.find(callback.entry_rva);
	if (entry == source.instructions.end() || end > (uint64_t(1) << 32))
		return false;
	const bool recursive = version.effect == ReviewedEffect::BorrowAndReenter;
	std::string bytes;
	std::set<uint64_t> cells;
	uint64_t next_file_offset = entry->second.file_offset;
	for (uint64_t rva = callback.entry_rva; rva < end;) {
		const auto original = source.instructions.find(static_cast<uint32_t>(rva));
		const auto owner = ownership.instructions.find(static_cast<uint32_t>(rva));
		if (original == source.instructions.end() || owner == ownership.instructions.end() || owner->second.region_id != callback.region_id)
			return false;
		const SourceInstruction &instruction = original->second;
		if (instruction.bytes.empty() || instruction.file_offset != next_file_offset || instruction.bytes.size() > end - rva)
			return false;
		bytes.append(reinterpret_cast<const char *>(instruction.bytes.data()), instruction.bytes.size());
		for (const SourceOperand &operand : instruction.operands) {
			if (recursive && operand.native_kind == (otMemory | otValue) && operand.has_absolute_address) {
				if (!IsPrivateCallbackCell(image, source, operand.value))
					return false;
				cells.insert(operand.value);
			}
		}
		rva += instruction.bytes.size();
		next_file_offset += instruction.bytes.size();
	}
	std::string digest;
	if (!Sha256(bytes, digest) || digest != version.callback_sha256)
		return false;
	if (!recursive)
		return true;
	const auto recursion = std::find_if(ownership.edges.begin(), ownership.edges.end(), [&](const RegionControlEdge &edge) {
		return edge.source.from_rva >= callback.entry_rva && edge.source.from_rva < end && edge.source.kind == SourceEdgeKind::DirectCall;
	});
	return recursion != ownership.edges.end() && recursion->kind == RegionEdgeKind::PrivateCall && recursion->source.has_target &&
		recursion->source.target_rva == frame.entry_rva && cells.size() == 3;
}

bool IsReviewedCallback(const ProjectConfig &project, const std::string &id)
{
	const auto declaration = std::find_if(project.interfaces.callbacks.begin(), project.interfaces.callbacks.end(), [&](const CallbackDescriptor &candidate) {
		return candidate.id == id;
	});
	return declaration != project.interfaces.callbacks.end() && std::none_of(declaration->signature.arguments.begin(), declaration->signature.arguments.end(),
		[](const InterfaceArgument &argument) {
			return argument.bytes || argument.alignment || argument.access != MemoryAccess::Unknown || argument.escape == EffectPossibility::Never;
		});
}

bool CompilerSignatureMatches(const Win64CallShape &shape, const InterfaceSignature &signature, size_t fixed_count)
{
	const size_t hidden_count = shape.return_buffer_bytes ? 1 : 0;
	if (shape.variadic != signature.var_args || shape.return_buffer_bytes != signature.sret_bytes || shape.returns != signature.returns ||
		shape.arguments.size() < hidden_count || fixed_count != signature.arguments.size())
		return false;
	if (hidden_count) {
		const Win64Argument &hidden = shape.arguments.front();
		if (!hidden.hidden_return_buffer || hidden.type != InterfaceType::Pointer || hidden.width != 64 ||
			hidden.location != Win64ArgumentLocation::IntegerRegister || hidden.register_index != 0)
			return false;
	}
	const size_t actual_count = shape.arguments.size() - hidden_count;
	return fixed_count <= actual_count && (shape.variadic ? signature.fixed_count == fixed_count : actual_count == fixed_count) &&
		std::equal(signature.arguments.begin(), signature.arguments.end(), shape.arguments.begin() + hidden_count,
			[](const InterfaceArgument &expected, const Win64Argument &argument) { return expected.type == argument.type; });
}

bool CompilerSignatureMatches(const Win64CallShape &shape, const InterfaceSignature &signature)
{
	return !shape.variadic && !shape.return_buffer_bytes && !signature.sret_bytes &&
		CompilerSignatureMatches(shape, signature, shape.arguments.size());
}

bool CheckBusinessLedger(const ReviewedVersion &version, IArchitecture &image, const SourceAnalysis &source,
	const RegionOwnershipPlan &ownership, const CallDescriptor &call, const BoundCallTarget &target, const BoundCallback &callback,
	const Win64CallFrame &frame, const InterfaceEvidenceMatch &callee, const InterfaceEvidenceMatch &callback_evidence,
	VerifiedInterfaceContract &contract)
{
	const auto word = InterfaceType::U32;
	const auto wide = InterfaceType::U64;
	const auto pointer = InterfaceType::Pointer;
	const auto function = InterfaceType::FunctionPointer;
	const bool post = version.effect == ReviewedEffect::PostLedger;
	const bool matches = post ? MatchesSignature(target.shape, word, {pointer, pointer, word, function, word}) &&
		MatchesSignature(callback.shape, wide, {pointer, pointer, word, pointer}) :
		MatchesSignature(target.shape, wide, {word, word, pointer, function}) && MatchesSignature(callback.shape, wide, {pointer});
	const auto owner = ownership.instructions.find(callback.entry_rva);
	if (!matches || frame.arguments.size() != target.shape.arguments.size() ||
		source.instructions.count(callback.entry_rva) != 1 || owner == ownership.instructions.end() || owner->second.region_id != callback.region_id ||
		!callee.has_compiler_signature || !CompilerSignatureMatches(target.shape, callee.compiler_signature) ||
		callee.compiler_callbacks.size() != 1 || callee.compiler_callbacks.front().argument != version.callback_argument ||
		!CompilerSignatureMatches(callback.shape, callee.compiler_callbacks.front().signature) ||
		std::any_of(call.signature.arguments.begin(), call.signature.arguments.end(), [](const InterfaceArgument &argument) {
			return argument.bytes || argument.alignment || argument.relocatable_sync_borrow ||
				argument.access != MemoryAccess::Unknown || argument.escape == EffectPossibility::Never;
		}))
		return false;
	const InterfaceArtifactDigest *caller_pdb = nullptr;
	for (const auto &record : callback_evidence.proof_references) {
		if (record.kind != "caller-pdb-types")
			continue;
		if (record.version != 1 || caller_pdb)
			return false;
		caller_pdb = &record;
	}
	auto *caller = dynamic_cast<PEArchitecture *>(&image);
	InterfaceSignature callback_type;
	std::string failure;
	if (!caller || !caller_pdb || !ReadWin64PdbSignature(*caller, caller_pdb->resolved_path, caller_pdb->sha256,
		callback.entry_rva, callback_type, failure) || !CompilerSignatureMatches(callback.shape, callback_type))
		return false;

	// In the reviewed callee, the fourth input is stored in an argument home
	// slot and then copied only to private frame slots and RAX for CFG
	// dispatch. PostLedger passes its two local records, count and original
	// ledger at 0x11ae. MiniFinalize passes the original context at 0x12be.
	// Neither export writes the callback pointer to externally owned memory
	// or gives it to an unreviewed routine.
	contract.pdb_sha256 = callee.pdb_sha256;
	contract.callback_pdb_sha256 = caller_pdb->sha256;
	return true;
}

bool VerifyVersion(const ReviewedVersion &version, const ProjectConfig &project, IArchitecture &image, const SourceAnalysis &source,
	const RegionOwnershipPlan &ownership, const BoundCallSite &site, const CallDescriptor &call, const BoundCallTarget &target,
	const InterfaceBindingPlan &bindings, const std::vector<Win64CallFrame> &frames, const std::vector<InterfaceEvidenceMatch> &matches,
	VerifiedInterfaceContract &contract, std::string &callback_id)
{
	const auto position = version.callback_argument;
	if (HasUnprovedNarrowing(call) || position >= call.signature.arguments.size() ||
		call.signature.arguments[position].type != InterfaceType::FunctionPointer)
		return false;
	callback_id = call.signature.arguments[position].callback;
	const auto callback = std::find_if(bindings.callbacks.begin(), bindings.callbacks.end(), [&](const BoundCallback &candidate) {
		return candidate.descriptor_id == callback_id && candidate.lifetime == CallbackLifetime::Call;
	});
	const auto frame = std::find_if(frames.begin(), frames.end(), [&](const Win64CallFrame &candidate) {
		return candidate.descriptor_id == call.id && candidate.call_rva == site.instruction_rva;
	});
	if (callback == bindings.callbacks.end() || frame == frames.end() || position >= frame->arguments.size() || !IsReviewedCallback(project, callback_id) ||
		frame->arguments[position].origin != Win64ValueOrigin::PublicCodeAddress || frame->arguments[position].callback_entry_rva != callback->entry_rva)
		return false;
	const InterfaceEvidenceMatch *manifest = FindManifest(matches, callback_id, site.instruction_rva, version);
	if (!manifest || !HasClaim(*manifest, "Lifetime", "call"))
		return false;
	bool proved = false;
	if (IsBusinessLedger(version)) {
		const auto *callee = FindManifest(matches, call.id, site.instruction_rva, version);
		proved = callee && CheckBusinessLedger(version, image, source, ownership, call, target, *callback, *frame, *callee, *manifest, contract);
	} else if (VerifyCallbackBytes(image, source, ownership, version, *callback, *frame)) {
		proved = version.effect == ReviewedEffect::BorrowAndReenter ? CheckBorrowVersion(version, call, target, *callback, *frame, matches, contract) :
			CheckWriteCallerVersion(call, target, *callback, *frame);
	}
	if (!proved)
		return false;
	contract.id = version.id;
	contract.version = 1;
	contract.descriptor_id = call.id;
	contract.call_rva = site.instruction_rva;
	contract.iat_rva = target.import.iat_rva;
	contract.source_target_rva = target.edge_target_rva;
	contract.source_target_is_iat = target.transport == CallTransport::ImportSlot;
	contract.callee_rva = version.callee_entry;
	contract.callback_rva = callback->entry_rva;
	contract.callback_argument = position;
	contract.callee_sha256 = manifest->callee_sha256;
	contract.synchronous_callback = true;
	contract.reviewed_effects = true;
	return true;
}

bool DeclaresEffectClaims(const CallDescriptor &call)
{
	return HasUnprovedNarrowing(call) || std::any_of(call.signature.arguments.begin(), call.signature.arguments.end(), [](const InterfaceArgument &argument) {
		return argument.bytes || argument.alignment || argument.relocatable_sync_borrow || argument.access != MemoryAccess::Unknown ||
			argument.escape == EffectPossibility::Never || argument.type == InterfaceType::FunctionPointer;
	});
}

const InterfaceEvidenceMatch *FindCompilerSignature(const std::vector<InterfaceEvidenceMatch> &matches,
	const CallDescriptor &call, const BoundCallSite &site)
{
	const auto evidence = std::find_if(matches.begin(), matches.end(), [&](const InterfaceEvidenceMatch &record) {
		return record.descriptor_id == call.id && record.has_compiler_signature &&
			std::find(record.source_callsites.begin(), record.source_callsites.end(), site.instruction_rva) != record.source_callsites.end();
	});
	return evidence == matches.end() ? nullptr : &*evidence;
}

bool CoversSynchronousBorrows(const SynchronousBodyEvidence &body, const std::vector<uint32_t> &extents)
{
	return std::all_of(body.borrowed_accesses.begin(), body.borrowed_accesses.end(), [&](const auto &record) {
		const auto &access = record.second;
		const auto &pointer = access.pointer;
		return pointer.argument < extents.size() && uint64_t(pointer.offset) + access.bytes <= extents[pointer.argument];
	});
}

uint32_t SynchronousReentryFrame(const SourceAnalysis &source, const RegionOwnershipPlan &ownership,
	const BoundCallSite &site, const BoundCallTarget &target, const BoundCallback &callback, const std::vector<Win64CallFrame> &frames)
{
	// Reentry uses the already selected body, including its original branch and import call.
	// Keep this path within one PE function and one reviewed call interface.
	const auto function = std::find_if(source.function_ranges.begin(), source.function_ranges.end(), [&](const auto &record) {
		return record.begin_rva == callback.entry_rva && !record.unwind_flags && record.fixed_frame_bytes >= 40 &&
			site.instruction_rva >= record.prologue_end_rva && site.instruction_rva < record.end_rva;
	});
	if (function == source.function_ranges.end() ||
		std::any_of(callback.shape.arguments.begin(), callback.shape.arguments.end(), [](const auto &argument) {
			return argument.type == InterfaceType::Pointer || argument.location == Win64ArgumentLocation::StackSlot;
		}))
		return 0;
	for (const auto &entry : ownership.public_entries) {
		if (entry.region_id == site.region_id && entry.rva != callback.entry_rva)
			return 0;
	}
	for (const auto &item : ownership.instructions) {
		if (item.second.region_id == site.region_id && (item.first < function->begin_rva || item.first >= function->end_rva))
			return 0;
	}
	for (const auto &edge : ownership.edges) {
		if (edge.source_region != site.region_id || edge.kind == RegionEdgeKind::PrivateControl || edge.kind == RegionEdgeKind::Return)
			continue;
		if (edge.kind != RegionEdgeKind::ExternalCall || edge.source.kind != SourceEdgeKind::ImportCall ||
			edge.source.from_rva != site.instruction_rva || edge.source.target_rva != target.edge_target_rva)
			return 0;
	}
	for (const auto &frame : frames) {
		if (frame.descriptor_id == target.descriptor_id && frame.call_rva == site.instruction_rva &&
			(frame.entry_rva != callback.entry_rva || frame.stack_offset != -static_cast<int64_t>(function->fixed_frame_bytes)))
			return 0;
	}
	return function->fixed_frame_bytes;
}

bool VerifySynchronousCallback(const ProjectConfig &project, IArchitecture &image, const SourceAnalysis &source, const RegionOwnershipPlan &ownership,
	const BoundCallSite &site, const BoundCallTarget &target, const CallDescriptor &call, const InterfaceBindingPlan &bindings,
	const std::vector<Win64CallFrame> &frames, const std::vector<InterfaceEvidenceMatch> &matches, VerifiedInterfaceContract &contract)
{
	const auto *callee = FindCompilerSignature(matches, call, site);
	if (!callee || !callee->synchronous.source || callee->compiler_callbacks.size() != 1 || site.targets.size() != 1 ||
		target.transport != CallTransport::ImportSlot || HasUnprovedNarrowing(call) ||
		!CompilerSignatureMatches(target.shape, callee->compiler_signature) ||
		std::any_of(call.signature.arguments.begin(), call.signature.arguments.end(), [](const InterfaceArgument &arg) {
			return arg.type != InterfaceType::Pointer && (arg.bytes || arg.alignment || arg.relocatable_sync_borrow ||
				arg.access != MemoryAccess::Unknown || arg.escape == EffectPossibility::Never);
		}))
		return false;
	const auto &compiler_callback = callee->compiler_callbacks.front();
	const uint32_t position = compiler_callback.argument;
	if (position >= target.shape.arguments.size() || target.shape.arguments[position].type != InterfaceType::FunctionPointer)
		return false;
	const std::string &id = target.shape.arguments[position].callback_descriptor_id;
	const auto callback = std::find_if(bindings.callbacks.begin(), bindings.callbacks.end(), [&](const BoundCallback &candidate) {
		return candidate.descriptor_id == id && candidate.region_id == site.region_id && candidate.lifetime == CallbackLifetime::Call;
	});
	if (callback == bindings.callbacks.end() || !IsReviewedCallback(project, id) ||
		!CompilerSignatureMatches(callback->shape, compiler_callback.signature))
		return false;
	const auto owner = ownership.instructions.find(callback->entry_rva);
	if (owner == ownership.instructions.end() || owner->second.region_id != callback->region_id)
		return false;
	std::vector<ReviewedBorrowWindow> windows;
	std::vector<uint32_t> extents(call.signature.arguments.size());
	int64_t call_stack_offset = 0;
	bool observed = false;
	for (const auto &frame : frames) {
		if (frame.descriptor_id != call.id || frame.call_rva != site.instruction_rva)
			continue;
		if (frame.arguments.size() != call.signature.arguments.size() || position >= frame.arguments.size() ||
			(observed && !windows.empty() && frame.stack_offset != call_stack_offset))
			return false;
		const auto &actual = frame.arguments[position];
		if (actual.origin != Win64ValueOrigin::PublicCodeAddress || actual.callback_entry_rva != callback->entry_rva || actual.may_be_null)
			return false;
		size_t window = 0;
		for (uint32_t index = 0; index < call.signature.arguments.size(); ++index) {
			const auto &arg = call.signature.arguments[index];
			if (arg.type != InterfaceType::Pointer)
				continue;
			const auto &witness = frame.arguments[index];
			if (!arg.bytes || witness.may_be_null || !IsBorrowArgument(arg, witness, *callee, index, arg.bytes))
				return false;
			if (!observed) {
				windows.push_back({index, witness.source_stack_offset, arg.bytes});
				extents[index] = arg.bytes;
			} else if (windows[window].original_stack_offset != witness.source_stack_offset) {
				return false;
			}
			++window;
		}
		call_stack_offset = frame.stack_offset;
		observed = true;
	}
	if (!observed || callee->claims.size() != 3 * windows.size() || !CoversSynchronousBorrows(callee->synchronous, extents))
		return false;
	const auto manifest = std::find_if(matches.begin(), matches.end(), [&](const InterfaceEvidenceMatch &record) {
		return record.descriptor_id == id && record.callee_sha256 == callee->callee_sha256 && record.callee_rva == callee->callee_rva &&
			record.claims.size() == 1 && HasClaim(record, "Lifetime", "call") &&
			std::find(record.source_callsites.begin(), record.source_callsites.end(), site.instruction_rva) != record.source_callsites.end();
	});
	if (manifest == matches.end())
		return false;
	const InterfaceArtifactDigest *pdb = nullptr;
	for (const auto &record : manifest->proof_references) {
		if (record.kind != "caller-pdb-types")
			continue;
		if (pdb || record.version != 1)
			return false;
		pdb = &record;
	}
	auto *caller = dynamic_cast<PEArchitecture *>(&image);
	InterfaceSignature callback_type;
	std::string failure;
	if (!caller || !pdb || !ReadWin64PdbSignature(*caller, pdb->resolved_path, pdb->sha256, callback->entry_rva, callback_type, failure) ||
		!CompilerSignatureMatches(callback->shape, callback_type))
		return false;
	// The wrapper owns its borrow windows across the call. The reentered public
	// function still has its own frame and takes no borrowed pointer arguments.
	const uint32_t reentry_frame = callee->synchronous.fixed_frame_bytes ?
		SynchronousReentryFrame(source, ownership, site, target, *callback, frames) : 0;
	SynchronousBodyEvidence body;
	if (!reentry_frame)
		body = InspectSynchronousCallbackEntry(source, callback->entry_rva, callback->shape);
	std::vector<uint32_t> callback_extents(callback->shape.arguments.size());
	for (const auto &record : callee->synchronous.callback_borrows) {
		const auto &pointer = record.second;
		if (record.first >= callback_extents.size() || pointer.argument >= extents.size() || pointer.offset >= extents[pointer.argument])
			return false;
		callback_extents[record.first] = extents[pointer.argument] - pointer.offset;
	}
	if (!reentry_frame && (!body.source || !CoversSynchronousBorrows(body, callback_extents)))
		return false;
	contract.id = "compiler-pdb/win64-synchronous-callback";
	contract.version = 1;
	contract.descriptor_id = call.id;
	contract.call_rva = site.instruction_rva;
	contract.iat_rva = target.import.iat_rva;
	contract.source_target_rva = target.edge_target_rva;
	contract.source_target_is_iat = true;
	contract.callee_rva = callee->callee_rva;
	contract.callee_sha256 = callee->callee_sha256;
	contract.pdb_sha256 = callee->pdb_sha256;
	contract.callback_rva = callback->entry_rva;
	contract.callback_argument = position;
	contract.callback_descriptor_id = id;
	contract.callback_pdb_sha256 = pdb->sha256;
	contract.callback_image_sha256 = source.input_sha256;
	contract.synchronous_callee = callee->synchronous;
	contract.synchronous_body = std::move(body);
	contract.synchronous_reentry_frame_bytes = reentry_frame;
	contract.synchronous_callback = true;
	contract.synchronous_exception = windows.empty() && contract.synchronous_callee.fixed_frame_bytes && contract.synchronous_body.fixed_frame_bytes &&
		!contract.synchronous_body.unwind_divides.empty();
	contract.reviewed_effects = true;
	contract.borrowed_stack = std::move(windows);
	return true;
}

bool VerifyCompilerSignature(const InterfaceEvidenceMatch &evidence, const BoundCallSite &site, const BoundCallTarget &target,
	const CallDescriptor &call, const std::vector<Win64CallFrame> &frames, VerifiedInterfaceContract &contract, ProjectError &error)
{
	const InterfaceSignature &actual = evidence.compiler_signature;
	const Win64CallShape &declared = target.shape;
	const size_t fixed_count = declared.variadic ? call.signature.fixed_count : call.signature.arguments.size();
	if (!CompilerSignatureMatches(declared, actual, fixed_count))
		return Fail(error, call.location, "external-signature-mismatch", "Declared Win64 signature differs from the matched compiler type at the original export", call.id);

	contract.id = "compiler-pdb/win64";
	if (declared.return_buffer_bytes) {
		if (declared.variadic || std::any_of(actual.arguments.begin(), actual.arguments.end(), [](const InterfaceArgument &argument) {
			return argument.type == InterfaceType::Pointer || argument.type == InterfaceType::FunctionPointer;
		}))
			return Fail(error, call.location, "unsupported-call-shape", "Reviewed Win64 hidden returns require fixed scalar explicit arguments", call.id);
		const auto &callee = evidence.sret;
		const std::string callee_location = call.id + ", callee RVA=" + project_xml::FormatRva(callee.unproved_rva);
		if (!callee.same_return_pointer)
			return Fail(error, call.location, "unproved-sret-return-pointer", "The original callee does not prove that every normal return carries the hidden buffer in RAX", callee_location);
		if (!callee.confined_buffer_effects)
			return Fail(error, call.location, "unverified-effect-claim", "The original callee does not prove confined hidden-buffer writes, non-escape and Win64 return state", callee_location);
		const auto matches_frame = [&](const Win64CallFrame &frame) {
			return frame.call_rva == site.instruction_rva && frame.descriptor_id == call.id;
		};
		const auto first = std::find_if(frames.begin(), frames.end(), matches_frame);
		if (first == frames.end() || first->arguments.empty() || !std::all_of(first, frames.end(), [&](const Win64CallFrame &frame) {
			if (!matches_frame(frame))
				return true;
			if (frame.arguments.empty())
				return false;
			const auto &argument = frame.arguments.front();
			return argument.origin == Win64ValueOrigin::SourceStackAddress && argument.machine_write_width == 64 && !argument.may_be_null &&
				argument.source_stack_extent == declared.return_buffer_bytes &&
				argument.source_stack_offset == first->arguments.front().source_stack_offset;
		}))
			return Fail(error, call.location, "unverified-effect-claim", "The hidden return buffer lacks one proved local caller stack window", call.id);
		contract.id = "compiler-pdb/win64-sret";
		contract.sret_bytes = declared.return_buffer_bytes;
		contract.borrowed_stack = {{0, first->arguments.front().source_stack_offset, contract.sret_bytes}};
		contract.reviewed_effects = true;
	}
	contract.version = 1;
	contract.descriptor_id = call.id;
	contract.call_rva = site.instruction_rva;
	contract.iat_rva = target.import.iat_rva;
	contract.source_target_rva = target.edge_target_rva;
	contract.source_target_is_iat = target.transport == CallTransport::ImportSlot;
	contract.callee_rva = evidence.callee_rva;
	contract.callee_sha256 = evidence.callee_sha256;
	contract.pdb_sha256 = evidence.pdb_sha256;
	return true;
}

bool VerifySynchronousBorrow(const InterfaceEvidenceMatch &evidence, const BoundCallSite &site, const BoundCallTarget &target,
	const CallDescriptor &call, const std::vector<Win64CallFrame> &frames, VerifiedInterfaceContract &contract, ProjectError &error)
{
	if (!evidence.synchronous.source || !evidence.compiler_callbacks.empty() || target.transport == CallTransport::ImageRva ||
		HasUnprovedNarrowing(call) || !CompilerSignatureMatches(target.shape, evidence.compiler_signature))
		return false;
	std::vector<ReviewedBorrowWindow> windows;
	std::vector<uint32_t> extents(call.signature.arguments.size());
	bool observed = false;
	for (const auto &frame : frames) {
		if (frame.descriptor_id != call.id || frame.call_rva != site.instruction_rva)
			continue;
		if (frame.arguments.size() != call.signature.arguments.size())
			return false;
		size_t window = 0;
		for (uint32_t index = 0; index < call.signature.arguments.size(); ++index) {
			const auto &arg = call.signature.arguments[index];
			if (arg.type != InterfaceType::Pointer) {
				if (arg.bytes || arg.alignment || arg.relocatable_sync_borrow || arg.access != MemoryAccess::Unknown ||
					arg.escape == EffectPossibility::Never)
					return false;
				continue;
			}
			const auto &witness = frame.arguments[index];
			if (!arg.bytes || witness.may_be_null || !IsBorrowArgument(arg, witness, evidence, index, arg.bytes))
				return false;
			if (!observed) {
				windows.push_back({index, witness.source_stack_offset, arg.bytes});
				extents[index] = arg.bytes;
			} else if (windows[window].original_stack_offset != witness.source_stack_offset) {
				return false;
			}
			++window;
		}
		observed = true;
	}
	if (windows.empty() || evidence.claims.size() != 3 * windows.size() || !CoversSynchronousBorrows(evidence.synchronous, extents) ||
		!VerifyCompilerSignature(evidence, site, target, call, frames, contract, error))
		return false;
	contract.id = "compiler-pdb/win64-synchronous-borrow";
	contract.synchronous_callee = evidence.synchronous;
	contract.borrowed_stack = std::move(windows);
	contract.reviewed_effects = true;
	return true;
}

} // namespace

bool VerifyReviewedInterfaces(const ProjectConfig &project, IArchitecture &image, const SourceAnalysis &source,
	const RegionOwnershipPlan &ownership, const InterfaceBindingPlan &bindings,
	const std::vector<Win64CallFrame> &frames, const std::vector<InterfaceEvidenceMatch> &matches,
	std::vector<VerifiedInterfaceContract> &verified, ProjectError &error)
{
	verified.clear();
	for (const BoundCallback &callback : bindings.callbacks) {
		if (callback.lifetime == CallbackLifetime::Unknown)
			return Fail(error, SourceLocation(), "unsupported-callback-lifetime", "Callback may outlive this call and requires a proved retained entry", callback.descriptor_id);
	}
	std::set<std::string> verified_callbacks;
	for (const BoundCallSite &site : bindings.sites) {
		error.source.SetSite(site.region_id, site.instruction_rva);
		for (const BoundCallTarget &target : site.targets) {
			const auto call = std::find_if(project.interfaces.calls.begin(), project.interfaces.calls.end(), [&](const CallDescriptor &descriptor) {
				return descriptor.id == target.descriptor_id;
			});
			if (call == project.interfaces.calls.end())
				return Fail(error, SourceLocation(), "unknown-call-descriptor", "Binding has no call descriptor", target.descriptor_id);
			const ReviewedVersion *version = FindVersion(target);
			VerifiedInterfaceContract contract;
			std::string callback;
			if (version && VerifyVersion(*version, project, image, source, ownership, site, *call, target, bindings, frames, matches, contract, callback)) {
				verified_callbacks.insert(callback);
				verified.push_back(std::move(contract));
				continue;
			}
			if (VerifySynchronousCallback(project, image, source, ownership, site, target, *call, bindings, frames, matches, contract)) {
				verified_callbacks.insert(contract.callback_descriptor_id);
				verified.push_back(std::move(contract));
				continue;
			}
			const InterfaceEvidenceMatch *compiler = FindCompilerSignature(matches, *call, site);
			if (compiler && VerifySynchronousBorrow(*compiler, site, target, *call, frames, contract, error)) {
				verified.push_back(std::move(contract));
				continue;
			}
			if (compiler && compiler->synchronous.exception_rva)
				return Fail(error, call->location, "unmodeled-source-exception-transfer",
					compiler->compiler_callbacks.empty() ? "The original borrowed callee reaches a function with language-handler metadata" :
						"The original callback wrapper reaches a function with language-handler metadata",
					call->id + ", callee RVA=" + project_xml::FormatRva(compiler->synchronous.exception_rva));
			if (DeclaresEffectClaims(*call))
				return Fail(error, call->location, "unverified-effect-claim", "Original call binding has no applicable reviewed ABI, effect and lifetime proof", call->id);
			if (!compiler)
				return Fail(error, call->location, "unverified-external-signature", "Original call binding and frame do not establish the callee signature and result contract", call->id);
			if (!VerifyCompilerSignature(*compiler, site, target, *call, frames, contract, error))
				return false;
			verified.push_back(std::move(contract));
		}
	}
	error.source = {};
	for (const BoundCallback &callback : bindings.callbacks) {
		if (!verified_callbacks.count(callback.descriptor_id))
			return Fail(error, SourceLocation(), "unverified-effect-claim", "Original callback address does not prove the declared callback lifetime", callback.descriptor_id);
	}
	return true;
}

} // namespace regionvm
