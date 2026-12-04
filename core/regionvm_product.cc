#include "objects.h"
#include "files.h"
#include "core.h"
#include "osutils.h"
#include "streams.h"
#include "pefile.h"
#include "processors.h"
#include "lang.h"
#include "script.h"
#include "regionvm_native.h"
#include "regionvm_pe_artifact.h"
#include "regionvm_product.h"

#include <algorithm>
#include <set>

#ifdef _WIN32
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")
#endif

namespace regionvm {
namespace {

class ScopedSelectionTracking {
public:
	ScopedSelectionTracking(IFile &image, SelectionCheckpoint &checkpoint)
		: image_(image), previous_(image.SetRegionVMSelectionCheckpoint(&checkpoint)) {}

	~ScopedSelectionTracking() { image_.SetRegionVMSelectionCheckpoint(previous_); }

private:
	IFile &image_;
	SelectionCheckpoint *previous_;
};

bool LinkReviewedCallEffects(BuildContext &build)
{
	for (VerifiedInterfaceContract &contract : *build.verified_contracts) {
		size_t matches = 0;
		for (const SourceRegionIR &region : *build.source_regions) {
			for (const SourceEffect &effect : region.effects) {
				if (effect.kind != SourceEffectKind::UnboundCall || effect.origin.instruction_rva != contract.call_rva ||
					effect.binding_is_iat != contract.source_target_is_iat)
					continue;
				const bool matched_target = effect.binding_targets.empty() ? effect.binding_rva == contract.source_target_rva :
					std::find(effect.binding_targets.begin(), effect.binding_targets.end(), contract.source_target_rva) != effect.binding_targets.end();
				if (!matched_target)
					continue;
				if (effect.contract.fault == SourceFaultKind::External && !contract.synchronous_exception)
					return project_xml::Fail(build.error, SourceLocation(), "unmodeled-source-exception-transfer",
						"The original import CALL in this C exception scope requires a reviewed synchronous callback and fixed unwind frames",
						project_xml::FormatRva(contract.call_rva));
				contract.source_region = region.region_id;
				contract.source_effect = effect.id.index;
				++matches;
			}
		}
		if (matches != 1)
			return project_xml::Fail(build.error, SourceLocation(), "source-call-binding-mismatch", "The verified contract requires one matching original call effect", project_xml::FormatRva(contract.call_rva));
	}
	return true;
}

bool CheckSourceExceptionBackend(BuildContext &build)
{
	const auto &catches = build.ownership_plan->local_catches;
	if (catches.empty())
		return true;
	const auto direct = std::find_if(catches.begin(), catches.end(), [](const auto &site) {
		return !site.second.callee_rva;
	});
	const auto &site = direct == catches.end() ? *catches.begin() : *direct;
	const auto &witness = site.second;
	const auto &owner = build.ownership_plan->instructions.at(site.first);
	const auto member = std::find_if(build.selection.members.begin(), build.selection.members.end(), [&](const SelectedMember &item) {
		return item.rva == witness.function_rva && item.region_id == owner.region_id;
	});
	std::string selector = "Region=" + owner.region_id;
	if (member != build.selection.members.end()) {
		selector += ", " + member->selector.raw;
		build.error.member_declaration = member->selector.location;
	}
	selector += ", RVA=" + project_xml::FormatRva(site.first) + ", Scope record RVA=" + project_xml::FormatRva(witness.scope_rva);
	for (const auto &handler : build.source_analysis->exception_handlers) {
		if (handler.function_begin_rva != witness.function_rva)
			continue;
		const auto scope = std::find_if(handler.scopes.begin(), handler.scopes.end(), [&](const SourceExceptionScope &item) {
			return item.record_rva == witness.scope_rva;
		});
		if (scope != handler.scopes.end())
			selector += ", Scope=[" + project_xml::FormatRva(scope->begin_rva) + ", " + project_xml::FormatRva(scope->end_rva) + ")";
		break;
	}
	build.stage = "backend";
	build.error.source.SetSite(owner.region_id, site.first);
	return project_xml::Fail(build.error, SourceLocation(), "unsupported-backend-win64-eh",
		"The RegionVM backend cannot emit the original Win64 C exception scope", selector);
}

#ifdef _WIN32
bool CheckNativePolicy(const IArchitecture &architecture, const CompileOptions &options, BuildContext &build)
{
	build.stage = "policy";
	if (options.section_name.empty() || options.section_name.size() > 8 || options.section_name.find('\0') != std::string::npos ||
		architecture.segment_list()->GetSectionByName(options.section_name))
		return project_xml::Fail(build.error, SourceLocation(), "unsupported-regionvm-code-section",
			"The configured RegionVM code section needs a distinct PE section name of up to eight bytes");
	if (std::any_of(build.selection.members.begin(), build.selection.members.end(), [](const SelectedMember &member) { return member.sdk_lock_to_key; }))
		return project_xml::Fail(build.error, SourceLocation(), "unsupported-regionvm-licensing",
			"A selected SDK entry requires its own verified RegionVM lock-to-key gate");
	return true;
}

class BorrowedStageStream final : public AbstractStream {
public:
	explicit BorrowedStageStream(AbstractStream &stream) : stream_(stream) {}
	size_t Read(void *data, size_t size) override { return stream_.Read(data, size); }
	size_t Write(const void *data, size_t size) override { return stream_.Write(data, size); }
	uint64_t Seek(int64_t offset, SeekOrigin origin) override { return stream_.Seek(offset, origin); }
	uint64_t Resize(uint64_t size) override { return stream_.Resize(size); }
	void Flush() override { stream_.Flush(); }
private:
	AbstractStream &stream_;
};

bool PreserveOutsideProcedures(IArchitecture &original, IArchitecture &prepared, const RegionOwnershipPlan &ownership,
	ProjectError &error)
{
	for (size_t index = 0; index < original.function_list()->count(); ++index) {
		const IFunction &function = *original.function_list()->item(index);
		if (!function.need_compile())
			continue;
		const uint64_t address = function.address();
		const uint64_t base = original.image_base();
		if (address >= base && address - base <= UINT32_MAX && ownership.instructions.count(static_cast<uint32_t>(address - base)))
			continue;
		IFunction *copy = prepared.function_list()->AddByAddress(address, function.compilation_type(), function.compilation_options(), true, nullptr);
		if (!copy)
			return project_xml::Fail(error, SourceLocation(), "unsupported-regionvm-outside-procedure",
				"Cannot preserve a configured procedure outside the source region during the normal PE save");
		copy->set_break_address(function.break_address());
		const ExtCommandList &entries = *function.ext_command_list();
		for (size_t offset = 0; offset < entries.count(); ++offset) {
			const ExtCommand &entry = *entries.item(offset);
			copy->ext_command_list()->Add(entry.address(), nullptr, entry.use_call());
		}
	}
	return true;
}

bool PreservePolicyExclusions(IArchitecture &original, PEArchitecture &prepared, RegionPeArtifact &artifact)
{
	const uint64_t base = original.image_base();
	std::set<uint64_t> split_origins;
	for (auto &split : artifact.source_splits) {
		const uint64_t original_address = base + split.original_rva;
		const uint64_t output_address = prepared.image_base() + split.emitted_rva;
		const ISection *source = original.segment_list()->GetSectionByAddress(original_address);
		ISection *copy = prepared.segment_list()->GetSectionByAddress(output_address);
		if (!source || source->address() != original_address || source->name() != split.original_section_name ||
			!copy || copy->address() != output_address)
			return false;
		split_origins.insert(original_address);
		split.excluded_by_project = source->excluded_from_packing();
		copy->set_excluded_from_packing(split.excluded_by_project);
		copy->set_excluded_from_memory_protection(source->excluded_from_memory_protection());
	}
	for (size_t index = 0; index < original.segment_list()->count(); ++index) {
		const ISection &section = *original.segment_list()->item(index);
		if (split_origins.count(section.address()) || (!section.excluded_from_packing() && !section.excluded_from_memory_protection()))
			continue;
		ISection *copy = prepared.segment_list()->GetSectionByAddress(section.address());
		if (!copy || copy->address() != section.address() || copy->name() != section.name())
			return false;
		copy->set_excluded_from_packing(section.excluded_from_packing());
		copy->set_excluded_from_memory_protection(section.excluded_from_memory_protection());
	}
	for (size_t index = 0; index < original.import_list()->count(); ++index) {
		const IImport &module = *original.import_list()->item(index);
		if (!module.excluded_from_import_protection())
			continue;
		IImport *copy = prepared.import_list()->GetImportByName(module.name());
		if (!copy)
			return false;
		copy->set_excluded_from_import_protection(true);
	}
	if (original.resource_list()) {
		for (const IResource *resource : original.resource_list()->GetResourceList()) {
			if (!resource->excluded_from_packing())
				continue;
			IResource *copy = prepared.resource_list()->GetResourceById(resource->id());
			if (!copy)
				return false;
			copy->set_excluded_from_packing(true);
		}
	}
	return true;
}

bool BindInstalledRegionPolicy(PEArchitecture &prepared, const RegionPeArtifact &artifact, bool pack, ProjectError &error)
{
	const auto invalid = [&]() {
		return project_xml::Fail(error, SourceLocation(), "unsupported-regionvm-policy-placement",
			"The normal PE policy could not preserve a required RegionVM section or original import slot");
	};
	const uint64_t base = prepared.image_base();
	if (pack) {
		if (prepared.segment_alignment() < 0x1000)
			return project_xml::Fail(error, SourceLocation(), "unsupported-regionvm-pack-alignment",
				"The requested section packing requires native page alignment for the installed RegionVM image");
		std::set<uint32_t> required{artifact.code_rva, artifact.metadata_rva};
		for (const auto &piece : artifact.source_splits) {
			if (piece.required_on_disk)
				required.insert(piece.emitted_rva);
		}
		for (const auto &entry : artifact.locations) {
			const ISection *gate = prepared.segment_list()->GetSectionByAddress(base + entry.source_rva);
			if (!gate || !required.count(static_cast<uint32_t>(gate->address() - base)))
				return invalid();
		}
		for (uint32_t rva : required) {
			ISection *section = prepared.segment_list()->GetSectionByAddress(base + rva);
			if (!section)
				return invalid();
			section->set_excluded_from_packing(true);
		}
	}
	for (const auto &expected : artifact.native_imports) {
		IImportFunction *actual = prepared.import_list()->GetFunctionByAddress(base + expected.iat_rva);
		if (!actual || actual->name() != expected.name || actual->owner()->name() != expected.library)
			return invalid();
		actual->include_option(ioHasDataReference);
	}
	return true;
}

bool VerifyPackSelection(const RegionPeArtifact &artifact, const PackSectionObservations &observations)
{
	const auto record = [&](uint32_t rva) -> const PackSectionRecord * {
		const auto found = std::find_if(observations.sections.begin(), observations.sections.end(),
			[rva](const PackSectionRecord &item) { return item.rva == rva; });
		return found == observations.sections.end() ? nullptr : &*found;
	};
	for (uint32_t rva : {artifact.code_rva, artifact.metadata_rva}) {
		const PackSectionRecord *item = record(rva);
		if (!item || item->mode != PackSectionMode::Excluded)
			return false;
	}
	for (const auto &split : artifact.source_splits) {
		const PackSectionRecord *item = record(split.emitted_rva);
		if (!item)
			return false;
		if (split.required_on_disk || split.excluded_by_project) {
			if (item->mode != PackSectionMode::Excluded)
				return false;
		} else if (item->mode != PackSectionMode::Packed && (item->original_bytes || item->mode != PackSectionMode::NoFileData)) {
			return false;
		}
	}
	return true;
}

bool SaveWithOriginalPePolicy(IArchitecture &original, const CompileOptions &options, BuildContext &build,
	RegionPeArtifact &artifact)
{
	build.stage = "policy-prepare";
	PEFile prepared;
	if (!prepared.OpenResource(artifact.bytes.data(), artifact.bytes.size(), false) || !prepared.arch_pe())
		return project_xml::Fail(build.error, SourceLocation(), "regionvm-policy-input",
			"Cannot open the installed RegionVM image for the original PE protection policy");
	PEArchitecture &source = *prepared.arch_pe();
	if (!PreservePolicyExclusions(original, source, artifact))
		return project_xml::Fail(build.error, SourceLocation(), "regionvm-policy-exclusions",
			"Cannot carry the original user section, resource or import exclusions into the PE save");
	if (!PreserveOutsideProcedures(original, source, *build.ownership_plan, build.error) ||
		!BindInstalledRegionPolicy(source, artifact, (options.flags & cpPack) != 0, build.error))
		return false;
	IFile &staged = *original.owner();
	if (!build.staged_view || !staged.stream() || staged.Resize(0) != 0)
		return project_xml::Fail(build.error, SourceLocation(), "regionvm-policy-stage", "Cannot bind the original PE save to the private staged output");
	std::unique_ptr<PEFile> output(prepared.Clone(staged.file_name().c_str(),
		std::unique_ptr<AbstractStream>(new BorrowedStageStream(*staged.stream()))));
	CompileOptions applied = options;
	applied.regionvm_build = nullptr;
	applied.regionvm_policy_save = true;
	applied.regionvm_pack_observations = &build.packing;
	artifact.protected_imports.required = (options.flags & cpImportProtection) != 0;
	applied.regionvm_protected_imports = &artifact.protected_imports;
	build.stage = "policy-save";
	if (!build.staged_view->CompilePolicyOutput(*output, applied))
		return project_xml::Fail(build.error, SourceLocation(), "regionvm-policy-save", "The original PE protection policy did not save the staged image");
	output->Flush();
	if ((options.flags & cpPack) && !VerifyPackSelection(artifact, build.packing))
		return project_xml::Fail(build.error, SourceLocation(), "regionvm-pack-exclusions",
			"The actual packer did not preserve the required pages and pack their remaining eligible source sections");
	return true;
}
bool CheckLeafWithNativeReturn(const SourceAnalysis &image, const SourceRegionIR &source, ProjectError &error)
{
	const auto unsupported = [&](const std::string &selector, const SourceInstruction *instruction = nullptr, const SourceEffect *effect = nullptr) {
		ProjectDiagnosticSource location;
		location.region_id = source.region_id;
		std::string description = "Region=" + source.region_id + selector;
		if (effect) {
			location.effect = SourceEffectName(effect->kind);
			location.width = effect->contract.width;
			description += ", Effect=" + location.effect;
			if (location.width)
				description += ", Width=" + std::to_string(location.width) + " bits";
		}
		if (instruction) {
			location.rva = instruction->rva;
			location.has_rva = true;
			description += ", RVA=" + project_xml::FormatRva(location.rva);
		}
		error.source = std::move(location);
		return project_xml::Fail(error, SourceLocation(), "backend-not-ready", language[lsRegionVMBackendNotReady], description);
	};
	if (source.entries.empty())
		return unsupported(", Entries=0");
	if (source.entries.size() > 1) {
		const auto entry = image.instructions.find(source.entries[1].rva);
		return unsupported(", AdditionalEntry", entry == image.instructions.end() ? nullptr : &entry->second);
	}
	if (source.effects.empty())
		return unsupported(", Effects=0");
	for (const SourceEffect &effect : source.effects) {
		const auto instruction = image.instructions.find(effect.origin.instruction_rva);
		if (effect.kind != SourceEffectKind::Load || effect.contract.width != 64 || instruction == image.instructions.end() ||
			instruction->second.bytes != std::vector<uint8_t>{0xc3})
			return unsupported("", instruction == image.instructions.end() ? nullptr : &instruction->second, &effect);
	}
	return true;
}

struct FrozenNativeRegion {
	NativeRegionBindings bindings;
	NativeRegionBundle bundle;
};

bool BuildWin64LeafRoutine(const SourceAnalysis &image, const SourceRegionIR &source, RegionCandidate &candidate,
	const std::array<uint8_t, 32> &seed, FrozenNativeRegion &frozen, Win64HostRoutine &routine, ProjectError &error)
{
	std::vector<SourceBlockId> cuts;
	for (const RegionWindow &window : candidate.windows)
		cuts.push_back(window.blocks.front());
	if (!BuildRegionLayouts(source, cuts, seed, image.input_sha256, candidate.ordinal, candidate.layouts, error))
		return false;
	std::vector<Win64ReturnBoundary> returns;
	if (!ProveWin64ReturnBoundaries(image, source, candidate, returns, error) ||
		!LowerRegionCandidate(source, seed, image.input_sha256, candidate, error, PhaseCoverage::Reachable))
		return false;
	frozen.bindings.candidate = &candidate;
	frozen.bindings.seed = seed;
	frozen.bindings.input_sha256 = image.input_sha256;
	for (const Win64ReturnBoundary &boundary : returns) {
		for (LayoutId id : boundary.layouts)
			frozen.bindings.return_handoffs.push_back({id, boundary.cut, boundary.effect});
	}
	if (!EmitCandidateNativeRegion(source, frozen.bindings, frozen.bundle, error) ||
		!EmitWin64HostRoutine(image, source, candidate, frozen.bundle, returns, routine, error))
		return false;
	return true;
}

void ReleaseCandidateNetworks(RegionCandidate &candidate)
{
	std::vector<EncodingPlan>().swap(candidate.layouts);
	std::vector<RegionTransition>().swap(candidate.transitions);
}

bool SelectWin64LeafRoutine(const SourceAnalysis &image, const SourceRegionIR &source, RegionRewrite &rewrite,
	const std::array<uint8_t, 32> &seed, FrozenNativeRegion &selected, Win64HostRoutine &routine, ProjectError &error)
{
	std::set<std::vector<std::vector<SourceBlockId>>> verified_shapes;
	std::set<CarryCircuit> verified_carries;
	const bool has_distinct_plans = std::any_of(rewrite.candidates.begin(), rewrite.candidates.end(), [](const RegionCandidate &candidate) {
		return !candidate.consumer_cuts.empty();
	});
	RegionCandidate *best = nullptr;
	for (RegionCandidate &candidate : rewrite.candidates) {
		ProjectError attempt_error;
		FrozenNativeRegion frozen;
		Win64HostRoutine host;
		CandidateResult &record = candidate.result;
		record.attempted = true;
		if (!BuildWin64LeafRoutine(image, source, candidate, seed, frozen, host, attempt_error)) {
			record.rejection = attempt_error.reason.empty() ? "unproved-native-candidate" : attempt_error.reason;
			record.transition_count = candidate.transitions.size();
			ReleaseCandidateNetworks(candidate);
			continue;
		}
		const std::string machine_code(reinterpret_cast<const char *>(host.code.data()), host.code.size());
		if (!Sha256(machine_code, record.native_sha256))
			return project_xml::Fail(error, SourceLocation(), "regionvm-native-digest", "Cannot hash a verified native candidate", source.region_id);
		record.native_verified = true;
		record.transition_count = candidate.transitions.size();
		record.native_bytes = host.code.size();
		record.scratch_bytes = frozen.bundle.scratch_bytes;
		std::set<SourceValueId> arithmetic;
		for (const RegionTransition &transition : candidate.transitions) {
			for (const OwnedTransitionArm &arm : transition.arms)
				arithmetic.insert(arm.witness.data_arithmetic.begin(), arm.witness.data_arithmetic.end());
		}
		record.source_arithmetic_count = arithmetic.size();
		std::vector<std::vector<SourceBlockId>> shape;
		for (const RegionWindow &window : candidate.windows)
			shape.push_back(window.blocks);
		verified_shapes.insert(std::move(shape));
		if (!arithmetic.empty())
			verified_carries.insert(candidate.carry_circuit);
		if (!best || PreferRegionCandidate(candidate, *best)) {
			if (best)
				ReleaseCandidateNetworks(*best);
			best = &candidate;
			routine = std::move(host);
			selected = std::move(frozen);
		} else {
			ReleaseCandidateNetworks(candidate);
		}
	}
	if (!best || (has_distinct_plans && verified_shapes.size() < 2) || verified_carries.size() == 1)
		return project_xml::Fail(error, SourceLocation(), "unproved-region-candidate-set",
			"The native candidate set does not verify both arithmetic circuits and distinct original window structures", source.region_id);
	rewrite.selected_candidate = best->ordinal;
	return true;
}

bool ReadFinalBundle(HANDLE file, const RegionPeBundleLocation &range, std::vector<uint8_t> &bytes)
{
	LARGE_INTEGER position{};
	position.QuadPart = static_cast<LONGLONG>(range.file_offset);
	if (!range.size || position.QuadPart < 0 || !SetFilePointerEx(file, position, nullptr, FILE_BEGIN))
		return false;
	bytes.resize(range.size);
	size_t read = 0;
	while (read < bytes.size()) {
		const DWORD chunk = static_cast<DWORD>(std::min<size_t>(1024 * 1024, bytes.size() - read));
		DWORD count = 0;
		if (!ReadFile(file, bytes.data() + read, chunk, &count, nullptr) || !count)
			return false;
		read += count;
	}
	return true;
}

bool VerifyFinalRegionImage(HANDLE file, const RegionPeArtifact &artifact, const std::vector<SourceRegionIR> &regions,
	const std::vector<FrozenNativeRegion> &frozen, bool packed, std::vector<VerifiedMemberLocation> &locations,
	ProjectError &failure, const std::function<void()> &check_cancellation)
{
	std::vector<RegionPeBundleLocation> actual_bundles;
	if (!ObservePackedRegionPeArtifact(file, artifact, locations, actual_bundles, failure, packed))
		return false;
	if (actual_bundles.size() != regions.size()) {
		failure.detail = "regionvm-final-bundle-count";
		return false;
	}
	for (size_t index = 0; index < regions.size(); ++index) {
		if (check_cancellation)
			check_cancellation();
		const SourceRegionIR &source = regions[index];
		const NativeRegionBundle &expected = frozen[index].bundle;
		const auto range = std::find_if(actual_bundles.begin(), actual_bundles.end(), [&](const RegionPeBundleLocation &piece) {
			return piece.region_id == source.region_id;
		});
		NativeRegionBundle reread;
		reread.spans = expected.spans;
		reread.state_bytes = expected.state_bytes;
		reread.scratch_bytes = expected.scratch_bytes;
		if (range == actual_bundles.end() || range->size != expected.bytes.size() || !ReadFinalBundle(file, *range, reread.bytes)) {
			failure.detail = "regionvm-final-bundle-read";
			return false;
		}
		ProjectError proof;
		if (!VerifyCandidateNativeRegion(source, frozen[index].bindings, reread, proof)) {
			failure.detail = proof.reason.empty() ? "regionvm-final-bundle-verification" : proof.reason;
			return false;
		}
	}
	return true;
}

bool WriteRegionImage(IArchitecture &architecture, const CompileOptions &options, BuildContext &build)
{
	const SourceAnalysis &image = *build.source_analysis;
	const auto &regions = *build.source_regions;
	if (regions.empty()) {
		build.stage = "backend";
		return project_xml::Fail(build.error, SourceLocation(), "backend-not-ready", language[lsRegionVMBackendNotReady]);
	}
	for (const SourceRegionIR &source : regions) {
		if (!CheckLeafWithNativeReturn(image, source, build.error)) {
			build.stage = "backend";
			return false;
		}
	}
	if (!CheckNativePolicy(architecture, options, build))
		return false;
	if (!HasWin64HostImports(image))
		return project_xml::Fail(build.error, SourceLocation(), "unsupported-regionvm-host-imports",
			"The original image lacks the verified Win64 allocation and release import slots required by the native entry");
	std::array<uint8_t, 32> seed = build.project.seed;
	if (build.project.random_seed && BCryptGenRandom(nullptr, seed.data(), static_cast<ULONG>(seed.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
		return project_xml::Fail(build.error, SourceLocation(), "regionvm-seed-generation", "Cannot generate the protected layout seed");
	build.build_seed.value = seed;
	build.build_seed.mode = build.project.random_seed ? BuildSeedMode::Random : BuildSeedMode::Fixed;
	build.stage = "native-region";
	auto frozen = std::make_shared<std::vector<FrozenNativeRegion>>(regions.size());
	auto artifact = std::make_shared<RegionPeArtifact>();
	{
		std::vector<Win64HostRoutine> routines(regions.size());
		for (size_t index = 0; index < regions.size(); ++index) {
			build.CheckCancellation();
			if (!SelectWin64LeafRoutine(image, regions[index], build.region_rewrites->at(index), seed,
				frozen->at(index), routines[index], build.error))
				return false;
		}
		build.CheckCancellation();
		build.stage = "pe-assembly";
		if (!AssembleRegionPeArtifact(build.source_image, image, *build.ownership_plan, routines, *artifact, build.error, options.section_name))
			return false;
	}
	build.CheckCancellation();
	if (!SaveWithOriginalPePolicy(architecture, options, build, *artifact))
		return false;
	const auto source_regions = build.source_regions;
	const auto rewrites = build.region_rewrites;
	const bool packed = (options.flags & cpPack) != 0;
	build.verify_staged_image = [artifact, frozen, source_regions, rewrites, packed, check_cancellation = build.check_cancellation](
		HANDLE file, std::vector<VerifiedMemberLocation> &locations, ProjectError &failure) {
		if (rewrites->size() != source_regions->size()) {
			failure.detail = "regionvm-final-candidate-count";
			return false;
		}
		return VerifyFinalRegionImage(file, *artifact, *source_regions, *frozen, packed, locations, failure, check_cancellation);
	};
	return true;
}

#endif

} // namespace

StagedOutputView::StagedOutputView(Core &core, IFile &image, const std::string &path) : core_(core)
{
	core_.regionvm_staged_path_ = path;
	core_.output_file_ = &image;
	core_.output_architecture_ = nullptr;
}

StagedOutputView::~StagedOutputView()
{
	DetachOutput();
	core_.regionvm_staged_path_.clear();
}

void StagedOutputView::DetachOutput()
{
	core_.output_file_ = nullptr;
	core_.output_architecture_ = nullptr;
}

bool StagedOutputView::CompilePolicyOutput(IFile &output, CompileOptions &options)
{
	IFile *previous = core_.output_file_;
	IArchitecture *previous_architecture = core_.output_architecture_;
	const auto restore = [&](IFile *) {
		core_.output_file_ = previous;
		core_.output_architecture_ = previous_architecture;
	};
	std::unique_ptr<IFile, decltype(restore)> reset(&output, restore);
	core_.output_file_ = &output;
	core_.output_architecture_ = nullptr;
	return output.Compile(options);
}

#ifdef _WIN32
bool FinalizeStagedOutput(RegionVMTransaction &transaction, const std::function<void()> &close_writer,
	const std::function<void()> &final_hook, const RegionVMTransaction::Validator &verify, std::string &error,
	BuildResult *report, const std::function<void()> &before_replace)
{
	if (report)
		report->original_target = transaction.original_target();
	close_writer();
	if (!transaction.Seal(error)) {
		if (report)
			report->transaction_failure = transaction.failure();
		return false;
	}
	if (final_hook)
		final_hook();
	if (!report || !verify)
		return transaction.Publish(verify, error, before_replace);
	bool verified = false;
	if (transaction.Publish([&](HANDLE file, std::string &verify_error) {
		return verified = verify(file, verify_error);
	}, error, before_replace))
		return true;
	report->transaction_failure = transaction.failure();
	if (verified && report->status == "verified") {
		report->stage = "publication";
		report->status = "error";
		report->reason = "regionvm-publish-failed";
		report->detail = error;
		std::string report_error;
		if (!report->directory.empty() && !WritePublicationReceipt(*report, report_error))
			error += " [regionvm-publication-evidence-failed] " + report_error;
	}
	return false;
}
#endif

bool RunProjectScript(IArchitecture &input, Script &script, BuildContext &build)
{
	SelectionCheckpoint before;
	if (!CaptureSelectionCheckpoint(input, build.selection, before, build.error))
		return false;

	const ScopedSelectionTracking tracking(*input.owner(), before);
	if (!script.Compile())
		return false;
	std::vector<EffectiveMemberSelection> effective;
	return ReconcileSelections(input, build.selection, before, effective, build.error);
}

bool AnalyzeRegionVMArchitecture(IArchitecture &architecture, const CompileOptions &options, BuildContext &build)
{
	Script *script = options.script;
	build.effective_flags = options.flags;
	build.effective_vm_flags = options.vm_flags;
	build.effective_sdk_flags = options.sdk_flags;
	if (architecture.import_list())
		build.effective_sdk_flags |= architecture.import_list()->GetSDKOptions();
	if (architecture.compiler_function_list())
		build.effective_sdk_flags |= architecture.compiler_function_list()->GetSDKOptions();
	build.effective_section_name = options.section_name;
	build.effective_policy_captured = true;
	SelectionCheckpoint before;
	if (!CaptureSelectionCheckpoint(architecture, build.selection, before, build.error))
		return false;

	const ScopedSelectionTracking tracking(*architecture.owner(), before);
	build.CheckCancellation();
	if (script)
		script->DoBeforeCompilation();
	build.CheckCancellation();
	if (!ReconcileSelections(architecture, build.selection, before, build.frozen_members, build.error))
		return false;

	build.stage = "source-analysis";
	if (!build.source_architecture)
		return project_xml::Fail(build.error, SourceLocation(), "missing-source-snapshot", "The build has no original input snapshot");
	constexpr auto exceptions = SourceExceptionMode::LocalReplay;
	build.source_analysis = std::make_shared<SourceAnalysis>();
	if (!AnalyzeSourceImage(*build.source_architecture, build.source_image, build.selection,
		build.frozen_members, *build.source_analysis, build.error, exceptions))
		return false;
	build.source_analysis_complete = true;
	build.CheckCancellation();
	build.ownership_plan = std::make_shared<RegionOwnershipPlan>();
	if (!BuildRegionOwnership(*build.source_analysis, build.selection, *build.ownership_plan, build.error, exceptions))
		return false;
	build.CheckCancellation();
	build.stage = "source-lift";
	build.source_regions = std::make_shared<std::vector<SourceRegionIR>>();
	if (!LiftSourceRegions(*build.source_analysis, *build.ownership_plan, *build.source_regions, build.error, SourceLiftMode::ScalarXmm))
		return false;
	build.source_lift_complete = true;
	build.CheckCancellation();
	build.stage = "source-verification";
	if (!RejectWin64StackObservations(*build.source_analysis, *build.ownership_plan, *build.source_regions, build.error))
		return false;
	build.stage = "call-binding";
	build.interface_bindings = std::make_shared<InterfaceBindingPlan>();
	if (!BindRegionInterfaces(build.project, build.selection, *build.source_analysis, *build.ownership_plan, *build.interface_bindings, build.error))
		return false;
	build.call_frames = std::make_shared<std::vector<Win64CallFrame>>();
	if (!ProveWin64CallFrames(build.project, build.selection, *build.source_analysis, *build.ownership_plan, *build.interface_bindings, *build.call_frames, build.error))
		return false;
	build.call_frames_complete = true;
	build.CheckCancellation();
	build.interface_evidence = std::make_shared<std::vector<InterfaceEvidenceMatch>>();
	if (!MatchInterfaceEvidence(build.project, build.project_directory, *build.source_analysis, *build.interface_bindings,
		*build.call_frames, *build.interface_evidence, build.error))
		return false;
	build.interface_evidence_matched = true;
	build.CheckCancellation();
	build.verified_contracts = std::make_shared<std::vector<VerifiedInterfaceContract>>();
	if (!VerifyReviewedInterfaces(build.project, *build.source_architecture, *build.source_analysis, *build.ownership_plan,
		*build.interface_bindings, *build.call_frames, *build.interface_evidence, *build.verified_contracts, build.error) || !LinkReviewedCallEffects(build))
		return false;
	build.interface_contracts_verified = true;
	build.stage = "source-verification";
	build.source_verifications = std::make_shared<std::vector<SourceVerification>>();
	for (const SourceRegionIR &region : *build.source_regions) {
		build.CheckCancellation();
		build.source_verifications->push_back(VerifySourceStructure(region, *build.ownership_plan, *build.source_analysis));
		const SourceVerification &result = build.source_verifications->back();
		if (result.status == SourceVerificationStatus::InvalidStructure) {
			if (result.rva)
				build.error.source.SetSite(region.region_id, result.rva);
			const std::string selector = result.rva ? "Region=" + region.region_id + ", RVA=" + project_xml::FormatRva(result.rva) : region.region_id;
			return project_xml::Fail(build.error, SourceLocation(), result.reason, result.detail, selector);
		}
	}
	return true;
}

bool CompileRegionVMArchitecture(IArchitecture &architecture, CompileOptions &options, BuildContext &build)
{
	if (!AnalyzeRegionVMArchitecture(architecture, options, build))
		return false;
	if (build.source_only)
		return true;
	build.CheckCancellation();
	if (!CheckSourceExceptionBackend(build))
		return false;

	for (const SourceRegionIR &region : *build.source_regions) {
		if (region.tracks_xmm) {
			build.stage = "backend";
			build.error.source.region_id = region.region_id;
			return project_xml::Fail(build.error, SourceLocation(), "unsupported-backend-xmm-state",
				"The RegionVM backend cannot yet carry scalar XMM source state", "Region=" + region.region_id);
		}
	}
	build.stage = "region-rewrite";
	build.region_rewrites = std::make_shared<std::vector<RegionRewrite>>();
	for (const SourceRegionIR &source : *build.source_regions) {
		build.CheckCancellation();
		RegionRewrite rewrite;
		rewrite.region_id = source.region_id;
		if (!PlanRegionCandidates(source, rewrite.candidates, build.error)) {
			build.error.source.region_id = source.region_id;
			return false;
		}
		build.region_rewrites->push_back(std::move(rewrite));
	}
#ifdef _WIN32
	return WriteRegionImage(architecture, options, build);
#else
	build.stage = "backend";
	return project_xml::Fail(build.error, SourceLocation(), "backend-not-ready", language[lsRegionVMBackendNotReady]);
#endif
}

} // namespace regionvm
