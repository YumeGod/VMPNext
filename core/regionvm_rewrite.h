#ifndef REGIONVM_REWRITE_H
#define REGIONVM_REWRITE_H

#include "regionvm_encoding.h"
#include "regionvm_predication.h"
#include "regionvm_transition.h"

namespace regionvm {

enum class CarryCircuit : uint8_t { Ripple, Grouped };
enum class CutConsumer : uint8_t { Data, Guard };
enum class DataObservation : uint8_t { ReturnRax = 1, EffectAddress = 2, EffectArgument = 4 };
enum class PhaseCoverage : uint8_t { All, Reachable };

struct SourceEdgeWitness {
	SourceEdgeId edge;
	SourceValueId guard;
	std::vector<SourceEdgeId> preceding_edges;
	LayoutRoll rolling;
	SourceValueId rolling_input;
	std::vector<SourceValueId> data_arithmetic;
};

struct RegionWindow {
	std::vector<SourceBlockId> blocks;
	std::vector<SourceEdgeId> internal_edges;
	std::vector<SourceEdgeId> outgoing;
	bool has_effects = false;
	PredicationPlan predication;
};

struct OwnedTransitionArm {
	LayoutId target;
	SourceEdgeWitness witness;
	TransitionArmPlan logic;
};

struct RegionTransition {
	SourceBlockId source;
	LayoutId entry;
	std::vector<OwnedTransitionArm> arms;
	TransitionNetwork network;
	PredicationPlan predication;
};

struct PendingWindow {
	SourceBlockId source;
	std::string reason;
};

struct ConsumerCut {
	CutConsumer kind = CutConsumer::Data;
	SourceEdgeId edge;
	SourceValueId producer;
	SourceValueId incoming;
	SourceValueId consumer;
	uint8_t observation_roots = 0;
};

struct CandidateResult {
	bool attempted = false;
	bool native_verified = false;
	size_t transition_count = 0;
	size_t native_bytes = 0;
	size_t source_arithmetic_count = 0;
	uint32_t scratch_bytes = 0;
	std::string native_sha256;
	std::string rejection;
};

struct RegionCandidate {
	uint32_t ordinal = 0;
	CarryCircuit carry_circuit = CarryCircuit::Ripple;
	CircuitFamily local_circuit = CircuitFamily::AlgebraicNormalForm;
	bool predication_enabled = false;
	std::vector<ConsumerCut> consumer_cuts;
	std::vector<RegionWindow> windows;
	std::vector<EncodingPlan> layouts;
	std::vector<RegionTransition> transitions;
	std::vector<PendingWindow> pending_windows;
	CandidateResult result;
};

struct RegionRewrite {
	std::string region_id;
	std::vector<RegionCandidate> candidates;
	uint32_t selected_candidate = uint32_t(-1);
};

bool PlanRegionCandidates(const SourceRegionIR &source, std::vector<RegionCandidate> &candidates, ProjectError &error);
bool VerifyCandidatePlan(const SourceRegionIR &source, const RegionCandidate &candidate, ProjectError &error);
bool PreferRegionCandidate(const RegionCandidate &candidate, const RegionCandidate &incumbent);
bool LowerRegionCandidate(const SourceRegionIR &source, const std::array<uint8_t, 32> &seed,
	const std::string &input_sha256, RegionCandidate &candidate, ProjectError &error, PhaseCoverage coverage = PhaseCoverage::All);
const EncodingPlan *FindCandidateLayout(const RegionCandidate &candidate, LayoutId layout);
bool ResolveTransitionArms(const RegionCandidate &candidate, const RegionTransition &transition,
	std::vector<TransitionArmPlan> &arms);
bool VerifyCandidateTransition(const SourceRegionIR &source, const std::array<uint8_t, 32> &seed,
	const std::string &input_sha256, const RegionCandidate &candidate, const RegionTransition &transition, ProjectError &error);
bool VerifyCandidateSourceBinding(const SourceRegionIR &source, const std::array<uint8_t, 32> &seed,
	const std::string &input_sha256, const RegionCandidate &candidate, const RegionTransition &transition, ProjectError &error);

} // namespace regionvm

#endif
