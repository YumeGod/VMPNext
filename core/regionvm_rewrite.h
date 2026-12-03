#ifndef REGIONVM_REWRITE_H
#define REGIONVM_REWRITE_H

#include "regionvm_encoding.h"
#include "regionvm_transition.h"

namespace regionvm {

enum class CarryCircuit : uint8_t { Ripple, Grouped };
enum class CutConsumer : uint8_t { Data, Guard };
enum class DataObservation : uint8_t { ReturnRax = 1, EffectAddress = 2, EffectArgument = 4 };

struct SourceEdgeWitness {
	SourceEdgeId edge;
	SourceValueId guard;
	std::vector<SourceEdgeId> preceding_edges;
	LayoutRoll rolling;
	SourceValueId rolling_input;
};

struct RegionWindow {
	std::vector<SourceBlockId> blocks;
	std::vector<SourceEdgeId> internal_edges;
	std::vector<SourceEdgeId> outgoing;
	bool has_effects = false;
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

struct RegionCandidate {
	uint32_t ordinal = 0;
	CarryCircuit carry_circuit = CarryCircuit::Ripple;
	CircuitFamily local_circuit = CircuitFamily::AlgebraicNormalForm;
	std::vector<ConsumerCut> consumer_cuts;
	std::vector<RegionWindow> windows;
	std::vector<EncodingPlan> layouts;
	std::vector<RegionTransition> transitions;
	std::vector<PendingWindow> pending_windows;
};

struct RegionRewrite {
	std::string region_id;
	std::vector<RegionCandidate> candidates;
};

bool PlanRegionCandidates(const SourceRegionIR &source, std::vector<RegionCandidate> &candidates, ProjectError &error);
bool LowerRegionCandidate(const SourceRegionIR &source, const std::array<uint8_t, 32> &seed,
	const std::string &input_sha256, RegionCandidate &candidate, ProjectError &error);
const EncodingPlan *FindCandidateLayout(const RegionCandidate &candidate, LayoutId layout);
bool ResolveTransitionArms(const RegionCandidate &candidate, const RegionTransition &transition,
	std::vector<TransitionArmPlan> &arms);
bool VerifyCandidateTransition(const SourceRegionIR &source, const std::array<uint8_t, 32> &seed,
	const std::string &input_sha256, const RegionCandidate &candidate, const RegionTransition &transition, ProjectError &error);

} // namespace regionvm

#endif
