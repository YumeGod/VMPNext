#ifndef REGIONVM_TRANSITION_H
#define REGIONVM_TRANSITION_H

#include "regionvm_protection_ir.h"
#include <map>
#include <tuple>

namespace regionvm {

enum class CircuitFamily : uint8_t { AlgebraicNormalForm, Shannon };

class BooleanBuilder {
public:
	explicit BooleanBuilder(unsigned input_bits);
	BooleanValueId Input(unsigned bit) const { return BooleanValueId(bit); }
	BooleanValueId One() const { return one_; }
	BooleanValueId Zero() const { return zero_; }
	BooleanValueId And(BooleanValueId left, BooleanValueId right);
	BooleanValueId Xor(BooleanValueId left, BooleanValueId right);
	std::vector<BooleanValueId> Inline(const BooleanNetwork &network, const std::vector<BooleanValueId> &inputs);
	BooleanNetwork Finish(std::vector<BooleanValueId> outputs);

private:
	BooleanValueId Append(const BooleanNode &node);
	BooleanValueId Binary(BooleanOperation operation, BooleanValueId left, BooleanValueId right);
	BooleanValueId one_;
	BooleanValueId zero_;
	BooleanNetwork network_;
	std::map<std::tuple<BooleanOperation, uint32_t, uint32_t>, BooleanValueId> shared_;
};

struct LocalExpression {
	LocalExpressionKind kind = LocalExpressionKind::Constant;
	uint8_t left = 0;
	uint8_t right = 0;
};

struct LocalRelation {
	std::vector<TileCode> before;
	std::vector<TileCode> after;
	std::vector<LocalExpression> bindings;
};

struct LayoutBitBinding {
	LocalExpressionKind kind = LocalExpressionKind::Constant;
	uint32_t left = 0;
	uint32_t right = 0;
};

struct TransitionArmPlan {
	SourceEdgeId edge;
	const EncodingPlan *exit = nullptr;
	TransitionTriggerKind trigger = TransitionTriggerKind::Always;
	uint32_t predicate_bit = uint32_t(-1);
	bool predicate_when_set = true;
	std::vector<LayoutBitBinding> computations;
	std::vector<TileCode> temporary_codes;
	std::vector<LayoutBitBinding> bindings;
};

struct ScheduledBooleanValue {
	BooleanValueId value;
	uint32_t frame_slot = 0;
};

struct TransitionSchedule {
	std::vector<ScheduledBooleanValue> evaluation;
	std::vector<uint32_t> publication_slots;
	uint32_t selector_slot = uint32_t(-1);
	uint32_t peak_slots = 0;
};

struct TransitionFailure {
	const char *check = nullptr;
	uint32_t index = uint32_t(-1);
};

bool SynthesizeLocalRelation(const LocalRelation &relation, CircuitFamily family, BooleanNetwork &network);
bool VerifyLocalRelation(const LocalRelation &relation, const BooleanNetwork &network);
bool EvaluateBooleanNetwork(const BooleanNetwork &network, uint8_t encoded, uint8_t &output);
bool EvaluateBooleanNetwork(const BooleanNetwork &network, const std::vector<uint8_t> &inputs, std::vector<uint8_t> &outputs);
bool BuildBoundaryProjection(const EncodingPlan &entry, const std::vector<uint32_t> &logical_bits,
	CircuitFamily family, BooleanNetwork &network);
bool BuildTileEncoding(const TileCode &code, CircuitFamily family, BooleanNetwork &network);
bool BuildBoundaryCoupling(const EncodingPlan &layout, CircuitFamily family, BooleanNetwork &network);
bool BuildEncodedTransition(const EncodingPlan &entry, const EncodingPlan &exit, const std::vector<LayoutBitBinding> &bindings,
	CircuitFamily family, BooleanNetwork &network);
bool BuildTransitionNetwork(const EncodingPlan &entry, const std::vector<TransitionArmPlan> &arms, CircuitFamily family,
	TransitionNetwork &network, TransitionFailure *failure = nullptr);
bool VerifyTransitionNetwork(const EncodingPlan &entry, const std::vector<TransitionArmPlan> &arms, const TransitionNetwork &network,
	TransitionFailure *failure = nullptr);
bool BuildTransitionSchedule(const TransitionNetwork &network, TransitionSchedule &schedule);
bool CountTransitionTemporaryCodes(const EncodingPlan &entry, const TransitionArmPlan &arm, size_t &count);

} // namespace regionvm

#endif
