#ifndef REGIONVM_PROTECTION_IR_H
#define REGIONVM_PROTECTION_IR_H

#include "regionvm_source_ir.h"

namespace regionvm {

using LayoutId = SourceId<struct LayoutTag>;

enum class StateBitKind : uint8_t { Value, Definedness, Continuation, Phase, Rolling, Padding };

struct StateBit {
	StateBitKind kind = StateBitKind::Padding;
	SourceValueId source;
	uint32_t bit = 0;
};

struct TileCode {
	std::array<uint8_t, 16> forward{};
	std::array<uint8_t, 16> inverse{};
};

struct CouplingPair {
	uint32_t first = 0;
	uint32_t second = 0;
	TileCode code;
	uint8_t input_xor = 0;
	uint8_t output_xor = 0;
};

struct EncodingPlan {
	LayoutId id;
	SourceBlockId cut;
	uint8_t phase = 0;
	std::vector<StateBit> logical_bits;
	std::vector<uint32_t> packing;
	std::vector<TileCode> tiles;
	std::array<std::vector<CouplingPair>, 3> coupling;
	uint32_t source_position = 0;
	SourcePoint point() const { return {cut, source_position}; }
};

struct LayoutRoll {
	SourceEdgeId source_edge;
	uint8_t phase_step = 0;
	uint32_t addend = 0;
	uint32_t xor_mask = 0;
};

using BooleanValueId = SourceId<struct BooleanValueTag>;

enum class BooleanOperation : uint8_t { Input, Constant, And, Xor };

struct BooleanNode {
	BooleanOperation operation = BooleanOperation::Constant;
	BooleanValueId left;
	BooleanValueId right;
	uint32_t literal = 0;
};

struct BooleanNetwork {
	uint32_t input_bits = 0;
	std::vector<BooleanNode> nodes;
	std::vector<BooleanValueId> outputs;
};

using ProtectedWordId = SourceId<struct ProtectedWordTag>;
using TransitionArmId = SourceId<struct TransitionArmTag>;

enum class ProtectedWordDomain : uint8_t { Local, Coupled };
enum class ProtectedWordOperation : uint8_t { Input, Constant, Alias, InvertCoupling, ApplyCoupling, LocalBinding };
enum class TransitionTriggerKind : uint8_t { Always, PurePredicate, EffectOutcome };
enum class LocalExpressionKind : uint8_t { Input, Constant, And, Xor, Not };

struct ProtectedWord {
	ProtectedWordId id;
	ProtectedWordDomain domain = ProtectedWordDomain::Local;
	LayoutId layout;
	uint8_t layer = 0;
	uint32_t group = 0;
	uint32_t version = 0;
	TransitionArmId arm;
	std::array<BooleanValueId, 4> bits;
};

struct ProtectedWordStep {
	ProtectedWordOperation operation = ProtectedWordOperation::Input;
	std::vector<ProtectedWordId> reads;
	ProtectedWordId writes;
	LocalExpressionKind binding = LocalExpressionKind::Constant;
	uint8_t destination_bit = 0;
	uint8_t source_bit = 0;
};

struct TransitionArm {
	TransitionArmId id;
	SourceEdgeId edge;
	TransitionTriggerKind trigger = TransitionTriggerKind::Always;
	BooleanValueId predicate;
	SourceEffectId source_effect;
	uint32_t effect_outcome = uint32_t(-1);
	LayoutId target;
	std::vector<ProtectedWordId> temporary_output;
};

struct TransitionNetwork {
	LayoutId entry;
	BooleanNetwork boolean;
	std::vector<ProtectedWord> words;
	std::vector<ProtectedWordStep> operations;
	std::vector<TransitionArm> arms;
	bool eager_pure_arms = false;
	std::vector<BooleanValueId> published_bits;
	BooleanValueId published_arm;
};

} // namespace regionvm

#endif
