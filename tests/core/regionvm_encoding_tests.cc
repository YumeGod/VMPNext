#include "../../core/regionvm_encoding.h"
#include "../../core/regionvm_project_xml.h"
#include "../../core/regionvm_transition.h"

#include <gtest/gtest.h>

namespace {

using namespace regionvm;

SourceRegionIR Region()
{
	SourceRegionIR source;
	source.region_id = "price";
	SourceBlock block;
	block.id = SourceBlockId(0);
	block.origin.instruction_rva = 0x1000;
	source.blocks.push_back(block);
	SourceValue amount;
	amount.bits = 32;
	source.values.push_back(amount);
	SourceValue rate;
	rate.bits = 16;
	source.values.push_back(rate);
	return source;
}

std::array<EncodingPlan, 4> Build(const SourceRegionIR &source, const std::array<uint8_t, 32> &seed, uint32_t candidate = 0)
{
	std::array<EncodingPlan, 4> layouts;
	ProjectError issue;
	EXPECT_TRUE(BuildEncodingPlans(source, SourceBlockId(0), {{SourceValueId(0), true}, {SourceValueId(1), false}},
		seed, std::string(64, 'a'), candidate, layouts, issue)) << issue.reason << ' ' << issue.detail;
	return layouts;
}

TEST(RegionVMEncodingTest, FixedSeedReplaysFourDifferentReversibleLayouts)
{
	const SourceRegionIR source = Region();
	const std::array<uint8_t, 32> seed{};
	const auto layouts = Build(source, seed);
	const auto repeated = Build(source, seed);
	const auto other_candidate = Build(source, seed, 1);
	ASSERT_FALSE(layouts.front().logical_bits.empty());
	for (size_t phase = 0; phase < layouts.size(); ++phase) {
		ASSERT_TRUE(VerifyEncodingPlan(layouts[phase]));
		EXPECT_EQ(phase, layouts[phase].phase);
		EXPECT_EQ(layouts[phase].packing, repeated[phase].packing);
		EXPECT_EQ(layouts[phase].tiles.front().forward, repeated[phase].tiles.front().forward);
		EXPECT_NE(layouts[phase].packing, other_candidate[phase].packing);
		const auto dependencies = LayoutDependencyGroups(layouts[phase]);
		ASSERT_EQ(layouts[phase].tiles.size(), dependencies.size());
		for (const auto &group : dependencies) {
			EXPECT_FALSE(group.empty());
			EXPECT_LE(group.size(), 8u);
		}
		std::vector<uint8_t> bits(layouts[phase].logical_bits.size(), 0), encoded, decoded;
		for (size_t logical = 0; logical < bits.size(); ++logical) {
			bits[logical] = 1;
			ASSERT_TRUE(EncodeLayout(layouts[phase], bits, encoded));
			ASSERT_TRUE(DecodeLayoutForVerification(layouts[phase], encoded, decoded));
			EXPECT_EQ(bits, decoded);
			bits[logical] = 0;
		}
	}
	EXPECT_NE(layouts[0].packing, layouts[1].packing);
}

TEST(RegionVMEncodingTest, RejectsDamagedBijectionsAndNonBits)
{
	const auto layouts = Build(Region(), {});
	EncodingPlan broken = layouts.front();
	ASSERT_TRUE(VerifyEncodingPlan(broken));
	broken.tiles.front().forward[0] = broken.tiles.front().forward[1];
	EXPECT_FALSE(VerifyEncodingPlan(broken));
	broken = layouts.front();
	broken.packing[0] = broken.packing[1];
	EXPECT_FALSE(VerifyEncodingPlan(broken));
	broken = layouts.front();
	broken.coupling.front().front().second = broken.coupling.front().front().first;
	EXPECT_FALSE(VerifyEncodingPlan(broken));
	std::vector<uint8_t> bits(layouts.front().logical_bits.size(), 0);
	bits.front() = 2;
	std::vector<uint8_t> encoded;
	EXPECT_FALSE(EncodeLayout(layouts.front(), bits, encoded));
}

TEST(RegionVMEncodingTest, AdvancesTheRollingStateFromTheSelectedSourceEdge)
{
	SourceRegionIR source = Region();
	SourceEdge edge;
	edge.id = SourceEdgeId(0);
	edge.from.block = source.blocks.front().id;
	source.edges.push_back(edge);
	LayoutRoll roll;
	ProjectError error;
	ASSERT_TRUE(BuildLayoutRoll(source, edge.id, 2, 0, {}, std::string(64, 'a'), roll, error)) << error.reason;
	uint8_t phase = 0;
	uint32_t result = 0;
	const uint32_t initial = 0xf0010040;
	std::vector<SourceRuntimeBits> data{{12, 0x567, 0xfff}, {32, 0xabcdef01, 0xffffffff}};
	ASSERT_TRUE(ApplyLayoutRoll(roll, 2, initial, data, phase, result));
	EXPECT_NE(2u, phase);
	const uint64_t packed = (uint64_t(0xabcdef01) << 12) | 0x567;
	const uint32_t sum = roll.addend + initial;
	EXPECT_EQ(((sum << 7) | (sum >> 25)) ^ static_cast<uint32_t>(packed) ^ static_cast<uint32_t>(packed >> 32) ^ roll.xor_mask, result);
	data[0].defined_mask = 0x7ff;
	EXPECT_FALSE(ApplyLayoutRoll(roll, 2, initial, data, phase, result));
}

TEST(RegionVMEncodingTest, ProvesTwoDistinctBooleanFamiliesOverAllEncodedInputs)
{
	const auto layouts = Build(Region(), {});
	LocalRelation relation;
	relation.before = {layouts[0].tiles[0], layouts[0].tiles[1]};
	relation.after = {layouts[1].tiles[0], layouts[1].tiles[1]};
	relation.bindings = {{LocalExpressionKind::Xor, 0, 4}, {LocalExpressionKind::And, 0, 4}, {LocalExpressionKind::Not, 2, 0},
		{LocalExpressionKind::Input, 3, 0}, {LocalExpressionKind::Input, 0, 0}, {LocalExpressionKind::Input, 1, 0},
		{LocalExpressionKind::Input, 6, 0}, {LocalExpressionKind::Constant, 1, 0}};
	BooleanNetwork polynomial, selections;
	ASSERT_TRUE(SynthesizeLocalRelation(relation, CircuitFamily::AlgebraicNormalForm, polynomial));
	ASSERT_TRUE(SynthesizeLocalRelation(relation, CircuitFamily::Shannon, selections));
	EXPECT_NE(polynomial.nodes.size(), selections.nodes.size());
	for (uint16_t encoded = 0; encoded < 256; ++encoded) {
		const uint8_t left = relation.before[0].inverse[encoded & 15];
		const uint8_t right = relation.before[1].inverse[encoded >> 4];
		const uint8_t next_left = ((left ^ right) & 1) | (((left & right) & 1) << 1) | ((~left) & 4) | (left & 8);
		const uint8_t next_right = (left & 3) | (right & 4) | 8;
		const uint8_t expected = relation.after[0].forward[next_left] | (relation.after[1].forward[next_right] << 4);
		uint8_t first = 0, second = 0;
		ASSERT_TRUE(EvaluateBooleanNetwork(polynomial, static_cast<uint8_t>(encoded), first));
		ASSERT_TRUE(EvaluateBooleanNetwork(selections, static_cast<uint8_t>(encoded), second));
		EXPECT_EQ(expected, first);
		EXPECT_EQ(expected, second);
	}
	polynomial.outputs[0] = BooleanValueId(8);
	EXPECT_FALSE(VerifyLocalRelation(relation, polynomial));
}

TEST(RegionVMEncodingTest, TransitionsProtectedWordsIntoDifferentTargetLayouts)
{
	const auto layouts = Build(Region(), {});
	const size_t width = layouts.front().logical_bits.size();
	std::vector<LayoutBitBinding> bindings;
	for (uint32_t bit = 0; bit < width; ++bit)
		bindings.push_back({LocalExpressionKind::Input, static_cast<uint32_t>((bit + 7) % width), 0});
	bindings[0] = {LocalExpressionKind::Xor, 14, 31};
	bindings[32] = {LocalExpressionKind::And, 3, 7};
	bindings[64] = {LocalExpressionKind::Not, 60, 0};
	bindings[65] = {LocalExpressionKind::Constant, 1, 0};
	BooleanNetwork transition;
	ASSERT_TRUE(BuildEncodedTransition(layouts[0], layouts[1], bindings, CircuitFamily::Shannon, transition));
	for (unsigned sample = 0; sample < 64; ++sample) {
		std::vector<uint8_t> inputs(width), expected(width), encoded_inputs, encoded_expected, observed;
		for (size_t bit = 0; bit < width; ++bit)
			inputs[bit] = (sample >> ((bit * 11 + 3) % 6)) & 1;
		for (size_t bit = 0; bit < width; ++bit)
			expected[bit] = inputs[(bit + 7) % width];
		expected[0] = inputs[14] ^ inputs[31];
		expected[32] = inputs[3] & inputs[7];
		expected[64] = 1 ^ inputs[60];
		expected[65] = 1;
		ASSERT_TRUE(EncodeLayout(layouts[0], inputs, encoded_inputs));
		ASSERT_TRUE(EncodeLayout(layouts[1], expected, encoded_expected));
		std::vector<uint8_t> physical;
		for (uint8_t word : encoded_inputs) {
			for (unsigned bit = 0; bit < 4; ++bit)
				physical.push_back((word >> bit) & 1);
		}
		ASSERT_TRUE(EvaluateBooleanNetwork(transition, physical, observed));
		ASSERT_EQ(width, observed.size());
		for (size_t group = 0; group < encoded_expected.size(); ++group) {
			uint8_t result = 0;
			for (unsigned bit = 0; bit < 4; ++bit)
				result |= observed[group * 4 + bit] << bit;
			EXPECT_EQ(encoded_expected[group], result);
		}
	}
}

} // namespace
