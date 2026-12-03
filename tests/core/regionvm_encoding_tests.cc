#include "../../core/regionvm_encoding.h"
#include "../../core/regionvm_project_xml.h"
#include "../../core/regionvm_rewrite.h"
#include "../../core/regionvm_transition.h"

#include <algorithm>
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

TEST(RegionVMEncodingTest, ScopedContinuationDoesNotAliasTheOriginalBlockEntry)
{
	auto source = Region();
	const auto block = source.blocks.front().id;
	source.blocks.front().values = {SourceValueId(0), SourceValueId(1)};
	source.values[0].point = {block, 0};
	source.values[1].point = {block, 1};
	const auto original = Build(source, {});
	ProjectError error;
	PositionedEncodingCut cut{{block, 1}, 9, {{SourceValueId(0), true}}};
	std::array<EncodingPlan, 4> resumed;
	ASSERT_TRUE(BuildPositionEncodingPlans(source, cut, {}, std::string(64, 'a'), 0, resumed, error)) << error.reason;
	EXPECT_EQ(block, resumed.front().point().block);
	EXPECT_EQ(1u, resumed.front().point().position);
	EXPECT_EQ(LayoutId(36), resumed.front().id);
	EXPECT_EQ(4, std::count_if(resumed.front().logical_bits.begin(), resumed.front().logical_bits.end(),
		[](const StateBit &bit) { return bit.kind == StateBitKind::Continuation; }));
	EXPECT_NE(original.front().id, resumed.front().id);
	auto moved = resumed.front();
	moved.source_position = 2;
	EXPECT_FALSE(SameEncodingPlan(resumed.front(), moved));
	cut.live_ports.push_back({SourceValueId(1), true});
	EXPECT_FALSE(BuildPositionEncodingPlans(source, cut, {}, std::string(64, 'a'), 0, resumed, error));
	EXPECT_EQ("invalid-encoding-position", error.reason);
	cut.point.position = 2;
	EXPECT_TRUE(BuildPositionEncodingPlans(source, cut, {}, std::string(64, 'a'), 0, resumed, error));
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

TEST(RegionVMEncodingTest, ReusesEncodedWorkspaceAndRejectsChangedSourceReferences)
{
	const auto layouts = Build(Region(), {});
	const EncodingPlan &entry = layouts[0];
	const uint32_t first = static_cast<uint32_t>(entry.logical_bits.size());
	TransitionArmPlan arm;
	arm.exit = &layouts[1];
	arm.edge = SourceEdgeId(3);
	arm.computations = {{LocalExpressionKind::Xor, 0, 1}, {LocalExpressionKind::And, first, 2},
		{LocalExpressionKind::Xor, first + 1, 3}, {LocalExpressionKind::And, first + 2, 4},
		{LocalExpressionKind::Xor, first + 3, 5}, {LocalExpressionKind::And, first + 4, 6},
		{LocalExpressionKind::Xor, first + 5, 7}, {LocalExpressionKind::And, first + 6, 8}};
	arm.bindings.assign(first, {LocalExpressionKind::Constant, 0, 0});
	arm.bindings.front() = {LocalExpressionKind::Input, first + 7, 0};
	size_t temporary_count = 0;
	ASSERT_TRUE(CountTransitionTemporaryCodes(entry, arm, temporary_count));
	ASSERT_EQ(1u, temporary_count);
	arm.temporary_codes.push_back(layouts[2].tiles.front());
	TransitionNetwork network;
	ASSERT_TRUE(BuildTransitionNetwork(entry, {arm}, CircuitFamily::AlgebraicNormalForm, network));
	TransitionSchedule schedule;
	ASSERT_TRUE(BuildTransitionSchedule(network, schedule));
	EXPECT_LT(schedule.peak_slots, schedule.evaluation.size());
	EXPECT_EQ(first, schedule.publication_slots.size());
	EXPECT_LT(schedule.selector_slot, schedule.peak_slots);

	auto wrong = arm;
	wrong.computations[1].right = 3;
	EXPECT_FALSE(VerifyTransitionNetwork(entry, {wrong}, network));
	auto changed = network;
	const auto binding = std::find_if(changed.operations.begin(), changed.operations.end(), [](const ProtectedWordStep &step) {
		return step.operation == ProtectedWordOperation::LocalBinding && step.binding == LocalExpressionKind::And;
	});
	ASSERT_NE(changed.operations.end(), binding);
	changed.words[binding->writes.index].bits[0] = changed.boolean.outputs.back();
	EXPECT_FALSE(VerifyTransitionNetwork(entry, {arm}, changed));

	for (uint32_t row = 0; row < 512; row += 7) {
		std::vector<uint8_t> source(first, 0), encoded, actual, words(first / 4, 0), recovered;
		for (unsigned bit = 0; bit < 9; ++bit)
			source[bit] = (row >> bit) & 1u;
		ASSERT_TRUE(EncodeLayout(entry, source, encoded));
		std::vector<uint8_t> physical;
		for (uint8_t word : encoded) {
			for (unsigned bit = 0; bit < 4; ++bit)
				physical.push_back((word >> bit) & 1u);
		}
		ASSERT_TRUE(EvaluateBooleanNetwork(network.boolean, physical, actual));
		for (size_t bit = 0; bit < actual.size(); ++bit)
			words[bit / 4] |= actual[bit] << (bit % 4);
		ASSERT_TRUE(DecodeLayoutForVerification(*arm.exit, words, recovered));
		uint8_t expected = source[0] ^ source[1];
		for (unsigned bit = 2; bit < 9; ++bit)
			expected = bit % 2 ? expected ^ source[bit] : expected & source[bit];
		EXPECT_EQ(expected, recovered.front());
		EXPECT_TRUE(std::all_of(recovered.begin() + 1, recovered.end(), [](uint8_t bit) { return bit == 0; }));
	}
}

TEST(RegionVMEncodingTest, CutsAtDifferentOriginalDataAndControlConsumers)
{
	SourceRegionIR source;
	source.region_id = "consumers";
	source.blocks.resize(5);
	for (uint32_t index = 0; index < source.blocks.size(); ++index)
		source.blocks[index].id = SourceBlockId(index);
	const auto value = [&](uint32_t block, SourceOp operation, uint16_t width, const std::vector<SourceValueId> &operands) {
		const SourceValueId id(static_cast<uint32_t>(source.values.size()));
		SourceValue result;
		result.operation = operation;
		result.bits = width;
		result.operands = operands;
		result.point.block = SourceBlockId(block);
		source.values.push_back(std::move(result));
		if (operation != SourceOp::Phi)
			source.blocks[block].values.push_back(id);
		return id;
	};
	const auto edge = [&](uint32_t from, uint32_t to, SourceEdgeRole role, SourceValueId guard = SourceValueId()) {
		SourceEdge connection;
		connection.id = SourceEdgeId(static_cast<uint32_t>(source.edges.size()));
		connection.from.block = SourceBlockId(from);
		connection.to.block = SourceBlockId(to);
		connection.role = role;
		connection.guard = guard;
		source.blocks[from].outgoing.push_back(connection.id);
		source.edges.push_back(connection);
		return connection.id;
	};
	const auto left = value(0, SourceOp::EntryValue, 32, {});
	const auto sum = value(0, SourceOp::Add, 32, {left, left});
	const auto e01 = edge(0, 1, SourceEdgeRole::Direct);
	const auto at_second = value(1, SourceOp::Phi, 32, {});
	source.blocks[1].phis.push_back({at_second, {{e01, sum}}});
	const auto difference = value(1, SourceOp::Subtract, 32, {at_second, left});
	const auto zero = value(1, SourceOp::ArithmeticFlag, 1, {at_second, left, difference});
	const auto e12 = edge(1, 2, SourceEdgeRole::Direct);
	const auto at_guard = value(2, SourceOp::Phi, 1, {});
	source.blocks[2].phis.push_back({at_guard, {{e12, zero}}});
	edge(2, 3, SourceEdgeRole::Taken, at_guard);
	edge(2, 4, SourceEdgeRole::NotTaken, value(2, SourceOp::Not, 1, {at_guard}));
	SourceExit result;
	result.state.registers[0] = difference;
	source.exits.push_back(result);

	ProjectError error;
	std::vector<RegionCandidate> candidates;
	ASSERT_TRUE(PlanRegionCandidates(source, candidates, error)) << error.reason;
	ASSERT_EQ(8u, candidates.size());
	EXPECT_EQ(3u, candidates[0].windows.size());
	EXPECT_EQ(4u, candidates[2].windows.size());
	EXPECT_EQ(4u, candidates[4].windows.size());
	EXPECT_EQ(5u, candidates[6].windows.size());
	ASSERT_EQ(1u, candidates[2].consumer_cuts.size());
	EXPECT_EQ(e01, candidates[2].consumer_cuts[0].edge);
	EXPECT_EQ(sum, candidates[2].consumer_cuts[0].producer);
	EXPECT_EQ(difference, candidates[2].consumer_cuts[0].consumer);
	EXPECT_EQ(static_cast<uint8_t>(DataObservation::ReturnRax), candidates[2].consumer_cuts[0].observation_roots);
	ASSERT_EQ(1u, candidates[4].consumer_cuts.size());
	EXPECT_EQ(e12, candidates[4].consumer_cuts[0].edge);
	EXPECT_EQ(zero, candidates[4].consumer_cuts[0].producer);
	EXPECT_EQ(at_guard, candidates[4].consumer_cuts[0].consumer);
	EXPECT_TRUE(VerifyCandidatePlan(source, candidates[6], error));
	auto missing = candidates[6];
	missing.consumer_cuts.pop_back();
	EXPECT_FALSE(VerifyCandidatePlan(source, missing, error));
	auto forged = candidates[2];
	forged.consumer_cuts.front().kind = CutConsumer::Guard;
	forged.consumer_cuts.front().observation_roots = 0;
	EXPECT_FALSE(VerifyCandidatePlan(source, forged, error));
	source.exits.front().state.registers[0] = left;
	ASSERT_TRUE(PlanRegionCandidates(source, candidates, error)) << error.reason;
	EXPECT_TRUE(candidates[2].consumer_cuts.empty());
	EXPECT_EQ(3u, candidates[2].windows.size());
	EXPECT_EQ(4u, candidates[4].windows.size());
}

TEST(RegionVMEncodingTest, SelectsByVerifiedSourceStructureRegardlessOfMeasuredCost)
{
	RegionCandidate first, second;
	first.ordinal = 0;
	second.ordinal = 3;
	first.result.native_verified = true;
	second.result.native_verified = true;
	first.result.source_arithmetic_count = 1;
	second.result.source_arithmetic_count = 2;
	EXPECT_TRUE(PreferRegionCandidate(second, first));
	first.result.native_bytes = 1;
	first.result.scratch_bytes = 1;
	first.result.native_sha256 = std::string(64, '0');
	second.result.native_bytes = 1000000000;
	second.result.scratch_bytes = 1000000;
	second.result.native_sha256 = std::string(64, 'f');
	EXPECT_TRUE(PreferRegionCandidate(second, first));
	std::swap(first.result.native_bytes, second.result.native_bytes);
	std::swap(first.result.scratch_bytes, second.result.scratch_bytes);
	std::swap(first.result.native_sha256, second.result.native_sha256);
	EXPECT_TRUE(PreferRegionCandidate(second, first));
	first.result.source_arithmetic_count = second.result.source_arithmetic_count;
	EXPECT_TRUE(PreferRegionCandidate(first, second));
}

} // namespace
