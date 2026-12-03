#include "../../core/regionvm_native.h"
#include "../../core/regionvm_encoding.h"
#include "../../core/regionvm_private_object.h"
#include "../../core/regionvm_predication.h"
#include "../../core/regionvm_project_xml.h"
#include "../../core/regionvm_transition.h"

#include <algorithm>
#include <cstring>
#include <stdexcept>
#include <gtest/gtest.h>

#ifdef _WIN32
#include <windows.h>
#endif

#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
#include "../regionvm/replay/private_machine_trace.h"
#endif

namespace {

using namespace regionvm;

BooleanNetwork TwoOutputs()
{
	BooleanNetwork result;
	result.input_bits = 2;
	BooleanNode left;
	left.operation = BooleanOperation::Input;
	BooleanNode right = left;
	right.literal = 1;
	BooleanNode xored;
	xored.operation = BooleanOperation::Xor;
	xored.left = BooleanValueId(0);
	xored.right = BooleanValueId(1);
	BooleanNode conjunction = xored;
	conjunction.operation = BooleanOperation::And;
	result.nodes = {left, right, xored, conjunction};
	result.outputs = {BooleanValueId(2), BooleanValueId(3)};
	return result;
}

TEST(RegionVMNativeTest, IndependentlyDecodesEveryInstructionAndChecksOutputSemantics)
{
	const auto network = TwoOutputs();
	NativeBooleanFragment fragment;
	ProjectError error;
	ASSERT_TRUE(EmitNativeBooleanFragment(network, fragment, error)) << error.reason << ' ' << error.detail;
	EXPECT_LT(fragment.frame_bytes, network.nodes.size());
	std::vector<NativeBooleanInstruction> decoded;
	ASSERT_TRUE(VerifyNativeBooleanFragment(network, fragment, decoded, error)) << error.reason << ' ' << error.detail;
	ASSERT_FALSE(decoded.empty());
	EXPECT_EQ(NativeBooleanOperation::Return, decoded.back().operation);
	EXPECT_EQ(fragment.bytes.size(), decoded.back().offset + decoded.back().size);
	EXPECT_EQ(2, std::count_if(decoded.begin(), decoded.end(), [](const NativeBooleanInstruction &step) {
		return step.operation == NativeBooleanOperation::Publish;
	}));
	const auto changed = std::find_if(decoded.begin(), decoded.end(), [](const NativeBooleanInstruction &step) {
		return step.operation == NativeBooleanOperation::XorFrame;
	});
	ASSERT_NE(decoded.end(), changed);
	auto mutation = fragment;
	ASSERT_EQ(0x32, mutation.bytes.at(changed->offset + 1));
	mutation.bytes.at(changed->offset + 1) = 0x22;
	EXPECT_FALSE(VerifyNativeBooleanFragment(network, mutation, decoded, error));
	EXPECT_EQ("native-boolean-equivalence", error.reason);
}

TEST(RegionVMNativeTest, RejectsTruncatedNativeCodeAndInvalidSsa)
{
	const auto network = TwoOutputs();
	NativeBooleanFragment fragment;
	ProjectError error;
	ASSERT_TRUE(EmitNativeBooleanFragment(network, fragment, error)) << error.detail;
	auto shortened = fragment;
	shortened.bytes.pop_back();
	std::vector<NativeBooleanInstruction> decoded;
	EXPECT_FALSE(VerifyNativeBooleanFragment(network, shortened, decoded, error));
	EXPECT_EQ("native-boolean-return", error.reason);
	auto invalid = network;
	invalid.nodes[2].left = BooleanValueId(3);
	EXPECT_FALSE(EmitNativeBooleanFragment(invalid, fragment, error));
	EXPECT_EQ("native-boolean-dependency", error.reason);
}

TEST(RegionVMNativeTest, LocalTruthCutsKeepARecomputedWireDistinctFromAnInput)
{
	BooleanBuilder containing(2);
	const auto first = containing.Input(0);
	const auto second = containing.Input(1);
	const auto already_computed = containing.Xor(first, second);
	BooleanBuilder local(3);
	const auto output = local.Xor(local.Input(0), local.Input(1));
	const auto relation = local.Finish({output});
	const auto separate = containing.Inline(relation, {first, second, already_computed}).front();
	EXPECT_NE(already_computed, separate);
	EXPECT_EQ(already_computed, containing.Xor(first, second));
	const auto completed = containing.Finish({already_computed, separate});
	for (uint8_t input = 0; input < 4; ++input) {
		uint8_t result = 0xff;
		ASSERT_TRUE(EvaluateBooleanNetwork(completed, input, result));
		EXPECT_EQ(input == 1 || input == 2 ? 3 : 0, result);
	}
}

SourceRegionIR PureDiamond()
{
	SourceRegionIR source;
	source.region_id = "pure-diamond-proof";
	for (uint32_t index = 0; index < 4; ++index) {
		SourceBlock block;
		block.id = SourceBlockId(index);
		block.origin.instruction_rva = 0x1000 + index * 16;
		source.blocks.push_back(block);
	}
	SourceValue condition;
	condition.bits = 1;
	condition.operation = SourceOp::EntryValue;
	SourceValue inverse = condition;
	inverse.operation = SourceOp::Not;
	inverse.operands = {SourceValueId(0)};
	SourceValue a;
	a.bits = 32;
	a.immediate = 0x11111111;
	SourceValue b = a;
	b.immediate = 0x22222222;
	SourceValue phi = a;
	phi.operation = SourceOp::Phi;
	source.values = {condition, inverse, a, b, phi};
	source.blocks[1].values = {SourceValueId(2)};
	source.blocks[2].values = {SourceValueId(3)};
	const auto edge = [&](uint32_t from, uint32_t to, SourceEdgeRole role, SourceValueId guard = {}) {
		SourceEdge item;
		item.id = SourceEdgeId(static_cast<uint32_t>(source.edges.size()));
		item.from.block = SourceBlockId(from);
		item.from.position = static_cast<uint32_t>(source.blocks[from].values.size());
		item.to.block = SourceBlockId(to);
		item.role = role;
		item.guard = guard;
		source.blocks[from].outgoing.push_back(item.id);
		source.edges.push_back(item);
		return item.id;
	};
	edge(0, 1, SourceEdgeRole::NotTaken, SourceValueId(1));
	edge(0, 2, SourceEdgeRole::Taken, SourceValueId(0));
	const auto left = edge(1, 3, SourceEdgeRole::Direct);
	const auto right = edge(2, 3, SourceEdgeRole::Direct);
	source.blocks[3].phis = {{SourceValueId(4), {{left, SourceValueId(2)}, {right, SourceValueId(3)}}}};
	return source;
}

TEST(RegionVMPredicationProofTest, RequiresTheOriginalJoinAndPhi)
{
	const auto source = PureDiamond();
	ProjectError error;
	PredicationPlan plan;
	ASSERT_TRUE(ProvePredication(source, SourceBlockId(0), plan, error)) << error.reason;
	EXPECT_EQ(SourceBlockId(3), plan.join);
	ASSERT_EQ(1u, plan.phis.size());
	EXPECT_EQ(SourceValueId(2), plan.phis.front().incoming[0]);
	EXPECT_EQ(SourceValueId(3), plan.phis.front().incoming[1]);
	ASSERT_TRUE(VerifyPredication(source, plan, error));
	plan.phis.front().incoming[0] = SourceValueId(3);
	EXPECT_FALSE(VerifyPredication(source, plan, error));
	EXPECT_EQ("predication-witness-changed", error.reason);
}

TEST(RegionVMPredicationProofTest, RejectsEffectsAdditionalIngressAndNonterminatingArms)
{
	ProjectError error;
	PredicationPlan plan;
	for (const auto kind : {SourceEffectKind::Load, SourceEffectKind::Store, SourceEffectKind::UnboundCall,
		SourceEffectKind::AtomicAdd, SourceEffectKind::IntegerDivide}) {
		auto source = PureDiamond();
		SourceEffect effect;
		effect.id = SourceEffectId(0);
		effect.kind = kind;
		effect.point.block = SourceBlockId(1);
		source.effects.push_back(effect);
		source.blocks[1].effects = {effect.id};
		++source.edges[2].from.position;
		EXPECT_FALSE(ProvePredication(source, SourceBlockId(0), plan, error));
		EXPECT_EQ("predication-effect-arm", error.reason);
	}
	auto cycle = PureDiamond();
	cycle.edges[2].to.block = SourceBlockId(1);
	EXPECT_FALSE(ProvePredication(cycle, SourceBlockId(0), plan, error));
	EXPECT_EQ("predication-nonterminating-arm", error.reason);
	auto entered = PureDiamond();
	SourceEdge other;
	other.id = SourceEdgeId(4);
	other.role = SourceEdgeRole::Entry;
	other.to.block = SourceBlockId(1);
	entered.edges.push_back(other);
	EXPECT_FALSE(ProvePredication(entered, SourceBlockId(0), plan, error));
	EXPECT_EQ("predication-arm-entry", error.reason);
	auto premature = PureDiamond();
	premature.edges[2].from.position = 0;
	EXPECT_FALSE(ProvePredication(premature, SourceBlockId(0), plan, error));
	EXPECT_EQ("predication-source", error.reason);
	auto undefined = PureDiamond();
	SourceValue ghost;
	ghost.bits = 1;
	ghost.operation = SourceOp::Undefined;
	undefined.values.push_back(ghost);
	undefined.values[0].operation = SourceOp::Not;
	undefined.values[0].operands = {SourceValueId(5)};
	EXPECT_FALSE(ProvePredication(undefined, SourceBlockId(0), plan, error));
	EXPECT_EQ("predication-guard-definedness", error.reason);
}

#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
class ExecutableLeaf {
public:
	explicit ExecutableLeaf(const NativeBooleanFragment &fragment)
		: ExecutableLeaf(fragment.bytes) {}
	explicit ExecutableLeaf(const std::vector<uint8_t> &bytes)
		: address_(VirtualAlloc(nullptr, bytes.size(), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE))
	{
		if (!address_)
			return;
		std::memcpy(address_, bytes.data(), bytes.size());
		DWORD previous = 0;
		executable_ = VirtualProtect(address_, bytes.size(), PAGE_EXECUTE_READ, &previous) &&
			FlushInstructionCache(GetCurrentProcess(), address_, bytes.size());
	}
	~ExecutableLeaf()
	{
		if (address_)
			VirtualFree(address_, 0, MEM_RELEASE);
	}
	bool valid() const { return executable_; }
	uint8_t Run(const std::vector<uint8_t> &input, std::vector<uint8_t> &output, std::vector<uint8_t> &scratch) const
	{
		using Entry = uint8_t (*)(const uint8_t *, uint8_t *, uint8_t *);
		return reinterpret_cast<Entry>(address_)(input.data(), output.data(), scratch.data());
	}
	uint32_t RunAt(uint32_t offset, const std::vector<uint8_t> &input, std::vector<uint8_t> &output, std::vector<uint8_t> &scratch) const
	{
		using Entry = uint32_t (*)(const uint8_t *, uint8_t *, uint8_t *);
		return reinterpret_cast<Entry>(static_cast<uint8_t *>(address_) + offset)(input.data(), output.data(), scratch.data());
	}
private:
	void *address_;
	bool executable_ = false;
};

TEST(RegionVMNativeTest, ExecutesActualCrossLayoutNetworksInBothCircuitFamilies)
{
	SourceRegionIR source;
	source.region_id = "verified-boolean-leaf";
	SourceBlock block;
	block.id = SourceBlockId(0);
	block.origin.instruction_rva = 0x1000;
	source.blocks.push_back(block);
	SourceValue value;
	value.bits = 8;
	source.values.push_back(value);
	std::array<EncodingPlan, 4> layouts;
	ProjectError error;
	ASSERT_TRUE(BuildEncodingPlans(source, block.id, {{SourceValueId(0), false}}, {}, std::string(64, 'a'), 0, layouts, error))
		<< error.reason << ' ' << error.detail;
	const auto width = layouts[0].logical_bits.size();
	std::vector<LayoutBitBinding> bindings;
	for (uint32_t bit = 0; bit < width; ++bit)
		bindings.push_back({LocalExpressionKind::Input, bit, 0});
	bindings[0] = {LocalExpressionKind::Xor, 3, 5};
	bindings[1] = {LocalExpressionKind::And, 2, 7};
	for (const auto family : {CircuitFamily::AlgebraicNormalForm, CircuitFamily::Shannon}) {
		BooleanNetwork network;
		ASSERT_TRUE(BuildEncodedTransition(layouts[0], layouts[1], bindings, family, network));
		NativeBooleanFragment fragment;
		ASSERT_TRUE(EmitNativeBooleanFragment(network, fragment, error)) << error.reason << ' ' << error.detail;
		ExecutableLeaf leaf(fragment);
		ASSERT_TRUE(leaf.valid());
		for (uint32_t sample = 0; sample < 64; ++sample) {
			std::vector<uint8_t> logical(width), packed, input, expected_words;
			for (size_t bit = 0; bit < width; ++bit)
				logical[bit] = static_cast<uint8_t>((sample >> (bit % 6)) & 1);
			ASSERT_TRUE(EncodeLayout(layouts[0], logical, packed));
			for (const uint8_t tile : packed) {
				for (unsigned bit = 0; bit < 4; ++bit)
					input.push_back((tile >> bit) & 1);
			}
			logical[0] = logical[3] ^ logical[5];
			logical[1] = logical[2] & logical[7];
			ASSERT_TRUE(EncodeLayout(layouts[1], logical, expected_words));
			std::vector<uint8_t> output(fragment.output_bits, 0x7f), scratch(fragment.frame_bytes, 0x7e), expected;
			leaf.Run(input, output, scratch);
			for (const uint8_t tile : expected_words) {
				for (unsigned bit = 0; bit < 4; ++bit)
					expected.push_back((tile >> bit) & 1);
			}
			EXPECT_EQ(expected, output) << sample;
		}
	}
}

std::vector<uint8_t> UnpackTiles(const std::vector<uint8_t> &tiles)
{
	std::vector<uint8_t> bits;
	for (const uint8_t tile : tiles) {
		for (unsigned bit = 0; bit < 4; ++bit)
			bits.push_back((tile >> bit) & 1);
	}
	return bits;
}

TEST(RegionVMNativeTest, ExecutesAndChecksTheTypedMultiArmSchedule)
{
	SourceRegionIR source;
	source.region_id = "typed-native-two-arm-leaf";
	SourceBlock block;
	block.id = SourceBlockId(0);
	block.origin.instruction_rva = 0x1000;
	source.blocks.push_back(block);
	SourceValue value;
	value.bits = 8;
	source.values.push_back(value);
	std::array<EncodingPlan, 4> layouts;
	ProjectError error;
	ASSERT_TRUE(BuildEncodingPlans(source, block.id, {{SourceValueId(0), false}}, {}, std::string(64, 'b'), 1, layouts, error))
		<< error.reason << ' ' << error.detail;
	const auto width = layouts[0].logical_bits.size();
	std::vector<TransitionArmPlan> arms(2);
	for (uint32_t arm = 0; arm < arms.size(); ++arm) {
		auto &plan = arms[arm];
		plan.edge = SourceEdgeId(arm);
		plan.exit = &layouts[arm + 1];
		plan.trigger = TransitionTriggerKind::PurePredicate;
		plan.predicate_bit = 3;
		plan.predicate_when_set = arm == 1;
		for (uint32_t bit = 0; bit < width; ++bit)
			plan.bindings.push_back({LocalExpressionKind::Input, bit, 0});
	}
	arms[0].bindings[0] = {LocalExpressionKind::Xor, 1, 2};
	arms[1].bindings[0] = {LocalExpressionKind::And, 1, 2};
	for (const auto family : {CircuitFamily::AlgebraicNormalForm, CircuitFamily::Shannon}) {
		TransitionNetwork network;
		ASSERT_TRUE(BuildTransitionNetwork(layouts[0], arms, family, network));
		TransitionSchedule schedule;
		ASSERT_TRUE(BuildTransitionSchedule(network, schedule));
		NativeBooleanFragment fragment;
		ASSERT_TRUE(EmitNativeTransitionNetwork(layouts[0], arms, network, fragment, error)) << error.reason << ' ' << error.detail;
		EXPECT_EQ(schedule.peak_slots, fragment.frame_bytes);
		EXPECT_LT(fragment.frame_bytes, schedule.evaluation.size());
		std::vector<NativeBooleanInstruction> decoded;
		ASSERT_TRUE(VerifyNativeTransitionNetwork(layouts[0], arms, network, fragment, decoded, error)) << error.reason << ' ' << error.detail;
		ASSERT_GE(decoded.size(), 2u);
		const auto final_load = decoded[decoded.size() - 2];
		EXPECT_EQ(NativeBooleanOperation::LoadFrame, final_load.operation);
		EXPECT_EQ(schedule.selector_slot, final_load.operand);
		auto wrong_edge = fragment;
		const auto selector_bytes = wrong_edge.bytes.begin() + final_load.offset;
		const auto selector_position = wrong_edge.bytes.erase(selector_bytes, selector_bytes + final_load.size);
		wrong_edge.bytes.insert(selector_position, {0xb8, 0, 0, 0, 0});
		EXPECT_FALSE(VerifyNativeTransitionNetwork(layouts[0], arms, network, wrong_edge, decoded, error));
		EXPECT_EQ("native-boolean-publication", error.reason);
		auto redundant = fragment;
		const auto first_load = fragment.bytes.begin() + final_load.offset;
		redundant.bytes.insert(redundant.bytes.begin() + final_load.offset, first_load, first_load + final_load.size);
		EXPECT_FALSE(VerifyNativeTransitionNetwork(layouts[0], arms, network, redundant, decoded, error));
		EXPECT_EQ("native-transition-schedule", error.reason);
		auto wrong_domain = network;
		ASSERT_FALSE(wrong_domain.words.empty());
		wrong_domain.words.front().version += 1;
		EXPECT_FALSE(VerifyNativeTransitionNetwork(layouts[0], arms, wrong_domain, fragment, decoded, error));
		EXPECT_EQ("native-transition-network", error.reason);
		ExecutableLeaf leaf(fragment);
		ASSERT_TRUE(leaf.valid());
		for (uint32_t sample = 0; sample < 256; ++sample) {
			std::vector<uint8_t> logical(width), packed;
			for (size_t bit = 0; bit < width; ++bit)
				logical[bit] = static_cast<uint8_t>((sample >> (bit % 8)) & 1);
			ASSERT_TRUE(EncodeLayout(layouts[0], logical, packed));
			const auto input = UnpackTiles(packed);
			const auto selected = logical[3];
			logical[0] = selected ? (logical[1] & logical[2]) : (logical[1] ^ logical[2]);
			ASSERT_TRUE(EncodeLayout(layouts[selected + 1], logical, packed));
			std::vector<uint8_t> output(fragment.output_bits, 0x7f), scratch(fragment.frame_bytes, 0x7e);
			EXPECT_EQ(selected, leaf.Run(input, output, scratch)) << sample;
			EXPECT_EQ(UnpackTiles(packed), output) << sample;
		}
	}
}
TEST(RegionVMNativeTest, LinksBothSourceArmsToVerifiedFragmentEntries)
{
	SourceRegionIR source;
	source.region_id = "native-direct-edge-layout";
	SourceValue value, predicate, inverse;
	value.bits = 8;
	predicate.bits = inverse.bits = 1;
	predicate.operation = SourceOp::EntryValue;
	inverse.operation = SourceOp::Not;
	inverse.operands = {SourceValueId(1)};
	source.values = {value, predicate, inverse};
	source.exits.emplace_back();
	for (uint32_t index = 0; index < 4; ++index) {
		SourceBlock block;
		block.id = SourceBlockId(index);
		block.origin.instruction_rva = 0x1000 + index * 16;
		source.blocks.push_back(block);
	}
	const auto edge = [&](uint32_t from, SourceBlockId target, SourceEdgeRole role, SourceValueId guard) {
		SourceEdge next;
		next.id = SourceEdgeId(static_cast<uint32_t>(source.edges.size()));
		next.from.block = SourceBlockId(from);
		next.to.block = target;
		if (!target.valid())
			next.to.exit = SourceExitId(0);
		next.role = role;
		next.guard = guard;
		source.blocks[from].outgoing.push_back(next.id);
		source.edges.push_back(next);
		return next.id;
	};
	const auto when_clear = edge(3, SourceBlockId(0), SourceEdgeRole::NotTaken, SourceValueId(2));
	const auto when_set = edge(3, SourceBlockId(2), SourceEdgeRole::Taken, SourceValueId(1));
	const auto exit_low = edge(0, {}, SourceEdgeRole::Exit, {});
	const auto exit_high = edge(2, {}, SourceEdgeRole::Exit, {});
	const std::vector<SourceEdgeId> prefix{edge(1, SourceBlockId(3), SourceEdgeRole::Direct, {})};
	std::array<std::array<EncodingPlan, 4>, 3> layouts;
	ProjectError error;
	for (size_t index = 0; index < layouts.size(); ++index) {
		ASSERT_TRUE(BuildEncodingPlans(source, source.blocks[index].id, {{SourceValueId(0), false}, {SourceValueId(1), false}},
			{}, std::string(64, 'c'), 2, layouts[index], error)) << error.reason << ' ' << error.detail;
	}
	auto terminal = layouts[2][3];
	terminal.id = LayoutId(20);
	const auto width = layouts[1][1].logical_bits.size();
	const auto arm = [&](SourceEdgeId id, const EncodingPlan &layout) {
		TransitionArmPlan planned;
		planned.edge = id;
		planned.exit = &layout;
		for (uint32_t bit = 0; bit < width; ++bit)
			planned.bindings.push_back({LocalExpressionKind::Input, bit, 0});
		return planned;
	};
	std::vector<TransitionArmPlan> start{arm(when_clear, layouts[0][0]), arm(when_set, layouts[2][2])};
	start[0].trigger = start[1].trigger = TransitionTriggerKind::PurePredicate;
	start[0].predicate_bit = start[1].predicate_bit = 8;
	start[0].predicate_when_set = false;
	start[0].bindings[0] = {LocalExpressionKind::And, 1, 2};
	start[1].bindings[0] = {LocalExpressionKind::Xor, 1, 2};
	std::vector<TransitionArmPlan> left{arm(exit_low, terminal)}, right{arm(exit_high, terminal)};
	left.front().bindings[1] = {LocalExpressionKind::Not, 3, 0};
	right.front().bindings[1] = {LocalExpressionKind::And, 3, 4};
	TransitionNetwork choice, low, high;
	ASSERT_TRUE(BuildTransitionNetwork(layouts[1][1], start, CircuitFamily::Shannon, choice));
	ASSERT_TRUE(BuildTransitionNetwork(layouts[0][0], left, CircuitFamily::AlgebraicNormalForm, low));
	ASSERT_TRUE(BuildTransitionNetwork(layouts[2][2], right, CircuitFamily::AlgebraicNormalForm, high));
	const std::vector<NativeRegionTransitionView> views{
		{&layouts[2][2], &right, &high}, {&layouts[1][1], &start, &choice, &prefix}, {&layouts[0][0], &left, &low}
	};
	NativeRegionBundle bundle;
	ASSERT_TRUE(EmitNativeRegionBundle(source, views, bundle, error)) << error.reason << ' ' << error.detail;
	std::vector<VerifiedNativePcSpan> pcs;
	ASSERT_TRUE(VerifyNativeRegionBundle(source, views, bundle, error, nullptr, &pcs)) << error.reason << ' ' << error.detail;
	ASSERT_EQ(3u, bundle.spans.size());
	ASSERT_EQ(3u, pcs.size());
	const auto &entry = bundle.spans[1];
	EXPECT_EQ(layouts[1][1].id, entry.entry);
	EXPECT_EQ(0u, entry.offset % 16);
	ASSERT_EQ(entry.entry, pcs[1].entry);
	EXPECT_EQ(entry.offset + entry.body_bytes, pcs[1].control_begin);
	EXPECT_EQ(pcs[1].control_begin + 7, pcs[1].control_end);
	ASSERT_EQ(2u, pcs[1].control_erasures.size());
	EXPECT_EQ(pcs[1].control_end, pcs[1].control_erasures[0]);
	EXPECT_GT(pcs[1].body_instructions, 0u);
	EXPECT_EQ(9u, pcs[1].route_instructions);
	auto wrong_erasure = bundle;
	wrong_erasure.bytes.at(pcs[1].control_erasures[1] + 5) ^= 1;
	std::vector<VerifiedNativePcSpan> rejected_pcs = pcs;
	EXPECT_FALSE(VerifyNativeRegionBundle(source, views, wrong_erasure, error, nullptr, &rejected_pcs));
	EXPECT_EQ("native-region-control-lifetime", error.reason);
	EXPECT_TRUE(rejected_pcs.empty());
	auto wrong_target = bundle;
	const auto displacement = pcs[1].control_erasures[0] + 10;
	ASSERT_EQ(0xe9, wrong_target.bytes.at(displacement - 1));
	wrong_target.bytes.at(displacement) ^= 1;
	EXPECT_FALSE(VerifyNativeRegionBundle(source, views, wrong_target, error));
	EXPECT_EQ("native-region-target", error.reason);
	auto wrong_guard = source;
	wrong_guard.edges[0].guard = SourceValueId(1);
	EXPECT_FALSE(VerifyNativeRegionBundle(wrong_guard, views, bundle, error));
	EXPECT_EQ("native-region-trigger", error.reason);
	auto entered_interior = source;
	SourceEdge extra_entry;
	extra_entry.id = SourceEdgeId(static_cast<uint32_t>(entered_interior.edges.size()));
	extra_entry.to.block = SourceBlockId(3);
	extra_entry.role = SourceEdgeRole::Entry;
	entered_interior.edges.push_back(extra_entry);
	EXPECT_FALSE(VerifyNativeRegionBundle(entered_interior, views, bundle, error));
	EXPECT_EQ("native-region-window", error.reason);
	auto missing_target = views;
	missing_target.pop_back();
	NativeRegionBundle incomplete;
	EXPECT_FALSE(EmitNativeRegionBundle(source, missing_target, incomplete, error));
	EXPECT_EQ("native-region-link", error.reason);
	ExecutableLeaf machine(bundle.bytes);
	ASSERT_TRUE(machine.valid());
	for (uint32_t sample = 0; sample < 256; ++sample) {
		std::vector<uint8_t> logical(width), packed;
		for (size_t bit = 0; bit < width; ++bit)
			logical[bit] = static_cast<uint8_t>((sample >> (bit % 7)) & 1);
		ASSERT_TRUE(EncodeLayout(layouts[1][1], logical, packed));
		const auto input = UnpackTiles(packed);
		const bool selected = logical[8] != 0;
		logical[0] = selected ? (logical[1] ^ logical[2]) : (logical[1] & logical[2]);
		logical[1] = selected ? (logical[3] & logical[4]) : (logical[3] ^ 1);
		ASSERT_TRUE(EncodeLayout(terminal, logical, packed));
		std::vector<uint8_t> output(bundle.state_bytes, 0x7f), scratch(bundle.scratch_bytes, 0x7e);
		EXPECT_EQ(terminal.id.index, machine.RunAt(entry.offset, input, output, scratch)) << sample;
		EXPECT_EQ(UnpackTiles(packed), output) << sample;
	}
}

std::vector<uint8_t> EncodedStorage(const PrivateObjectByteCode &code, const std::vector<uint16_t> &bytes)
{
	std::vector<uint8_t> storage;
	for (const uint16_t value : bytes) {
		const std::array<uint8_t, 4> words{code.low.forward[value & 15], code.high.forward[(value >> 4) & 15],
			code.low.forward[(value >> 8) & 15], code.high.forward[(value >> 12) & 15]};
		const auto bits = UnpackTiles(std::vector<uint8_t>(words.begin(), words.end()));
		storage.insert(storage.end(), bits.begin(), bits.end());
	}
	return storage;
}

void ExpectPrivateEvents(const private_machine::PrivateTrace &trace, size_t machine_bytes,
	const std::vector<uint32_t> &reads, const std::vector<uint32_t> &writes)
{
	ASSERT_TRUE(trace.entered && trace.complete && !trace.unexpected);
	EXPECT_EQ(machine_bytes - 1, trace.return_offset);
	ASSERT_EQ(reads.size() + writes.size(), trace.events.size());
	for (size_t index = 0; index < trace.events.size(); ++index) {
		const auto &event = trace.events[index];
		const bool write = index >= reads.size();
		EXPECT_EQ(write, event.write);
		EXPECT_EQ(write ? writes[index - reads.size()] : reads[index], event.backing_offset);
		EXPECT_LT(event.instruction_offset, trace.return_offset);
		if (index)
			EXPECT_LT(trace.events[index - 1].instruction_offset, event.instruction_offset);
	}
}

TEST(RegionVMUnitPrivateMemory, NativeDirectAndScanMatchBytesAndUseTheProvedPhysicalRange)
{
	SourceRegionIR source;
	source.region_id = "private-storage-test";
	SourceBlock block;
	block.id = SourceBlockId(0);
	block.origin.instruction_rva = 0x1000;
	source.blocks.push_back(block);
	SourceValue original;
	original.bits = 8;
	source.values.push_back(original);
	std::array<EncodingPlan, 4> layouts;
	ProjectError error;
	ASSERT_TRUE(BuildEncodingPlans(source, block.id, {{SourceValueId(0), false}}, {}, std::string(64, 'e'), 0, layouts, error));
	ASSERT_GE(layouts[0].tiles.size(), 2u);
	const PrivateObjectByteCode code{layouts[0].tiles[0], layouts[0].tiles[1]};
	PrivateObjectPlan plan;
	plan.capacity_bytes = 12;
	plan.accesses = {{SourceEffectId(0), 0x1000, 0, 4, true, true},
		{SourceEffectId(1), 0x1004, 0, 4, true, false}};
	std::vector<uint16_t> initial;
	for (uint16_t byte = 0; byte < plan.capacity_bytes; ++byte)
		initial.push_back(static_cast<uint16_t>((byte * 71) | ((byte % 2 ? 0 : 0xff) << 8)));
	const std::vector<uint16_t> replacement{0x00f1, 0xff72, 0x3f18, 0xc021};
	const auto replacement_bits = EncodedStorage(code, replacement);
	private_machine::TraceHandler handler;
	ASSERT_NE(nullptr, handler.handle);
	std::vector<uint32_t> expected_scan(16 * plan.capacity_bytes);
	for (uint32_t bit = 0; bit < expected_scan.size(); ++bit)
		expected_scan[bit] = bit;
	for (const auto mode : {PrivateObjectAccessMode::Direct, PrivateObjectAccessMode::Scan}) {
		PrivateObjectFragment writer, reader;
		ASSERT_TRUE(EmitPrivateObjectAccess(plan, SourceEffectId(0), mode, code, writer, error)) << error.reason << ' ' << error.detail;
		ASSERT_TRUE(EmitPrivateObjectAccess(plan, SourceEffectId(1), mode, code, reader, error)) << error.reason << ' ' << error.detail;
		std::vector<NativeBooleanInstruction> writes, reads;
		ASSERT_TRUE(VerifyPrivateObjectAccess(plan, SourceEffectId(0), mode, writer, writes, error)) << error.reason << ' ' << error.detail;
		ASSERT_TRUE(VerifyPrivateObjectAccess(plan, SourceEffectId(1), mode, reader, reads, error)) << error.reason << ' ' << error.detail;
		const auto first_read = std::find_if(reads.begin(), reads.end(), [](const NativeBooleanInstruction &instruction) {
			return instruction.operation == NativeBooleanOperation::LoadInput;
		});
		ASSERT_NE(reads.end(), first_read);
		ASSERT_EQ(3u, first_read->size);
		auto wrong_base = reader;
		ASSERT_EQ(0x01, wrong_base.code.bytes.at(first_read->offset + 2));
		wrong_base.code.bytes.at(first_read->offset + 2) = 0x02;
		std::vector<NativeBooleanInstruction> rejected;
		EXPECT_FALSE(VerifyPrivateObjectAccess(plan, SourceEffectId(1), mode, wrong_base, rejected, error));
		EXPECT_EQ("native-boolean-address", error.reason);
		for (uint32_t index : {1u, 5u}) {
			auto storage = EncodedStorage(code, initial);
			auto expected = initial;
			std::copy(replacement.begin(), replacement.end(), expected.begin() + index);
			std::vector<uint8_t> arguments(writer.offset_bits), discarded;
			for (size_t bit = 0; bit < arguments.size(); ++bit)
				arguments[bit] = (index >> bit) & 1;
			arguments.insert(arguments.end(), replacement_bits.begin(), replacement_bits.end());
			const bool scan = mode == PrivateObjectAccessMode::Scan;
			const auto wrote = private_machine::RunPrivateAccess(writer, writes, storage, scan ? 0 : index * 16, discarded, arguments);
			EXPECT_EQ(EncodedStorage(code, expected), storage);
			const auto direct_begin = expected_scan.begin() + index * 16;
			const std::vector<uint32_t> expected_direct(direct_begin, direct_begin + writer.value_bits);
			ExpectPrivateEvents(wrote, writer.code.bytes.size(), scan ? expected_scan : std::vector<uint32_t>(),
				scan ? expected_scan : expected_direct);
			arguments.resize(reader.offset_bits);
			std::vector<uint8_t> output(reader.value_bits);
			const auto read = private_machine::RunPrivateAccess(reader, reads, storage, scan ? 0 : index * 16, output, arguments);
			EXPECT_EQ(replacement_bits, output);
			ExpectPrivateEvents(read, reader.code.bytes.size(), scan ? expected_scan : expected_direct, {});
		}
	}
}
#endif

} // namespace
