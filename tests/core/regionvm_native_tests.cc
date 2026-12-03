#include "../../core/regionvm_native.h"
#include "../../core/regionvm_encoding.h"
#include "../../core/regionvm_project_xml.h"
#include "../../core/regionvm_transition.h"

#include <algorithm>
#include <cstring>
#include <gtest/gtest.h>

#ifdef _WIN32
#include <windows.h>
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
	ASSERT_TRUE(VerifyNativeRegionBundle(source, views, bundle, error)) << error.reason << ' ' << error.detail;
	ASSERT_EQ(3u, bundle.spans.size());
	const auto &entry = bundle.spans[1];
	EXPECT_EQ(layouts[1][1].id, entry.entry);
	EXPECT_EQ(0u, entry.offset % 16);
	auto wrong_target = bundle;
	const auto displacement = entry.offset + entry.body_bytes + 8;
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
#endif

} // namespace
