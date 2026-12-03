#include "regionvm_transition.h"
#include "regionvm_encoding.h"

#include <algorithm>
#include <bitset>
#include <limits>
#include <map>
#include <set>
#include <stdexcept>
#include <tuple>
#include <utility>

namespace regionvm {
namespace {

bool EvaluateBinding(const LocalExpression &expression, unsigned inputs, uint8_t value, uint8_t &result)
{
	if (expression.kind == LocalExpressionKind::Constant) {
		result = expression.left;
		return result < 2;
	}
	if (expression.left >= inputs)
		return false;
	const uint8_t left = (value >> expression.left) & 1;
	if (expression.kind == LocalExpressionKind::Input) {
		result = left;
		return true;
	}
	if (expression.kind == LocalExpressionKind::Not) {
		result = left ^ 1;
		return true;
	}
	if (expression.right >= inputs)
		return false;
	const uint8_t right = (value >> expression.right) & 1;
	if (expression.kind == LocalExpressionKind::And) {
		result = left & right;
		return true;
	}
	if (expression.kind == LocalExpressionKind::Xor) {
		result = left ^ right;
		return true;
	}
	return false;
}

bool BuildTruthTable(const LocalRelation &relation, std::vector<uint8_t> &table, bool verify_codes = true)
{
	if (relation.before.empty() || relation.before.size() > 2 || relation.after.empty() || relation.after.size() > 2 ||
		relation.bindings.size() != 4 * relation.after.size() ||
		(verify_codes && (!std::all_of(relation.before.begin(), relation.before.end(), VerifyTileCode) ||
		!std::all_of(relation.after.begin(), relation.after.end(), VerifyTileCode))))
		return false;
	const unsigned inputs = static_cast<unsigned>(4 * relation.before.size());
	table.resize(size_t(1) << inputs);
	for (unsigned encoded = 0; encoded < table.size(); ++encoded) {
		uint8_t plaintext = 0;
		for (size_t group = 0; group < relation.before.size(); ++group)
			plaintext |= static_cast<uint8_t>(relation.before[group].inverse[(encoded >> (group * 4)) & 15] << (group * 4));
		uint8_t result = 0;
		for (size_t bit = 0; bit < relation.bindings.size(); ++bit) {
			uint8_t value = 0;
			if (!EvaluateBinding(relation.bindings[bit], inputs, plaintext, value))
				return false;
			result |= static_cast<uint8_t>(value << bit);
		}
		uint8_t output = 0;
		for (size_t group = 0; group < relation.after.size(); ++group)
			output |= static_cast<uint8_t>(relation.after[group].forward[(result >> (group * 4)) & 15] << (group * 4));
		table[encoded] = output;
	}
	return true;
}

} // namespace

BooleanBuilder::BooleanBuilder(unsigned input_bits)
{
	network_.input_bits = input_bits;
	for (uint32_t bit = 0; bit < input_bits; ++bit)
		Append({BooleanOperation::Input, {}, {}, bit});
	zero_ = Append({BooleanOperation::Constant, {}, {}, 0});
	one_ = Append({BooleanOperation::Constant, {}, {}, 1});
}

BooleanValueId BooleanBuilder::Append(const BooleanNode &node)
{
	if (network_.nodes.size() >= std::numeric_limits<uint32_t>::max())
		throw std::length_error("The Boolean network exceeds its wire ID range");
	const BooleanValueId value(static_cast<uint32_t>(network_.nodes.size()));
	network_.nodes.push_back(node);
	return value;
}

BooleanValueId BooleanBuilder::Binary(BooleanOperation operation, BooleanValueId left, BooleanValueId right)
{
	if (right < left)
		std::swap(left, right);
	const auto key = std::make_tuple(operation, left.index, right.index);
	const auto known = shared_.find(key);
	if (known != shared_.end())
		return known->second;
	const BooleanValueId value = Append({operation, left, right, 0});
	shared_.emplace(key, value);
	return value;
}

BooleanValueId BooleanBuilder::And(BooleanValueId left, BooleanValueId right)
{
	if (left == zero_ || right == zero_)
		return zero_;
	if (left == one_ || left == right)
		return right;
	if (right == one_)
		return left;
	return Binary(BooleanOperation::And, left, right);
}

BooleanValueId BooleanBuilder::Xor(BooleanValueId left, BooleanValueId right)
{
	if (left == right)
		return zero_;
	if (left == zero_)
		return right;
	if (right == zero_)
		return left;
	return Binary(BooleanOperation::Xor, left, right);
}

BooleanNetwork BooleanBuilder::Finish(std::vector<BooleanValueId> outputs)
{
	network_.outputs = std::move(outputs);
	return std::move(network_);
}

std::vector<BooleanValueId> BooleanBuilder::Inline(const BooleanNetwork &network, const std::vector<BooleanValueId> &inputs)
{
	std::vector<BooleanValueId> values;
	values.reserve(network.nodes.size());
	const auto local_gate = [&](const BooleanNode &node) {
		const auto left = values.at(node.left.index);
		const auto right = values.at(node.right.index);
		const auto result = node.operation == BooleanOperation::And ? And(left, right) : Xor(left, right);
		// A local truth table varies its input wires independently. Reusing a
		// gate that is itself an input would make this local equation unprovable.
		if (result != left && result != right && result != Zero() && result != One() &&
			std::find(inputs.begin(), inputs.end(), result) != inputs.end())
			return Append({node.operation, left, right, 0});
		return result;
	};
	for (const BooleanNode &node : network.nodes) {
		switch (node.operation) {
		case BooleanOperation::Input: values.push_back(inputs.at(node.literal)); break;
		case BooleanOperation::Constant: values.push_back(node.literal ? One() : Zero()); break;
		case BooleanOperation::And: case BooleanOperation::Xor: values.push_back(local_gate(node)); break;
		}
	}
	std::vector<BooleanValueId> outputs;
	outputs.reserve(network.outputs.size());
	for (BooleanValueId value : network.outputs)
		outputs.push_back(values.at(value.index));
	return outputs;
}

namespace {

BooleanValueId GetMonomial(unsigned mask, std::vector<BooleanValueId> &monomials, BooleanBuilder &builder)
{
	if (monomials[mask].valid())
		return monomials[mask];
	const unsigned remaining = mask & (mask - 1);
	unsigned bit = 0;
	for (unsigned position = mask ^ remaining; position > 1; position >>= 1)
		++bit;
	monomials[mask] = builder.And(GetMonomial(remaining, monomials, builder), builder.Input(bit));
	return monomials[mask];
}

std::vector<BooleanValueId> SynthesizeAnf(std::vector<uint8_t> truth, unsigned inputs, size_t outputs, BooleanBuilder &builder)
{
	for (unsigned bit = 0; bit < inputs; ++bit) {
		for (unsigned mask = 0; mask < truth.size(); ++mask) {
			if (mask & (1u << bit))
				truth[mask] ^= truth[mask ^ (1u << bit)];
		}
	}
	std::vector<BooleanValueId> monomials(truth.size());
	monomials.front() = builder.One();
	std::vector<BooleanValueId> result(outputs, builder.Zero());
	for (size_t bit = 0; bit < outputs; ++bit) {
		for (unsigned mask = 0; mask < truth.size(); ++mask) {
			if (truth[mask] & (1u << bit))
				result[bit] = builder.Xor(result[bit], GetMonomial(mask, monomials, builder));
		}
	}
	return result;
}

BooleanValueId Shannon(const std::vector<uint8_t> &truth, unsigned inputs, unsigned output, unsigned variable, unsigned row, BooleanBuilder &builder)
{
	if (variable == inputs)
		return truth[row] & (1u << output) ? builder.One() : builder.Zero();
	const BooleanValueId low = Shannon(truth, inputs, output, variable + 1, row, builder);
	const BooleanValueId high = Shannon(truth, inputs, output, variable + 1, row | (1u << variable), builder);
	return builder.Xor(low, builder.And(builder.Input(variable), builder.Xor(low, high)));
}

bool SynthesizeTruth(std::vector<uint8_t> truth, unsigned inputs, unsigned width, CircuitFamily family, BooleanNetwork &network)
{
	BooleanBuilder builder(inputs);
	std::vector<BooleanValueId> outputs;
	switch (family) {
	case CircuitFamily::AlgebraicNormalForm:
		outputs = SynthesizeAnf(std::move(truth), inputs, width, builder);
		break;
	case CircuitFamily::Shannon:
		for (unsigned output = 0; output < width; ++output)
			outputs.push_back(Shannon(truth, inputs, output, 0, 0, builder));
		break;
	default:
		return false;
	}
	network = builder.Finish(std::move(outputs));
	return true;
}

using Word = std::array<BooleanValueId, 4>;

Word CoupleWord(const Word &carried, const Word &mixed, const CouplingPair &pair, CircuitFamily family, BooleanBuilder &builder)
{
	std::vector<uint8_t> truth(16);
	for (uint8_t input = 0; input < 16; ++input)
		truth[input] = pair.code.forward[input ^ pair.input_xor] ^ pair.output_xor;
	BooleanNetwork block;
	if (!SynthesizeTruth(std::move(truth), 4, 4, family, block))
		throw std::logic_error("Unknown Boolean network family");
	BooleanBuilder local(8);
	std::vector<BooleanValueId> mixed_inputs;
	for (unsigned bit = 0; bit < 4; ++bit)
		mixed_inputs.push_back(local.Input(4 + bit));
	auto outputs = local.Inline(block, mixed_inputs);
	for (unsigned bit = 0; bit < 4; ++bit)
		outputs[bit] = local.Xor(local.Input(bit), outputs[bit]);
	std::vector<BooleanValueId> inputs(carried.begin(), carried.end());
	inputs.insert(inputs.end(), mixed.begin(), mixed.end());
	const auto wires = builder.Inline(local.Finish(std::move(outputs)), inputs);
	return {{wires[0], wires[1], wires[2], wires[3]}};
}

Word ConstantWord(uint8_t bits, const BooleanBuilder &builder)
{
	Word value;
	for (size_t bit = 0; bit < value.size(); ++bit)
		value[bit] = bits & (1u << bit) ? builder.One() : builder.Zero();
	return value;
}

void WriteLocalBit(Word &destination, const TileCode &destination_code, uint8_t bit, LocalExpressionKind operation, uint8_t constant,
	const Word *source, const TileCode *source_code, uint8_t source_bit, CircuitFamily family, BooleanBuilder &builder,
	std::map<std::vector<uint8_t>, BooleanNetwork> &local_networks)
{
	LocalRelation relation;
	relation.before.push_back(destination_code);
	relation.after.push_back(destination_code);
	std::vector<BooleanValueId> physical(destination.begin(), destination.end());
	for (uint8_t index = 0; index < 4; ++index)
		relation.bindings.push_back({LocalExpressionKind::Input, index, 0});
	if (source) {
		relation.before.push_back(*source_code);
		physical.insert(physical.end(), source->begin(), source->end());
	}
	const uint8_t imported = 4 + source_bit;
	switch (operation) {
	case LocalExpressionKind::Input:
	case LocalExpressionKind::Not: relation.bindings[bit] = {operation, imported, 0}; break;
	case LocalExpressionKind::And:
	case LocalExpressionKind::Xor: relation.bindings[bit] = {operation, bit, imported}; break;
	case LocalExpressionKind::Constant: relation.bindings[bit] = {operation, constant, 0}; break;
	}
	std::vector<uint8_t> truth;
	if (!BuildTruthTable(relation, truth, false))
		throw std::logic_error("Cannot prove the local encoded bit binding");
	auto cached = local_networks.find(truth);
	if (cached == local_networks.end()) {
		BooleanNetwork block;
		if (!SynthesizeTruth(truth, static_cast<unsigned>(4 * relation.before.size()), 4, family, block))
			throw std::logic_error("Cannot synthesize the local encoded bit binding");
		cached = local_networks.emplace(std::move(truth), std::move(block)).first;
	}
	const auto result = builder.Inline(cached->second, physical);
	std::copy(result.begin(), result.end(), destination.begin());
}

bool IsBinary(LocalExpressionKind operation)
{
	return operation == LocalExpressionKind::And || operation == LocalExpressionKind::Xor;
}

struct ScratchPlacement {
	std::vector<uint32_t> locations;
	uint32_t slots = 0;
};

bool PlaceScratch(const EncodingPlan &entry, const TransitionArmPlan &arm, ScratchPlacement &placement)
{
	if (entry.logical_bits.size() >= std::numeric_limits<uint32_t>::max() ||
		arm.computations.size() >= std::numeric_limits<uint32_t>::max() - entry.logical_bits.size())
		return false;
	const uint32_t start = static_cast<uint32_t>(entry.logical_bits.size());
	const uint32_t count = static_cast<uint32_t>(arm.computations.size());
	std::vector<uint32_t> last_use(count);
	const auto reference = [&](uint32_t id, uint32_t position) {
		if (id < start)
			return true;
		if (id - start >= count || id - start >= position)
			return false;
		last_use[id - start] = std::max(last_use[id - start], position);
		return true;
	};
	const auto bind = [&](const LayoutBitBinding &binding, uint32_t position) {
		switch (binding.kind) {
		case LocalExpressionKind::Constant: return binding.left <= 1;
		case LocalExpressionKind::Input:
		case LocalExpressionKind::Not: return reference(binding.left, position);
		case LocalExpressionKind::And:
		case LocalExpressionKind::Xor: return reference(binding.left, position) && reference(binding.right, position);
		}
		return false;
	};
	for (uint32_t index = 0; index < count; ++index) {
		last_use[index] = index;
		if (!bind(arm.computations[index], index))
			return false;
	}
	if (arm.trigger == TransitionTriggerKind::PurePredicate && !reference(arm.predicate_bit, count))
		return false;
	for (const LayoutBitBinding &binding : arm.bindings) {
		if (!bind(binding, count))
			return false;
	}
	ScratchPlacement result;
	result.locations.resize(count);
	std::set<uint32_t> free_slots;
	for (uint32_t index = 0; index < count; ++index) {
		const LayoutBitBinding &binding = arm.computations[index];
		if (free_slots.empty()) {
			result.locations[index] = result.slots++;
		} else {
			result.locations[index] = *free_slots.begin();
			free_slots.erase(free_slots.begin());
		}
		const auto retire = [&](uint32_t id) {
			if (id >= start && last_use[id - start] == index)
				free_slots.insert(result.locations[id - start]);
		};
		if (binding.kind != LocalExpressionKind::Constant) {
			retire(binding.left);
			if (IsBinary(binding.kind))
				retire(binding.right);
		}
		if (last_use[index] == index)
			free_slots.insert(result.locations[index]);
	}
	placement = std::move(result);
	return true;
}

const TileCode &ArmTile(const TransitionArmPlan &plan, uint32_t group)
{
	if (group < plan.exit->tiles.size())
		return plan.exit->tiles[group];
	return plan.temporary_codes.at(group - plan.exit->tiles.size());
}

uint8_t InitialLocalValue(const TransitionArmPlan &plan, uint32_t group)
{
	const EncodingPlan &exit = *plan.exit;
	if (group >= exit.tiles.size())
		return 0;
	uint8_t value = 0;
	for (unsigned bit = 0; bit < 4; ++bit) {
		const LayoutBitBinding &binding = plan.bindings[exit.packing[group * 4 + bit]];
		if (binding.kind == LocalExpressionKind::Constant && binding.left)
			value |= static_cast<uint8_t>(1u << bit);
	}
	return value;
}

class TransitionBuilder {
public:
	TransitionBuilder(const EncodingPlan &entry, CircuitFamily family);
	TransitionNetwork Build(const std::vector<TransitionArmPlan> &plans);
	BooleanNetwork ProjectBoundary(const std::vector<uint32_t> &logical_bits);
private:
	ProtectedWordId AddWord(LayoutId layout, uint8_t layer, uint32_t group, uint32_t version, TransitionArmId arm,
		const Word &bits, ProtectedWordOperation operation, std::vector<ProtectedWordId> reads = {});
	ProtectedWordId NeedLevel(uint8_t level, uint32_t group);
	ProtectedWordId LocalWrite(ProtectedWordId destination, const TransitionArmPlan &plan, uint8_t bit,
		LocalExpressionKind operation, ProtectedWordId input, uint8_t input_bit);
	BooleanValueId ProjectPredicate(const Word &word, const TileCode &code, uint8_t bit);
	void BuildArm(const TransitionArmPlan &plan);
	const Word &Bits(ProtectedWordId id) const { return result_.words.at(id.index).bits; }
	const EncodingPlan &entry_;
	CircuitFamily family_;
	BooleanBuilder boolean_;
	TransitionNetwork result_;
	std::vector<uint32_t> logical_locations_;
	std::array<std::vector<ProtectedWordId>, 4> source_words_;
	std::array<std::vector<const CouplingPair *>, 3> source_pairings_;
	std::map<std::vector<uint8_t>, BooleanNetwork> local_networks_;
};

TransitionBuilder::TransitionBuilder(const EncodingPlan &entry, CircuitFamily family)
	: entry_(entry), family_(family), boolean_(static_cast<unsigned>(entry.logical_bits.size())), logical_locations_(entry.logical_bits.size())
{
	result_.entry = entry.id;
	for (size_t location = 0; location < entry.packing.size(); ++location)
		logical_locations_[entry.packing[location]] = static_cast<uint32_t>(location);
	for (auto &words : source_words_)
		words.resize(entry.tiles.size());
	for (uint32_t group = 0; group < entry.tiles.size(); ++group) {
		Word physical;
		for (unsigned bit = 0; bit < 4; ++bit)
			physical[bit] = boolean_.Input(group * 4 + bit);
		source_words_.back()[group] = AddWord(entry.id, 3, group, 0, {}, physical, ProtectedWordOperation::Input);
	}
	for (size_t layer = 0; layer < entry.coupling.size(); ++layer) {
		auto &pairing = source_pairings_[layer];
		pairing.resize(entry.tiles.size(), nullptr);
		for (const CouplingPair &pair : entry.coupling[layer]) {
			pairing[pair.first] = &pair;
			pairing[pair.second] = &pair;
		}
	}
}

ProtectedWordId TransitionBuilder::AddWord(LayoutId layout, uint8_t layer, uint32_t group, uint32_t version, TransitionArmId arm,
	const Word &bits, ProtectedWordOperation operation, std::vector<ProtectedWordId> reads)
{
	if (result_.words.size() >= std::numeric_limits<uint32_t>::max())
		throw std::length_error("The protected word graph exceeds its ID range");
	ProtectedWord word;
	word.id = ProtectedWordId(static_cast<uint32_t>(result_.words.size()));
	word.domain = layer ? ProtectedWordDomain::Coupled : ProtectedWordDomain::Local;
	word.layout = layout;
	word.layer = layer;
	word.group = group;
	word.version = version;
	word.arm = arm;
	word.bits = bits;
	result_.words.push_back(word);
	result_.operations.push_back({operation, std::move(reads), word.id});
	return word.id;
}

ProtectedWordId TransitionBuilder::NeedLevel(uint8_t level, uint32_t group)
{
	ProtectedWordId &cached = source_words_.at(level).at(group);
	if (cached.valid())
		return cached;
	const CouplingPair *pair = source_pairings_.at(level).at(group);
	const uint8_t enclosing = level + 1;
	if (!pair || group == pair->second) {
		const ProtectedWordId upper = NeedLevel(enclosing, pair ? pair->first : group);
		cached = AddWord(entry_.id, level, group, 0, {}, Bits(upper), ProtectedWordOperation::Alias, {upper});
	} else {
		const ProtectedWordId carry = NeedLevel(enclosing, pair->first);
		const ProtectedWordId mixed = NeedLevel(enclosing, pair->second);
		const Word lower = CoupleWord(Bits(mixed), Bits(carry), *pair, family_, boolean_);
		cached = AddWord(entry_.id, level, group, 0, {}, lower, ProtectedWordOperation::InvertCoupling, {carry, mixed});
	}
	return cached;
}

ProtectedWordId TransitionBuilder::LocalWrite(ProtectedWordId destination, const TransitionArmPlan &plan, uint8_t bit,
	LocalExpressionKind operation, ProtectedWordId input, uint8_t input_bit)
{
	const ProtectedWord previous = result_.words.at(destination.index);
	if (previous.domain != ProtectedWordDomain::Local || previous.layout != plan.exit->id)
		throw std::logic_error("An encoded relation requires a local destination word");
	Word next = previous.bits;
	const TileCode &code = ArmTile(plan, previous.group);
	std::vector<ProtectedWordId> reads{destination};
	if (operation == LocalExpressionKind::Constant) {
		if (input_bit > 1)
			throw std::logic_error("An encoded constant binding must be one bit");
		WriteLocalBit(next, code, bit, operation, input_bit, nullptr, nullptr, 0, family_, boolean_, local_networks_);
	} else {
		const ProtectedWord &source = result_.words.at(input.index);
		if (source.domain != ProtectedWordDomain::Local)
			throw std::logic_error("An encoded relation requires a local source word");
		const TileCode &input_code = source.arm.valid() ? ArmTile(plan, source.group) : entry_.tiles.at(source.group);
		WriteLocalBit(next, code, bit, operation, 0, &source.bits, &input_code, input_bit, family_, boolean_, local_networks_);
		reads.push_back(input);
	}
	const ProtectedWordId written = AddWord(plan.exit->id, 0, previous.group, previous.version + 1, previous.arm, next,
		ProtectedWordOperation::LocalBinding, std::move(reads));
	ProtectedWordStep &step = result_.operations.at(written.index);
	step.binding = operation;
	step.destination_bit = bit;
	step.source_bit = input_bit;
	return written;
}

BooleanValueId TransitionBuilder::ProjectPredicate(const Word &word, const TileCode &code, uint8_t bit)
{
	std::vector<uint8_t> truth(16);
	for (size_t index = 0; index < truth.size(); ++index)
		truth[index] = (code.inverse[index] >> bit) & 1;
	BooleanNetwork projection;
	if (!SynthesizeTruth(std::move(truth), 4, 1, family_, projection))
		throw std::logic_error("Cannot form the original control predicate projection");
	return boolean_.Inline(projection, std::vector<BooleanValueId>(word.begin(), word.end())).front();
}

BooleanNetwork TransitionBuilder::ProjectBoundary(const std::vector<uint32_t> &logical_bits)
{
	std::vector<BooleanValueId> outputs;
	outputs.reserve(logical_bits.size());
	for (uint32_t logical : logical_bits) {
		const uint32_t location = logical_locations_.at(logical);
		const uint32_t group = location / 4;
		const auto local = NeedLevel(0, group);
		outputs.push_back(ProjectPredicate(Bits(local), entry_.tiles[group], static_cast<uint8_t>(location % 4)));
	}
	return boolean_.Finish(std::move(outputs));
}

void TransitionBuilder::BuildArm(const TransitionArmPlan &plan)
{
	const EncodingPlan &exit = *plan.exit;
	TransitionArm arm;
	arm.id = TransitionArmId(static_cast<uint32_t>(result_.arms.size()));
	arm.edge = plan.edge;
	arm.target = exit.id;
	arm.trigger = plan.trigger;
	ScratchPlacement scratch;
	if (!PlaceScratch(entry_, plan, scratch))
		throw std::logic_error("The typed local workspace does not fit the original operands");
	const uint32_t first_temporary = static_cast<uint32_t>(exit.tiles.size());
	std::vector<ProtectedWordId> destination(exit.tiles.size() + plan.temporary_codes.size());
	for (uint32_t group = 0; group < destination.size(); ++group) {
		const Word initial = ConstantWord(ArmTile(plan, group).forward[InitialLocalValue(plan, group)], boolean_);
		destination[group] = AddWord(exit.id, 0, group, 0, arm.id, initial, ProtectedWordOperation::Constant);
	}
	const auto get_source = [&](uint32_t logical) -> std::pair<ProtectedWordId, uint8_t> {
		if (logical < logical_locations_.size()) {
			const uint32_t location = logical_locations_[logical];
			return {NeedLevel(0, location / 4), static_cast<uint8_t>(location % 4)};
		}
		const uint32_t location = scratch.locations.at(logical - logical_locations_.size());
		return {destination[first_temporary + location / 4], static_cast<uint8_t>(location % 4)};
	};
	const auto write = [&](uint32_t group, uint8_t bit, LocalExpressionKind operation, uint32_t logical) {
		std::pair<ProtectedWordId, uint8_t> source;
		if (operation == LocalExpressionKind::Constant)
			source.second = static_cast<uint8_t>(logical);
		else
			source = get_source(logical);
		destination[group] = LocalWrite(destination[group], plan, bit, operation, source.first, source.second);
	};
	const auto bind = [&](uint32_t group, uint8_t bit, const LayoutBitBinding &binding) {
		const bool binary = IsBinary(binding.kind);
		write(group, bit, binary ? LocalExpressionKind::Input : binding.kind, binding.left);
		if (binary)
			write(group, bit, binding.kind, binding.right);
	};
	for (size_t node = 0; node < plan.computations.size(); ++node) {
		const uint32_t location = scratch.locations[node];
		bind(first_temporary + location / 4, location % 4, plan.computations[node]);
	}
	if (arm.trigger == TransitionTriggerKind::PurePredicate) {
		const auto source = get_source(plan.predicate_bit);
		const ProtectedWord &word = result_.words[source.first.index];
		const TileCode &tile = word.arm.valid() ? ArmTile(plan, word.group) : entry_.tiles[word.group];
		const BooleanValueId guard = ProjectPredicate(word.bits, tile, source.second);
		arm.predicate = plan.predicate_when_set ? guard : boolean_.Xor(guard, boolean_.One());
	}
	for (size_t location = 0; location < exit.packing.size(); ++location) {
		const LayoutBitBinding &binding = plan.bindings[exit.packing[location]];
		if (binding.kind != LocalExpressionKind::Constant)
			bind(static_cast<uint32_t>(location / 4), static_cast<uint8_t>(location % 4), binding);
	}
	destination.resize(first_temporary);
	for (uint8_t index = 0; index < exit.coupling.size(); ++index) {
		const uint8_t layer = index + 1;
		std::vector<ProtectedWordId> next(destination.size());
		for (const CouplingPair &pair : exit.coupling[index]) {
			const ProtectedWordId first = destination[pair.first];
			const ProtectedWordId second = destination[pair.second];
			next[pair.first] = AddWord(exit.id, layer, pair.first, 0, arm.id, Bits(second), ProtectedWordOperation::Alias, {second});
			const Word mixed = CoupleWord(Bits(first), Bits(second), pair, family_, boolean_);
			next[pair.second] = AddWord(exit.id, layer, pair.second, 0, arm.id, mixed, ProtectedWordOperation::ApplyCoupling, {first, second});
		}
		for (uint32_t group = 0; group < next.size(); ++group) {
			if (!next[group].valid())
				next[group] = AddWord(exit.id, layer, group, 0, arm.id, Bits(destination[group]), ProtectedWordOperation::Alias, {destination[group]});
		}
		destination = std::move(next);
	}
	arm.temporary_output = std::move(destination);
	result_.arms.push_back(std::move(arm));
}

TransitionNetwork TransitionBuilder::Build(const std::vector<TransitionArmPlan> &plans)
{
	for (const TransitionArmPlan &plan : plans)
		BuildArm(plan);
	const TransitionArm &first = result_.arms.front();
	const bool conditional = result_.arms.size() == 2;
	result_.eager_pure_arms = conditional;
	result_.published_arm = conditional ? result_.arms[1].predicate : boolean_.Zero();
	for (size_t group = 0; group < first.temporary_output.size(); ++group) {
		const Word &when_clear = Bits(first.temporary_output[group]);
		const Word &when_set = conditional ? Bits(result_.arms[1].temporary_output[group]) : when_clear;
		for (size_t bit = 0; bit < when_clear.size(); ++bit) {
			const BooleanValueId difference = boolean_.Xor(when_clear[bit], when_set[bit]);
			result_.published_bits.push_back(boolean_.Xor(when_clear[bit], boolean_.And(result_.published_arm, difference)));
		}
	}
	result_.boolean = boolean_.Finish(result_.published_bits);
	return std::move(result_);
}

bool CheckArmPlans(const EncodingPlan &entry, const std::vector<TransitionArmPlan> &plans)
{
	if (plans.empty() || plans.size() > 2 || !VerifyEncodingPlan(entry) ||
		entry.logical_bits.size() >= std::numeric_limits<uint32_t>::max())
		return false;
	for (const TransitionArmPlan &plan : plans) {
		size_t scratch_groups = 0;
		if (!plan.exit || !VerifyEncodingPlan(*plan.exit) || plan.bindings.size() != plan.exit->logical_bits.size() ||
			!CountTransitionTemporaryCodes(entry, plan, scratch_groups) || plan.temporary_codes.size() != scratch_groups ||
			!std::all_of(plan.temporary_codes.begin(), plan.temporary_codes.end(), VerifyTileCode))
			return false;
	}
	if (plans.size() == 1)
		return plans.front().trigger == TransitionTriggerKind::Always;
	const TransitionArmPlan &first = plans[0];
	const TransitionArmPlan &second = plans[1];
	if (first.trigger != TransitionTriggerKind::PurePredicate || second.trigger != TransitionTriggerKind::PurePredicate ||
		first.predicate_bit != second.predicate_bit || first.predicate_when_set == second.predicate_when_set ||
		first.exit->logical_bits.size() != second.exit->logical_bits.size() || first.edge == second.edge)
		return false;
	if (first.predicate_bit < entry.logical_bits.size())
		return true;
	const size_t prefix = first.predicate_bit - entry.logical_bits.size() + 1;
	return std::equal(first.computations.begin(), first.computations.begin() + prefix, second.computations.begin(),
		[](const LayoutBitBinding &left, const LayoutBitBinding &right) {
			return left.kind == right.kind && left.left == right.left && left.right == right.right;
		});
}

bool TransitionRejected(TransitionFailure *failure, const char *check, uint32_t index = uint32_t(-1))
{
	if (failure)
		*failure = {check, index};
	return false;
}

} // namespace

bool CountTransitionTemporaryCodes(const EncodingPlan &entry, const TransitionArmPlan &arm, size_t &count)
{
	ScratchPlacement placement;
	if (!PlaceScratch(entry, arm, placement))
		return false;
	count = (size_t(placement.slots) + 3) / 4;
	return true;
}

bool EvaluateBooleanNetwork(const BooleanNetwork &network, uint8_t encoded, uint8_t &output)
{
	if (!network.input_bits || network.input_bits > 8 || encoded >= (1u << network.input_bits) ||
		network.outputs.empty() || network.outputs.size() > 8)
		return false;
	std::vector<uint8_t> inputs(network.input_bits, 0), outputs;
	for (size_t bit = 0; bit < inputs.size(); ++bit)
		inputs[bit] = (encoded >> bit) & 1;
	if (!EvaluateBooleanNetwork(network, inputs, outputs))
		return false;
	uint8_t value = 0;
	for (size_t bit = 0; bit < outputs.size(); ++bit)
		value |= static_cast<uint8_t>(outputs[bit] << bit);
	output = value;
	return true;
}

bool EvaluateBooleanNetwork(const BooleanNetwork &network, const std::vector<uint8_t> &inputs, std::vector<uint8_t> &outputs)
{
	if (inputs.size() != network.input_bits || network.outputs.empty() ||
		std::any_of(inputs.begin(), inputs.end(), [](uint8_t value) { return value > 1; }))
		return false;
	std::vector<uint8_t> values(network.nodes.size(), 0);
	for (size_t position = 0; position < network.nodes.size(); ++position) {
		const BooleanNode &node = network.nodes[position];
		switch (node.operation) {
		case BooleanOperation::Input:
			if (node.literal >= network.input_bits)
				return false;
			values[position] = inputs[node.literal];
			break;
		case BooleanOperation::Constant:
			if (node.literal > 1)
				return false;
			values[position] = node.literal;
			break;
		case BooleanOperation::And:
		case BooleanOperation::Xor:
			if (node.left.index >= position || node.right.index >= position)
				return false;
			values[position] = node.operation == BooleanOperation::And ? (values[node.left.index] & values[node.right.index]) :
				(values[node.left.index] ^ values[node.right.index]);
			break;
		default:
			return false;
		}
	}
	std::vector<uint8_t> result(network.outputs.size(), 0);
	for (size_t bit = 0; bit < network.outputs.size(); ++bit) {
		const auto output_value = network.outputs[bit];
		if (output_value.index >= values.size())
			return false;
		result[bit] = values[output_value.index];
	}
	outputs = std::move(result);
	return true;
}

bool VerifyLocalRelation(const LocalRelation &relation, const BooleanNetwork &network)
{
	std::vector<uint8_t> truth;
	if (!BuildTruthTable(relation, truth) || network.input_bits != 4 * relation.before.size() || network.outputs.size() != relation.bindings.size())
		return false;
	for (size_t row = 0; row < truth.size(); ++row) {
		uint8_t actual = 0;
		if (!EvaluateBooleanNetwork(network, static_cast<uint8_t>(row), actual) || actual != truth[row])
			return false;
	}
	return true;
}

bool SynthesizeLocalRelation(const LocalRelation &relation, CircuitFamily family, BooleanNetwork &network)
{
	std::vector<uint8_t> truth;
	if (!BuildTruthTable(relation, truth))
		return false;
	const unsigned inputs = static_cast<unsigned>(4 * relation.before.size());
	const unsigned width = static_cast<unsigned>(relation.bindings.size());
	BooleanNetwork proposal;
	if (!SynthesizeTruth(std::move(truth), inputs, width, family, proposal) || !VerifyLocalRelation(relation, proposal))
		return false;
	network = std::move(proposal);
	return true;
}

bool BuildBoundaryProjection(const EncodingPlan &entry, const std::vector<uint32_t> &logical_bits,
	CircuitFamily family, BooleanNetwork &network)
{
	if (logical_bits.empty() || !VerifyEncodingPlan(entry) ||
		std::any_of(logical_bits.begin(), logical_bits.end(), [&](uint32_t bit) { return bit >= entry.logical_bits.size(); }))
		return false;
	try {
		network = TransitionBuilder(entry, family).ProjectBoundary(logical_bits);
		return true;
	} catch (const std::logic_error &) {
		return false;
	}
}

bool BuildTileEncoding(const TileCode &code, CircuitFamily family, BooleanNetwork &network)
{
	BooleanNetwork proposal;
	if (!VerifyTileCode(code) ||
		!SynthesizeTruth(std::vector<uint8_t>(code.forward.begin(), code.forward.end()), 4, 4, family, proposal))
		return false;
	for (uint8_t input = 0; input < 16; ++input) {
		uint8_t output = 0;
		if (!EvaluateBooleanNetwork(proposal, input, output) || output != code.forward[input])
			return false;
	}
	network = std::move(proposal);
	return true;
}

bool BuildBoundaryCoupling(const EncodingPlan &layout, CircuitFamily family, BooleanNetwork &network)
{
	if (!VerifyEncodingPlan(layout))
		return false;
	try {
		BooleanBuilder builder(static_cast<unsigned>(layout.logical_bits.size()));
		std::vector<Word> words(layout.tiles.size());
		for (uint32_t group = 0; group < words.size(); ++group) {
			for (unsigned bit = 0; bit < 4; ++bit)
				words[group][bit] = builder.Input(group * 4 + bit);
		}
		for (const auto &layer : layout.coupling) {
			for (const auto &pair : layer) {
				const Word right = words[pair.second];
				words[pair.second] = CoupleWord(words[pair.first], right, pair, family, builder);
				words[pair.first] = right;
			}
		}
		std::vector<BooleanValueId> output;
		for (const auto &word : words)
			output.insert(output.end(), word.begin(), word.end());
		network = builder.Finish(std::move(output));
		return true;
	} catch (const std::logic_error &) {
		return false;
	}
}

bool BuildEncodedTransition(const EncodingPlan &entry, const EncodingPlan &exit, const std::vector<LayoutBitBinding> &bindings,
	CircuitFamily family, BooleanNetwork &network)
{
	TransitionArmPlan arm;
	arm.exit = &exit;
	arm.bindings = bindings;
	TransitionNetwork typed;
	if (!BuildTransitionNetwork(entry, {arm}, family, typed))
		return false;
	network = std::move(typed.boolean);
	return true;
}

bool BuildTransitionNetwork(const EncodingPlan &entry, const std::vector<TransitionArmPlan> &arms, CircuitFamily family,
	TransitionNetwork &network, TransitionFailure *failure)
{
	if (!CheckArmPlans(entry, arms))
		return TransitionRejected(failure, "arm-plan");
	try {
		TransitionBuilder builder(entry, family);
		TransitionNetwork candidate = builder.Build(arms);
		if (!VerifyTransitionNetwork(entry, arms, candidate, failure))
			return false;
		network = std::move(candidate);
		return true;
	} catch (const std::logic_error &) {
		return TransitionRejected(failure, "network-construction");
	}
}

namespace {

const CouplingPair *PairAt(const EncodingPlan &layout, uint8_t layer, uint32_t group)
{
	const auto &pairs = layout.coupling.at(layer - 1);
	const auto found = std::find_if(pairs.begin(), pairs.end(), [group](const CouplingPair &pair) {
		return pair.first == group || pair.second == group;
	});
	return found == pairs.end() ? nullptr : &*found;
}

bool SameScope(const ProtectedWord &left, const ProtectedWord &right)
{
	return left.layout == right.layout && left.arm == right.arm;
}

bool VerifyInputWord(const BooleanNetwork &network, const ProtectedWord &word)
{
	if (word.arm.valid() || word.layer != 3 || word.version != 0)
		return false;
	for (size_t bit = 0; bit < word.bits.size(); ++bit) {
		const BooleanNode &node = network.nodes.at(word.bits[bit].index);
		if (node.operation != BooleanOperation::Input || node.literal != word.group * 4 + bit)
			return false;
	}
	return true;
}

bool VerifyConstantWord(const BooleanNetwork &network, const TransitionArmPlan &plan, const ProtectedWord &word)
{
	if (!word.arm.valid() || word.layer || word.version)
		return false;
	for (size_t bit = 0; bit < word.bits.size(); ++bit) {
		const BooleanNode &node = network.nodes.at(word.bits[bit].index);
		if (node.operation != BooleanOperation::Constant ||
			node.literal != ((ArmTile(plan, word.group).forward[InitialLocalValue(plan, word.group)] >> bit) & 1u))
			return false;
	}
	return true;
}

bool VerifyWordOperation(const TransitionNetwork &network, const EncodingPlan &layout, const TransitionArmPlan *plan,
	const ProtectedWordStep &step, const ProtectedWord &word)
{
	for (ProtectedWordId input : step.reads) {
		if (input.index >= word.id.index)
			return false;
	}
	const auto read = [&](size_t index) -> const ProtectedWord & { return network.words.at(step.reads.at(index).index); };
	switch (step.operation) {
	case ProtectedWordOperation::Input: return step.reads.empty() && VerifyInputWord(network.boolean, word);
	case ProtectedWordOperation::Constant: return plan && step.reads.empty() && VerifyConstantWord(network.boolean, *plan, word);
	case ProtectedWordOperation::LocalBinding:
		if (step.reads.empty() || step.reads.size() > 2 || !word.arm.valid() || word.layer ||
			!SameScope(read(0), word) || read(0).group != word.group || read(0).layer || read(0).version + 1 != word.version)
			return false;
		return step.reads.size() == 1 || (!read(1).layer && (read(1).arm.valid() ? SameScope(read(1), word) : read(1).layout == network.entry));
	case ProtectedWordOperation::Alias: {
		if (step.reads.size() != 1 || !SameScope(read(0), word) || read(0).bits != word.bits || word.version)
			return false;
		const bool forward = word.arm.valid();
		const uint8_t layer = forward ? word.layer : read(0).layer;
		if (layer == 0 || (forward ? read(0).layer + 1 != word.layer : word.layer + 1 != read(0).layer))
			return false;
		if (read(0).group >= layout.tiles.size())
			return false;
		const CouplingPair *pair = PairAt(layout, layer, word.group);
		if (!pair)
			return read(0).group == word.group;
		return forward ? (word.group == pair->first && read(0).group == pair->second) :
			(word.group == pair->second && read(0).group == pair->first);
	}
	case ProtectedWordOperation::InvertCoupling:
	case ProtectedWordOperation::ApplyCoupling: {
		const bool forward = step.operation == ProtectedWordOperation::ApplyCoupling;
		if (step.reads.size() != 2 || word.version || word.arm.valid() != forward || !SameScope(read(0), word) || !SameScope(read(1), word) ||
			read(0).layer != read(1).layer || (forward ? read(0).layer + 1 != word.layer : word.layer + 1 != read(0).layer))
			return false;
		const CouplingPair *pair = PairAt(layout, forward ? word.layer : read(0).layer, word.group);
		return pair && read(0).group == pair->first && read(1).group == pair->second && word.group == (forward ? pair->second : pair->first);
	}
	}
	return false;
}

bool ValidBooleanGraph(const BooleanNetwork &network)
{
	if (!network.input_bits || network.outputs.empty() || network.nodes.size() >= std::numeric_limits<uint32_t>::max())
		return false;
	for (size_t position = 0; position < network.nodes.size(); ++position) {
		const BooleanNode &node = network.nodes[position];
		switch (node.operation) {
		case BooleanOperation::Input:
			if (node.literal >= network.input_bits)
				return false;
			break;
		case BooleanOperation::Constant:
			if (node.literal > 1)
				return false;
			break;
		case BooleanOperation::And:
		case BooleanOperation::Xor:
			if (node.left.index >= position || node.right.index >= position)
				return false;
			break;
		default: return false;
		}
	}
	return std::all_of(network.outputs.begin(), network.outputs.end(), [&](BooleanValueId output) {
		return output.index < network.nodes.size();
	});
}

bool IsBinary(BooleanOperation operation)
{
	return operation == BooleanOperation::And || operation == BooleanOperation::Xor;
}

using TruthColumn = std::bitset<256>;

class LocalCut {
public:
	LocalCut(const BooleanNetwork &network, const std::vector<BooleanValueId> &inputs)
		: network_(network), rows_(1u << inputs.size())
	{
		for (unsigned row = 0; row < rows_; ++row)
			compatible_.set(row);
		for (size_t bit = 0; bit < inputs.size(); ++bit) {
			TruthColumn column;
			for (unsigned row = 0; row < rows_; ++row)
				column[row] = (row >> bit) & 1u;
			const BooleanNode &input = network_.nodes[inputs[bit].index];
			if (input.operation == BooleanOperation::Constant)
				compatible_ &= input.literal ? column : ~column;
			const auto inserted = values_.emplace(inputs[bit], column);
			if (!inserted.second)
				compatible_ &= ~(inserted.first->second ^ column);
		}
	}

	bool Verify(const std::vector<BooleanValueId> &outputs, const std::vector<uint8_t> &truth)
	{
		if (truth.size() != rows_ || compatible_.none())
			return false;
		for (size_t bit = 0; bit < outputs.size(); ++bit) {
			if (!Evaluate(outputs[bit]))
				return false;
			const TruthColumn &value = values_.at(outputs[bit]);
			for (unsigned row = 0; row < rows_; ++row) {
				if (compatible_[row] && value[row] != ((truth[row] >> bit) & 1u))
					return false;
			}
		}
		return true;
	}
private:
	bool Evaluate(BooleanValueId root)
	{
		std::vector<BooleanValueId> pending{root};
		while (!pending.empty()) {
			const BooleanValueId value = pending.back();
			if (values_.count(value)) {
				pending.pop_back();
				continue;
			}
			const BooleanNode &node = network_.nodes[value.index];
			if (node.operation == BooleanOperation::Input)
				return false;
			if (node.operation == BooleanOperation::Constant) {
				TruthColumn column;
				if (node.literal)
					column.set();
				values_.emplace(value, column);
				pending.pop_back();
				continue;
			}
			const auto left = values_.find(node.left);
			if (left == values_.end()) {
				pending.push_back(node.left);
				continue;
			}
			const auto right = values_.find(node.right);
			if (right == values_.end()) {
				pending.push_back(node.right);
				continue;
			}
			const TruthColumn column = node.operation == BooleanOperation::And ?
				left->second & right->second : left->second ^ right->second;
			values_.emplace(value, column);
			pending.pop_back();
		}
		return true;
	}

	const BooleanNetwork &network_;
	const unsigned rows_;
	TruthColumn compatible_;
	std::map<BooleanValueId, TruthColumn> values_;
};

bool VerifyWordTruth(const EncodingPlan &entry, const EncodingPlan &layout, const TransitionArmPlan *plan,
	const TransitionNetwork &network, const ProtectedWordStep &step, const ProtectedWord &word)
{
	if (step.operation != ProtectedWordOperation::LocalBinding && step.operation != ProtectedWordOperation::ApplyCoupling &&
		step.operation != ProtectedWordOperation::InvertCoupling)
		return true;
	std::vector<BooleanValueId> inputs;
	for (ProtectedWordId id : step.reads) {
		const Word &bits = network.words[id.index].bits;
		inputs.insert(inputs.end(), bits.begin(), bits.end());
	}
	std::vector<uint8_t> truth(size_t(1) << inputs.size());
	if (step.operation == ProtectedWordOperation::LocalBinding) {
		if (step.destination_bit >= 4)
			return false;
		const TileCode &destination = ArmTile(*plan, word.group);
		LocalRelation relation;
		relation.before.push_back(destination);
		relation.after.push_back(destination);
		for (uint8_t bit = 0; bit < 4; ++bit)
			relation.bindings.push_back({LocalExpressionKind::Input, bit, 0});
		LocalExpression &binding = relation.bindings[step.destination_bit];
		if (step.binding == LocalExpressionKind::Constant) {
			if (step.reads.size() != 1 || step.source_bit > 1)
				return false;
			binding = {step.binding, step.source_bit, 0};
		} else {
			if (step.reads.size() != 2 || step.source_bit >= 4)
				return false;
			const ProtectedWord &source = network.words[step.reads[1].index];
			relation.before.push_back(source.arm.valid() ? ArmTile(*plan, source.group) : entry.tiles[source.group]);
			const uint8_t source_bit = 4 + step.source_bit;
			if (step.binding == LocalExpressionKind::And || step.binding == LocalExpressionKind::Xor)
				binding = {step.binding, step.destination_bit, source_bit};
			else
				binding = {step.binding, source_bit, 0};
		}
		if (!BuildTruthTable(relation, truth, false))
			return false;
	} else {
		const bool forward = step.operation == ProtectedWordOperation::ApplyCoupling;
		const CouplingPair &pair = *PairAt(layout, forward ? word.layer : word.layer + 1, word.group);
		for (unsigned row = 0; row < truth.size(); ++row) {
			const uint8_t left = row & 15u;
			const uint8_t right = row >> 4;
			const uint8_t mixed = forward ? right : left;
			const uint8_t carried = forward ? left : right;
			truth[row] = carried ^ pair.code.forward[mixed ^ pair.input_xor] ^ pair.output_xor;
		}
	}
	return LocalCut(network.boolean, inputs).Verify(std::vector<BooleanValueId>(word.bits.begin(), word.bits.end()), truth);
}

bool VerifyArmBindings(const EncodingPlan &entry, const TransitionArmPlan &plan, const TransitionArm &arm,
	const TransitionNetwork &network)
{
	const EncodingPlan &layout = *plan.exit;
	ScratchPlacement scratch;
	if (!PlaceScratch(entry, plan, scratch))
		return false;
	std::vector<const ProtectedWordStep *> bindings;
	std::vector<ProtectedWordId> latest(layout.tiles.size() + plan.temporary_codes.size());
	std::vector<ProtectedWordId> entry_local(entry.tiles.size());
	for (const ProtectedWordStep &step : network.operations) {
		const ProtectedWord &word = network.words[step.writes.index];
		if (!word.arm.valid() && word.layer == 0)
			entry_local[word.group] = word.id;
		if (word.arm != arm.id || word.layer != 0)
			continue;
		if (step.operation == ProtectedWordOperation::LocalBinding)
			bindings.push_back(&step);
		else if (step.operation == ProtectedWordOperation::Constant)
			latest[word.group] = word.id;
	}
	if (std::any_of(latest.begin(), latest.end(), [](ProtectedWordId word) { return !word.valid(); }))
		return false;
	std::vector<uint32_t> entry_locations(entry.packing.size());
	for (size_t location = 0; location < entry.packing.size(); ++location)
		entry_locations[entry.packing[location]] = static_cast<uint32_t>(location);
	const uint32_t first_temporary = static_cast<uint32_t>(layout.tiles.size());
	const auto get_source = [&](uint32_t logical) -> std::pair<ProtectedWordId, uint8_t> {
		if (logical < entry_locations.size()) {
			const uint32_t location = entry_locations[logical];
			return {entry_local[location / 4], static_cast<uint8_t>(location % 4)};
		}
		const uint32_t location = scratch.locations[logical - entry_locations.size()];
		return {latest[first_temporary + location / 4], static_cast<uint8_t>(location % 4)};
	};
	size_t current = 0;
	const auto consume = [&](uint32_t group, uint8_t bit, LocalExpressionKind operation, uint32_t input) {
		if (current >= bindings.size())
			return false;
		const ProtectedWordStep &step = *bindings[current++];
		const ProtectedWord &output = network.words[step.writes.index];
		if (step.reads[0] != latest[group] || output.group != group || step.destination_bit != bit || step.binding != operation)
			return false;
		std::pair<ProtectedWordId, uint8_t> source;
		if (operation == LocalExpressionKind::Constant)
			source.second = static_cast<uint8_t>(input);
		else
			source = get_source(input);
		if (step.source_bit != source.second || (source.first.valid() ? step.reads.size() != 2 || step.reads[1] != source.first : step.reads.size() != 1))
			return false;
		latest[group] = output.id;
		return true;
	};
	const auto bind = [&](uint32_t group, uint8_t bit, const LayoutBitBinding &binding) {
		const bool binary = IsBinary(binding.kind);
		return consume(group, bit, binary ? LocalExpressionKind::Input : binding.kind, binding.left) &&
			(!binary || consume(group, bit, binding.kind, binding.right));
	};
	for (size_t node = 0; node < plan.computations.size(); ++node) {
		const uint32_t location = scratch.locations[node];
		if (!bind(first_temporary + location / 4, static_cast<uint8_t>(location % 4), plan.computations[node]))
			return false;
	}
	for (uint32_t location = 0; location < layout.packing.size(); ++location) {
		const LayoutBitBinding &binding = plan.bindings[layout.packing[location]];
		if (binding.kind != LocalExpressionKind::Constant && !bind(location / 4, static_cast<uint8_t>(location % 4), binding))
			return false;
	}
	if (current != bindings.size())
		return false;
	for (const ProtectedWordStep &step : network.operations) {
		const ProtectedWord &output = network.words[step.writes.index];
		if (output.arm != arm.id || output.layer != 1)
			continue;
		for (ProtectedWordId input : step.reads) {
			const ProtectedWord &source = network.words[input.index];
			if (input != latest[source.group])
				return false;
		}
	}
	if (arm.trigger != TransitionTriggerKind::PurePredicate)
		return !arm.predicate.valid();
	const auto source = get_source(plan.predicate_bit);
	if (!source.first.valid() || arm.predicate.index >= network.boolean.nodes.size())
		return false;
	const ProtectedWord &word = network.words[source.first.index];
	const TileCode &tile = word.arm.valid() ? ArmTile(plan, word.group) : entry.tiles[word.group];
	std::vector<uint8_t> truth(16);
	for (size_t row = 0; row < truth.size(); ++row)
		truth[row] = ((tile.inverse[row] >> source.second) & 1u) == plan.predicate_when_set;
	return LocalCut(network.boolean, std::vector<BooleanValueId>(word.bits.begin(), word.bits.end())).Verify({arm.predicate}, truth);
}

} // namespace

bool VerifyTransitionNetwork(const EncodingPlan &entry, const std::vector<TransitionArmPlan> &arms, const TransitionNetwork &network,
	TransitionFailure *failure)
{
	if (failure)
		*failure = TransitionFailure();
	if (!CheckArmPlans(entry, arms) || !ValidBooleanGraph(network.boolean) || network.entry != entry.id ||
		network.boolean.input_bits != entry.logical_bits.size() || network.published_bits != network.boolean.outputs ||
		network.published_arm.index >= network.boolean.nodes.size() || network.words.size() != network.operations.size() ||
		network.arms.size() != arms.size() || network.published_bits.size() != arms.front().exit->logical_bits.size() ||
		network.eager_pure_arms != (arms.size() == 2))
		return TransitionRejected(failure, "network-shape");
	std::set<std::tuple<TransitionArmId, LayoutId, uint8_t, uint32_t, uint32_t>> versions;
	size_t entry_words = 0;
	for (size_t index = 0; index < network.words.size(); ++index) {
		const ProtectedWord &word = network.words[index];
		const ProtectedWordStep &step = network.operations[index];
		if (word.id.index != index || step.writes != word.id || (word.arm.valid() && word.arm.index >= arms.size()) ||
			word.layer > 3 || word.domain != (word.layer ? ProtectedWordDomain::Coupled : ProtectedWordDomain::Local))
			return TransitionRejected(failure, "word-domain", static_cast<uint32_t>(index));
		const TransitionArmPlan *plan = word.arm.valid() ? &arms[word.arm.index] : nullptr;
		const EncodingPlan &layout = plan ? *plan->exit : entry;
		const size_t group_count = layout.tiles.size() + (plan && !word.layer ? plan->temporary_codes.size() : 0);
		if (word.layout != layout.id || word.group >= group_count ||
			!versions.emplace(word.arm, word.layout, word.layer, word.group, word.version).second ||
			std::any_of(word.bits.begin(), word.bits.end(), [&](BooleanValueId bit) { return bit.index >= network.boolean.nodes.size(); }) ||
			!VerifyWordOperation(network, layout, plan, step, word))
			return TransitionRejected(failure, "word-definition", static_cast<uint32_t>(index));
		if (!VerifyWordTruth(entry, layout, plan, network, step, word))
			return TransitionRejected(failure, "word-truth", static_cast<uint32_t>(index));
		entry_words += step.operation == ProtectedWordOperation::Input;
	}
	if (entry_words != entry.tiles.size())
		return TransitionRejected(failure, "entry-words");
	std::vector<std::vector<BooleanValueId>> temporary;
	for (size_t index = 0; index < arms.size(); ++index) {
		const TransitionArm &arm = network.arms[index];
		const TransitionArmPlan &plan = arms[index];
		if (arm.id.index != index || arm.edge != plan.edge || arm.trigger != plan.trigger || arm.target != plan.exit->id ||
			arm.source_effect.valid() || arm.effect_outcome != uint32_t(-1) ||
			arm.temporary_output.size() != plan.exit->tiles.size() || !VerifyArmBindings(entry, plan, arm, network))
			return TransitionRejected(failure, "arm-binding", static_cast<uint32_t>(index));
		std::vector<BooleanValueId> bits;
		for (size_t group = 0; group < arm.temporary_output.size(); ++group) {
			const ProtectedWordId id = arm.temporary_output[group];
			if (id.index >= network.words.size())
				return TransitionRejected(failure, "arm-word", static_cast<uint32_t>(index));
			const ProtectedWord &word = network.words[id.index];
			if (word.layer != 3 || word.arm != arm.id || word.group != group)
				return TransitionRejected(failure, "arm-output-domain", static_cast<uint32_t>(index));
			bits.insert(bits.end(), word.bits.begin(), word.bits.end());
		}
		temporary.push_back(std::move(bits));
	}
	if (network.arms.size() == 1) {
		const BooleanNode &selector = network.boolean.nodes[network.published_arm.index];
		return (selector.operation == BooleanOperation::Constant && !selector.literal && temporary.front() == network.published_bits) ||
			TransitionRejected(failure, "direct-publication");
	}
	if (network.published_arm != network.arms[1].predicate)
		return TransitionRejected(failure, "publication-selector");
	for (size_t bit = 0; bit < network.published_bits.size(); ++bit) {
		const std::vector<BooleanValueId> inputs{temporary[0][bit], temporary[1][bit], network.published_arm};
		const std::vector<uint8_t> truth{0, 1, 0, 1, 0, 0, 1, 1};
		if (!LocalCut(network.boolean, inputs).Verify({network.published_bits[bit]}, truth))
			return TransitionRejected(failure, "selected-publication", static_cast<uint32_t>(bit));
	}
	return true;
}

bool BuildTransitionSchedule(const TransitionNetwork &network, TransitionSchedule &schedule)
{
	if (!ValidBooleanGraph(network.boolean) || network.published_bits != network.boolean.outputs ||
		network.published_arm.index >= network.boolean.nodes.size())
		return false;
	const uint32_t end = static_cast<uint32_t>(network.boolean.nodes.size());
	std::vector<uint32_t> last_use(end, 0);
	std::vector<bool> live(end, false);
	for (BooleanValueId value : network.published_bits) {
		live[value.index] = true;
		last_use[value.index] = end;
	}
	live[network.published_arm.index] = true;
	last_use[network.published_arm.index] = end;
	for (uint32_t position = end; position > 0;) {
		--position;
		if (!live[position])
			continue;
		const BooleanNode &node = network.boolean.nodes[position];
		if (IsBinary(node.operation)) {
			for (BooleanValueId dependency : {node.left, node.right}) {
				live[dependency.index] = true;
				last_use[dependency.index] = std::max(last_use[dependency.index], position);
			}
		}
	}
	TransitionSchedule result;
	std::vector<uint32_t> slots(end, uint32_t(-1));
	std::set<uint32_t> free_slots;
	for (uint32_t position = 0; position < end; ++position) {
		if (!live[position])
			continue;
		uint32_t slot = 0;
		if (free_slots.empty()) {
			slot = result.peak_slots++;
		} else {
			slot = *free_slots.begin();
			free_slots.erase(free_slots.begin());
		}
		slots[position] = slot;
		result.evaluation.push_back({BooleanValueId(position), slot});
		const BooleanNode &node = network.boolean.nodes[position];
		if (IsBinary(node.operation)) {
			for (BooleanValueId dependency : {node.left, node.right}) {
				if (last_use[dependency.index] == position)
					free_slots.insert(slots[dependency.index]);
			}
		}
	}
	for (BooleanValueId value : network.published_bits)
		result.publication_slots.push_back(slots[value.index]);
	result.selector_slot = slots[network.published_arm.index];
	schedule = std::move(result);
	return true;
}

} // namespace regionvm
