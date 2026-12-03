#ifndef REGIONVM_ENCODING_H
#define REGIONVM_ENCODING_H

#include "regionvm_protection_ir.h"

namespace regionvm {

struct EncodingPort {
	SourceValueId value;
	bool preserve_definedness = false;
};

struct PositionedEncodingCut {
	SourcePoint point;
	uint32_t continuation = 0;
	std::vector<EncodingPort> live_ports;
};

bool BuildEncodingPlans(const SourceRegionIR &source, SourceBlockId cut, const std::vector<EncodingPort> &live_ports,
	const std::array<uint8_t, 32> &seed, const std::string &input_sha256, uint32_t candidate,
	std::array<EncodingPlan, 4> &layouts, ProjectError &error);
bool BuildPositionEncodingPlans(const SourceRegionIR &source, const PositionedEncodingCut &cut,
	const std::array<uint8_t, 32> &seed, const std::string &input_sha256, uint32_t candidate,
	std::array<EncodingPlan, 4> &layouts, ProjectError &error);
bool BuildRegionLayouts(const SourceRegionIR &source, const std::vector<SourceBlockId> &cuts,
	const std::array<uint8_t, 32> &seed, const std::string &input_sha256, uint32_t candidate, std::vector<EncodingPlan> &layouts, ProjectError &error);
bool BuildRegionLayouts(const SourceRegionIR &source, const std::vector<SourceBlockId> &cuts,
	const std::vector<PositionedEncodingCut> &positioned, const std::array<uint8_t, 32> &seed,
	const std::string &input_sha256, uint32_t candidate, std::vector<EncodingPlan> &layouts, ProjectError &error);
bool BuildTransitionCodes(const SourceRegionIR &source, SourceEdgeId edge, uint8_t phase, uint32_t candidate,
	const std::array<uint8_t, 32> &seed, const std::string &input_sha256, size_t count, std::vector<TileCode> &codes, ProjectError &error);

bool VerifyEncodingPlan(const EncodingPlan &layout);
bool SameEncodingPlan(const EncodingPlan &left, const EncodingPlan &right);
bool VerifyTileCode(const TileCode &code);
bool EncodeLayout(const EncodingPlan &layout, const std::vector<uint8_t> &logical_bits, std::vector<uint8_t> &encoded);
bool DecodeLayoutForVerification(const EncodingPlan &layout, const std::vector<uint8_t> &encoded, std::vector<uint8_t> &logical_bits);
std::vector<std::vector<uint32_t>> LayoutDependencyGroups(const EncodingPlan &layout);

bool BuildLayoutRoll(const SourceRegionIR &source, SourceEdgeId edge, uint8_t phase, uint32_t candidate,
	const std::array<uint8_t, 32> &seed, const std::string &input_sha256, LayoutRoll &roll, ProjectError &error);
bool ApplyLayoutRoll(const LayoutRoll &roll, uint8_t phase, uint32_t rolling, const std::vector<SourceRuntimeBits> &source_values,
	uint8_t &next_phase, uint32_t &next_rolling);

} // namespace regionvm

#endif
