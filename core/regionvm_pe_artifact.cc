#include "precompiled.h"
#include "regionvm_pe_artifact.h"
#include "regionvm_call_binding.h"
#include "regionvm_selection.h"

#include <algorithm>
#include <limits>
#include <set>

namespace regionvm {
namespace {

using Bytes = std::vector<uint8_t>;
constexpr uint32_t pe_signature = 0x00004550;
constexpr uint16_t image_amd64 = 0x8664;
constexpr uint16_t optional_pe32_plus = 0x020b;
constexpr uint16_t image_dll = 0x2000;
constexpr size_t section_header_size = 40;
constexpr size_t export_directory = 112;
constexpr uint32_t export_record_size = 40;
constexpr size_t exception_directory = 112 + 3 * 8;
constexpr size_t security_directory = 112 + 4 * 8;
constexpr uint32_t code_permissions = 0x60000020;
constexpr uint32_t data_permissions = 0x40000040;
constexpr uint32_t execute = 0x20000000;
constexpr uint32_t read = 0x40000000;
constexpr uint32_t write = 0x80000000;

bool Fits(size_t size, size_t offset, size_t count)
{
	return offset <= size && count <= size - offset;
}

uint16_t U16(const Bytes &bytes, size_t where)
{
	return uint16_t(bytes[where]) | (uint16_t(bytes[where + 1]) << 8);
}

uint32_t U32(const Bytes &bytes, size_t where)
{
	return uint32_t(U16(bytes, where)) | (uint32_t(U16(bytes, where + 2)) << 16);
}

void Put16(Bytes &bytes, size_t where, uint16_t data)
{
	bytes[where] = static_cast<uint8_t>(data);
	bytes[where + 1] = static_cast<uint8_t>(data >> 8);
}

void Put32(Bytes &bytes, size_t where, uint32_t data)
{
	Put16(bytes, where, static_cast<uint16_t>(data));
	Put16(bytes, where + 2, static_cast<uint16_t>(data >> 16));
}

bool Align(uint64_t value, uint32_t alignment, uint32_t &result)
{
	if (!alignment || (alignment & (alignment - 1)))
		return false;
	const uint64_t aligned = (value + alignment - 1) & ~uint64_t(alignment - 1);
	if (aligned > UINT32_MAX)
		return false;
	result = static_cast<uint32_t>(aligned);
	return true;
}

struct Section {
	std::string name;
	uint32_t rva = 0;
	uint32_t virtual_size = 0;
	uint32_t raw = 0;
	uint32_t raw_size = 0;
	uint32_t flags = 0;
};

struct PeView {
	size_t file_header = 0;
	size_t optional = 0;
	size_t table = 0;
	uint32_t file_alignment = 0;
	uint32_t section_alignment = 0;
	uint32_t image_size = 0;
	uint32_t entry_rva = 0;
	uint32_t headers_size = 0;
	uint32_t exception_rva = 0;
	uint32_t exception_size = 0;
	bool has_certificate = false;
	uint32_t import_rva = 0;
	uint32_t import_size = 0;
	uint32_t directory_count = 0;
	std::vector<Section> sections;

	const Section *Backed(uint32_t rva, uint32_t bytes, size_t &offset) const;
	const Section *Mapped(uint32_t rva, uint32_t bytes) const;
};

const Section *PeView::Backed(uint32_t rva, uint32_t bytes, size_t &offset) const
{
	const Section *found = nullptr;
	for (const Section &section : sections) {
		if (rva < section.rva || uint64_t(rva) + bytes > uint64_t(section.rva) + section.raw_size)
			continue;
		if (found)
			return nullptr;
		found = &section;
		offset = section.raw + size_t(rva - section.rva);
	}
	return found;
}

const Section *PeView::Mapped(uint32_t rva, uint32_t bytes) const
{
	const auto found = std::find_if(sections.begin(), sections.end(), [&](const Section &section) {
		return section.rva <= rva && uint64_t(rva) + bytes <= uint64_t(section.rva) + std::max(section.virtual_size, section.raw_size);
	});
	return found != sections.end() ? &*found : nullptr;
}

bool ParsePe(const Bytes &bytes, PeView &view)
{
	if (!Fits(bytes.size(), 0, 64) || U16(bytes, 0) != 0x5a4d)
		return false;
	const size_t nt = U32(bytes, 0x3c);
	if (nt < 64 || !Fits(bytes.size(), nt, 24) || U32(bytes, nt) != pe_signature || U16(bytes, nt + 4) != image_amd64)
		return false;
	view.file_header = nt + 4;
	view.optional = nt + 24;
	const uint16_t count = U16(bytes, nt + 6);
	const uint16_t optional_size = U16(bytes, nt + 20);
	if (!count || count > 96 || optional_size < security_directory + 8 || !Fits(bytes.size(), view.optional, optional_size) ||
		U16(bytes, view.optional) != optional_pe32_plus || U32(bytes, view.optional + 108) < 5)
		return false;
	view.table = view.optional + optional_size;
	view.directory_count = U32(bytes, view.optional + 108);
	view.section_alignment = U32(bytes, view.optional + 32);
	view.file_alignment = U32(bytes, view.optional + 36);
	view.entry_rva = U32(bytes, view.optional + 16);
	view.image_size = U32(bytes, view.optional + 56);
	view.headers_size = U32(bytes, view.optional + 60);
	view.exception_rva = U32(bytes, view.optional + exception_directory);
	view.exception_size = U32(bytes, view.optional + exception_directory + 4);
	view.has_certificate = U32(bytes, view.optional + security_directory) || U32(bytes, view.optional + security_directory + 4);
	view.import_rva = U32(bytes, view.optional + 120);
	view.import_size = U32(bytes, view.optional + 124);
	uint32_t checked = 0;
	if (view.directory_count > (uint32_t(optional_size) - 112) / 8 || view.headers_size > bytes.size() ||
		!Fits(view.headers_size, view.table, section_header_size * count) ||
		!Align(view.image_size, view.section_alignment, checked) || checked != view.image_size ||
		!Align(view.headers_size, view.file_alignment, checked) || checked != view.headers_size ||
		view.section_alignment < 0x1000 || view.file_alignment > view.section_alignment)
		return false;
	for (size_t i = 0; i < count; ++i) {
		const size_t header = view.table + i * section_header_size;
		const char *name = reinterpret_cast<const char *>(&bytes[header]);
		Section section;
		section.name.assign(name, std::find(name, name + 8, '\0'));
		section.virtual_size = U32(bytes, header + 8);
		section.rva = U32(bytes, header + 12);
		section.raw_size = U32(bytes, header + 16);
		section.raw = U32(bytes, header + 20);
		section.flags = U32(bytes, header + 36);
		if (section.rva < view.headers_size || section.rva % view.section_alignment ||
			uint64_t(section.rva) + std::max(section.virtual_size, section.raw_size) > view.image_size ||
			(section.raw_size && (section.raw < view.headers_size || section.raw % view.file_alignment || !Fits(bytes.size(), section.raw, section.raw_size))))
			return false;
		for (const Section &old : view.sections) {
			if (uint64_t(section.rva) < uint64_t(old.rva) + std::max(old.virtual_size, old.raw_size) &&
				uint64_t(old.rva) < uint64_t(section.rva) + std::max(section.virtual_size, section.raw_size))
				return false;
			if (section.raw_size && old.raw_size && uint64_t(section.raw) < uint64_t(old.raw) + old.raw_size &&
				uint64_t(old.raw) < uint64_t(section.raw) + section.raw_size)
				return false;
		}
		view.sections.push_back(std::move(section));
	}
	return (view.exception_rva == 0) == (view.exception_size == 0);
}

uint32_t ExportBacking(const PeView &pe, uint32_t rva, size_t &raw)
{
	if (!rva)
		return 0;
	if (rva < pe.headers_size) {
		raw = rva;
		return pe.headers_size - rva;
	}
	const Section *section = pe.Backed(rva, 1, raw);
	return section ? section->raw_size - (rva - section->rva) : 0;
}

bool ReadPeString(const Bytes &bytes, size_t raw, uint32_t backed, std::string &value)
{
	if (!backed)
		return false;
	const char *first = reinterpret_cast<const char *>(bytes.data() + raw);
	const char *limit = first + backed;
	const char *end = std::find(first, limit, '\0');
	if (end == first || end == limit)
		return false;
	value.assign(first, end);
	return true;
}

bool ReadExportString(const Bytes &bytes, const PeView &pe, uint32_t rva, std::string &value, uint32_t maximum = UINT32_MAX)
{
	size_t raw = 0;
	const uint32_t backed = ExportBacking(pe, rva, raw);
	return ReadPeString(bytes, raw, std::min(backed, maximum), value);
}

bool ReadPublicExports(const Bytes &bytes, const PeView &pe, RegionPePublicExports &result)
{
	result.is_dll = (U16(bytes, pe.file_header + 18) & image_dll) != 0;
	if (!result.is_dll)
		return true;
	const uint32_t directory_rva = U32(bytes, pe.optional + export_directory);
	const uint32_t directory_size = U32(bytes, pe.optional + export_directory + 4);
	if (!directory_rva && !directory_size)
		return true;
	const uint64_t directory_end = uint64_t(directory_rva) + directory_size;
	size_t record = 0;
	if (directory_size < export_record_size || directory_end > pe.image_size || ExportBacking(pe, directory_rva, record) < export_record_size)
		return false;

	const uint32_t base = U32(bytes, record + 16);
	const uint32_t functions = U32(bytes, record + 20);
	const uint32_t names = U32(bytes, record + 24);
	if (!functions)
		return !names;
	size_t address_table = 0;
	if (functions - 1 > UINT32_MAX - base || functions > ExportBacking(pe, U32(bytes, record + 28), address_table) / 4)
		return false;
	for (size_t i = 0; i < functions; ++i) {
		const uint32_t rva = U32(bytes, address_table + i * 4);
		// A zero EAT slot fails lookup like an ordinal outside the table.
		if (!rva)
			continue;
		RegionPeExportTarget target;
		if (rva >= directory_rva && rva < directory_end) {
			if (!ReadExportString(bytes, pe, rva, target.forwarder, static_cast<uint32_t>(directory_end - rva)))
				return false;
		} else {
			if (rva >= pe.image_size || (rva >= pe.headers_size && !pe.Mapped(rva, 1)))
				return false;
			target.direct_rva = rva;
		}
		result.ordinals.emplace_back(base + static_cast<uint32_t>(i), std::move(target));
	}
	if (!names)
		return true;
	size_t name_table = 0, index_table = 0;
	if (names > ExportBacking(pe, U32(bytes, record + 32), name_table) / 4 ||
		names > ExportBacking(pe, U32(bytes, record + 36), index_table) / 2)
		return false;
	std::string previous_name;
	for (size_t i = 0; i < names; ++i) {
		const uint16_t index = U16(bytes, index_table + i * 2);
		std::string name;
		// The loader binary-searches the name pointer table in case-sensitive order.
		if (index >= functions || !ReadExportString(bytes, pe, U32(bytes, name_table + i * 4), name) ||
			previous_name >= name)
			return false;
		// Names referencing a zero slot fail lookup, including the ordinary debugger sentinel.
		if (U32(bytes, address_table + size_t(index) * 4))
			result.names.emplace_back(name, base + index);
		previous_name = std::move(name);
	}
	return true;
}

bool BuildError(ProjectError &error, const char *reason, const char *detail, uint32_t rva = 0)
{
	return project_xml::Fail(error, SourceLocation(), reason, detail, rva ? project_xml::FormatRva(rva) : std::string());
}

struct RuntimeRange {
	uint32_t begin = 0, end = 0, unwind = 0;
};

bool ExecutableRange(const PeView &pe, uint32_t begin, uint32_t end, bool resident)
{
	if (begin >= end)
		return false;
	uint32_t pc = begin;
	while (pc < end) {
		size_t raw = 0;
		const Section *section = resident ? pe.Mapped(pc, 1) : pe.Backed(pc, 1, raw);
		if (!section || !(section->flags & execute))
			return false;
		const uint32_t extent = resident ? std::max(section->virtual_size, section->raw_size) : section->raw_size;
		pc = static_cast<uint32_t>(std::min<uint64_t>(end, uint64_t(section->rva) + extent));
	}
	return true;
}

bool ReadExceptions(const Bytes &bytes, const PeView &pe, std::vector<RuntimeRange> &ranges, bool resident = false)
{
	if (!pe.exception_size)
		return true;
	size_t offset = 0;
	if (pe.exception_size % 12 || !pe.Backed(pe.exception_rva, pe.exception_size, offset))
		return false;
	for (uint32_t i = 0; i < pe.exception_size; i += 12) {
		const RuntimeRange range{U32(bytes, offset + i), U32(bytes, offset + i + 4), U32(bytes, offset + i + 8)};
		size_t raw = 0;
		const Section *unwind = resident ? pe.Mapped(range.unwind, 4) : pe.Backed(range.unwind, 4, raw);
		const bool unordered = !ranges.empty() && (resident ? ranges.back().begin > range.begin : ranges.back().end > range.begin);
		if (!ExecutableRange(pe, range.begin, range.end, resident) || (range.unwind & 3) || !unwind ||
			unordered)
			return false;
		ranges.push_back(range);
	}
	return true;
}

bool PutRelative32(Bytes &bytes, size_t patch, uint64_t next, uint64_t target)
{
	const int64_t delta = static_cast<int64_t>(target) - static_cast<int64_t>(next);
	if (!Fits(bytes.size(), patch, 4) || delta < INT32_MIN || delta > INT32_MAX)
		return false;
	Put32(bytes, patch, static_cast<uint32_t>(delta));
	return true;
}

bool PutSection(Bytes &bytes, size_t header, const Section &section)
{
	if (section.name.empty() || section.name.size() > 8 || !Fits(bytes.size(), header, section_header_size) ||
		std::any_of(section.name.begin(), section.name.end(), [](unsigned char byte) { return byte < 0x21 || byte > 0x7e; }))
		return false;
	std::fill_n(bytes.begin() + header, section_header_size, uint8_t(0));
	std::copy(section.name.begin(), section.name.end(), bytes.begin() + header);
	Put32(bytes, header + 8, section.virtual_size);
	Put32(bytes, header + 12, section.rva);
	Put32(bytes, header + 16, section.raw_size);
	Put32(bytes, header + 20, section.raw);
	Put32(bytes, header + 36, section.flags);
	return true;
}

struct SplitHeader {
	Section piece;
	size_t original_header = 0;
};

bool CanSplitAt(const Bytes &bytes, const PeView &pe, size_t header, uint32_t rva)
{
	if (U32(bytes, pe.file_header + 8) || U32(bytes, pe.file_header + 12) || U32(bytes, header + 24) ||
		U32(bytes, header + 28) || U32(bytes, header + 32))
		return false;
	for (uint32_t dir = 0; dir < pe.directory_count; ++dir) {
		// The security directory uses a file offset, which this operation does not move.
		if (dir == 4)
			continue;
		const size_t offset = pe.optional + 112 + dir * 8;
		const uint32_t start = U32(bytes, offset), size = U32(bytes, offset + 4);
		if (start < rva && uint64_t(start) + size > rva)
			return false;
	}
	return true;
}

bool PartitionSourceSections(const Bytes &bytes, const PeView &pe, const std::vector<VerifiedCodeRange> &patches,
	std::vector<SplitHeader> &headers, std::vector<RegionPeSourceSplit> &split, ProjectError &error)
{
	for (size_t index = 0; index < pe.sections.size(); ++index) {
		const Section &original = pe.sections[index];
		const size_t header = pe.table + index * section_header_size;
		const uint32_t extent = std::max(original.virtual_size, original.raw_size);
		std::vector<std::pair<uint32_t, uint32_t>> protected_pages;
		for (const VerifiedCodeRange &patch : patches) {
			if (patch.rva < original.rva || uint64_t(patch.rva) + patch.size > uint64_t(original.rva) + original.raw_size)
				continue;
			const uint32_t relative = patch.rva - original.rva;
			uint32_t end = 0;
			if (!Align(uint64_t(relative) + patch.size, pe.section_alignment, end))
				return BuildError(error, "region-pe-gate-pages-overflow", "The protected entry page extent is invalid", patch.rva);
			protected_pages.emplace_back(relative & ~(pe.section_alignment - 1), std::min(end, extent));
		}
		if (protected_pages.empty()) {
			headers.push_back({original, header});
			continue;
		}
		std::sort(protected_pages.begin(), protected_pages.end());
		std::vector<std::pair<uint32_t, uint32_t>> required;
		for (const auto &pages : protected_pages) {
			if (required.empty() || required.back().second < pages.first)
				required.push_back(pages);
			else
				required.back().second = std::max(required.back().second, pages.second);
		}
		const auto emit = [&](uint32_t start, uint32_t end, bool required_on_disk) {
			if (start == end)
				return true;
			if (start && !CanSplitAt(bytes, pe, header, original.rva + start))
				return BuildError(error, "unsupported-region-pe-gate-split", "The gate page split crosses a directory or has COFF section references", original.rva + start);
			Section piece = original;
			if (start || end != extent) {
				piece.rva += start;
				piece.virtual_size = start < original.virtual_size ? std::min(end, original.virtual_size) - start : 0;
				piece.raw_size = start < original.raw_size ? std::min(end, original.raw_size) - start : 0;
				piece.raw = piece.raw_size ? original.raw + start : 0;
			}
			headers.push_back({piece, header});
			split.push_back({piece.rva, original.rva, original.name, required_on_disk});
			return true;
		};
		uint32_t position = 0;
		for (const auto &span : required) {
			if (!emit(position, span.first, false) || !emit(span.first, span.second, true))
				return false;
			position = span.second;
		}
		if (!emit(position, extent, false))
			return false;
	}
	return true;
}

uint32_t ComputeChecksum(const Bytes &bytes, size_t checksum)
{
	uint32_t sum = 0;
	for (size_t word = 0; word < bytes.size(); word += 2) {
		if (word == checksum || word == checksum + 2)
			continue;
		sum += word + 1 < bytes.size() ? U16(bytes, word) : bytes[word];
		sum = (sum & 0xffff) + (sum >> 16);
	}
	sum = (sum & 0xffff) + (sum >> 16);
	return sum + static_cast<uint32_t>(bytes.size());
}

bool InstallEntry(Bytes &bytes, const PeView &pe, const SourceAnalysis &source, const RegionOwnershipPlan &ownership,
	const Win64HostRoutine &routine, uint32_t installed, const std::vector<RuntimeRange> &old_ranges,
	std::vector<VerifiedCodeRange> &patched, ProjectError &error)
{
	const uint32_t entry = routine.source_entry_rva;
	std::set<uint32_t> members;
	std::set<uint32_t> public_entries;
	for (const RegionEntry &root : ownership.public_entries) {
		if (root.region_id == routine.region_id)
			public_entries.insert(root.rva);
	}
	if (public_entries != std::set<uint32_t>{entry})
		return BuildError(error, "unsupported-region-pe-entries", "The host routine does not cover every owned public entry", entry);
	std::map<uint32_t, size_t> sources;
	for (const auto &instruction : ownership.instructions) {
		if (instruction.second.region_id != routine.region_id)
			continue;
		members.insert(instruction.second.member_rvas.begin(), instruction.second.member_rvas.end());
		const auto original = source.instructions.find(instruction.first);
		if (original == source.instructions.end() || original->second.bytes.empty() || original->second.bytes.size() > 15)
			return BuildError(error, "invalid-region-pe-source", "An owned instruction has no immutable original bytes", instruction.first);
		const uint32_t count = static_cast<uint32_t>(original->second.bytes.size());
		size_t raw = 0;
		const Section *section = pe.Backed(instruction.first, count, raw);
		if (!section || !(section->flags & execute) || (section->flags & write) || raw != original->second.file_offset ||
			!std::equal(original->second.bytes.begin(), original->second.bytes.end(), bytes.begin() + raw) ||
			std::any_of(old_ranges.begin(), old_ranges.end(), [&](const RuntimeRange &range) {
				return range.begin < uint64_t(instruction.first) + count && instruction.first < range.end;
			}))
			return BuildError(error, "unsupported-region-pe-source-range", "An owned instruction overlaps original unwind or has different backing", instruction.first);
		sources.emplace(instruction.first, raw);
	}
	if (members != std::set<uint32_t>{entry} || !sources.count(entry))
		return BuildError(error, "unsupported-region-pe-members", "The host routine does not own the exact selected leaf range", entry);
	const size_t source_file_offset = sources.at(entry);
	const Bytes endbranch{0xf3, 0x0f, 0x1e, 0xfa};
	if (source.instructions.at(entry).bytes == endbranch)
		return BuildError(error, "unsupported-region-pe-indirect-entry", "This branch placement would overwrite the original indirect entry prefix", entry);
	uint32_t length = 0;
	while (length < 5) {
		const auto found = sources.find(entry + length);
		if (found == sources.end() || found->second != source_file_offset + length)
			return BuildError(error, "region-entry-space-insufficient", "The original entry has no five-byte owned near branch span", entry);
		length += static_cast<uint32_t>(source.instructions.at(found->first).bytes.size());
	}
	for (const auto &site : sources) {
		const auto size = static_cast<uint32_t>(source.instructions.at(site.first).bytes.size());
		std::fill_n(bytes.begin() + site.second, size, uint8_t(0xcc));
		patched.push_back({site.first, size});
	}
	bytes[source_file_offset] = 0xe9;
	if (!PutRelative32(bytes, source_file_offset + 1, uint64_t(entry) + 5, installed))
		return BuildError(error, "region-entry-branch-out-of-range", "The final entry and native routine do not fit a rel32 branch", entry);
	return true;
}

struct PlacedRoutine {
	const Win64HostRoutine *routine = nullptr;
	uint32_t offset = 0;
};

bool BuildExceptionData(const std::vector<PlacedRoutine> &routines, uint32_t code, uint32_t metadata,
	std::vector<RuntimeRange> ranges, Bytes &data, RegionPeArtifact &artifact)
{
	for (const PlacedRoutine &placement : routines) {
		const auto &routine = *placement.routine;
		for (const Win64HostUnwind &item : routine.unwind) {
			if (item.begin_offset >= item.end_offset || item.end_offset > routine.code.size() || item.unwind_info.size() < 4 ||
				item.unwind_info[0] != 1 || item.unwind_info.size() % 4 || item.unwind_info[1] > item.end_offset - item.begin_offset ||
				uint64_t(metadata) + data.size() + item.unwind_info.size() > UINT32_MAX)
				return false;
			const uint32_t body = code + placement.offset;
			ranges.push_back({body + item.begin_offset, body + item.end_offset, metadata + static_cast<uint32_t>(data.size())});
			data.insert(data.end(), item.unwind_info.begin(), item.unwind_info.end());
		}
	}
	std::sort(ranges.begin(), ranges.end(), [](const RuntimeRange &left, const RuntimeRange &right) { return left.begin < right.begin; });
	uint32_t previous = 0;
	if (ranges.size() > UINT32_MAX / 12 || uint64_t(metadata) + data.size() + ranges.size() * 12 > UINT32_MAX)
		return false;
	artifact.exception_directory_rva = metadata + static_cast<uint32_t>(data.size());
	artifact.exception_directory_size = static_cast<uint32_t>(ranges.size() * 12);
	for (const RuntimeRange &record : ranges) {
		if (record.begin < previous || record.begin >= record.end)
			return false;
		previous = record.end;
		const size_t start = data.size();
		data.resize(start + 12);
		Put32(data, start, record.begin);
		Put32(data, start + 4, record.end);
		Put32(data, start + 8, record.unwind);
	}
	return !ranges.empty();
}

} // namespace

bool AssembleRegionPeArtifact(const SourceImageSnapshot &snapshot, const SourceAnalysis &source,
	const RegionOwnershipPlan &ownership, const std::vector<Win64HostRoutine> &routines, RegionPeArtifact &artifact, ProjectError &error,
	const std::string &code_section_name)
{
	artifact = {};
	PeView original;
	if (snapshot.bytes.size() > UINT32_MAX || snapshot.input_sha256 != source.input_sha256 || !ownership.accepted || routines.empty() ||
		!ParsePe(snapshot.bytes, original))
		return BuildError(error, "invalid-region-pe-input", "The held source snapshot is not an eligible PE32+ image");
	if (original.has_certificate)
		return BuildError(error, "unsupported-signed-region-pe", "An Authenticode image needs an explicit signing policy before modification");
	const std::string metadata_name = ".rvmd";
	if (code_section_name == metadata_name || std::any_of(original.sections.begin(), original.sections.end(), [&](const Section &section) {
		return section.name == code_section_name || section.name == metadata_name;
	}))
		return BuildError(error, "region-pe-section-conflict", "The output section names must identify separate new ranges");
	std::vector<RuntimeRange> old_ranges;
	if (!ReadExceptions(snapshot.bytes, original, old_ranges))
		return BuildError(error, "invalid-region-pe-unwind", "The original AMD64 exception directory cannot be retained");
	RegionPeArtifact result;
	if (!ReadPublicExports(snapshot.bytes, original, result.source_exports))
		return BuildError(error, "invalid-region-pe-public-exports", "The original DLL export lookup tables cannot be decoded");
	result.bytes = snapshot.bytes;
	result.code_rva = original.image_size;
	Bytes code;
	std::vector<PlacedRoutine> placed;
	std::set<std::string> seen_regions;
	for (const Win64HostRoutine &routine : routines) {
		uint32_t offset = 0;
		if (routine.code.empty() || routine.unwind.empty() || routine.returns.empty() || !routine.bundle_size ||
			!Fits(routine.code.size(), routine.bundle_offset, routine.bundle_size) || !seen_regions.insert(routine.region_id).second ||
			!Align(code.size(), 16, offset) || uint64_t(result.code_rva) + offset + routine.code.size() > UINT32_MAX)
			return BuildError(error, "invalid-region-pe-layout", "The native region lacks a distinct complete Win64 code span", routine.source_entry_rva);
		const uint32_t installed = result.code_rva + offset;
		if (!InstallEntry(result.bytes, original, source, ownership, routine, installed, old_ranges, result.original_patches, error))
			return false;
		code.resize(offset, 0xcc);
		code.insert(code.end(), routine.code.begin(), routine.code.end());
		for (const Win64ImageRel32 &reference : routine.image_references) {
			if (!Fits(routine.code.size(), reference.displacement_offset, 4) || !source.imports_by_slot.count(reference.target_rva) ||
				!PutRelative32(code, size_t(offset) + reference.displacement_offset,
					uint64_t(installed) + reference.displacement_offset + 4, reference.target_rva))
				return BuildError(error, "region-pe-reference-out-of-range", "A final import displacement is not anchored to its original IAT", routine.source_entry_rva);
			if (std::none_of(result.native_imports.begin(), result.native_imports.end(), [&](const SourceImport &entry) {
				return entry.iat_rva == reference.target_rva;
			}))
				result.native_imports.push_back(source.imports_by_slot.at(reference.target_rva));
		}
		for (const Win64OriginalReturnPc &ret : routine.returns) {
			if (ret.instruction_offset >= routine.code.size() || routine.code[ret.instruction_offset] != 0xc3 ||
				!ret.effect.valid() || !ret.normal.valid() || !ret.fault.valid())
				return BuildError(error, "invalid-region-pe-return", "A host return has no original effect or native RET byte", ret.original_rva);
			result.returns.push_back({routine.region_id, ret.original_rva, installed + ret.instruction_offset, ret.effect, ret.normal, ret.fault});
		}
		VerifiedMemberLocation member;
		member.region_id = routine.region_id;
		member.source_rva = routine.source_entry_rva;
		member.entry_rva = installed;
		member.code.push_back({installed, static_cast<uint32_t>(routine.code.size())});
		result.locations.push_back(std::move(member));
		if (!routine.inspection.ranges.empty())
			result.host_projections.push_back({routine.region_id, installed, static_cast<uint32_t>(routine.code.size()), routine.inspection});
		placed.push_back({&routine, offset});
	}
	for (const auto &instruction : ownership.instructions) {
		if (!seen_regions.count(instruction.second.region_id))
			return BuildError(error, "region-pe-ownership-incomplete", "The final PE would omit a selected region", instruction.first);
	}
	std::vector<SplitHeader> headers;
	if (!PartitionSourceSections(snapshot.bytes, original, result.original_patches, headers, result.source_splits, error))
		return false;
	const size_t original_end = original.table + original.sections.size() * section_header_size;
	const size_t new_header = original.table + headers.size() * section_header_size;
	const size_t extra_headers = (headers.size() + 2 - original.sections.size()) * section_header_size;
	if (headers.size() > 94 || !Fits(original.headers_size, original_end, extra_headers) ||
		!std::all_of(snapshot.bytes.begin() + original_end, snapshot.bytes.begin() + original_end + extra_headers,
			[](uint8_t byte) { return byte == 0; }))
		return BuildError(error, "region-pe-headers-insufficient", "The gate page splits and native sections exceed the available PE section headers");
	if (!Align(uint64_t(result.code_rva) + code.size(), original.section_alignment, result.metadata_rva))
		return BuildError(error, "region-pe-size-overflow", "The final native code does not fit in the PE address space");
	Bytes metadata;
	if (!BuildExceptionData(placed, result.code_rva, result.metadata_rva, old_ranges, metadata, result))
		return BuildError(error, "invalid-region-pe-unwind", "The original and generated unwind ranges cannot be combined");
	Section code_section{code_section_name, result.code_rva, static_cast<uint32_t>(code.size()), 0, 0, code_permissions};
	Section metadata_section{metadata_name, result.metadata_rva, static_cast<uint32_t>(metadata.size()), 0, 0, data_permissions};
	uint32_t image_end = 0, file_end = 0;
	if (!Align(result.bytes.size(), original.file_alignment, code_section.raw) ||
		!Align(code_section.virtual_size, original.file_alignment, code_section.raw_size) ||
		!Align(uint64_t(code_section.raw) + code_section.raw_size, original.file_alignment, metadata_section.raw) ||
		!Align(metadata_section.virtual_size, original.file_alignment, metadata_section.raw_size) ||
		!Align(uint64_t(metadata_section.raw) + metadata_section.raw_size, original.file_alignment, file_end) ||
		!Align(uint64_t(metadata_section.rva) + std::max(metadata_section.virtual_size, metadata_section.raw_size), original.section_alignment, image_end))
		return BuildError(error, "region-pe-size-overflow", "The native ranges and metadata exceed PE32+ limit fields");
	result.bytes.resize(file_end, 0);
	std::copy(code.begin(), code.end(), result.bytes.begin() + code_section.raw);
	std::copy(metadata.begin(), metadata.end(), result.bytes.begin() + metadata_section.raw);
	for (size_t index = 0; index < headers.size(); ++index) {
		const size_t adjusted = original.table + index * section_header_size;
		const SplitHeader &part = headers[index];
		std::copy_n(snapshot.bytes.begin() + part.original_header, section_header_size, result.bytes.begin() + adjusted);
		Put32(result.bytes, adjusted + 8, part.piece.virtual_size);
		Put32(result.bytes, adjusted + 12, part.piece.rva);
		Put32(result.bytes, adjusted + 16, part.piece.raw_size);
		Put32(result.bytes, adjusted + 20, part.piece.raw);
	}
	if (!PutSection(result.bytes, new_header, code_section) || !PutSection(result.bytes, new_header + section_header_size, metadata_section))
		return BuildError(error, "invalid-region-pe-section-name", "A new PE section name is invalid");
	for (PlacedRoutine placement : placed)
		result.bundles.push_back({placement.routine->region_id, uint64_t(code_section.raw) + placement.offset + placement.routine->bundle_offset,
			placement.routine->bundle_size});
	const uint64_t code_bytes = uint64_t(U32(result.bytes, original.optional + 4)) + code_section.raw_size;
	const uint64_t initialized = uint64_t(U32(result.bytes, original.optional + 8)) + metadata_section.raw_size;
	if (code_bytes > UINT32_MAX || initialized > UINT32_MAX)
		return BuildError(error, "region-pe-size-overflow", "The final initialized section sizes exceed PE32+ limit fields");
	Put16(result.bytes, original.file_header + 2, static_cast<uint16_t>(headers.size() + 2));
	Put32(result.bytes, original.optional + 4, static_cast<uint32_t>(code_bytes));
	Put32(result.bytes, original.optional + 8, static_cast<uint32_t>(initialized));
	Put32(result.bytes, original.optional + 56, image_end);
	Put32(result.bytes, original.optional + exception_directory, result.exception_directory_rva);
	Put32(result.bytes, original.optional + exception_directory + 4, result.exception_directory_size);
	Put32(result.bytes, original.optional + 64, ComputeChecksum(result.bytes, original.optional + 64));
	artifact = std::move(result);
	return true;
}

#ifdef _WIN32
namespace {

bool ReadPackedStage(HANDLE staged, Bytes &bytes, std::string &error)
{
	LARGE_INTEGER length{}, start{};
	if (!GetFileSizeEx(staged, &length) || length.QuadPart <= 0 || uint64_t(length.QuadPart) > UINT32_MAX ||
		!SetFilePointerEx(staged, start, nullptr, FILE_BEGIN)) {
		error = "The held packed staging file does not have a valid PE32+ length";
		return false;
	}
	bytes.resize(static_cast<size_t>(length.QuadPart));
	for (size_t offset = 0; offset < bytes.size();) {
		const DWORD wanted = static_cast<DWORD>(std::min<size_t>(bytes.size() - offset, 1024 * 1024));
		DWORD count = 0;
		if (!ReadFile(staged, bytes.data() + offset, wanted, &count, nullptr) || count != wanted) {
			error = "Cannot reread the finalized packed PE from its held handle";
			return false;
		}
		offset += count;
	}
	return true;
}

bool MatchRange(const Bytes &left, const PeView &before, const Bytes &right, const PeView &after, uint32_t rva, uint32_t size)
{
	size_t source = 0, output = 0;
	return before.Backed(rva, size, source) && after.Backed(rva, size, output) &&
		std::equal(left.begin() + source, left.begin() + source + size, right.begin() + output);
}

const char *PublicExportDifference(const Bytes &bytes, const PeView &pe, const RegionPePublicExports &original)
{
	RegionPePublicExports final;
	if (!ReadPublicExports(bytes, pe, final))
		return "The final DLL export lookup tables cannot be decoded";
	if (original.is_dll != final.is_dll)
		return "The PE DLL characteristic changed in the final image";
	if (original.ordinals != final.ordinals)
		return "The DLL export ordinals or their targets differ from the original input";
	if (original.names != final.names)
		return "The DLL export names or their ordinal mappings differ from the original input";
	return nullptr;
}

bool ReadName(const Bytes &bytes, const PeView &pe, uint32_t rva, std::string &name)
{
	size_t raw = 0;
	const Section *section = pe.Backed(rva, 1, raw);
	return section && ReadPeString(bytes, raw, section->raw_size - (rva - section->rva), name);
}

bool MatchNativeImports(const Bytes &bytes, const PeView &pe, const std::vector<SourceImport> &imports, bool require_none = false)
{
	std::set<std::pair<std::string, std::string>> pending;
	for (const SourceImport &import : imports) {
		if (!pe.Mapped(import.iat_rva, 8))
			return false;
		pending.emplace(NormalizeImportModule(import.library), import.name);
	}
	const size_t expected = pending.size();
	size_t import_descriptor = 0;
	if (!pe.import_size || !pe.Backed(pe.import_rva, pe.import_size, import_descriptor))
		return false;
	for (uint32_t offset = 0; uint64_t(offset) + 20 <= pe.import_size && !pending.empty(); offset += 20) {
		const size_t descriptor = import_descriptor + offset;
		const uint32_t name_rva = U32(bytes, descriptor + 12);
		if (!name_rva)
			break;
		std::string dll;
		if (!ReadName(bytes, pe, name_rva, dll))
			return false;
		dll = NormalizeImportModule(dll);
		uint64_t lookup = U32(bytes, descriptor);
		if (!lookup)
			lookup = U32(bytes, descriptor + 16);
		for (; lookup <= UINT32_MAX; lookup += 8) {
			size_t item = 0;
			if (!pe.Backed(static_cast<uint32_t>(lookup), 8, item))
				return false;
			const uint32_t name = U32(bytes, item), high = U32(bytes, item + 4);
			if (!name && !high)
				break;
			if (high & 0x80000000)
				continue;
			std::string symbol;
			if (high || name > UINT32_MAX - 2 || !ReadName(bytes, pe, name + 2, symbol))
				return false;
			pending.erase({dll, symbol});
		}
	}
	return require_none ? pending.size() == expected : pending.empty();
}

bool VerifyBoundImportName(const Bytes &bytes, const PeView &pe, uint32_t rva, const std::string &expected,
	uint32_t key, bool ignore_case)
{
	size_t raw = 0;
	if (!pe.Backed(rva, static_cast<uint32_t>(expected.size() + 1), raw))
		return false;
	const auto lower = [](uint8_t letter) { return letter >= 'A' && letter <= 'Z' ? uint8_t(letter + 'a' - 'A') : letter; };
	for (size_t i = 0; i <= expected.size(); ++i) {
		const unsigned bits = static_cast<unsigned>(i) & 31;
		const uint32_t rotated = bits ? (key << bits) | (key >> (32 - bits)) : key;
		const uint8_t actual = bytes[raw + i] ^ static_cast<uint8_t>(rotated + i);
		const uint8_t wanted = i < expected.size() ? static_cast<uint8_t>(expected[i]) : 0;
		if (ignore_case ? lower(actual) != lower(wanted) : actual != wanted)
			return false;
	}
	return true;
}

bool VerifyProtectedHostImports(const Bytes &bytes, const PeView &pe, const RegionPeArtifact &plan)
{
	const auto &info = plan.protected_imports;
	size_t table = 0;
	const Section *storage = info.table_size >= 20 && info.table_size % 4 == 0 ? pe.Backed(info.table_rva, info.table_size, table) : nullptr;
	if (!storage || !(storage->flags & read) || !MatchNativeImports(bytes, pe, plan.native_imports, true))
		return false;
	const size_t end = table + info.table_size;
	std::set<uint32_t> verified;
	while (table < end) {
		const uint32_t module = U32(bytes, table);
		table += 4;
		if (!module)
			return false;
		bool terminated = false;
		while (table < end) {
			const uint32_t name = U32(bytes, table);
			if (!name) {
				table += 4;
				terminated = true;
				break;
			}
			if (!Fits(end, table, 12))
				return false;
			const uint32_t iat = U32(bytes, table + 4);
			for (const SourceImport &expected : plan.native_imports) {
				if (iat >= uint64_t(expected.iat_rva) + 8 || expected.iat_rva >= uint64_t(iat) + 8)
					continue;
				if (iat != expected.iat_rva || U32(bytes, table + 8) || !verified.insert(iat).second ||
					!VerifyBoundImportName(bytes, pe, module, expected.library, info.string_key, true) ||
					!VerifyBoundImportName(bytes, pe, name, expected.name, info.string_key, false))
					return false;
			}
			table += 12;
		}
		if (!terminated)
			return false;
	}
	return verified.size() == plan.native_imports.size();
}

bool VerifyHostProjections(const Bytes &bytes, const PeView &pe, const RegionPeArtifact &plan)
{
	for (const auto &projection : plan.host_projections) {
		size_t raw = 0;
		const Section *section = pe.Backed(projection.native_entry_rva, projection.code_size, raw);
		if (!section || (section->flags & (execute | write)) != execute ||
			!VerifyWin64HostInspection(bytes.data() + raw, projection.code_size, projection.inspection))
			return false;
	}
	return true;
}

} // namespace

bool VerifyRegionPeArtifact(HANDLE staged, const RegionPeArtifact &expected,
	std::vector<VerifiedMemberLocation> &locations, std::string &error)
{
	locations.clear();
	LARGE_INTEGER length{}, start{};
	if (!GetFileSizeEx(staged, &length) || length.QuadPart < 0 || uint64_t(length.QuadPart) != expected.bytes.size() ||
		!SetFilePointerEx(staged, start, nullptr, FILE_BEGIN)) {
		error = "The held staging file does not have the expected PE length";
		return false;
	}
	Bytes bytes(expected.bytes.size());
	for (size_t offset = 0; offset < bytes.size();) {
		const DWORD count = static_cast<DWORD>(std::min<size_t>(bytes.size() - offset, 1024 * 1024));
		DWORD got = 0;
		if (!ReadFile(staged, bytes.data() + offset, count, &got, nullptr) || got != count ||
			!std::equal(bytes.begin() + offset, bytes.begin() + offset + count, expected.bytes.begin() + offset)) {
			error = "The held staging bytes do not match the verified PE assembly";
			return false;
		}
		offset += got;
	}
	PeView pe;
	std::vector<RuntimeRange> runtime;
	if (!ParsePe(bytes, pe) || pe.exception_rva != expected.exception_directory_rva || pe.exception_size != expected.exception_directory_size ||
		U32(bytes, pe.optional + 64) != ComputeChecksum(bytes, pe.optional + 64) || !ReadExceptions(bytes, pe, runtime)) {
		error = "The staged PE headers, checksum or final unwind table cannot be decoded";
		return false;
	}
	size_t raw = 0;
	const Section *code = pe.Backed(expected.code_rva, 1, raw);
	const Section *metadata = pe.Backed(pe.exception_rva, pe.exception_size, raw);
	if (!code || !metadata || code == metadata || code->rva != expected.code_rva || metadata->rva != expected.metadata_rva ||
		(code->flags & (execute | read | write)) != (execute | read) || (metadata->flags & (execute | read | write)) != read) {
		error = "The generated code and unwind metadata have different final addresses or permissions";
		return false;
	}
	for (const VerifiedMemberLocation &member : expected.locations) {
		const auto *entry = pe.Backed(member.source_rva, 5, raw);
		const auto unwind = std::find_if(runtime.begin(), runtime.end(), [&](const RuntimeRange &range) {
			return range.begin == member.entry_rva;
		});
		if (!entry || entry == code || !(entry->flags & execute) || bytes[raw] != 0xe9 || unwind == runtime.end()) {
			error = "A source ingress or its installed unwind entry is absent from the final PE";
			return false;
		}
		const uint32_t encoded = U32(bytes, raw + 1);
		const int64_t rel = encoded <= INT32_MAX ? encoded : int64_t(encoded) - (int64_t(1) << 32);
		if (int64_t(member.source_rva) + 5 + rel != member.entry_rva || member.code.empty() ||
			member.code.front().rva != member.entry_rva || pe.Backed(unwind->unwind, 4, raw) != metadata) {
			error = "A final source ingress does not reach its verified generated code or metadata";
			return false;
		}
		for (const VerifiedCodeRange &range : member.code) {
			if (!range.size || pe.Backed(range.rva, range.size, raw) != code) {
				error = "A claimed generated range does not have executable file backing";
				return false;
			}
		}
	}
	for (const RegionPeReturnLocation &ret : expected.returns) {
		if (pe.Backed(ret.installed_rva, 1, raw) != code || bytes[raw] != 0xc3 ||
			std::none_of(runtime.begin(), runtime.end(), [&](const RuntimeRange &range) {
				return range.begin <= ret.installed_rva && ret.installed_rva < range.end;
			})) {
			error = "An original RET effect does not map to a native return in its unwind range";
			return false;
		}
	}
	if (!VerifyHostProjections(bytes, pe, expected)) {
		error = "The final host projection instructions or their zeroing ranges differ from the inspected image";
		return false;
	}
	locations = expected.locations;
	return !locations.empty();
}

bool ObservePackedRegionPeArtifact(HANDLE staged, const RegionPeArtifact &expected,
	std::vector<VerifiedMemberLocation> &locations, std::vector<RegionPeBundleLocation> &actual_bundles, ProjectError &failure, bool require_packing)
{
	locations.clear();
	actual_bundles.clear();
	failure = {};
	std::string &error = failure.detail;
	Bytes bytes;
	PeView before, after;
	if (!ReadPackedStage(staged, bytes, error))
		return false;
	if (!ParsePe(expected.bytes, before) || !ParsePe(bytes, after) || after.has_certificate ||
		(require_packing && (!after.entry_rva || after.entry_rva == before.entry_rva))) {
		error = "The final packed PE does not carry its ordinary loader entry and layout";
		return false;
	}
	if (const char *difference = PublicExportDifference(bytes, after, expected.source_exports))
		return BuildError(failure, "regionvm-final-export-abi", difference);
	size_t entry = 0, old_code_raw = 0, new_code_raw = 0, unwind_offset = 0;
	const Section *loader = after.Backed(after.entry_rva, 1, entry);
	const Section *old_code = before.Backed(expected.code_rva, 1, old_code_raw);
	const Section *new_code = after.Backed(expected.code_rva, 1, new_code_raw);
	const Section *metadata = after.Backed(expected.metadata_rva, 1, unwind_offset);
	if ((after.entry_rva && (!loader || !(loader->flags & execute))) || (!after.entry_rva && before.entry_rva) ||
		!old_code || !new_code || !metadata || loader == new_code ||
		new_code->rva != expected.code_rva || new_code->name != old_code->name || metadata->rva != expected.metadata_rva ||
		(new_code->flags & (execute | read | write)) != (execute | read) || (metadata->flags & (execute | read | write)) != read) {
		error = "The packed PE relocated or changed permissions of the generated code, metadata or loader";
		return false;
	}
	const auto actually_packed = std::any_of(before.sections.begin(), before.sections.end(), [&](const Section &section) {
		if (!section.raw_size || section.rva == expected.code_rva || section.rva == expected.metadata_rva)
			return false;
		return std::any_of(after.sections.begin(), after.sections.end(), [&](const Section &loaded) {
			return section.rva == loaded.rva && section.name == loaded.name && loaded.raw_size < section.raw_size &&
				loaded.virtual_size >= section.virtual_size;
		});
	});
	if (require_packing && !actually_packed) {
		error = "The ordinary packer left no original packed section in the final PE";
		return false;
	}
	for (const RegionPeSourceSplit &piece : expected.source_splits) {
		const Section *assembled = before.Mapped(piece.emitted_rva, 1);
		const Section *final = after.Mapped(piece.emitted_rva, 1);
		if (!assembled || !final || assembled->rva != piece.emitted_rva || final->rva != piece.emitted_rva ||
			assembled->name != piece.original_section_name || final->name != piece.original_section_name || !(final->flags & execute) ||
			final->virtual_size < assembled->virtual_size) {
			error = "An original PE section fragment changed its virtual placement after ordinary packing";
			return false;
		}
		if (require_packing && !piece.required_on_disk && !piece.excluded_by_project && assembled->raw_size &&
			final->raw_size >= assembled->raw_size) {
			error = "The ordinary packer left a non-gate source section fragment on disk";
			return false;
		}
	}
	for (const VerifiedCodeRange &range : expected.original_patches) {
		if (!MatchRange(expected.bytes, before, bytes, after, range.rva, range.size)) {
			error = "An original region gate or its retired bytes cannot be decoded from the final disk PE";
			return false;
		}
	}
	for (const VerifiedMemberLocation &member : expected.locations) {
		for (const VerifiedCodeRange &range : member.code) {
			if (!MatchRange(expected.bytes, before, bytes, after, range.rva, range.size)) {
				error = "The ordinary packer changed a verified generated code span";
				return false;
			}
		}
	}
	if (!VerifyHostProjections(bytes, after, expected)) {
		error = "The packed host projection instructions or their zeroing ranges differ from the inspected image";
		return false;
	}
	std::vector<RuntimeRange> original, packed;
	if (!ReadExceptions(expected.bytes, before, original) || !ReadExceptions(bytes, after, packed, true)) {
		error = "The ordinary packer exception directory cannot be decoded from the final PE";
		return false;
	}
	for (const RuntimeRange &range : original) {
		const auto actual = std::lower_bound(packed.begin(), packed.end(), range.begin, [](const RuntimeRange &row, uint32_t begin) {
			return row.begin < begin;
		});
		if (actual == packed.end() || actual->begin != range.begin || actual->end != range.end || actual->unwind != range.unwind) {
			error = "A native or original AMD64 unwind range is absent after ordinary packing";
			return false;
		}
		if (std::any_of(packed.begin(), packed.end(), [&](const RuntimeRange &other) {
			return &other != &*actual && other.begin < range.end && range.begin < other.end;
		})) {
			error = "An ordinary loader unwind range overlaps an original or verified host range";
			return false;
		}
		if (range.begin < expected.code_rva || range.begin >= expected.metadata_rva)
			continue;
		size_t source_unwind = 0;
		if (!before.Backed(range.unwind, 4, source_unwind)) {
			error = "A generated Win64 unwind record has no original assembled metadata";
			return false;
		}
		const uint32_t bytes_of_codes = 4 + ((uint32_t(expected.bytes[source_unwind + 2]) + 1) & ~1u) * 2;
		if (after.Backed(range.unwind, bytes_of_codes, unwind_offset) != metadata ||
			!MatchRange(expected.bytes, before, bytes, after, range.unwind, bytes_of_codes)) {
			error = "Generated Win64 unwind data changed or lost its read-only mapping after ordinary packing";
			return false;
		}
	}
	if (expected.protected_imports.required ? !VerifyProtectedHostImports(bytes, after, expected) :
		!MatchNativeImports(bytes, after, expected.native_imports)) {
		error = "The ordinary import path does not retain the declared native host imports";
		return false;
	}
	std::vector<RegionPeBundleLocation> bundles;
	for (const RegionPeBundleLocation &bundle : expected.bundles) {
		const uint64_t delta = bundle.file_offset >= old_code_raw ? bundle.file_offset - old_code_raw : UINT64_MAX;
		size_t raw = 0;
		if (!bundle.size || delta > UINT32_MAX - expected.code_rva ||
			after.Backed(expected.code_rva + static_cast<uint32_t>(delta), bundle.size, raw) != new_code) {
			error = "The packed PE no longer has physical backing for a generated region bundle";
			return false;
		}
		bundles.push_back({bundle.region_id, raw, bundle.size});
	}
	locations = expected.locations;
	actual_bundles = std::move(bundles);
	return !locations.empty() && actual_bundles.size() == locations.size();
}
#endif

} // namespace regionvm
