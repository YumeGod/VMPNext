#include "precompiled.h"
#include "regionvm_frontend.h"
#include "regionvm_call_binding.h"
#include "regionvm_report.h"
#include "regionvm_selection.h"
#include "../runtime/common.h"
#include "../runtime/crypto.h"
#include "objects.h"
#include "osutils.h"
#include "streams.h"
#include "files.h"
#include "processors.h"
#include "intel.h"
#include "pefile.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <set>
#include <sstream>
#include <tuple>
#include <utility>

namespace regionvm {

uint32_t SourceInstruction::FormOptions() const
{
	return options & (roInverseFlag | roLockPrefix | roFar | roVexPrefix);
}

std::vector<uint8_t> SourceInstruction::FormPrefixes() const
{
	std::vector<uint8_t> prefixes;
	const size_t end = std::min<size_t>(opcode_offset, bytes.size());
	for (size_t i = 0; i < end; ++i) {
		const uint8_t byte = bytes[i];
		// Keep the size and opcode-map controls, without using REX or VEX
		// register numbers as part of the form. Use one representation for VEX.
		if ((byte & 0xf0) == 0x40) {
			if (byte & 8)
				prefixes.push_back(0x48);
		} else if (byte == 0xc4 && i + 2 < end && (options & roVexPrefix)) {
			const uint8_t map = bytes[++i] & 0x1f;
			const uint8_t controls = bytes[++i] & 0x87;
			prefixes.insert(prefixes.end(), {0xc4, map, controls});
		} else if (byte == 0xc5 && i + 1 < end && (options & roVexPrefix)) {
			const uint8_t controls = bytes[++i] & 7;
			prefixes.insert(prefixes.end(), {0xc4, 1, controls});
		} else {
			prefixes.push_back(byte);
		}
	}
	return prefixes;
}

namespace {

using project_xml::Fail;
constexpr uint64_t rva_limit = uint64_t(1) << 32;
constexpr uint32_t executable_flag = 0x20000000u;
constexpr uint32_t writable_flag = 0x80000000u;

class SourceFormatError : public std::runtime_error {
public:
	using std::runtime_error::runtime_error;
};

void Require(bool condition, const char *detail)
{
	if (!condition)
		throw SourceFormatError(detail);
}

struct FileRange {
	FileRange(uint64_t file_offset = 0, uint64_t file_available = 0) : offset(file_offset), available(file_available) {}
	uint64_t offset;
	uint64_t available;
};

struct Section {
	uint32_t rva = 0;
	uint32_t virtual_size = 0;
	uint32_t file_size = 0;
	uint32_t file_offset = 0;
	uint32_t flags = 0;

	uint64_t span() const { return virtual_size ? virtual_size : file_size; }
};

struct Directory {
	uint32_t rva = 0;
	uint32_t size = 0;
	explicit operator bool() const { return rva != 0 && size != 0; }
};

class ImageView {
public:
	explicit ImageView(const std::vector<uint8_t> &bytes) : bytes_(bytes)
	{
		Require(Word(0) == 0x5a4d, "Missing PE DOS signature");
		const uint64_t pe = Dword(0x3c);
		Require(Dword(pe) == 0x4550 && Word(pe + 4) == 0x8664, "Expected native PE AMD64");
		const uint16_t section_count = Word(pe + 6);
		coff_offset = Dword(pe + 12);
		coff_count = Dword(pe + 16);
		const uint16_t optional_size = Word(pe + 20);
		const uint64_t opt = pe + 24;
		Require(optional_size >= 112 && Has(opt, optional_size) && Word(opt) == 0x20b, "Expected complete PE32+ optional header");
		Require(Word(opt + 68) == 2 || Word(opt + 68) == 3, "Expected user-mode PE subsystem");
		entry = Dword(opt + 16);
		base = Qword(opt + 24);
		image_size = Dword(opt + 56);
		header_size_ = Dword(opt + 60);
		Require(image_size && header_size_ <= image_size && header_size_ <= bytes.size() && base <= uint64_t(-1) - image_size,
			"Invalid PE image or header extent");
		const uint32_t directory_count = Dword(opt + 108);
		Require(directory_count <= (optional_size - 112u) / 8u, "Invalid PE data-directory count");
		for (uint32_t i = 0; i < directory_count; ++i) {
			Directory item;
			item.rva = Dword(opt + 112 + uint64_t(i) * 8);
			item.size = Dword(opt + 116 + uint64_t(i) * 8);
			directories_.push_back(item);
		}
		Require(!GetDirectory(14), "Managed PE is outside the native source frontend");
		const uint64_t section_table = opt + optional_size;
		Require(section_count && Has(section_table, uint64_t(section_count) * 40) &&
			section_table + uint64_t(section_count) * 40 <= header_size_, "Invalid PE section table");
		for (uint16_t i = 0; i < section_count; ++i) {
			const uint64_t row = section_table + uint64_t(i) * 40;
			Section section;
			section.virtual_size = Dword(row + 8);
			section.rva = Dword(row + 12);
			section.file_size = Dword(row + 16);
			section.file_offset = Dword(row + 20);
			section.flags = Dword(row + 36);
			Require((!section.span() || (section.rva >= header_size_ && uint64_t(section.rva) + section.span() <= image_size)) &&
				(!section.file_size || (section.file_offset >= header_size_ && Has(section.file_offset, section.file_size))),
				"PE section extent falls outside the image or input file");
			sections_.push_back(section);
		}
		sections_by_rva_ = sections_;
		std::sort(sections_by_rva_.begin(), sections_by_rva_.end(), [](const Section &a, const Section &b) { return a.rva < b.rva; });
		uint64_t end = header_size_;
		for (const auto &section : sections_by_rva_) {
			if (!section.span())
				continue;
			Require(section.rva >= end, "Overlapping PE section RVAs");
			end = section.rva + section.span();
		}
		std::vector<Section> file_sections = sections_;
		std::sort(file_sections.begin(), file_sections.end(), [](const Section &a, const Section &b) { return a.file_offset < b.file_offset; });
		end = header_size_;
		for (const auto &section : file_sections) {
			if (!section.file_size)
				continue;
			Require(section.file_offset >= end, "Overlapping file-backed PE sections");
			end = uint64_t(section.file_offset) + section.file_size;
		}
	}

	bool Has(uint64_t offset, uint64_t size) const { return offset <= bytes_.size() && size <= bytes_.size() - offset; }
	uint64_t Read(uint64_t offset, unsigned int size) const
	{
		Require(Has(offset, size), "Truncated PE record");
		uint64_t value = 0;
		for (unsigned int i = 0; i < size; ++i)
			value |= uint64_t(bytes_[size_t(offset) + i]) << (i * 8);
		return value;
	}
	uint8_t Byte(uint64_t offset) const { return static_cast<uint8_t>(Read(offset, 1)); }
	uint16_t Word(uint64_t offset) const { return static_cast<uint16_t>(Read(offset, 2)); }
	uint32_t Dword(uint64_t offset) const { return static_cast<uint32_t>(Read(offset, 4)); }
	uint64_t Qword(uint64_t offset) const { return Read(offset, 8); }

	const Section *SectionAt(uint32_t rva) const
	{
		auto section = std::upper_bound(sections_by_rva_.begin(), sections_by_rva_.end(), rva,
			[](uint32_t value, const Section &item) { return value < item.rva; });
		while (section != sections_by_rva_.begin()) {
			--section;
			if (section->span())
				return uint64_t(rva) - section->rva < section->span() ? &*section : nullptr;
		}
		return nullptr;
	}
	FileRange Backing(uint32_t rva) const
	{
		if (rva < header_size_)
			return {rva, uint64_t(header_size_) - rva};
		const Section *section = SectionAt(rva);
		if (!section)
			return {};
		const uint64_t file_span = std::min<uint64_t>(section->file_size, section->span());
		const uint64_t delta = uint64_t(rva) - section->rva;
		if (delta >= file_span)
			return {};
		return {section->file_offset + delta, file_span - delta};
	}
	uint64_t Offset(uint32_t rva, uint64_t size) const
	{
		const FileRange range = Backing(rva);
		Require(range.available >= size && Has(range.offset, size), "PE metadata leaves its file-backed range");
		return range.offset;
	}
	bool IsCode(uint32_t rva) const
	{
		const auto *section = SectionAt(rva);
		return section && (section->flags & executable_flag) && Backing(rva).available != 0;
	}
	bool IsReadOnly(uint32_t rva) const
	{
		const auto *section = SectionAt(rva);
		return section && !(section->flags & (writable_flag | executable_flag));
	}
	bool ToRva(uint64_t va, uint32_t &rva) const
	{
		if (va < base || va - base >= image_size)
			return false;
		rva = static_cast<uint32_t>(va - base);
		return true;
	}
	Directory GetDirectory(size_t index) const { return index < directories_.size() ? directories_[index] : Directory(); }
	const Section *CoffSection(size_t index) const { return index && index <= sections_.size() ? &sections_[index - 1] : nullptr; }
	std::string ReadString(uint64_t offset, uint64_t size) const
	{
		Require(Has(offset, size), "Invalid PE string span");
		const char *start = reinterpret_cast<const char *>(bytes_.data() + offset);
		const char *end = static_cast<const char *>(std::memchr(start, 0, static_cast<size_t>(size)));
		Require(end != nullptr, "Unterminated PE string");
		return std::string(start, end);
	}
	std::string FixedString(uint64_t offset, size_t size) const
	{
		Require(Has(offset, size), "Invalid PE fixed string span");
		const char *start = reinterpret_cast<const char *>(bytes_.data() + offset);
		const char *end = static_cast<const char *>(std::memchr(start, 0, size));
		return std::string(start, end ? end : start + size);
	}

	uint64_t base = 0;
	uint32_t image_size = 0;
	uint32_t entry = 0;
	uint32_t coff_offset = 0;
	uint32_t coff_count = 0;

private:
	const std::vector<uint8_t> &bytes_;
	uint32_t header_size_ = 0;
	std::vector<Section> sections_;
	std::vector<Section> sections_by_rva_;
	std::vector<Directory> directories_;
};

void AddRoot(SourceAnalysis &analysis, uint32_t rva, SourceRootKind kind, bool code, bool ingress,
	uint32_t origin_rva, uint64_t file_offset, bool has_file_offset, const std::string &name = {}, bool function_entry = false)
{
	SourceRoot root;
	root.rva = rva;
	root.kind = kind;
	root.origin_rva = origin_rva;
	root.origin_file_offset = file_offset;
	root.has_origin_file_offset = has_file_offset;
	root.is_code = code;
	root.external_ingress = ingress;
	root.function_entry = function_entry;
	root.name = name;
	analysis.roots.push_back(std::move(root));
}

void AddRvaRoot(const ImageView &image, SourceAnalysis &analysis, uint32_t rva, SourceRootKind kind, bool ingress,
	uint32_t origin, const std::string &name = {}, bool function_entry = false)
{
	const FileRange witness = image.Backing(origin);
	AddRoot(analysis, rva, kind, image.IsCode(rva), ingress, origin, witness.offset, witness.available != 0, name, function_entry);
}

void RecordDiagnostic(SourceAnalysis &analysis, uint32_t rva, const char *reason, const char *detail,
	uint32_t conflicting = 0, bool has_conflict = false)
{
	SourceDiagnostic diagnostic;
	diagnostic.source_rva = rva;
	diagnostic.has_source_rva = true;
	diagnostic.conflicting_rva = conflicting;
	diagnostic.has_conflicting_rva = has_conflict;
	diagnostic.reason = reason;
	diagnostic.detail = detail;
	analysis.diagnostics.push_back(std::move(diagnostic));
}

void ReadExports(const ImageView &image, SourceAnalysis &analysis)
{
	const Directory directory = image.GetDirectory(0);
	if (!directory)
		return;
	Require(directory.size >= 40, "Truncated PE export directory");
	const uint64_t record = image.Offset(directory.rva, directory.size);
	const uint32_t ordinal_base = image.Dword(record + 16);
	const uint32_t functions = image.Dword(record + 20);
	const uint32_t names = image.Dword(record + 24);
	const uint32_t eat_rva = image.Dword(record + 28);
	if (!functions) {
		Require(!names, "Export names have no address table");
		return;
	}
	const uint64_t eat = image.Offset(eat_rva, uint64_t(functions) * 4);
	std::multimap<uint32_t, std::string> name_map;
	if (names) {
		const uint64_t pointers = image.Offset(image.Dword(record + 32), uint64_t(names) * 4);
		const uint64_t ordinals = image.Offset(image.Dword(record + 36), uint64_t(names) * 2);
		for (uint32_t i = 0; i < names; ++i) {
			const uint16_t index = image.Word(ordinals + uint64_t(i) * 2);
			Require(index < functions, "Export name ordinal is outside the address table");
			const FileRange name = image.Backing(image.Dword(pointers + uint64_t(i) * 4));
			name_map.emplace(index, image.ReadString(name.offset, name.available));
		}
	}
	for (uint32_t i = 0; i < functions; ++i) {
		const uint64_t slot = eat + uint64_t(i) * 4;
		const uint32_t target = image.Dword(slot);
		if (!target)
			continue;
		Require(target < image.image_size && (!image.Backing(target).available ? image.SectionAt(target) != nullptr : true),
			"Export target is outside the mapped image");
		const bool forwarder = target >= directory.rva && target - directory.rva < directory.size;
		if (forwarder)
			image.ReadString(image.Offset(target, 1), directory.size - (target - directory.rva));
		const bool code = !forwarder && image.IsCode(target);
		const SourceRootKind kind = forwarder ? SourceRootKind::ExportForwarder : (code ? SourceRootKind::Export : SourceRootKind::ExportData);
		const auto entries = name_map.equal_range(i);
		if (entries.first == entries.second)
			AddRoot(analysis, target, kind, code, code, eat_rva + i * 4, slot, true, "#" + std::to_string(uint64_t(ordinal_base) + i), code);
		for (auto name = entries.first; name != entries.second; ++name)
			AddRoot(analysis, target, kind, code, code, eat_rva + i * 4, slot, true, name->second, code);
	}
}

SourceExceptionHandler ExceptionHandlerFor(const SourceFunctionRange &range, uint8_t version, uint8_t flags)
{
	SourceExceptionHandler handler;
	handler.function_begin_rva = range.begin_rva;
	handler.function_end_rva = range.end_rva;
	handler.unwind_rva = range.unwind_rva;
	handler.unwind_version = version;
	handler.unwind_flags = flags;
	return handler;
}

void ReadUnwind(const ImageView &image, SourceAnalysis &analysis)
{
	const Directory directory = image.GetDirectory(3);
	if (!directory)
		return;
	Require(directory.size % 12 == 0, "Invalid x64 exception table length");
	const uint64_t offset = image.Offset(directory.rva, directory.size);
	for (uint32_t i = 0; i < directory.size; i += 12) {
		const uint64_t row = offset + i;
		SourceFunctionRange range;
		range.record_rva = directory.rva + i;
		range.begin_rva = image.Dword(row);
		range.end_rva = image.Dword(row + 4);
		range.unwind_rva = image.Dword(row + 8);
		if (!range.begin_rva && !range.end_rva && !range.unwind_rva)
			continue;
		Require(range.begin_rva < range.end_rva && image.IsCode(range.begin_rva) && image.IsCode(range.end_rva - 1) &&
			image.SectionAt(range.begin_rva) == image.SectionAt(range.end_rva - 1), "Invalid x64 runtime-function extent");
		const uint64_t info = image.Offset(range.unwind_rva, 4);
		const uint8_t version = image.Byte(info) & 7;
		const uint8_t flags = image.Byte(info) >> 3;
		const unsigned language = UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER;
		const bool supported = (version == 1 || version == 2) && !(flags & ~(UNW_FLAG_CHAININFO | language)) &&
			!((flags & UNW_FLAG_CHAININFO) && (flags & language));
		if (supported)
			range.unwind_flags = flags;
		analysis.function_ranges.push_back(range);
		AddRvaRoot(image, analysis, range.begin_rva, SourceRootKind::UnwindFunction, false, range.record_rva, {}, true);
		if (!supported) {
			RecordDiagnostic(analysis, range.begin_rva, "unsupported-unwind-metadata", "Unknown x64 unwind version or flag combination");
			analysis.exception_handlers.push_back(ExceptionHandlerFor(range, version, flags));
			continue;
		}
		const uint32_t unwind_codes = image.Byte(info + 2);
		const uint32_t info_size = 4 + ((unwind_codes + 1) & ~1u) * 2;
		const uint32_t tail = (flags & UNW_FLAG_CHAININFO) ? 12 : (flags & language) ? 4 : 0;
		image.Offset(range.unwind_rva, info_size + tail);
		if (flags & UNW_FLAG_CHAININFO) {
			const uint32_t target = image.Dword(info + info_size);
			Require(image.IsCode(target), "Chained unwind function does not point to code");
			analysis.function_ranges.back().chained_unwind_rva = image.Dword(info + info_size + 8);
			AddRvaRoot(image, analysis, target, SourceRootKind::UnwindChained, false, range.unwind_rva + info_size);
		} else if (flags & language) {
			auto handler = ExceptionHandlerFor(range, version, flags);
			handler.language_handler_rva = image.Dword(info + info_size);
			handler.handler_data_rva = range.unwind_rva + info_size + 4;
			if (image.IsCode(handler.language_handler_rva))
				AddRvaRoot(image, analysis, handler.language_handler_rva, SourceRootKind::UnwindHandler, true, range.unwind_rva + info_size);
			analysis.exception_handlers.push_back(std::move(handler));
		}
	}
}

void ReadTls(const ImageView &image, SourceAnalysis &analysis)
{
	const Directory directory = image.GetDirectory(9);
	if (!directory)
		return;
	Require(directory.size >= 40, "Truncated Win64 TLS directory");
	const uint64_t record = image.Offset(directory.rva, directory.size);
	const uint64_t callbacks = image.Qword(record + 24);
	if (!callbacks)
		return;
	uint32_t table = 0;
	Require(image.ToRva(callbacks, table), "TLS callback table is outside the input image");
	const FileRange backing = image.Backing(table);
	for (uint64_t i = 0; i + 8 <= backing.available; i += 8) {
		const uint64_t va = image.Qword(backing.offset + i);
		if (!va)
			return;
		uint32_t target = 0;
		Require(image.ToRva(va, target) && image.IsCode(target), "TLS callback target is not executable input code");
		AddRvaRoot(image, analysis, target, SourceRootKind::TlsCallback, true, table + static_cast<uint32_t>(i));
	}
	throw SourceFormatError("TLS callback table lacks a file-backed terminator");
}

void ReadGuardCf(const ImageView &image, SourceAnalysis &analysis)
{
	const Directory directory = image.GetDirectory(10);
	if (!directory)
		return;
	Require(directory.size >= 4, "Truncated PE load-config directory");
	const uint64_t config = image.Offset(directory.rva, directory.size);
	const uint32_t size = image.Dword(config);
	Require(size >= 4 && size <= directory.size, "Invalid PE load-config size");
	if (size < 148)
		return;
	const uint64_t address = image.Qword(config + 128);
	const uint64_t count = image.Qword(config + 136);
	if (!address && !count)
		return;
	const uint32_t stride = 4 + (image.Dword(config + 144) >> 28);
	uint32_t table = 0;
	Require(image.ToRva(address, table) && count && count <= image.Backing(table).available / stride,
		"Guard CF function table exceeds its file-backed extent");
	const uint64_t offset = image.Offset(table, count * stride);
	for (uint64_t i = 0; i < count; ++i) {
		const uint64_t pos = offset + i * stride;
		const uint32_t target = image.Dword(pos);
		Require(image.IsCode(target), "Guard CF function entry is not executable input code");
		const bool suppressed = stride > 4 && (image.Byte(pos + 4) & 1) != 0;
		AddRvaRoot(image, analysis, target, SourceRootKind::GuardCf, !suppressed, table + static_cast<uint32_t>(i * stride),
			suppressed ? "suppressed" : "");
	}
}

std::set<uint32_t> ReadRelocations(const ImageView &image, SourceAnalysis &analysis)
{
	std::set<uint32_t> dir64;
	const Directory directory = image.GetDirectory(5);
	if (!directory)
		return dir64;
	const uint64_t blocks = image.Offset(directory.rva, directory.size);
	uint32_t i = 0;
	while (i < directory.size) {
		Require(directory.size - i >= 8, "Truncated PE base relocation block");
		const uint32_t page = image.Dword(blocks + i);
		const uint32_t size = image.Dword(blocks + i + 4);
		Require(size >= 8 && !(size & 1) && size <= directory.size - i, "Invalid PE base relocation block length");
		for (uint32_t j = 8; j < size; j += 2) {
			const uint16_t entry = image.Word(blocks + i + j);
			if ((entry >> 12) != 10)
				continue;
			const uint64_t slot = uint64_t(page) + (entry & 0xfff);
			Require(slot < rva_limit, "DIR64 relocation slot RVA overflows");
			const uint32_t slot_rva = static_cast<uint32_t>(slot);
			const uint64_t initial = image.Qword(image.Offset(slot_rva, 8));
			dir64.insert(slot_rva);
			uint32_t target = 0;
			if (image.ToRva(initial, target) && image.IsCode(target))
				AddRvaRoot(image, analysis, target, SourceRootKind::BaseRelocation, true, slot_rva);
		}
		i += size;
	}
	return dir64;
}

void ReadCoffSymbols(const ImageView &image, SourceAnalysis &analysis)
{
	if (!image.coff_offset && !image.coff_count)
		return;
	Require(image.coff_offset && image.coff_count, "Incomplete image COFF symbol-table description");
	const uint64_t strings = uint64_t(image.coff_offset) + uint64_t(image.coff_count) * 18;
	const uint32_t string_size = image.Dword(strings);
	Require(string_size >= 4 && image.Has(strings, string_size), "Invalid image COFF string table");
	for (uint32_t i = 0; i < image.coff_count;) {
		const uint64_t slot = uint64_t(image.coff_offset) + uint64_t(i) * 18;
		const uint8_t auxiliary = image.Byte(slot + 17);
		Require(auxiliary < image.coff_count - i, "Truncated COFF auxiliary symbol records");
		i += 1 + auxiliary;
		const auto *section = image.CoffSection(image.Word(slot + 12));
		const uint8_t storage = image.Byte(slot + 16);
		if (!section || !(section->flags & executable_flag) || (storage != 2 && storage != 3) || !(image.Word(slot + 14) & 0x20))
			continue;
		const uint32_t relative = image.Dword(slot + 8);
		Require(relative < section->span(), "COFF function symbol is outside its executable section");
		const uint32_t rva = section->rva + relative;
		std::string name;
		if (!image.Dword(slot)) {
			const uint32_t name_offset = image.Dword(slot + 4);
			Require(name_offset >= 4 && name_offset < string_size, "COFF function name is outside the string table");
			name = image.ReadString(strings + name_offset, string_size - name_offset);
		} else {
			name = image.FixedString(slot, 8);
		}
		AddRoot(analysis, rva, SourceRootKind::CoffSymbol, image.IsCode(rva), false, 0, slot, true, name, true);
	}
}

void ReadImports(const ImageView &image, SourceAnalysis &analysis)
{
	const Directory directory = image.GetDirectory(1);
	if (!directory)
		return;
	const uint64_t start = image.Offset(directory.rva, directory.size);
	for (uint32_t cursor = 0; cursor <= directory.size && directory.size - cursor >= 20; cursor += 20) {
		const uint64_t descriptor = start + cursor;
		const uint32_t original_first_thunk = image.Dword(descriptor);
		const uint32_t library_name = image.Dword(descriptor + 12);
		const uint32_t first_thunk = image.Dword(descriptor + 16);
		if (!original_first_thunk && !library_name && !first_thunk &&
			!image.Dword(descriptor + 4) && !image.Dword(descriptor + 8))
			return;
		Require(library_name && first_thunk, "Invalid PE import descriptor");
		const auto library_bytes = image.Backing(library_name);
		Require(library_bytes.available != 0, "PE import library name is not file-backed");
		const std::string library = image.ReadString(library_bytes.offset, library_bytes.available);
		Require(!library.empty(), "Missing PE import library name");
		const uint32_t lookup = original_first_thunk ? original_first_thunk : first_thunk;
		const uint64_t count = std::min(image.Backing(lookup).available, image.Backing(first_thunk).available) / 8;
		bool terminated = false;
		for (uint64_t i = 0; i < count; ++i) {
			const uint32_t lookup_slot = lookup + static_cast<uint32_t>(8 * i);
			const uint64_t symbol = image.Qword(image.Offset(lookup_slot, 8));
			if (!symbol) {
				terminated = true;
				break;
			}
			SourceImport item;
			item.iat_rva = first_thunk + static_cast<uint32_t>(8 * i);
			item.lookup_rva = lookup_slot;
			item.descriptor_rva = directory.rva + cursor;
			item.library_name_rva = library_name;
			item.iat_file_offset = image.Offset(item.iat_rva, 8);
			item.library = library;
			item.by_ordinal = (symbol >> 63) != 0;
			if (item.by_ordinal) {
				Require((symbol & 0x7fffffffffff0000ull) == 0, "Invalid PE ordinal import");
				item.ordinal = static_cast<uint16_t>(symbol);
			} else {
				Require(symbol <= std::numeric_limits<uint32_t>::max() - 2, "PE import name RVA is out of range");
				item.member_name_rva = static_cast<uint32_t>(symbol) + 2;
				const auto name_bytes = image.Backing(item.member_name_rva);
				Require(name_bytes.available != 0 && image.Backing(static_cast<uint32_t>(symbol)).available > 2,
					"PE import member name is not file-backed");
				item.name = image.ReadString(name_bytes.offset, name_bytes.available);
				Require(!item.name.empty(), "Missing PE import member name");
			}
			const auto result = analysis.imports_by_slot.emplace(item.iat_rva, std::move(item));
			Require(result.second, "Two PE descriptors claim the same IAT slot");
		}
		Require(terminated, "PE import thunk table has no terminator");
	}
	throw SourceFormatError("PE import directory has no terminating descriptor");
}

bool ParseHex(const std::string &text, uint64_t &value)
{
	if (text.empty() || text.size() > 16)
		return false;
	value = 0;
	for (char character : text) {
		unsigned digit;
		if (character >= '0' && character <= '9')
			digit = character - '0';
		else if (character >= 'a' && character <= 'f')
			digit = character - 'a' + 10;
		else if (character >= 'A' && character <= 'F')
			digit = character - 'A' + 10;
		else
			return false;
		value = (value << 4) | digit;
	}
	return true;
}

using MapAddresses = std::map<std::string, std::vector<uint64_t>>;

MapAddresses ReadMapSymbols(const ImageView &image, const std::vector<uint8_t> &bytes, const MapFunctionList &loaded, SourceAnalysis &analysis)
{
	MapAddresses addresses;
	const std::string map(bytes.begin(), bytes.end());
	bool symbols = false;
	for (size_t head = 0; head < map.size();) {
		const size_t end = map.find('\n', head);
		const size_t origin = head;
		const std::string line = map.substr(head, end == std::string::npos ? end : end - head);
		head = end == std::string::npos ? map.size() : end + 1;
		if (line.find("Address") != std::string::npos && line.find("Rva+Base") != std::string::npos) {
			symbols = true;
			continue;
		}
		if (!symbols)
			continue;
		std::istringstream fields(line);
		std::string position, name, address;
		if (!(fields >> position >> name >> address))
			continue;
		const size_t separator = position.find(':');
		uint64_t index = 0, delta = 0, va = 0;
		if (separator == std::string::npos || !ParseHex(position.substr(0, separator), index) ||
			!ParseHex(position.substr(separator + 1), delta) || !ParseHex(address, va) || index > std::numeric_limits<size_t>::max())
			continue;
		const Section *section = image.CoffSection(static_cast<size_t>(index));
		uint32_t rva = 0;
		if (!section || delta >= section->span() || !image.ToRva(va, rva) || rva != section->rva + delta || !image.Backing(rva).available)
			continue;
		const std::string lookup = DemangleName(name).name();
		const bool code = image.IsCode(rva);
		if (code)
			addresses[lookup].push_back(va);
		const auto candidates = loaded.GetAddressListByName(lookup, code);
		std::string flag;
		fields >> flag;
		if (std::find(candidates.begin(), candidates.end(), va) != candidates.end())
			AddRoot(analysis, rva, SourceRootKind::MapSymbol, code, false, 0, origin, true, lookup, code && flag == "f");
	}
	return addresses;
}

void ReadSnapshot(AbstractStream &stream, std::vector<uint8_t> &bytes)
{
	const uint64_t position = stream.Tell();
	Require(position <= uint64_t(std::numeric_limits<int64_t>::max()), "Invalid source stream position");
	try {
		const uint64_t size = stream.Seek(0, soEnd);
		Require(size <= bytes.max_size() && stream.Seek(0, soBeginning) == 0, "Cannot read source stream size");
		bytes.resize(static_cast<size_t>(size));
		size_t position_read = 0;
		while (position_read < bytes.size()) {
			const size_t count = stream.Read(bytes.data() + position_read,
				std::min<size_t>(bytes.size() - position_read, 64 * 1024));
			Require(count != 0, "Unexpected end of source stream");
			position_read += count;
		}
	} catch (...) {
		stream.Seek(static_cast<int64_t>(position), soBeginning);
		throw;
	}
	Require(stream.Seek(static_cast<int64_t>(position), soBeginning) == position, "Cannot restore source stream position");
}

class SnapshotStream : public AbstractStream {
public:
	explicit SnapshotStream(const std::vector<uint8_t> &bytes) : bytes_(bytes), end_(bytes.size()) {}

	void SetDecodeWindow(uint64_t begin, uint64_t end)
	{
		begin_ = begin;
		end_ = end;
	}

	size_t Read(void *data, size_t count) override
	{
		if (position_ < begin_ || position_ >= end_)
			return 0;
		const size_t available = std::min(count, static_cast<size_t>(end_ - position_));
		std::memcpy(data, bytes_.data() + position_, available);
		position_ += available;
		return available;
	}
	size_t Write(const void *, size_t) override { throw SourceFormatError("The source snapshot is read-only"); }
	uint64_t Resize(uint64_t) override { throw SourceFormatError("The source snapshot is read-only"); }
	uint64_t Seek(int64_t offset, SeekOrigin origin) override
	{
		uint64_t base = 0;
		if (origin == soCurrent)
			base = position_;
		else if (origin == soEnd)
			base = bytes_.size();
		if (offset < 0) {
			const uint64_t distance = static_cast<uint64_t>(-(offset + 1)) + 1;
			if (distance > base)
				return uint64_t(-1);
			position_ = base - distance;
		} else {
			const uint64_t distance = static_cast<uint64_t>(offset);
			if (distance > bytes_.size() - base)
				return uint64_t(-1);
			position_ = base + distance;
		}
		return position_;
	}

private:
	const std::vector<uint8_t> &bytes_;
	uint64_t begin_ = 0;
	uint64_t end_;
	uint64_t position_ = 0;
};

void AddLoadedRoots(const ImageView &image, const MapFunctionList &loaded, SourceAnalysis &analysis)
{
	for (size_t i = 0; i < loaded.count(); ++i) {
		const MapFunction &function = *loaded.item(i);
		uint32_t rva = 0;
		if (function.is_code() && image.ToRva(function.address(), rva) && image.IsCode(rva))
			AddRoot(analysis, rva, SourceRootKind::LoadedSymbol, true, false, 0, 0, false, function.name());
	}
}

bool AddMemberRoots(const ImageView &image, const SelectionPlan &selection, const std::vector<EffectiveMemberSelection> &effective,
	const MapFunctionList &loaded, const MapAddresses &raw_map, SourceAnalysis &analysis, ProjectError &error)
{
	for (size_t i = 0; i < selection.members.size(); ++i) {
		const auto &member = selection.members[i];
		const auto &selector = member.selector;
		error.member_declaration = selector.location;
		if (!selector.map_address.empty()) {
			auto current = loaded.GetAddressListByName(selector.map_address, true);
			auto found = raw_map.find(selector.map_address);
			if (current != member.map_candidates || (found != raw_map.end() && found->second != current))
				return Fail(error, selector.location, "source-map-query-mismatch",
					"The source symbol query no longer has the same ordered address candidates", selector.raw);
		}
		if (!image.IsCode(member.rva))
			return Fail(error, selector.location, "source-member-not-executable", "The member is not in file-backed executable code", selector.raw);
		AddRoot(analysis, member.rva, SourceRootKind::Member, true, false, 0, 0, false, selector.raw, true);
		for (uint64_t entry : effective[i].external_entries) {
			uint32_t rva = 0;
			if (!image.ToRva(entry, rva) || !image.IsCode(rva))
				return Fail(error, selector.location, "source-external-entry-not-executable",
					"The declared external entry is not in file-backed executable code", selector.raw);
			AddRoot(analysis, rva, SourceRootKind::ExplicitExternalEntry, true, true, member.rva, 0, false, selector.raw);
		}
		error.member_declaration = {};
	}
	return true;
}

struct DecodedInstruction {
	std::array<IntelOperand, 3> operands;
	bool default_segment = false;
};

struct EdgeTarget {
	uint32_t rva = 0;
	bool valid = false;
};

bool PlainRipMemory(const IntelOperand &operand)
{
	return operand.type == (otMemory | otValue) && operand.is_large_value && operand.address_size == osQWord;
}

uint16_t BitWidth(OperandSize size)
{
	return size == osDefault ? 0 : static_cast<uint16_t>(8 * OperandSizeToValue(size));
}

SourceOperand CaptureOperand(const IntelOperand &operand)
{
	SourceOperand result;
	result.value = operand.value;
	result.native_kind = operand.type;
	result.width = BitWidth(operand.size);
	result.address_width = BitWidth(operand.address_size);
	result.value_width = BitWidth(operand.value_size);
	result.reg = operand.registr;
	result.base_reg = operand.base_registr;
	result.scale_shift = operand.scale_registr;
	result.has_absolute_address = operand.is_large_value;
	result.has_relocation = operand.fixup || operand.relocation;
	if (operand.fixup && !operand.relocation && operand.fixup->type() == ftHighLow)
		result.image_base_relocation_width = BitWidth(operand.fixup->size());
	result.has_encoded_value = operand.value_pos != 0;
	return result;
}

bool IsConditional(IntelCommandType opcode)
{
	switch (opcode) {
	case cmJmpWithFlag:
	case cmJCXZ:
	case cmLoop:
	case cmLoope:
	case cmLoopne:
		return true;
	default:
		return false;
	}
}

bool HasUnmodeledTransfer(IntelCommandType opcode)
{
	switch (opcode) {
	case cmIret:
	case cmInt:
	case cmInto:
	case cmUd0:
	case cmUd2:
	case cmHlt:
	case cmSysenter:
	case cmSysexit:
	case cmSysret:
		return true;
	default:
		return false;
	}
}

class ControlReader {
public:
	ControlReader(const ImageView &image, const std::vector<uint8_t> &bytes, const PEFile &file, SourceAnalysis &analysis)
		: image_(image), bytes_(bytes), analysis_(analysis)
	{
		std::unique_ptr<SnapshotStream> stream(new SnapshotStream(bytes));
		stream_ = stream.get();
		file_.reset(file.Clone("", std::move(stream)));
	}

	void EnqueueRoots()
	{
		for (const auto &root : analysis_.roots) {
			if (root.is_code && (root.external_ingress || root.function_entry || root.kind == SourceRootKind::UnwindChained))
				pending_.insert(root.rva);
		}
	}

	void EnqueueLocalCatchTargets(const SelectionPlan &selection)
	{
		for (const auto &handler : analysis_.exception_handlers) {
			if (handler.fixed_frame_bytes && std::any_of(selection.members.begin(), selection.members.end(),
				[&](const SelectedMember &member) { return member.rva == handler.function_begin_rva; }))
				pending_.insert(handler.scopes.back().handler_rva);
		}
	}

	void ReadQueued()
	{
		PEArchitecture &architecture = *file_->arch_pe();
		while (!pending_.empty()) {
			const auto begin = pending_.begin();
			const uint32_t rva = *begin;
			pending_.erase(begin);
			if (attempted_.insert(rva).second)
				ReadInstruction(architecture, rva);
		}
	}

	void ReadCompleteTargetSets(const std::set<uint32_t> &relocated_slots);
	bool PreservesFixedFrame(uint32_t begin, uint32_t end, uint16_t saved_registers = 0) const;

private:
	bool ReadDispatchSequence(uint32_t dispatch, std::vector<uint32_t> &sequence) const;
	bool ReadTargetSlots(const std::set<uint32_t> &relocated_slots, uint64_t count, SourceTargetSet &table, bool exclude_import_slots = false) const;
	bool ProposeJumpTargets(uint32_t dispatch, const std::set<uint32_t> &relocated_slots, SourceTargetSet &table,
		std::vector<uint32_t> &sequence) const;
	bool ProposeMaskedCallTargets(uint32_t dispatch, const std::set<uint32_t> &relocated_slots, SourceTargetSet &table,
		std::vector<uint32_t> &sequence) const;
	bool HasIndependentTableUse(const SourceTargetSet &table, uint32_t table_load, const std::set<uint32_t> &relocated_slots) const;

	void ReadInstruction(PEArchitecture &architecture, uint32_t rva)
	{
		const auto next = analysis_.instructions.lower_bound(rva);
		if (next != analysis_.instructions.begin()) {
			const auto &previous = *std::prev(next);
			if (uint64_t(previous.first) + previous.second.bytes.size() > rva) {
				RecordDiagnostic(analysis_, rva, "entry-not-instruction-boundary",
					"An independently discovered target enters an instruction", previous.first, true);
				return;
			}
		}
		const FileRange backing = image_.Backing(rva);
		stream_->SetDecodeWindow(backing.offset, backing.offset + std::min<uint64_t>(15, backing.available));
		const uint64_t address = image_.base + rva;
		IntelCommand instruction(nullptr, osQWord, address);
		try {
			if (!architecture.AddressSeek(address) || architecture.Tell() != backing.offset) {
				RecordDiagnostic(analysis_, rva, "source-decode-location", "The native decoder disagrees with the source file offset");
				return;
			}
			instruction.ReadFromFile(architecture);
		} catch (const std::runtime_error &) {
			RecordDiagnostic(analysis_, rva, "source-decode-failed", "The native decoder cannot read an instruction in the bounded source span");
			return;
		}
		const size_t size = instruction.dump_size();
		if (!size || size > 15 || size > backing.available || instruction.is_data() || instruction.type() == cmUnknown) {
			RecordDiagnostic(analysis_, rva, "unsupported-source-instruction", "The bounded source span has no supported instruction at this address");
			return;
		}
		if (next != analysis_.instructions.end() && next->first < uint64_t(rva) + size) {
			RecordDiagnostic(analysis_, rva, "overlapping-source-instructions", "Independently decoded instructions overlap", next->first, true);
			return;
		}
		SourceInstruction fact;
		fact.rva = rva;
		fact.file_offset = backing.offset;
		fact.opcode = instruction.type();
		fact.opcode_offset = static_cast<uint8_t>(instruction.command_pos());
		fact.prefix = instruction.preffix_command();
		fact.flags = instruction.flags();
		fact.options = instruction.options();
		fact.segment = instruction.base_segment();
		const auto first = bytes_.begin() + static_cast<size_t>(backing.offset);
		fact.bytes.assign(first, first + size);
		for (size_t i = 0; i < size; ++i) {
			if (fact.bytes[i] != instruction.dump(i)) {
				RecordDiagnostic(analysis_, rva, "source-decode-bytes", "Decoded bytes disagree with the original input span");
				return;
			}
		}

		auto &decoded = decoded_[rva];
		for (size_t i = 0; i < decoded.operands.size(); ++i) {
			decoded.operands[i] = instruction.operand(i);
			fact.operands[i] = CaptureOperand(decoded.operands[i]);
		}
		decoded.default_segment = instruction.base_segment() == segDefault;
		uint32_t code_address = 0;
		if (instruction.type() == cmLea && decoded.default_segment && PlainRipMemory(decoded.operands[1]) &&
			image_.ToRva(decoded.operands[1].value, code_address) && image_.IsCode(code_address)) {
			AddRoot(analysis_, code_address, SourceRootKind::RipCodeAddress, true, true, rva, backing.offset, true);
			if (!attempted_.count(code_address))
				pending_.insert(code_address);
		}
		analysis_.instructions.emplace(rva, std::move(fact));
		ReadEdges(rva, static_cast<IntelCommandType>(instruction.type()), decoded, size, instruction.options());
	}

	EdgeTarget GetTarget(uint64_t va) const
	{
		EdgeTarget target;
		target.valid = image_.ToRva(va, target.rva);
		return target;
	}

	void Emit(uint32_t from, SourceEdgeKind kind, EdgeTarget target = {}, bool follow = true)
	{
		SourceControlEdge edge;
		edge.from_rva = from;
		edge.kind = kind;
		edge.has_target = target.valid;
		edge.target_rva = target.rva;
		analysis_.edges.push_back(edge);
		if (follow && target.valid && image_.IsCode(target.rva) && !attempted_.count(target.rva))
			pending_.insert(target.rva);
	}

	void ReadEdges(uint32_t rva, IntelCommandType opcode,
		const DecodedInstruction &decoded, size_t size, uint32_t options)
	{
		const EdgeTarget next = GetTarget(image_.base + rva + size);
		const IntelOperand &operand = decoded.operands[0];
		const bool direct = operand.type == otValue && !(options & roFar) && !operand.relocation;
		if (opcode == cmCall || opcode == cmJmp) {
			const bool call = opcode == cmCall;
			const EdgeTarget memory = decoded.default_segment && PlainRipMemory(operand) ? GetTarget(operand.value) : EdgeTarget();
			if (direct) {
				Emit(rva, call ? SourceEdgeKind::DirectCall : SourceEdgeKind::DirectJump, GetTarget(operand.value));
			} else if (memory.valid && analysis_.imports_by_slot.count(memory.rva)) {
				Emit(rva, call ? SourceEdgeKind::ImportCall : SourceEdgeKind::ImportJump, memory, false);
			} else {
				Emit(rva, call ? SourceEdgeKind::IndirectCall : SourceEdgeKind::IndirectJump);
			}
			if (call)
				Emit(rva, SourceEdgeKind::CallContinuation, next);
		} else if (IsConditional(opcode)) {
			Emit(rva, SourceEdgeKind::BranchTaken, direct ? GetTarget(operand.value) : EdgeTarget());
			Emit(rva, SourceEdgeKind::BranchNotTaken, next);
		} else if (opcode == cmRet) {
			if (options & roFar)
				RecordDiagnostic(analysis_, rva, "unsupported-source-transfer", "A far return has no normal user-mode AMD64 return edge");
			else
				Emit(rva, SourceEdgeKind::Return);
		} else if (HasUnmodeledTransfer(opcode)) {
			RecordDiagnostic(analysis_, rva, "unsupported-source-transfer", "No direct or return edge is proven for this instruction");
		} else {
			Emit(rva, SourceEdgeKind::Fallthrough, next);
		}
	}

	const ImageView &image_;
	const std::vector<uint8_t> &bytes_;
	SourceAnalysis &analysis_;
	std::unique_ptr<PEFile> file_;
	SnapshotStream *stream_ = nullptr;
	std::map<uint32_t, DecodedInstruction> decoded_;
	std::set<uint32_t> pending_;
	std::set<uint32_t> attempted_;
};

bool ReadCExceptionScopes(const ImageView &image, SourceExceptionHandler &handler, uint32_t next_unwind_rva)
{
	const uint32_t data_rva = handler.handler_data_rva;
	if (handler.unwind_version != 1 || (data_rva & 3) || !image.IsReadOnly(data_rva))
		return false;
	const auto backing = image.Backing(data_rva);
	uint64_t available = backing.available;
	if (next_unwind_rva)
		available = next_unwind_rva >= data_rva ? std::min<uint64_t>(available, next_unwind_rva - data_rva) : 0;
	if (available < 4)
		return false;
	const auto count = image.Dword(backing.offset);
	constexpr uint32_t row_size = 16;
	if (count > (available - 4) / row_size)
		return false;

	// C scope rows preserve the original dispatch order. A zero jump target
	// identifies a termination handler. A filter value of one is a catch-all.
	std::vector<SourceExceptionScope> scopes;
	for (uint32_t index = 0; index < count; ++index) {
		const uint64_t offset = 4 + uint64_t(index) * row_size;
		const uint64_t row = backing.offset + offset;
		SourceExceptionScope scope;
		scope.record_rva = data_rva + static_cast<uint32_t>(offset);
		scope.begin_rva = image.Dword(row);
		scope.end_rva = image.Dword(row + 4);
		const uint32_t filter_or_finally = image.Dword(row + 8);
		const uint32_t jump_target = image.Dword(row + 12);
		if (scope.begin_rva < handler.function_begin_rva || scope.begin_rva >= scope.end_rva ||
			scope.end_rva > handler.function_end_rva || !image.IsCode(scope.begin_rva) || !image.IsCode(scope.end_rva - 1))
			return false;
		if (jump_target) {
			if (!(handler.unwind_flags & UNW_FLAG_EHANDLER) || jump_target < handler.function_begin_rva ||
				jump_target >= handler.function_end_rva || !image.IsCode(jump_target))
				return false;
			scope.handler_rva = jump_target;
			if (filter_or_finally == 1) {
				scope.kind = SourceExceptionScopeKind::CatchAll;
			} else {
				if (!image.IsCode(filter_or_finally))
					return false;
				scope.filter_rva = filter_or_finally;
			}
		} else {
			if (!(handler.unwind_flags & UNW_FLAG_UHANDLER) || !image.IsCode(filter_or_finally))
				return false;
			scope.kind = SourceExceptionScopeKind::Finally;
			scope.handler_rva = filter_or_finally;
		}
		scopes.push_back(scope);
	}
	handler.scopes = std::move(scopes);
	return true;
}

bool NoRelocations(const std::set<uint32_t> &slots, uint32_t begin, uint64_t end)
{
	const auto slot = slots.lower_bound(begin >= 7 ? begin - 7 : 0);
	return slot == slots.end() || *slot >= end;
}

bool HasRbpSaveUnwind(const ImageView &image, const SourceFunctionRange &range, uint8_t push_end)
{
	const auto unwind = image.Backing(range.unwind_rva);
	return !range.unwind_flags && unwind.available >= 8 && image.Byte(unwind.offset) == 1 &&
		image.Byte(unwind.offset + 1) == push_end && image.Byte(unwind.offset + 2) == 1 && !image.Byte(unwind.offset + 3) &&
		image.Byte(unwind.offset + 4) == push_end && image.Byte(unwind.offset + 5) == ((regEBP << 4) | UWOP_PUSH_NONVOL);
}

const SourceFunctionRange *SourceFunctionAt(const SourceAnalysis &analysis, uint32_t rva)
{
	const auto range = std::lower_bound(analysis.function_ranges.begin(), analysis.function_ranges.end(), rva,
		[](const SourceFunctionRange &item, uint32_t target) { return item.begin_rva < target; });
	return range != analysis.function_ranges.end() && range->begin_rva == rva ? &*range : nullptr;
}

const SourceInstruction *NextSourceInstruction(const SourceAnalysis &analysis, uint32_t &rva, uint32_t end)
{
	const auto row = analysis.instructions.find(rva);
	if (rva >= end || row == analysis.instructions.end() || row->second.bytes.empty() || row->second.bytes.size() > end - rva)
		return nullptr;
	rva += static_cast<uint32_t>(row->second.bytes.size());
	return &row->second;
}

bool IsFrameRegister(const SourceOperand &operand, uint8_t reg)
{
	return operand.native_kind == otRegistr && operand.width == 64 && operand.reg == reg;
}

bool IsStackAdjustment(const SourceInstruction &instruction, IntelCommandType opcode, uint32_t bytes)
{
	const auto &amount = instruction.operands[1];
	return instruction.opcode == opcode && IsFrameRegister(instruction.operands[0], regESP) &&
		amount.native_kind == otValue && !amount.has_relocation && amount.value == bytes &&
		((amount.value_width == 8 && bytes <= INT8_MAX) || (amount.value_width == 32 && bytes <= INT32_MAX));
}

struct StackAllocation {
	uint32_t bytes = 0;
	unsigned slots = 0;
};

StackAllocation ReadStackAllocationCode(const ImageView &image, uint64_t code, unsigned available_slots)
{
	const auto operation = image.Byte(code + 1);
	const unsigned operation_info = operation >> 4;
	if ((operation & 15) == UWOP_ALLOC_SMALL)
		return {(operation_info + 1) * 8, 1};
	if ((operation & 15) != UWOP_ALLOC_LARGE)
		return {};
	if (operation_info == 0 && available_slots >= 2)
		return {uint32_t(image.Word(code + 2)) * 8, 2};
	if (operation_info == 1 && available_slots >= 3) {
		const uint32_t bytes = image.Dword(code + 2);
		if (!(bytes & 7))
			return {bytes, 3};
	}
	return {};
}

uint32_t ReadStackAllocation(const ImageView &image, const FileRange &info, uint8_t flags, uint32_t prologue_size, unsigned trailing_slots)
{
	if (info.available < 8 || !prologue_size || image.Byte(info.offset) != (1 | (flags << 3)) ||
		image.Byte(info.offset + 1) != prologue_size || image.Byte(info.offset + 3) || image.Byte(info.offset + 4) != prologue_size)
		return 0;
	const unsigned slots = image.Byte(info.offset + 2);
	if (slots <= trailing_slots || info.available < 4 + ((slots + 1) & ~1u) * 2)
		return 0;
	const unsigned allocation_slots = slots - trailing_slots;
	const auto allocation = ReadStackAllocationCode(image, info.offset + 4, allocation_slots);
	return allocation.slots == allocation_slots ? allocation.bytes : 0;
}

bool IsSavedWin64Gpr(uint8_t reg)
{
	return reg == regEBX || (reg >= regEBP && reg <= regEDI) || (reg >= regR12 && reg <= regR15);
}

bool ControlReader::PreservesFixedFrame(uint32_t begin, uint32_t end, uint16_t saved_registers) const
{
	IntelCommandInfoList access(osQWord);
	while (begin < end) {
		const auto *instruction = NextSourceInstruction(analysis_, begin, end);
		if (!instruction)
			return false;
		const auto opcode = static_cast<IntelCommandType>(instruction->opcode);
		if (HasUnmodeledTransfer(opcode))
			return false;
		const auto &operands = decoded_.at(instruction->rva).operands;
		IntelCommand native(nullptr, osQWord, opcode, operands[0], operands[1], operands[2]);
		native.set_base_segment(static_cast<IntelSegment>(instruction->segment));
		native.set_preffix_command(static_cast<IntelCommandType>(instruction->prefix));
		native.set_flags(instruction->flags);
		if (!native.GetCommandInfo(access) || access.GetInfo(atWrite, otBaseRegistr, regEIP) ||
			access.GetInfo(atWrite, otRegistr, regESP))
			return false;
		for (uint8_t reg = regEBX; reg <= regR15; ++reg) {
			if (IsSavedWin64Gpr(reg) && !(saved_registers & (1u << reg)) && access.GetInfo(atWrite, otRegistr, reg))
				return false;
		}
		for (uint8_t reg = 6; reg < 16; ++reg) {
			if (access.GetInfo(atWrite, otXMMRegistr, reg))
				return false;
		}
	}
	return true;
}

struct SavedGprUnwindCode {
	uint32_t end_rva = 0;
	uint32_t bytes = 0;
	uint8_t operation = 0;
	uint8_t reg = 0;
};

bool MatchesSavedGprStore(const SourceInstruction &instruction, uint8_t reg, uint32_t depth, uint32_t frame_bytes, uint32_t slot_offset)
{
	const auto &destination = instruction.operands[0];
	const auto address_kind = destination.native_kind & ~otValue;
	const bool rsp = (address_kind == (otMemory | otBaseRegistr) && destination.base_reg == regESP) ||
		(address_kind == (otMemory | otRegistr) && destination.reg == regESP && !destination.scale_shift);
	const uint64_t displacement = destination.native_kind & otValue ? destination.value : 0;
	return instruction.opcode == cmMov && IsFrameRegister(instruction.operands[1], reg) && rsp && destination.width == 64 &&
		destination.address_width == 64 && !destination.has_relocation && instruction.segment != segFS && instruction.segment != segGS &&
		displacement <= INT32_MAX && (destination.value_width != 8 || displacement <= INT8_MAX) &&
		uint64_t(frame_bytes - depth) + displacement == slot_offset;
}

SavedGprFrame ReadSavedGprFrame(const ImageView &image, const SourceAnalysis &analysis, const ControlReader &decoder,
	const std::set<uint32_t> &relocations, const SourceFunctionRange &range, const FileRange &info, uint8_t prologue_size)
{
	if (range.unwind_flags || !prologue_size || prologue_size >= range.end_rva - range.begin_rva ||
		image.Byte(info.offset) != 1 || image.Byte(info.offset + 3) || !image.IsReadOnly(range.unwind_rva) || !image.IsReadOnly(range.record_rva))
		return {};
	const unsigned slots = image.Byte(info.offset + 2);
	const unsigned unwind_bytes = 4 + ((slots + 1) & ~1u) * 2;
	const uint32_t end = range.begin_rva + prologue_size;
	if (info.available < unwind_bytes || !NoRelocations(relocations, range.unwind_rva, uint64_t(range.unwind_rva) + unwind_bytes) ||
		!NoRelocations(relocations, range.record_rva, uint64_t(range.record_rva) + 12) || !NoRelocations(relocations, range.begin_rva, end))
		return {};

	std::vector<SavedGprUnwindCode> codes;
	uint64_t frame_bytes = 0;
	uint16_t registers = 0;
	bool has_allocation = false;
	unsigned previous_offset = prologue_size + 1;
	for (unsigned index = 0; index < slots;) {
		const uint64_t code = info.offset + 4 + index * 2;
		const unsigned offset = image.Byte(code);
		if (!offset || offset >= previous_offset)
			return {};
		previous_offset = offset;
		const auto operation = image.Byte(code + 1);
		SavedGprUnwindCode step{range.begin_rva + offset, 0, uint8_t(operation & 15), uint8_t(operation >> 4)};
		if (step.operation == UWOP_ALLOC_SMALL || step.operation == UWOP_ALLOC_LARGE) {
			const auto allocation = ReadStackAllocationCode(image, code, slots - index);
			if (has_allocation || !allocation.bytes)
				return {};
			has_allocation = true;
			step.bytes = allocation.bytes;
			frame_bytes += allocation.bytes;
			index += allocation.slots;
		} else {
			if (!IsSavedWin64Gpr(step.reg) || (registers & (1u << step.reg)))
				return {};
			registers |= 1u << step.reg;
			if (step.operation == UWOP_PUSH_NONVOL) {
				frame_bytes += 8;
				++index;
			} else if (step.operation == UWOP_SAVE_NONVOL && slots - index >= 2) {
				step.bytes = uint32_t(image.Word(code + 2)) * 8;
				index += 2;
			} else {
				return {};
			}
		}
		codes.push_back(step);
	}
	if (!registers || frame_bytes > UINT32_MAX)
		return {};

	SavedGprFrame frame;
	frame.stack_bytes = static_cast<uint32_t>(frame_bytes);
	frame.prologue_end_rva = end;
	std::set<uint32_t> occupied;
	uint32_t depth = 0;
	uint32_t pc = range.begin_rva;
	uint16_t saved_registers = 0;
	for (auto step = codes.rbegin(); step != codes.rend(); ++step) {
		uint32_t instruction_end = step->end_rva;
		const auto last = analysis.instructions.lower_bound(instruction_end);
		if (last == analysis.instructions.begin())
			return {};
		const auto &instruction = std::prev(last)->second;
		if (instruction.rva < pc || uint64_t(instruction.rva) + instruction.bytes.size() != instruction_end ||
			!decoder.PreservesFixedFrame(pc, instruction.rva, saved_registers))
			return {};
		pc = instruction_end;
		if (step->operation == UWOP_ALLOC_SMALL || step->operation == UWOP_ALLOC_LARGE) {
			if (!IsStackAdjustment(instruction, cmSub, step->bytes))
				return {};
			depth += step->bytes;
			continue;
		}
		uint32_t offset = step->bytes;
		if (step->operation == UWOP_PUSH_NONVOL) {
			if (instruction.opcode != cmPush || !IsFrameRegister(instruction.operands[0], step->reg))
				return {};
			depth += 8;
			offset = frame.stack_bytes - depth;
		} else if (!MatchesSavedGprStore(instruction, step->reg, depth, frame.stack_bytes, offset)) {
			return {};
		}
		// The saved register may use its own stack or one of the four incoming
		// home slots. The original return address and incoming arguments are separate.
		if ((offset >= frame.stack_bytes && !(offset > frame.stack_bytes && offset - frame.stack_bytes <= 32)) ||
			!occupied.insert(offset).second)
			return {};
		saved_registers |= 1u << step->reg;
		frame.slots.push_back({step->reg, offset, instruction.rva});
	}
	return decoder.PreservesFixedFrame(pc, end, saved_registers) ? frame : SavedGprFrame();
}

void ReadFixedStackFrames(const ImageView &image, SourceAnalysis &analysis, const ControlReader &decoder, const std::set<uint32_t> &slots)
{
	for (auto &range : analysis.function_ranges) {
		if (range.unwind_flags & ~(UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER))
			continue;
		const auto info = image.Backing(range.unwind_rva);
		if (info.available < 8)
			continue;
		const auto prologue_size = image.Byte(info.offset + 1);
		const uint32_t frame_bytes = ReadStackAllocation(image, info, range.unwind_flags, prologue_size, 0);
		if (!frame_bytes) {
			range.fixed_saved_gpr_frame = ReadSavedGprFrame(image, analysis, decoder, slots, range, info, prologue_size);
			continue;
		}
		if (prologue_size >= range.end_rva - range.begin_rva)
			continue;
		const uint32_t end = range.begin_rva + prologue_size;
		const auto next = analysis.instructions.lower_bound(end);
		if (next == analysis.instructions.begin() || !NoRelocations(slots, range.begin_rva, end))
			continue;
		const auto &adjust = std::prev(next)->second;
		const bool large = (image.Byte(info.offset + 5) & 15) == UWOP_ALLOC_LARGE;
		if (adjust.rva >= range.begin_rva && uint64_t(adjust.rva) + adjust.bytes.size() == end && IsStackAdjustment(adjust, cmSub, frame_bytes) &&
			(!large || decoder.PreservesFixedFrame(range.begin_rva, adjust.rva))) {
			range.fixed_frame_bytes = frame_bytes;
			range.prologue_end_rva = end;
		}
	}
}

struct CFuncletFrame {
	uint32_t setup_rva = 0;
	uint32_t body_rva = 0;
	uint32_t private_bytes = 0;
};

bool ReadCFuncletFrame(const ImageView &image, const SourceAnalysis &analysis, const std::set<uint32_t> &slots,
	const SourceFunctionRange &range, CFuncletFrame &frame)
{
	if (!NoRelocations(slots, range.begin_rva, range.end_rva))
		return false;
	uint32_t pc = range.begin_rva;
	const auto *push = NextSourceInstruction(analysis, pc, range.end_rva);
	if (!push || push->opcode != cmPush || !IsFrameRegister(push->operands[0], regEBP))
		return false;
	const auto push_end = static_cast<uint8_t>(pc - range.begin_rva);
	const auto *setup = NextSourceInstruction(analysis, pc, range.end_rva);
	if (setup && setup->opcode == cmSub) {
		const auto info = image.Backing(range.unwind_rva);
		const auto end = pc - range.begin_rva;
		if (range.unwind_flags)
			return false;
		frame.private_bytes = ReadStackAllocation(image, info, 0, end, 1);
		if (!frame.private_bytes || !IsStackAdjustment(*setup, cmSub, frame.private_bytes))
			return false;
		const uint64_t save = info.offset + 4 + (image.Byte(info.offset + 2) - 1) * 2;
		if (image.Byte(save) != push_end || image.Byte(save + 1) != ((regEBP << 4) | UWOP_PUSH_NONVOL))
			return false;
		setup = NextSourceInstruction(analysis, pc, range.end_rva);
	} else if (!HasRbpSaveUnwind(image, range, push_end)) {
		return false;
	}
	if (!setup || setup->opcode != cmMov || !IsFrameRegister(setup->operands[0], regEBP) || !IsFrameRegister(setup->operands[1], regEDX))
		return false;
	frame.setup_rva = setup->rva;
	frame.body_rva = pc;
	return true;
}

bool CheckCFuncletReturn(const ImageView &image, const SourceAnalysis &analysis, const SourceFunctionRange &range,
	const CFuncletFrame &frame, uint32_t pc)
{
	const auto *pop = NextSourceInstruction(analysis, pc, range.end_rva);
	if (frame.private_bytes) {
		if (!pop || !IsStackAdjustment(*pop, cmAdd, frame.private_bytes))
			return false;
		pop = NextSourceInstruction(analysis, pc, range.end_rva);
	}
	if (!pop || pop->opcode != cmPop || !IsFrameRegister(pop->operands[0], regEBP))
		return false;
	const auto *ret = NextSourceInstruction(analysis, pc, range.end_rva);
	if (!ret || ret->opcode != cmRet || ret->operands[0].native_kind || ret->bytes.size() != 1)
		return false;
	const auto padding = image.Backing(pc);
	for (uint32_t i = 0; i < range.end_rva - pc; ++i) {
		if (i >= padding.available || image.Byte(padding.offset + i) != 0xcc)
			return false;
	}
	return true;
}

bool IsConstantAcceptFilter(const ImageView &image, const SourceAnalysis &analysis, const SourceFunctionRange &range,
	const std::set<uint32_t> &slots)
{
	CFuncletFrame frame;
	if (!ReadCFuncletFrame(image, analysis, slots, range, frame))
		return false;
	uint32_t pc = frame.body_rva;
	const auto *one = NextSourceInstruction(analysis, pc, range.end_rva);
	return one && one->opcode == cmMov && one->operands[0].native_kind == otRegistr && one->operands[0].reg == regEAX &&
		one->operands[0].width == 32 && one->operands[1].native_kind == otValue && one->operands[1].value == 1 &&
		CheckCFuncletReturn(image, analysis, range, frame, pc);
}
uint64_t CleanupFrameOffset(const SourceOperand &operand)
{
	return operand.native_kind & otValue ? operand.value : 0;
}

bool IsCleanupFrameOperand(const SourceOperand &address, uint8_t base, uint32_t frame_bytes)
{
	const auto kind = address.native_kind & ~otValue;
	const bool single_register = (kind == (otMemory | otBaseRegistr) && address.base_reg == base) ||
		(kind == (otMemory | otRegistr) && address.reg == base && !address.scale_shift);
	const unsigned bytes = address.width / 8;
	return single_register && address.address_width == 64 && !address.has_relocation &&
		(address.width == 8 || address.width == 16 || address.width == 32 || address.width == 64) &&
		bytes <= frame_bytes && CleanupFrameOffset(address) <= frame_bytes - bytes;
}

bool IsFrameCleanupStore(const SourceInstruction &instruction, uint8_t base, uint32_t frame_bytes)
{
	const auto &address = instruction.operands[0];
	const auto &value = instruction.operands[1];
	return instruction.opcode == cmMov && instruction.segment != segFS && instruction.segment != segGS &&
		IsCleanupFrameOperand(address, base, frame_bytes) && address.width == 32 &&
		value.native_kind == otValue && !value.has_relocation;
}

bool CleanupDataStep(const SourceInstruction &instruction, uint32_t frame_bytes, SourceCleanupStep &step)
{
	const auto opcode = instruction.opcode;
	const bool moves = opcode == cmMov || opcode == cmMovzx || opcode == cmMovsx || opcode == cmMovsxd;
	if (!moves && opcode != cmTest && opcode != cmCmp)
		return false;
	if (instruction.segment == segFS || instruction.segment == segGS || instruction.operands[2].native_kind)
		return false;
	for (unsigned i = 0; i < 2; ++i) {
		const auto &operand = instruction.operands[i];
		if (operand.native_kind & otMemory) {
			if (step.width || !IsCleanupFrameOperand(operand, regEBP, frame_bytes))
				return false;
			step.access = moves && !i ? SourceCleanupAccess::Write : SourceCleanupAccess::Read;
			step.width = operand.width;
			step.frame_offset = static_cast<uint32_t>(CleanupFrameOffset(operand));
		} else {
			const bool gpr = operand.native_kind == otRegistr && operand.reg < 16 && operand.reg != regESP && operand.reg != regEBP;
			const bool immediate = operand.native_kind == otValue && i;
			if ((!gpr && !immediate) || operand.has_relocation)
				return false;
			if (moves && !i && operand.reg > regEDX && (operand.reg < regR8 || operand.reg > regR11))
				return false;
		}
	}
	return true;
}

bool ReadCleanupBody(const SourceAnalysis &analysis, uint32_t frame_bytes, uint32_t establish_rva,
	const std::map<uint32_t, const SourceInstruction *> &instructions, std::vector<SourceCleanupStep> &body)
{
	std::map<uint32_t, std::vector<const SourceControlEdge *>> successors;
	const uint32_t entry = instructions.begin()->first;
	const uint32_t end = instructions.rbegin()->first;
	for (const auto &edge : analysis.edges) {
		const bool from_body = edge.from_rva >= entry && edge.from_rva < end && instructions.count(edge.from_rva);
		const bool to_body = edge.has_target && instructions.count(edge.target_rva);
		if (from_body) {
			if (!to_body || edge.target_rva <= edge.from_rva)
				return false;
			successors[edge.from_rva].push_back(&edge);
		} else if (to_body && (edge.from_rva != establish_rva || edge.target_rva != entry || edge.kind != SourceEdgeKind::Fallthrough)) {
			return false;
		}
	}
	for (const auto &root : analysis.roots) {
		if ((root.external_ingress || root.function_entry) && instructions.count(root.rva))
			return false;
	}
	for (const auto &item : instructions) {
		SourceCleanupStep step;
		step.rva = item.first;
		step.completes = item.first == end;
		if (!step.completes) {
			const auto &edges = successors[item.first];
			if (edges.size() == 1 && edges.front()->kind == SourceEdgeKind::Fallthrough) {
				if (!CleanupDataStep(*item.second, frame_bytes, step))
					return false;
			} else if (edges.size() != 1 || edges.front()->kind != SourceEdgeKind::DirectJump) {
				if (edges.size() != 2 || std::count_if(edges.begin(), edges.end(), [](const SourceControlEdge *edge) {
					return edge->kind == SourceEdgeKind::BranchTaken;
				}) != 1 || std::count_if(edges.begin(), edges.end(), [](const SourceControlEdge *edge) {
					return edge->kind == SourceEdgeKind::BranchNotTaken;
				}) != 1)
					return false;
			}
		}
		body.push_back(step);
	}
	return true;
}

bool ReadFrameCleanup(const ImageView &image, const SourceAnalysis &analysis, const std::set<uint32_t> &slots,
	SourceExceptionScope &cleanup, const SourceExceptionScope &catch_scope, uint32_t frame_bytes)
{
	const auto *range = SourceFunctionAt(analysis, cleanup.handler_rva);
	CFuncletFrame frame;
	if (!range || !ReadCFuncletFrame(image, analysis, slots, *range, frame))
		return false;
	uint32_t exceptional = frame.body_rva;

	// The dispatcher owns the funclet's private stack. The body uses only the
	// established frame, scalar values and forward control within the funclet.
	std::vector<SourceCleanupCopy> copies;
	std::map<uint32_t, const SourceInstruction *> instructions;
	const auto *body = NextSourceInstruction(analysis, exceptional, range->end_rva);
	while (body && body->opcode != (frame.private_bytes ? cmAdd : cmPop)) {
		instructions.emplace(body->rva, body);
		if (IsFrameCleanupStore(*body, regEBP, frame_bytes)) {
			copies.push_back({0, body->rva, static_cast<uint32_t>(CleanupFrameOffset(body->operands[0])),
				static_cast<uint32_t>(body->operands[1].value)});
		}
		body = NextSourceInstruction(analysis, exceptional, range->end_rva);
	}
	if (instructions.empty() || !body || !CheckCFuncletReturn(image, analysis, *range, frame, body->rva))
		return false;
	const bool linear_stores = copies.size() == instructions.size();
	instructions.emplace(body->rva, body);
	std::vector<SourceCleanupStep> steps;
	if (!ReadCleanupBody(analysis, frame_bytes, frame.setup_rva, instructions, steps))
		return false;
	// Optionally identify duplicate inline writes for reporting. Ordinary control
	// executes its own code even when the compiler emits a different normal path.
	uint32_t normal = cleanup.end_rva;
	std::map<uint32_t, uint32_t> inline_incoming;
	uint32_t previous = 0;
	for (auto &copy : copies) {
		if (!linear_stores)
			break;
		const auto *inline_store = NextSourceInstruction(analysis, normal, catch_scope.end_rva);
		if (!inline_store || !NoRelocations(slots, inline_store->rva, normal) ||
			!IsFrameCleanupStore(*inline_store, regESP, frame_bytes) || CleanupFrameOffset(inline_store->operands[0]) != copy.frame_offset ||
			static_cast<uint32_t>(inline_store->operands[1].value) != copy.value)
			break;
		copy.normal_rva = inline_store->rva;
		inline_incoming.emplace(copy.normal_rva, previous);
		previous = copy.normal_rva;
	}
	const bool has_alternate_ingress = std::any_of(analysis.edges.begin(), analysis.edges.end(), [&](const SourceControlEdge &edge) {
		const auto expected = inline_incoming.find(edge.target_rva);
		if (!edge.has_target || expected == inline_incoming.end())
			return false;
		if (!expected->second)
			return edge.from_rva < cleanup.begin_rva || edge.from_rva >= cleanup.end_rva;
		return edge.from_rva != expected->second || edge.kind != SourceEdgeKind::Fallthrough;
	});
	if (inline_incoming.size() != copies.size() || has_alternate_ingress) {
		for (auto &copy : copies)
			copy.normal_rva = 0;
	}
	cleanup.cleanup_copies = std::move(copies);
	cleanup.cleanup_body = std::move(steps);
	cleanup.cleanup_setup_rva = frame.setup_rva;
	return true;
}

void ReadLocalCatchEvidence(const ImageView &image, const SourceAnalysis &analysis,
	const std::set<uint32_t> &slots, SourceExceptionHandler &handler)
{
	if (!handler.scopes_known || handler.scopes.empty() || handler.scopes.size() > 2)
		return;
	auto *cleanup = handler.scopes.size() == 2 ? &handler.scopes.front() : nullptr;
	auto &scope = handler.scopes.back();
	if (handler.unwind_flags != (UNW_FLAG_EHANDLER | (cleanup ? UNW_FLAG_UHANDLER : 0)) ||
		(cleanup && (cleanup->kind != SourceExceptionScopeKind::Finally || cleanup->begin_rva < scope.begin_rva ||
			cleanup->end_rva >= scope.end_rva)))
		return;
	if (scope.kind == SourceExceptionScopeKind::Finally || scope.handler_rva < scope.end_rva)
		return;
	const auto *filter = SourceFunctionAt(analysis, scope.filter_rva);
	scope.constant_accept = scope.kind == SourceExceptionScopeKind::CatchAll ||
		(filter && IsConstantAcceptFilter(image, analysis, *filter, slots));
	if (!scope.constant_accept)
		return;

	const auto *range = SourceFunctionAt(analysis, handler.function_begin_rva);
	if (range && range->fixed_frame_bytes && range->prologue_end_rva <= scope.begin_rva &&
		(!cleanup || ReadFrameCleanup(image, analysis, slots, *cleanup, scope, range->fixed_frame_bytes)))
		handler.fixed_frame_bytes = range->fixed_frame_bytes;
}

void ReadExceptionScopes(const ImageView &image, const std::set<uint32_t> &slots, SourceAnalysis &analysis)
{
	std::map<uint32_t, const SourceImport *> jumps;
	for (const auto &edge : analysis.edges) {
		if (edge.kind != SourceEdgeKind::ImportJump || !edge.has_target)
			continue;
		const auto &instruction = analysis.instructions.at(edge.from_rva);
		const auto &bytes = instruction.bytes;
		if (bytes.size() == 6 && bytes[0] == 0xff && bytes[1] == 0x25 && !instruction.operands[0].has_relocation)
			jumps.emplace(edge.from_rva, &analysis.imports_by_slot.at(edge.target_rva));
	}
	std::map<uint32_t, const SourceFunctionRange *> unwind_records;
	for (const auto &range : analysis.function_ranges)
		unwind_records.emplace(range.unwind_rva, &range);
	std::set<uint32_t> exception_unwind_rvas;
	for (auto &handler : analysis.exception_handlers) {
		exception_unwind_rvas.insert(handler.unwind_rva);
		if (!handler.handler_data_rva)
			continue;
		const auto jump = jumps.find(handler.language_handler_rva);
		if (jump != jumps.end()) {
			const auto &import = *jump->second;
			handler.import_slot_rva = import.iat_rva;
			handler.library = import.library;
			handler.name = import.name;
			const auto module = NormalizeImportModule(import.library);
			if (!import.by_ordinal && import.name == "__C_specific_handler" &&
				(module == "vcruntime140" || module == "vcruntime140d")) {
				const auto next = unwind_records.upper_bound(handler.unwind_rva);
				handler.scopes_known = ReadCExceptionScopes(image, handler, next != unwind_records.end() ? next->first : 0);
			}
		}
		if (!handler.scopes_known)
			RecordDiagnostic(analysis, handler.function_begin_rva, "unmodeled-source-exception-metadata",
				"The original language handler or scope table is outside the confirmed MSVC C format",
				handler.language_handler_rva, handler.language_handler_rva != 0);
		else
			ReadLocalCatchEvidence(image, analysis, slots, handler);
	}
	for (const auto &range : analysis.function_ranges) {
		if (range.unwind_flags != UNW_FLAG_CHAININFO)
			continue;
		const auto *parent = &range;
		std::set<uint32_t> visited;
		while (parent && parent->unwind_flags == UNW_FLAG_CHAININFO && visited.insert(parent->unwind_rva).second) {
			const auto link = unwind_records.find(parent->chained_unwind_rva);
			parent = link == unwind_records.end() ? nullptr : link->second;
		}
		if (!parent || parent->unwind_flags == UNW_FLAG_CHAININFO || exception_unwind_rvas.count(parent->unwind_rva)) {
			const uint8_t version = image.Byte(image.Offset(range.unwind_rva, 1)) & 7;
			analysis.exception_handlers.push_back(ExceptionHandlerFor(range, version, range.unwind_flags));
			RecordDiagnostic(analysis, range.begin_rva, "unmodeled-source-exception-metadata",
				"The original chained unwind record has no confirmed local exception scopes");
		}
	}
}

bool Register(const IntelOperand &operand, OperandSize size, uint8_t number)
{
	return operand.type == otRegistr && operand.size == size && operand.registr == number;
}

bool UnsignedAbove(const SourceInstruction &instruction)
{
	const auto &bytes = instruction.bytes;
	return (bytes.size() == 2 && bytes[0] == 0x77) ||
		(bytes.size() == 6 && bytes[0] == 0x0f && bytes[1] == 0x87);
}

bool ControlReader::ReadDispatchSequence(uint32_t dispatch, std::vector<uint32_t> &sequence) const
{
	auto command = analysis_.instructions.find(dispatch);
	for (size_t i = sequence.size(); i-- > 0;) {
		sequence[i] = command->first;
		if (!i)
			break;
		if (command == analysis_.instructions.begin())
			return false;
		const uint32_t next = command->first;
		--command;
		if (uint64_t(command->first) + command->second.bytes.size() != next)
			return false;
	}
	return true;
}

bool ControlReader::ReadTargetSlots(const std::set<uint32_t> &relocated_slots, uint64_t count, SourceTargetSet &table, bool exclude_import_slots) const
{
	if (!count || (table.table_rva & 7) || !image_.IsReadOnly(table.table_rva) ||
		count > image_.Backing(table.table_rva).available / 8)
		return false;
	table.slot_size = 8;
	for (uint64_t i = 0; i < count; ++i) {
		const uint32_t slot = table.table_rva + static_cast<uint32_t>(i * 8);
		uint32_t target = 0;
		if ((exclude_import_slots && analysis_.imports_by_slot.count(slot)) || !relocated_slots.count(slot) ||
			!image_.ToRva(image_.Qword(image_.Offset(slot, 8)), target) || !image_.IsCode(target))
			return false;
		table.targets.push_back(target);
	}
	return true;
}

bool IsIndexedDispatch(const DecodedInstruction &instruction)
{
	const auto &operand = instruction.operands[0];
	return instruction.default_segment && operand.address_size == osQWord && operand.scale_registr == 3 &&
		operand.type == (otMemory | otRegistr | otBaseRegistr) && operand.size == osQWord && operand.base_registr != operand.registr;
}

bool ControlReader::ProposeJumpTargets(uint32_t dispatch, const std::set<uint32_t> &relocated_slots,
	SourceTargetSet &table, std::vector<uint32_t> &sequence) const
{
	const auto &jump = decoded_.at(dispatch);
	const auto &indexed = jump.operands[0];
	sequence.resize(5);
	if (!IsIndexedDispatch(jump) || !ReadDispatchSequence(dispatch, sequence))
		return false;

	const auto &extend = decoded_.at(sequence[0]).operands;
	const auto &compare = decoded_.at(sequence[1]).operands;
	const auto &load = decoded_.at(sequence[3]);
	if (analysis_.instructions.at(sequence[0]).opcode != cmMov || !Register(extend[0], osDWord, indexed.registr) || !Register(extend[1], osDWord, indexed.registr) ||
		analysis_.instructions.at(sequence[1]).opcode != cmCmp || !Register(compare[0], osDWord, indexed.registr) || compare[1].type != otValue ||
		!UnsignedAbove(analysis_.instructions.at(sequence[2])) ||
		analysis_.instructions.at(sequence[3]).opcode != cmLea || !load.default_segment ||
		!Register(load.operands[0], osQWord, indexed.base_registr) || !PlainRipMemory(load.operands[1]))
		return false;

	if (!image_.ToRva(load.operands[1].value, table.table_rva) || compare[1].value >= image_.Backing(table.table_rva).available / 8)
		return false;
	table.dispatch_rva = dispatch;
	table.guard_rva = sequence[2];
	table.index_definition_rva = sequence[0];
	return ReadTargetSlots(relocated_slots, compare[1].value + 1, table);
}

bool ControlReader::ProposeMaskedCallTargets(uint32_t dispatch, const std::set<uint32_t> &relocated_slots,
	SourceTargetSet &table, std::vector<uint32_t> &sequence) const
{
	const auto &call = decoded_.at(dispatch);
	const auto &indexed = call.operands[0];
	const auto uses_plain_encoding = [](const SourceInstruction &instruction) {
		return !instruction.prefix && !(instruction.options & (roLockPrefix | roFar | roVexPrefix));
	};
	const auto plain_stack = [](const IntelOperand &operand) {
		const auto kind = operand.type & ~otValue;
		return operand.address_size == osQWord && !operand.fixup && !operand.relocation &&
			((kind == (otMemory | otBaseRegistr) && operand.base_registr == regESP) ||
				(kind == (otMemory | otRegistr) && operand.registr == regESP && !operand.scale_registr));
	};
	const auto separate_register = [&](const IntelOperand &operand) {
		return operand.type == otRegistr && operand.registr != regESP &&
			operand.registr != indexed.registr && operand.registr != indexed.base_registr;
	};
	auto command = analysis_.instructions.find(dispatch);
	if (!IsIndexedDispatch(call) || !uses_plain_encoding(command->second))
		return false;
	sequence.push_back(dispatch);
	while (!table.index_definition_rva || !table.table_base_definition_rva) {
		if (command == analysis_.instructions.begin())
			return false;
		const uint32_t next = command->first;
		--command;
		const auto &instruction = command->second;
		if (uint64_t(command->first) + instruction.bytes.size() != next || !uses_plain_encoding(instruction))
			return false;
		const auto &decoded = decoded_.at(command->first);
		const auto &destination = decoded.operands[0];
		const auto &argument = decoded.operands[1];
		switch (instruction.opcode) {
		case cmLea:
			if (decoded.default_segment && separate_register(destination) && destination.size == osQWord && plain_stack(argument))
				break;
			if (table.table_base_definition_rva || !decoded.default_segment || !Register(destination, osQWord, indexed.base_registr) ||
				!PlainRipMemory(argument) || !image_.ToRva(argument.value, table.table_rva))
				return false;
			table.table_base_definition_rva = command->first;
			break;
		case cmAnd:
			if (table.index_definition_rva || !Register(destination, osDWord, indexed.registr) || argument.type != otValue ||
				!argument.value || argument.value >= std::numeric_limits<uint32_t>::max() ||
				(argument.value & (argument.value + 1)) || argument.fixup || argument.relocation)
				return false;
			table.index_definition_rva = command->first;
			table.index_mask = static_cast<uint32_t>(argument.value);
			break;
		case cmMov:
			if (destination.size != osDWord && destination.size != osQWord)
				return false;
			if (decoded.default_segment && plain_stack(destination) &&
				((argument.type == otRegistr && destination.size == argument.size) ||
					(argument.type == otValue && !argument.fixup && !argument.relocation)))
				break;
			if (!separate_register(destination) || argument.type != otRegistr || destination.size != argument.size)
				return false;
			break;
		default:
			return false;
		}
		sequence.push_back(command->first);
	}
	// The 32-bit mask clears the high half of the 64-bit index. Every later
	// instruction in this sequence preserves the index and the table base.
	std::reverse(sequence.begin(), sequence.end());
	table.dispatch_rva = dispatch;
	table.guard_rva = table.index_definition_rva;
	return ReadTargetSlots(relocated_slots, uint64_t(table.index_mask) + 1, table, true);
}

bool ControlReader::HasIndependentTableUse(const SourceTargetSet &table, uint32_t table_load,
	const std::set<uint32_t> &relocated_slots) const
{
	const uint64_t end = table.table_rva + uint64_t(table.slot_size) * table.targets.size();
	const auto in_table = [&](uint32_t rva) { return rva >= table.table_rva && rva < end; };
	for (const auto &root : analysis_.roots) {
		if (root.kind == SourceRootKind::ExportData && in_table(root.rva))
			return true;
	}
	for (uint32_t slot : relocated_slots) {
		uint32_t target = 0;
		if (image_.ToRva(image_.Qword(image_.Offset(slot, 8)), target) && in_table(target))
			return true;
	}
	for (const auto &item : decoded_) {
		if (item.first == table_load)
			continue;
		for (const auto &operand : item.second.operands) {
			uint32_t target = 0;
			if (PlainRipMemory(operand) && image_.ToRva(operand.value, target) && in_table(target))
				return true;
		}
	}
	return false;
}

void ControlReader::ReadCompleteTargetSets(const std::set<uint32_t> &relocated_slots)
{
	struct Proposal {
		SourceTargetSet table;
		std::vector<uint32_t> sequence;
		SourceEdgeKind kind;
	};
	std::map<uint32_t, Proposal> proposals;
	std::set<uint32_t> checked;
	while (true) {
		for (const auto &edge : analysis_.edges) {
			if ((edge.kind != SourceEdgeKind::IndirectJump && edge.kind != SourceEdgeKind::IndirectCall) ||
				edge.has_target || !checked.insert(edge.from_rva).second)
				continue;
			Proposal proposal;
			proposal.kind = edge.kind;
			const bool proposed = edge.kind == SourceEdgeKind::IndirectCall ?
				ProposeMaskedCallTargets(edge.from_rva, relocated_slots, proposal.table, proposal.sequence) :
				ProposeJumpTargets(edge.from_rva, relocated_slots, proposal.table, proposal.sequence);
			if (!proposed)
				continue;
			for (uint32_t target : proposal.table.targets) {
				if (!attempted_.count(target))
					pending_.insert(target);
			}
			proposals.emplace(edge.from_rva, std::move(proposal));
		}
		if (pending_.empty())
			break;
		ReadQueued();
	}

	// Keep every independent predecessor observed during discovery, including possible
	// predecessors in a table that cannot itself be proved complete.
	std::map<uint32_t, std::set<std::pair<uint32_t, SourceEdgeKind>>> incoming;
	for (const auto &edge : analysis_.edges) {
		if (edge.has_target && edge.kind != SourceEdgeKind::ImportCall && edge.kind != SourceEdgeKind::ImportJump)
			incoming[edge.target_rva].insert(std::make_pair(edge.from_rva, edge.kind));
	}
	for (const auto &proposal : proposals) {
		for (uint32_t target : proposal.second.table.targets)
			incoming[target].insert(std::make_pair(proposal.first, proposal.second.kind));
	}
	std::set<uint32_t> ingress;
	for (const auto &root : analysis_.roots) {
		if (root.external_ingress || root.function_entry)
			ingress.insert(root.rva);
	}

	std::map<uint32_t, size_t> complete;
	for (auto &proposal : proposals) {
		auto &table = proposal.second.table;
		const auto &sequence = proposal.second.sequence;
		const bool exact_targets = std::all_of(table.targets.begin(), table.targets.end(), [&](uint32_t target) {
			return analysis_.instructions.count(target) != 0;
		});
		if (!exact_targets)
			continue;
		bool guarded = true;
		for (size_t i = 1; i < sequence.size(); ++i) {
			const auto kind = proposal.second.kind == SourceEdgeKind::IndirectJump && sequence[i - 1] == table.guard_rva ?
				SourceEdgeKind::BranchNotTaken : SourceEdgeKind::Fallthrough;
			const auto &predecessors = incoming[sequence[i]];
			if (ingress.count(sequence[i]) || predecessors.size() != 1 ||
				!predecessors.count(std::make_pair(sequence[i - 1], kind))) {
				guarded = false;
				break;
			}
		}
		if (guarded) {
			const uint32_t table_load = proposal.second.kind == SourceEdgeKind::IndirectCall ? table.table_base_definition_rva : sequence[3];
			table.slots_only_proven_local = !HasIndependentTableUse(table, table_load, relocated_slots);
			complete.emplace(proposal.first, analysis_.complete_target_sets.size());
			analysis_.complete_target_sets.push_back(std::move(table));
		}
	}

	std::vector<SourceControlEdge> edges;
	edges.reserve(analysis_.edges.size());
	for (const auto &edge : analysis_.edges) {
		const auto table = complete.find(edge.from_rva);
		if ((edge.kind != SourceEdgeKind::IndirectJump && edge.kind != SourceEdgeKind::IndirectCall) || table == complete.end()) {
			edges.push_back(edge);
			continue;
		}
		const auto &proof = analysis_.complete_target_sets[table->second];
		for (size_t i = 0; i < proof.targets.size(); ++i) {
			SourceControlEdge slot = edge;
			slot.target_rva = proof.targets[i];
			slot.has_target = true;
			slot.table_slot_rva = proof.table_rva + static_cast<uint32_t>(i) * proof.slot_size;
			slot.has_table_slot = true;
			edges.push_back(slot);
		}
	}
	analysis_.edges = std::move(edges);
}

const char *input_reason = "source-image-preflight";

const PEFile *GetNativeImage(IArchitecture &source)
{
	const auto *file = dynamic_cast<const PEFile *>(source.owner());
	if (!file || file->count() != 1 || file->arch_pe() != &source || source.cpu_address_size() != osQWord)
		return nullptr;
	return file;
}

} // namespace

bool CaptureSourceImage(IArchitecture &source, SourceImageSnapshot &snapshot, ProjectError &error)
{
	const auto *file = GetNativeImage(source);
	if (!file || !file->stream())
		return Fail(error, SourceLocation(), input_reason, "A held native AMD64 PE input is required");
	SourceImageSnapshot captured;
	try {
		ReadSnapshot(*file->stream(), captured.bytes);
		SnapshotStream image(captured.bytes);
		Require(Sha256(image, captured.input_sha256), "Cannot hash the original source bytes");
		const std::string path = source.map_file_name();
		if (!path.empty() && os::FileExists(path.c_str())) {
			FileStream map;
			Require(map.Open(path.c_str(), fmOpenRead | fmShareDenyWrite), "Cannot open the source MAP snapshot");
			ReadSnapshot(map, captured.map_bytes);
			SnapshotStream map_snapshot(captured.map_bytes);
			Require(Sha256(map_snapshot, captured.map_sha256), "Cannot hash the original MAP bytes");
		}
	} catch (const SourceFormatError &failure) {
		return Fail(error, SourceLocation(), input_reason, failure.what());
	} catch (const std::exception &) {
		return Fail(error, SourceLocation(), input_reason, "Cannot capture the original source bytes");
	}
	snapshot = std::move(captured);
	return true;
}

bool AnalyzeSourceImage(IArchitecture &source, const SourceImageSnapshot &snapshot, const SelectionPlan &selection,
	const std::vector<EffectiveMemberSelection> &effective, SourceAnalysis &analysis, ProjectError &error, SourceExceptionMode exceptions)
{
	const auto *file = GetNativeImage(source);
	if (!file || selection.members.size() != effective.size())
		return Fail(error, SourceLocation(), input_reason, "Native AMD64 PE input and final member declarations are required");
	SourceAnalysis facts;
	facts.input_sha256 = snapshot.input_sha256;
	facts.map_sha256 = snapshot.map_sha256;
	try {
		const ImageView image(snapshot.bytes);
		Require(image.base == source.image_base(), "The source snapshot and held PE image bases disagree");
		facts.preferred_image_base = image.base;
		facts.image_size = image.image_size;
		if (image.entry)
			AddRvaRoot(image, facts, image.entry, SourceRootKind::ImageEntry, true, 0, {}, true);
		ReadCoffSymbols(image, facts);
		ReadExports(image, facts);
		ReadImports(image, facts);
		ReadUnwind(image, facts);
		ReadTls(image, facts);
		ReadGuardCf(image, facts);
		const auto slots = ReadRelocations(image, facts);
		const auto &symbols = *source.map_function_list();
		const auto raw_map = ReadMapSymbols(image, snapshot.map_bytes, symbols, facts);
		AddLoadedRoots(image, symbols, facts);
		if (!AddMemberRoots(image, selection, effective, symbols, raw_map, facts, error)) {
			analysis = std::move(facts);
			return false;
		}
		ControlReader decoder(image, snapshot.bytes, *file, facts);
		decoder.EnqueueRoots();
		decoder.ReadQueued();
		ReadFixedStackFrames(image, facts, decoder, slots);
		ReadExceptionScopes(image, slots, facts);
		if (exceptions == SourceExceptionMode::LocalReplay) {
			decoder.EnqueueLocalCatchTargets(selection);
			decoder.ReadQueued();
		}
		decoder.ReadCompleteTargetSets(slots);
	} catch (const SourceFormatError &failure) {
		analysis = std::move(facts);
		return Fail(error, SourceLocation(), input_reason, failure.what());
	} catch (const std::exception &) {
		analysis = std::move(facts);
		return Fail(error, SourceLocation(), input_reason, "Cannot decode the held source image");
	}
	analysis = std::move(facts);
	return true;
}

bool AnalyzeSourceImage(IArchitecture &source, const SelectionPlan &selection,
	const std::vector<EffectiveMemberSelection> &effective, SourceAnalysis &analysis, ProjectError &error)
{
	SourceImageSnapshot snapshot;
	return CaptureSourceImage(source, snapshot, error) && AnalyzeSourceImage(source, snapshot, selection, effective, analysis, error);
}

} // namespace regionvm
