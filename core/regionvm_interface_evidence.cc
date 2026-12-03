#include "precompiled.h"
#include "regionvm_interface_evidence.h"
#include "regionvm_pdb_signature.h"
#include "regionvm_report.h"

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
#include <cstring>
#include <limits>
#include <set>
#include <utility>

namespace regionvm {
namespace {

using project_xml::Fail;

class InvalidEvidence : public std::runtime_error {
public:
	explicit InvalidEvidence(const char *reason) : std::runtime_error(reason) {}
};

void Require(bool valid, const char *reason)
{
	if (!valid)
		throw InvalidEvidence(reason);
}

enum class JsonKind { Null, Boolean, Number, String, Object, Array };

struct Json {
	JsonKind kind = JsonKind::Null;
	std::string text;
	std::map<std::string, Json> object;
	std::vector<Json> array;

	const Json &Member(const char *key) const
	{
		const auto member = object.find(key);
		Require(kind == JsonKind::Object && member != object.end(), "Evidence is missing a required JSON member");
		return member->second;
	}
	const std::string &String() const
	{
		Require(kind == JsonKind::String, "Evidence expected a JSON string");
		return text;
	}
	uint32_t Number() const
	{
		uint32_t value = 0;
		Require(kind == JsonKind::Number && project_xml::ParseUnsigned(text.c_str(), value), "Evidence expected an unsigned JSON integer");
		return value;
	}
	const std::vector<Json> &Elements() const
	{
		Require(kind == JsonKind::Array, "Evidence expected a JSON array");
		return array;
	}
};

void AppendCodepoint(std::string &text, uint32_t point)
{
	if (point <= 0x7f) {
		text += static_cast<char>(point);
		return;
	}
	unsigned tails = point < 0x800 ? 1 : point < 0x10000 ? 2 : 3;
	const unsigned lead = tails == 1 ? 0xc0 : tails == 2 ? 0xe0 : 0xf0;
	text += static_cast<char>(lead | (point >> (tails * 6)));
	while (tails) {
		--tails;
		text += static_cast<char>(0x80 | ((point >> (tails * 6)) & 0x3f));
	}
}

class JsonReader {
public:
	explicit JsonReader(const std::string &text) : text_(text) {}
	Json Parse();

private:
	char Peek() const { return position_ < text_.size() ? text_[position_] : '\0'; }
	bool Consume(char value);
	void Whitespace();
	void Literal(const char *literal);
	uint32_t HexWord();
	std::string String();
	std::string Number();
	Json Value(unsigned depth);
	const std::string &text_;
	size_t position_ = 0;
};

bool JsonReader::Consume(char value)
{
	if (Peek() != value)
		return false;
	++position_;
	return true;
}

void JsonReader::Whitespace()
{
	while (Peek() == ' ' || Peek() == '\t' || Peek() == '\r' || Peek() == '\n')
		++position_;
}

void JsonReader::Literal(const char *literal)
{
	const size_t size = std::strlen(literal);
	Require(text_.compare(position_, size, literal) == 0, "Invalid JSON literal in evidence");
	position_ += size;
}

uint32_t JsonReader::HexWord()
{
	uint32_t value = 0;
	for (unsigned index = 0; index < 4; ++index) {
		const char digit = Peek();
		uint32_t number;
		if (digit >= '0' && digit <= '9')
			number = digit - '0';
		else if (digit >= 'a' && digit <= 'f')
			number = digit - 'a' + 10;
		else if (digit >= 'A' && digit <= 'F')
			number = digit - 'A' + 10;
		else
			throw InvalidEvidence("Invalid JSON Unicode escape in evidence");
		value = value * 16 + number;
		++position_;
	}
	return value;
}

std::string JsonReader::String()
{
	Require(Consume('"'), "Expected a JSON string in evidence");
	std::string result;
	while (!Consume('"')) {
		const unsigned char byte = Peek();
		Require(byte >= 0x20, "Unterminated JSON string or invalid control byte in evidence");
		++position_;
		if (byte != '\\') {
			result += static_cast<char>(byte);
			continue;
		}
		const char escaped = Peek();
		Require(escaped != '\0', "Truncated JSON string escape in evidence");
		++position_;
		switch (escaped) {
		case '"': case '/': case '\\': result += escaped; break;
		case 'b': result += '\b'; break;
		case 'f': result += '\f'; break;
		case 'n': result += '\n'; break;
		case 'r': result += '\r'; break;
		case 't': result += '\t'; break;
		case 'u': {
			uint32_t point = HexWord();
			if (point >= 0xd800 && point <= 0xdbff) {
				Require(Consume('\\') && Consume('u'), "Incomplete Unicode surrogate pair in evidence");
				const uint32_t low = HexWord();
				Require(low >= 0xdc00 && low <= 0xdfff, "Invalid Unicode surrogate pair in evidence");
				point = 0x10000 + ((point - 0xd800) << 10) + (low - 0xdc00);
			}
			Require(point < 0xdc00 || point > 0xdfff, "Unpaired Unicode surrogate in evidence");
			AppendCodepoint(result, point);
			break;
		}
		default: throw InvalidEvidence("Invalid JSON string escape in evidence");
		}
	}
	return result;
}

std::string JsonReader::Number()
{
	const size_t start = position_;
	const auto digits = [&]() {
		const size_t first = position_;
		while (Peek() >= '0' && Peek() <= '9')
			++position_;
		Require(position_ != first, "Invalid JSON number in evidence");
	};
	Consume('-');
	if (!Consume('0'))
		digits();
	if (Consume('.'))
		digits();
	if (Consume('e') || Consume('E')) {
		if (!Consume('+'))
			Consume('-');
		digits();
	}
	return text_.substr(start, position_ - start);
}

Json JsonReader::Value(unsigned depth)
{
	Require(depth < 128, "Evidence JSON nesting exceeds the parser capacity");
	Whitespace();
	Json result;
	if (Consume('{')) {
		result.kind = JsonKind::Object;
		Whitespace();
		if (Consume('}'))
			return result;
		do {
			Whitespace();
			std::string key = String();
			Whitespace();
			Require(Consume(':'), "Invalid JSON object member in evidence");
			Require(result.object.emplace(std::move(key), Value(depth + 1)).second, "Repeated JSON object member in evidence");
			Whitespace();
		} while (Consume(','));
		Require(Consume('}'), "Unterminated JSON object in evidence");
	} else if (Consume('[')) {
		result.kind = JsonKind::Array;
		Whitespace();
		if (Consume(']'))
			return result;
		do {
			result.array.push_back(Value(depth + 1));
			Whitespace();
		} while (Consume(','));
		Require(Consume(']'), "Unterminated JSON array in evidence");
	} else if (Peek() == '"') {
		result.kind = JsonKind::String;
		result.text = String();
	} else if (Peek() == 'n') {
		Literal("null");
	} else if (Peek() == 't' || Peek() == 'f') {
		result.kind = JsonKind::Boolean;
		const bool value = Peek() == 't';
		Literal(value ? "true" : "false");
		result.text = value ? "true" : "false";
	} else {
		result.kind = JsonKind::Number;
		result.text = Number();
	}
	return result;
}

Json JsonReader::Parse()
{
	Json result = Value(0);
	Whitespace();
	Require(position_ == text_.size(), "Trailing content in evidence JSON");
	return result;
}

bool IsSha256(const std::string &digest)
{
	return digest.size() == 64 && std::all_of(digest.begin(), digest.end(), [](char c) {
		return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
	});
}

std::string RelativeFile(const std::string &directory, const std::string &name)
{
	Require(!name.empty() && name.front() != '/' && name.front() != '\\' && name.find(':') == std::string::npos &&
		name.find('\0') == std::string::npos, "Evidence artifact requires a relative file path");
	return os::CombinePaths(directory.c_str(), name.c_str());
}

std::string ReadManifest(FileStream &stream)
{
	std::string text;
	const uint64_t size = stream.Size();
	Require(size && size <= text.max_size(), "Invalid interface evidence manifest size");
	text.resize(static_cast<size_t>(size));
	for (size_t offset = 0; offset < text.size();) {
		const size_t bytes = stream.Read(&text[offset], std::min<size_t>(text.size() - offset, 64 * 1024));
		Require(bytes != 0, "Cannot read all held interface evidence manifest bytes");
		offset += bytes;
	}
#ifdef _WIN32
	Require(text.size() <= size_t(std::numeric_limits<int>::max()) &&
		MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0) > 0,
		"Evidence manifest is not valid UTF-8");
#endif
	return text;
}

void CheckDigest(AbstractStream &stream, const std::string &expected)
{
	std::string observed;
	Require(IsSha256(expected) && Sha256(stream, observed) && observed == expected, "Evidence artifact SHA-256 does not match its held bytes");
}

std::vector<InterfaceArtifactDigest> MatchReferences(const Json &references, const std::string &directory)
{
	std::set<std::pair<std::string, std::string>> seen;
	std::vector<InterfaceArtifactDigest> result;
	for (const Json &item : references.Elements()) {
		InterfaceArtifactDigest reference;
		reference.kind = item.Member("kind").String();
		reference.sha256 = item.Member("sha256").String();
		reference.version = item.Member("version").Number();
		const std::string file = RelativeFile(directory, item.Member("path").String());
		reference.resolved_path = file;
		Require(reference.version && !reference.kind.empty() && seen.emplace(reference.kind, file).second,
			"Evidence proof or fixture references are empty or repeated");
		FileStream stream;
		Require(stream.Open(file.c_str(), fmOpenRead | fmShareDenyWrite), "Cannot open a referenced evidence artifact");
		CheckDigest(stream, reference.sha256);
		result.push_back(std::move(reference));
	}
	return result;
}

uint32_t MatchImportedExport(const Json &callee, const SourceImport &import, const std::string &directory, const std::string &digest,
	InterfaceEvidenceMatch &match)
{
	Require(NormalizeImportModule(callee.Member("module").String()) == NormalizeImportModule(import.library),
		"Evidence callee module differs from the original PE import");
	if (import.by_ordinal)
		Require(callee.Member("ordinal").Number() == import.ordinal && !callee.object.count("import_name"), "Evidence callee ordinal differs from the original PE import");
	else
		Require(callee.Member("import_name").String() == import.name && !callee.object.count("ordinal"), "Evidence callee name differs from the original PE import");
	const std::string file = RelativeFile(directory, callee.Member("path").String());
	const uint32_t expected_rva = callee.Member("export_rva").Number();
	Require(NormalizeImportModule(os::ExtractFileName(file.c_str())) == NormalizeImportModule(import.library), "Evidence callee file name differs from the original PE import");
	PEFile image;
	Require(image.Open(file.c_str(), foRead | foHeaderOnly) == osSuccess && image.count() == 1 && image.stream(), "Cannot open the evidence callee PE");
	CheckDigest(*image.stream(), digest);
	auto *architecture = static_cast<PEArchitecture *>(image.item(0));
	const auto *exports = static_cast<const PEExportList *>(architecture->export_list());
	Require(architecture->type() == IMAGE_FILE_MACHINE_AMD64 && architecture->image_type() == itLibrary && exports,
		"Evidence callee has no Win64 DLL export table");
	size_t matches = 0;
	for (size_t index = 0; index < exports->count(); ++index) {
		const PEExport &entry = *exports->item(index);
		if (import.by_ordinal ? entry.ordinal() != import.ordinal : entry.name() != import.name)
			continue;
		const ISection *code = architecture->segment_list()->GetSectionByAddress(entry.address());
		Require(entry.forwarded_name().empty() && code && (code->memory_type() & mtExecutable) &&
			entry.address() >= code->address() && entry.address() - code->address() < code->physical_size() &&
			entry.address() >= architecture->image_base() && entry.address() - architecture->image_base() == expected_rva,
			"Evidence target does not match the actual executable callee export");
		++matches;
	}
	Require(matches == 1, "Evidence callee export is absent or ambiguous");
	const InterfaceArtifactDigest *pdb = nullptr;
	for (const InterfaceArtifactDigest &reference : match.proof_references) {
		if (reference.kind != "pdb-types")
			continue;
		Require(reference.version == 1 && !pdb, "Compiler type evidence has an unsupported or ambiguous PDB reference");
		pdb = &reference;
	}
	if (pdb && !match.has_compiler_signature) {
		std::string error;
		if (!ReadWin64PdbSignature(*architecture, pdb->resolved_path, pdb->sha256, expected_rva, match.compiler_signature, error,
			&match.compiler_callbacks))
			throw InvalidEvidence(error.c_str());
		match.has_compiler_signature = true;
		match.pdb_sha256 = pdb->sha256;
	}
	return expected_rva;
}

void MatchCallee(const Json &callee, const BoundCallTarget &target, const SourceAnalysis &source,
	const std::string &directory, InterfaceEvidenceMatch &match)
{
	const std::string &digest = callee.Member("sha256").String();
	if (target.transport == CallTransport::ImageRva) {
		Require(digest == source.input_sha256 && callee.Member("rva").Number() == target.edge_target_rva,
			"Evidence same-image callee does not match the original owned-code boundary");
		match.callee_rva = target.edge_target_rva;
	} else {
		match.callee_rva = MatchImportedExport(callee, target.import, directory, digest, match);
	}
	match.callee_sha256 = digest;
}

bool HasObservedCallback(const std::vector<Win64CallFrame> &frames, const BoundCallTarget &target, uint32_t call_rva, uint32_t callback_rva)
{
	return std::any_of(frames.begin(), frames.end(), [&](const Win64CallFrame &frame) {
		if (frame.call_rva != call_rva || frame.descriptor_id != target.descriptor_id)
			return false;
		return std::any_of(frame.arguments.begin(), frame.arguments.end(), [callback_rva](const Win64ArgumentWitness &argument) {
			return argument.origin == Win64ValueOrigin::PublicCodeAddress && argument.callback_entry_rva == callback_rva;
		});
	});
}

InterfaceEvidenceMatch MatchEvidence(const EvidenceReference &reference, const std::string &descriptor_id, const BoundCallback *callback,
	const std::string &project_directory, const SourceAnalysis &source, const InterfaceBindingPlan &bindings, const std::vector<Win64CallFrame> &frames)
{
	const std::string file = RelativeFile(project_directory, reference.file);
	FileStream stream;
	Require(stream.Open(file.c_str(), fmOpenRead | fmShareDenyWrite), "Cannot open the interface evidence manifest");
	const std::string text = ReadManifest(stream);
	std::string digest;
	Require(Sha256(text, digest) && digest == reference.sha256, "Interface evidence SHA-256 does not match its held bytes");
	const Json manifest = JsonReader(text).Parse();
	Require(manifest.Member("schema_version").Number() == 1, "Unsupported interface evidence schema version");
	const Json &subject = manifest.Member("subject");
	Require(subject.Member("descriptor_id").String() == descriptor_id && subject.Member("input_module_sha256").String() == source.input_sha256,
		"Evidence descriptor or input PE identity differs from the current build");
	if (callback)
		Require(subject.Member("callback_entry_rva").Number() == callback->entry_rva, "Evidence callback is not the frozen public entry");
	const auto &callsites = subject.Member("callsites").Elements();
	Require(!callsites.empty(), "Evidence has no original callsite subject");
	const std::string directory = os::ExtractFilePath(file.c_str());
	InterfaceEvidenceMatch match;
	match.descriptor_id = descriptor_id;
	match.manifest_sha256 = digest;
	match.proof_references = MatchReferences(manifest.Member("proof_refs"), directory);
	match.fixture_references = MatchReferences(manifest.Member("fixture_refs"), directory);
	std::set<uint32_t> seen;
	for (const Json &calls : callsites) {
		const uint32_t rva = calls.Member("source_rva").Number();
		Require(seen.insert(rva).second, "Evidence callsite subjects are repeated");
		const auto callsite = std::find_if(bindings.sites.begin(), bindings.sites.end(), [rva](const BoundCallSite &site) { return site.instruction_rva == rva; });
		const auto instruction = source.instructions.find(rva);
		Require(callsite != bindings.sites.end() && instruction != source.instructions.end() && !instruction->second.bytes.empty(),
			"Evidence does not select a bound original call instruction");
		std::string instruction_digest;
		const auto &bytes = instruction->second.bytes;
		Require(Sha256(std::string(reinterpret_cast<const char *>(bytes.data()), bytes.size()), instruction_digest) &&
			instruction_digest == calls.Member("instruction_sha256").String(), "Evidence callsite instruction digest differs from the original held PE");
		const Json &callee = subject.Member("callee");
		bool matched = false;
		for (const BoundCallTarget &target : callsite->targets) {
			if (callback ? !HasObservedCallback(frames, target, rva, callback->entry_rva) : target.descriptor_id != descriptor_id)
				continue;
			MatchCallee(callee, target, source, directory, match);
			matched = true;
		}
		Require(matched, "Evidence callsite does not use the declared interface");
		match.source_callsites.push_back(rva);
	}
	std::set<std::pair<std::string, uint32_t>> seen_claims;
	for (const Json &claim : manifest.Member("claims").Elements()) {
		const std::string &field = claim.Member("field").String();
		const std::string &value = claim.Member("value").String();
		const bool argument_claim = field == "StackBorrow" || field == "Access" || field == "Escape";
		const uint32_t index = claim.object.count("arg_index") ? claim.Member("arg_index").Number() : uint32_t(-1);
		Require(!field.empty() && !value.empty() && (!argument_claim || index != uint32_t(-1)) && seen_claims.emplace(field, index).second,
			"Evidence claim has an incomplete or ambiguous field and argument identity");
		match.claims.push_back({field, value, index});
		if (field == "StackBorrow") {
			const auto &range = claim.Member("original_range").Elements();
			Require(value == "relocatable-sync" && range.size() == 2 && range[0].Number() < range[1].Number() &&
				claim.Member("frame_base").String() == "rsp-at-call", "Evidence StackBorrow range has an invalid coordinate contract");
			const int64_t start = range[0].Number();
			const uint32_t size = range[1].Number() - range[0].Number();
			for (uint32_t rva : match.source_callsites) {
				const auto frame = std::find_if(frames.begin(), frames.end(), [&](const Win64CallFrame &candidate) {
					return candidate.call_rva == rva && candidate.descriptor_id == descriptor_id;
				});
				Require(frame != frames.end() && index < frame->arguments.size(), "Evidence StackBorrow has no matching original argument");
				const Win64ArgumentWitness &observed = frame->arguments[index];
				Require(observed.origin == Win64ValueOrigin::SourceStackAddress && observed.source_stack_extent == size &&
					observed.source_stack_offset - frame->stack_offset == start, "Evidence StackBorrow range differs from the original caller frame");
			}
		}
	}
	return match;
}

bool MatchDescriptorEvidence(const std::vector<EvidenceReference> &references, const std::string &id, const BoundCallback *callback,
	const std::string &project_directory, const SourceAnalysis &source, const InterfaceBindingPlan &bindings, const std::vector<Win64CallFrame> &frames,
	std::vector<InterfaceEvidenceMatch> &matches, ProjectError &error)
{
	for (const auto &reference : references) {
		try {
			matches.push_back(MatchEvidence(reference, id, callback, project_directory, source, bindings, frames));
		} catch (const InvalidEvidence &failure) {
			return Fail(error, reference.location, "interface-evidence-mismatch", failure.what(), id);
		} catch (const std::exception &) {
			return Fail(error, reference.location, "interface-evidence-mismatch", "Cannot read or validate interface evidence", id);
		}
	}
	return true;
}

} // namespace

bool MatchInterfaceEvidence(const ProjectConfig &project, const std::string &project_directory,
	const SourceAnalysis &source, const InterfaceBindingPlan &bindings, const std::vector<Win64CallFrame> &frames,
	std::vector<InterfaceEvidenceMatch> &matches, ProjectError &error)
{
	matches.clear();
	std::set<std::string> used_descriptors;
	for (const BoundCallSite &site : bindings.sites) {
		for (const BoundCallTarget &target : site.targets)
			used_descriptors.insert(target.descriptor_id);
	}
	for (const CallDescriptor &descriptor : project.interfaces.calls) {
		if (used_descriptors.count(descriptor.id) && !MatchDescriptorEvidence(descriptor.evidence, descriptor.id, nullptr, project_directory, source, bindings, frames, matches, error))
			return false;
	}
	for (const CallbackDescriptor &descriptor : project.interfaces.callbacks) {
		const auto callback = std::find_if(bindings.callbacks.begin(), bindings.callbacks.end(), [&](const BoundCallback &bound) { return bound.descriptor_id == descriptor.id; });
		if (callback != bindings.callbacks.end() && !MatchDescriptorEvidence(descriptor.evidence, descriptor.id, &*callback, project_directory, source, bindings, frames, matches, error))
			return false;
	}
	return true;
}

} // namespace regionvm
