#include "objects.h"
#include "inifile.h"
#include "osutils.h"
#include "regionvm_config.h"
#include "regionvm_report.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <memory>
#include <set>

namespace regionvm {
namespace {

const char *const config_attributes[] = { "VMBackend", "RegionVMProfile", "RegionVMSeed" };

bool IsXmlNameByte(char character)
{
	return (character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') ||
		(character >= '0' && character <= '9') || character == '_' || character == '-' ||
		character == '.' || character == ':' || static_cast<unsigned char>(character) >= 0x80;
}

bool IsXmlSpace(char character)
{
	return character == ' ' || character == '\t' || character == '\r' || character == '\n';
}

struct ProjectMarkup {
	bool has_regionvm = false;
	size_t invalid_attribute = std::string::npos;
	size_t invalid_reference = std::string::npos;
};

bool IsXmlCharacterReference(const std::string &text, size_t offset)
{
	const size_t begin = offset + 2;
	const size_t end = text.find_first_of(";<>\"'", begin);
	if (end == std::string::npos || text[end] != ';')
		return false;
	const std::string digits = text.substr(begin, end - begin);
	uint32_t codepoint;
	const bool parsed = text[begin] == 'x' ? project_xml::ParseRva(("0" + digits).c_str(), codepoint) :
		project_xml::ParseUnsigned(digits.c_str(), codepoint);
	return parsed && (codepoint == 9 || codepoint == 10 || codepoint == 13 ||
		(codepoint >= 0x20 && codepoint <= 0xd7ff) || (codepoint >= 0xe000 && codepoint <= 0xfffd) ||
		(codepoint >= 0x10000 && codepoint <= 0x10ffff));
}

bool IsXmlReference(const std::string &text, size_t offset)
{
	if (text[offset + 1] == '#')
		return IsXmlCharacterReference(text, offset);
	for (const char *entity : { "&amp;", "&lt;", "&gt;", "&quot;", "&apos;" }) {
		if (text.compare(offset, std::strlen(entity), entity) == 0)
			return true;
	}
	return false;
}

// Identify reserved project markers even when the XML parser stops earlier in the file.
ProjectMarkup InspectMarkup(const std::string &text)
{
	ProjectMarkup result;
	size_t start = 0;
	while (start < text.size()) {
		const size_t tag_start = text.find('<', start);
		if (result.invalid_reference == std::string::npos) {
			const size_t text_end = tag_start == std::string::npos ? text.size() : tag_start;
			for (size_t reference = start; reference < text_end; ++reference) {
				if (text[reference] == '&' && !IsXmlReference(text, reference)) {
					result.invalid_reference = reference;
					break;
				}
			}
		}
		if (tag_start == std::string::npos)
			break;
		start = tag_start;
		++start;
		const char *terminator = NULL;
		if (text.compare(start, 3, "!--") == 0)
			terminator = "-->";
		else if (text.compare(start, 8, "![CDATA[") == 0)
			terminator = "]]>";
		else if (text[start] == '?')
			terminator = "?>";
		if (terminator) {
			start = text.find(terminator, start);
			if (start == std::string::npos)
				break;
			start += std::strlen(terminator);
			continue;
		}

		size_t end = start;
		while (IsXmlNameByte(text[end]))
			++end;
		if (end == start)
			continue;
		const std::string tag = text.substr(start, end - start);
		result.has_regionvm |= tag == "RegionVMInterfaces" || tag == "Regions";
		while (text[end] && text[end] != '<' && text[end] != '>') {
			start = end;
			while (IsXmlNameByte(text[end]))
				++end;
			if (end == start) {
				++end;
				continue;
			}
			const std::string name = text.substr(start, end - start);
			while (IsXmlSpace(text[end]))
				++end;
			for (const char *attribute : config_attributes)
				result.has_regionvm |= name == attribute;
			if (text[end] != '=')
				continue;
			++end;
			while (IsXmlSpace(text[end]))
				++end;
			char quote = text[end];
			if (quote != '\'' && quote != '"') {
				if (result.invalid_attribute == std::string::npos)
					result.invalid_attribute = start;
				continue;
			}
			++end;
			while (text[end] && text[end] != '<' && text[end] != quote) {
				if (text[end] == '&' && !IsXmlReference(text, end)) {
					if (result.invalid_reference == std::string::npos)
						result.invalid_reference = end;
					if (result.invalid_attribute == std::string::npos && text[end + 1] == '#')
						result.invalid_attribute = end;
				}
				++end;
			}
			if (text[end] == '<' && result.invalid_attribute == std::string::npos)
				result.invalid_attribute = end;
			if (text[end] == quote)
				++end;
		}
		start = end;
	}
	return result;
}

SourceLocation TextLocation(const std::string &text, size_t offset)
{
	SourceLocation location;
	location.row = 1;
	location.column = 1;
	for (size_t index = 0; index < offset; ++index) {
		if (text[index] == '\n') {
			++location.row;
			location.column = 1;
		} else {
			++location.column;
		}
	}
	return location;
}

bool HasConfigAttribute(const TiXmlElement &element)
{
	for (const char *name : config_attributes) {
		if (element.Attribute(name))
			return true;
	}
	return false;
}

struct Declarations {
	bool found = false;
	const TiXmlElement *misplaced = NULL;
};

bool IsProtection(const TiXmlElement *element, const TiXmlElement *root)
{
	return element && element->Parent() == root && std::strcmp(element->Value(), "Protection") == 0;
}

void InspectDeclarations(const TiXmlNode &parent, const TiXmlElement *root, Declarations &declarations)
{
	for (const TiXmlElement *element = parent.FirstChildElement(); element; element = element->NextSiblingElement()) {
		const bool config_attribute = HasConfigAttribute(*element);
		const bool config_container = std::strcmp(element->Value(), "Regions") == 0 ||
			std::strcmp(element->Value(), "RegionVMInterfaces") == 0;
		declarations.found |= config_attribute || config_container;
		if (!declarations.misplaced && ((config_attribute && !IsProtection(element, root)) ||
			(config_container && !IsProtection(parent.ToElement(), root))))
			declarations.misplaced = element;
		InspectDeclarations(*element, root, declarations);
	}
}

bool ParseSeed(const TiXmlElement &node, ProjectConfig &config, ProjectError &error)
{
	const std::string *seed = node.Attribute(std::string("RegionVMSeed"));
	if (!seed || *seed == "random")
		return true;
	if (seed->size() == config.seed.size() * 2) {
		for (size_t index = 0; index < config.seed.size(); ++index) {
			const char high = (*seed)[index * 2];
			const char low = (*seed)[index * 2 + 1];
			const char byte[] = { '0', 'x', high, low, '\0' };
			uint32_t value;
			if (!high || !low || !project_xml::ParseRva(byte, value))
				return project_xml::Fail(error, node, "invalid-regionvm-seed", "RegionVMSeed must be random or 64 hexadecimal digits");
			config.seed[index] = static_cast<uint8_t>(value);
		}
		config.random_seed = false;
		return true;
	}
	return project_xml::Fail(error, node, "invalid-regionvm-seed", "RegionVMSeed must be random or 64 hexadecimal digits");
}

bool ParseRegions(const TiXmlElement &node, std::vector<Region> &regions, ProjectError &error)
{
	using namespace project_xml;
	error.region_declarations_available = true;
	error.parsed_members = 0;
	if (!ValidateAttributes(node, {}, error) || !ValidateContent(node, error))
		return false;

	std::set<std::string> region_ids;
	std::set<Selector> members;
	for (const TiXmlElement *region_node = node.FirstChildElement(); region_node;
		region_node = region_node->NextSiblingElement()) {
		if (std::strcmp(region_node->Value(), "Region") != 0)
			return Fail(error, *region_node, "unknown-element", "Expected a Region element");
		if (!ValidateAttributes(*region_node, { "Id" }, error) || !ValidateContent(*region_node, error))
			return false;

		Region region;
		region.location = Location(*region_node);
		const char *id = region_node->Attribute("Id");
		if (!id || !*id)
			return Fail(error, *region_node, "missing-region-id", "Region requires a nonempty Id");
		if (!region_ids.insert(id).second)
			return Fail(error, *region_node, "duplicate-region", "Duplicate Region Id", id);
		region.id = id;

		std::set<std::pair<uint32_t, std::string>> call_sites;
		for (const TiXmlElement *child = region_node->FirstChildElement(); child; child = child->NextSiblingElement()) {
			if (std::strcmp(child->Value(), "Member") == 0) {
				error.member_declaration = Location(*child);
				if (!ValidateAttributes(*child, { "MapAddress", "RVA", "Index" }, error) || !ValidateContent(*child, error))
					return false;
				if (child->FirstChildElement())
					return Fail(error, *child, "unknown-element", "Member cannot contain child elements");
				Selector member;
				if (!ReadSelector(*child, member, error))
					return false;
				++error.parsed_members;
				if (!members.insert(member).second)
					return Fail(error, *child, "duplicate-member", "Member selector has already been claimed", member.raw);
				region.members.push_back(member);
				error.member_declaration = {};
			} else if (std::strcmp(child->Value(), "CallSite") == 0) {
				CallSite site;
				if (!ParseCallSite(*child, site, error))
					return false;
				if (!call_sites.emplace(site.rva, site.descriptor).second)
					return Fail(error, *child, "duplicate-call-site", "CallSite already references this descriptor", site.descriptor);
				region.call_sites.push_back(site);
			} else {
				return Fail(error, *child, "unknown-element", "Expected a Member or CallSite element");
			}
		}
		if (region.members.empty())
			return Fail(error, *region_node, "empty-region", "Region requires at least one Member", region.id);
		regions.push_back(region);
	}
	return true;
}

bool ParseConfig(const TiXmlElement &root, ProjectConfig &config, ProjectError &error)
{
	using namespace project_xml;
	if (root.GetDocument()->RootElement() != &root || root.NextSiblingElement())
		return Fail(error, root, "invalid-project-xml", "Expected a single Document element");
	const TiXmlElement *node = root.FirstChildElement("Protection");
	if (!node)
		return Fail(error, root, "missing-protection", "Expected a Protection element");
	if (node->NextSiblingElement("Protection"))
		return Fail(error, *node->NextSiblingElement("Protection"), "duplicate-protection", "Expected one Protection element");

	const std::string *backend = node->Attribute(std::string("VMBackend"));
	const TiXmlElement *regions = node->FirstChildElement("Regions");
	const TiXmlElement *interfaces = node->FirstChildElement("RegionVMInterfaces");
	const std::string *profile = node->Attribute(std::string("RegionVMProfile"));
	if (!backend || *backend == "legacy") {
		if (profile || node->Attribute("RegionVMSeed") || regions || interfaces)
			return Fail(error, *node, "regionvm-config-with-legacy", "Regions, interfaces, profile and seed require VMBackend=regionvm");
		return true;
	}
	if (*backend != "regionvm")
		return Fail(error, *node, "invalid-vm-backend", "VMBackend must be legacy or regionvm");
	config.backend = Backend::RegionVM;
	if (profile && *profile != "max")
		return Fail(error, *node, "invalid-regionvm-profile", "RegionVMProfile must be max");
	if (!ParseSeed(*node, config, error))
		return false;
	if (regions) {
		if (regions->NextSiblingElement("Regions"))
			return Fail(error, *regions->NextSiblingElement("Regions"), "duplicate-regions", "Expected at most one Regions element");
		if (!ParseRegions(*regions, config.regions, error))
			return false;
	}
	if (interfaces) {
		if (interfaces->NextSiblingElement("RegionVMInterfaces"))
			return Fail(error, *interfaces->NextSiblingElement("RegionVMInterfaces"), "duplicate-interface-table", "Expected at most one RegionVMInterfaces element");
		if (!ParseInterfaceTable(*interfaces, config.interfaces, error))
			return false;
		config.has_interfaces = true;
	}
	return ValidateInterfaceReferences(config.interfaces, config.regions, error);
}

enum class ReadResult { Read, Other, Failed };

ReadResult ReadProjectText(const std::string &path, ProjectLookup lookup, std::string &text)
{
#ifdef VMP_GNU
	std::FILE *handle = std::fopen(path.c_str(), "rb");
	const int open_error = errno;
#else
	std::FILE *handle = NULL;
	const int open_error = _wfopen_s(&handle, os::FromUTF8(path).c_str(), L"rb");
#endif
	if (!handle) {
		if (lookup == ProjectLookup::Input || (lookup == ProjectLookup::Associated && open_error == ENOENT))
			return ReadResult::Other;
		return ReadResult::Failed;
	}
	std::unique_ptr<std::FILE, int (*)(std::FILE *)> file(handle, std::fclose);
	char buffer[4096];
	size_t count = std::fread(buffer, 1, sizeof(buffer), file.get());
	if (lookup == ProjectLookup::Input && count >= 2 && buffer[0] == 'M' && buffer[1] == 'Z')
		return ReadResult::Other;
	while (count) {
		text.append(buffer, count);
		count = std::fread(buffer, 1, sizeof(buffer), file.get());
	}
	return std::ferror(file.get()) ? ReadResult::Failed : ReadResult::Read;
}

bool HasIniRegionConfig(const IniFile &ini)
{
	for (const char *section : { "ProjectInfo", "Protection", "Procedures" }) {
		for (const std::string &key : ini.ReadSection(section)) {
			for (const char *attribute : config_attributes) {
				if (_strcmpi(key.c_str(), attribute) == 0)
					return true;
			}
		}
	}
	return !ini.ReadSection("Regions").empty() || !ini.ReadSection("RegionVMInterfaces").empty() ||
		!ini.ReadSection("RegionVM").empty();
}

void NormalizeNewlines(std::string &text)
{
	size_t output = 0;
	for (size_t input = 0; input < text.size(); ++input) {
		char character = text[input];
		if (character == '\r') {
			character = '\n';
			if (input + 1 < text.size() && text[input + 1] == '\n')
				++input;
		}
		text[output++] = character;
	}
	text.resize(output);
}

std::string FormatSeed(const ProjectConfig &config)
{
	if (config.random_seed)
		return "random";
	const char *digits = "0123456789abcdef";
	std::string seed;
	for (uint8_t byte : config.seed) {
		seed += digits[byte >> 4];
		seed += digits[byte & 15];
	}
	return seed;
}

} // namespace

ProjectFormat ReadProject(const std::string &path, ProjectLookup lookup, TiXmlDocument &document,
	ProjectConfig &config, std::string &input_name, ProjectError &error)
{
	using namespace project_xml;
	std::string text;
	ReadResult result = ReadProjectText(path, lookup, text);
	if (result == ReadResult::Other)
		return ProjectFormat::Other;
	if (result == ReadResult::Failed) {
		Fail(error, SourceLocation(), "project-read-failed", "Unable to read the project file");
		return ProjectFormat::Error;
	}

	std::string project_sha256;
#ifdef _WIN32
	const bool project_hashed = Sha256(text, project_sha256);
#endif
	NormalizeNewlines(text);
	const auto parse_document = [&document, &text](TiXmlEncoding encoding) {
		document.Clear();
		const char *end = document.Parse(text.c_str(), NULL, encoding);
		return !document.Error() && (!end || !*end) && text.find('\0') == std::string::npos;
	};
	bool well_formed = parse_document(TIXML_DEFAULT_ENCODING);
	const TiXmlElement *root = document.FirstChildElement("Document");
	Declarations declarations;
	InspectDeclarations(document, root, declarations);
	const ProjectMarkup markup = (declarations.found || lookup != ProjectLookup::Input) ? InspectMarkup(text) : ProjectMarkup();
	error.regionvm_request = declarations.found || (!well_formed && markup.has_regionvm);
	if (error.regionvm_request)
		error.project_sha256 = project_sha256;
	if ((declarations.found || markup.has_regionvm) && markup.invalid_reference != std::string::npos) {
		Fail(error, TextLocation(text, markup.invalid_reference), "invalid-project-xml", "Expected a predefined XML entity or a valid character reference");
		return ProjectFormat::Error;
	}
	if (well_formed && root && declarations.found) {
		// XML defaults to UTF-8 without a declaration. TinyXML's automatic encoding decodes numeric references as one byte in that case.
		well_formed = parse_document(TIXML_ENCODING_UTF8);
		root = document.FirstChildElement("Document");
		declarations = Declarations();
		InspectDeclarations(document, root, declarations);
	}

	if (well_formed && root) {
		if ((declarations.found || lookup == ProjectLookup::Explicit) && markup.invalid_attribute != std::string::npos) {
			Fail(error, TextLocation(text, markup.invalid_attribute), "invalid-project-xml", "Expected a quoted attribute with valid XML characters");
			return ProjectFormat::Error;
		}
		if (declarations.misplaced) {
			Fail(error, *declarations.misplaced, "misplaced-regionvm-config", "RegionVM configuration must be inside Document/Protection");
			return ProjectFormat::Error;
		}
		ProjectConfig candidate;
		if (declarations.found && !ParseConfig(*root, candidate, error))
			return ProjectFormat::Error;
		if (candidate.backend == Backend::RegionVM) {
#ifdef _WIN32
			if (!project_hashed) {
				Fail(error, *root, "regionvm-project-digest-failed", "Unable to hash the XML bytes read by the project loader");
				return ProjectFormat::Error;
			}
#endif
			candidate.source_sha256 = project_sha256;
		}
		config = candidate;
		if (const TiXmlElement *protection = root->FirstChildElement("Protection"))
			protection->QueryStringAttribute("InputFileName", &input_name);
		return ProjectFormat::Xml;
	}

	if (declarations.found || markup.has_regionvm) {
		SourceLocation location;
		location.row = document.ErrorRow();
		location.column = document.ErrorCol();
		location.path = "/Document/Protection";
		Fail(error, location, "invalid-project-xml", document.Error() ? document.ErrorDesc() : "Expected valid Document/Protection XML");
		return ProjectFormat::Error;
	}
	const std::string absolute_path = os::CombinePaths(os::GetCurrentPath().c_str(), path.c_str());
	IniFile ini(absolute_path.c_str());
	const bool is_ini = !ini.ReadSection("ProjectInfo").empty();
	if (is_ini && HasIniRegionConfig(ini)) {
		error.regionvm_request = true;
		SourceLocation location;
		location.path = "[ProjectInfo]";
		Fail(error, location, "regionvm-requires-xml", "RegionVM declarations require an XML project");
		return ProjectFormat::Error;
	}
	if (is_ini) {
		input_name = ini.ReadString("ProjectInfo", "InputFileName");
		return ProjectFormat::Ini;
	}
	if (lookup != ProjectLookup::Input) {
		SourceLocation location;
		location.row = document.ErrorRow();
		location.column = document.ErrorCol();
		location.path = "/Document";
		Fail(error, location, "invalid-project-xml", document.Error() ? document.ErrorDesc() : "Expected a Document element or a legacy INI project");
		return ProjectFormat::Error;
	}
	return ProjectFormat::Other;
}

void SaveProjectConfig(TiXmlElement &protection, const ProjectConfig &config)
{
	for (const char *attribute : config_attributes)
		protection.RemoveAttribute(attribute);
	for (const char *name : { "Regions", "RegionVMInterfaces" }) {
		while (TiXmlElement *old_node = protection.FirstChildElement(name))
			protection.RemoveChild(old_node);
	}
	if (config.backend == Backend::Legacy)
		return;

	protection.SetAttribute("VMBackend", "regionvm");
	protection.SetAttribute("RegionVMProfile", "max");
	protection.SetAttribute("RegionVMSeed", FormatSeed(config));
	if (!config.regions.empty()) {
		TiXmlElement *regions = new TiXmlElement("Regions");
		protection.LinkEndChild(regions);
		for (const Region &region : config.regions) {
			TiXmlElement *node = new TiXmlElement("Region");
			regions->LinkEndChild(node);
			node->SetAttribute("Id", region.id);
			for (const Selector &selector : region.members) {
				TiXmlElement *member = new TiXmlElement("Member");
				node->LinkEndChild(member);
				project_xml::SaveSelector(*member, selector);
			}
			for (const CallSite &site : region.call_sites) {
				TiXmlElement *call_site = new TiXmlElement("CallSite");
				node->LinkEndChild(call_site);
				SaveCallSite(*call_site, site);
			}
		}
	}
	if (config.has_interfaces) {
		TiXmlElement *interfaces = new TiXmlElement("RegionVMInterfaces");
		protection.LinkEndChild(interfaces);
		SaveInterfaceTable(*interfaces, config.interfaces);
	}
}

} // namespace regionvm
