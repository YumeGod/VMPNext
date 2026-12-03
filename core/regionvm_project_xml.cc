#include "regionvm_project_xml.h"
#include <cassert>
#include "../third-party/tinyxml/tinyxml.h"

#include <cstdio>
#include <cstring>
#include <tuple>

namespace regionvm {

bool Selector::operator<(const Selector &other) const
{
	return std::tie(map_address, has_index, index, rva) <
		std::tie(other.map_address, other.has_index, other.index, other.rva);
}

namespace project_xml {

SourceLocation Location(const TiXmlElement &node)
{
	SourceLocation location;
	location.row = node.Row();
	location.column = node.Column();
	for (const TiXmlNode *ancestor = &node; ancestor && ancestor->ToElement(); ancestor = ancestor->Parent())
		location.path.insert(0, std::string("/") + ancestor->Value());
	return location;
}

bool Fail(ProjectError &error, const SourceLocation &location, const std::string &reason,
	const std::string &detail, const std::string &selector)
{
	error.location = location;
	error.reason = reason;
	error.detail = detail;
	error.selector = selector;
	return false;
}

bool Fail(ProjectError &error, const TiXmlElement &node, const std::string &reason,
	const std::string &detail, const std::string &selector)
{
	return Fail(error, Location(node), reason, detail, selector);
}

bool ValidateAttributes(const TiXmlElement &node, std::initializer_list<const char *> names, ProjectError &error)
{
	for (const TiXmlAttribute *attribute = node.FirstAttribute(); attribute; attribute = attribute->Next()) {
		bool known = false;
		for (const char *name : names) {
			if (std::strcmp(attribute->Name(), name) == 0) {
				known = true;
				break;
			}
		}
		if (!known)
			return Fail(error, node, "unknown-attribute", std::string("Unexpected attribute ") + attribute->Name());
		for (char value : attribute->ValueStr()) {
			if (static_cast<unsigned char>(value) < ' ' && value != '\t' && value != '\r' && value != '\n')
				return Fail(error, node, "invalid-project-xml", std::string("Invalid XML character in attribute ") + attribute->Name());
		}
	}
	return true;
}

bool ValidateContent(const TiXmlElement &node, ProjectError &error)
{
	for (const TiXmlNode *child = node.FirstChild(); child; child = child->NextSibling()) {
		if (child->ToElement() || child->ToComment())
			continue;
		if (child->ToText() && std::strspn(child->Value(), " \t\r\n") == std::strlen(child->Value()))
			continue;
		return Fail(error, node, "unexpected-content", "Expected project elements without text");
	}
	return true;
}

static bool ParseDigits(const char *text, uint32_t base, uint32_t maximum, uint32_t &value)
{
	if (!text || !*text)
		return false;

	uint64_t number = 0;
	for (const char *character = text; *character; ++character) {
		uint32_t digit;
		if (*character >= '0' && *character <= '9')
			digit = *character - '0';
		else if (*character >= 'a' && *character <= 'f')
			digit = *character - 'a' + 10;
		else if (*character >= 'A' && *character <= 'F')
			digit = *character - 'A' + 10;
		else
			return false;
		number = number * base + digit;
		if (digit >= base || number > maximum)
			return false;
	}
	value = static_cast<uint32_t>(number);
	return true;
}

bool ParseUnsigned(const char *text, uint32_t &value, uint32_t maximum)
{
	return ParseDigits(text, 10, maximum, value);
}

bool ParseRva(const char *text, uint32_t &rva)
{
	return text && text[0] == '0' && text[1] == 'x' && ParseDigits(text + 2, 16, uint32_t(-1), rva);
}

std::string FormatRva(uint32_t rva)
{
	char text[11];
	std::snprintf(text, sizeof(text), "0x%x", static_cast<unsigned int>(rva));
	return text;
}

Selector CaptureSelector(const TiXmlElement &node)
{
	const char *name = node.Attribute("MapAddress");
	const char *rva = node.Attribute("RVA");
	const char *index = node.Attribute("Index");
	Selector parsed;
	parsed.location = Location(node);
	if (name) {
		parsed.map_address = name;
		parsed.raw = std::string("MapAddress=") + name;
	}
	if (rva) {
		if (!parsed.raw.empty())
			parsed.raw += ", ";
		parsed.raw += std::string("RVA=") + rva;
	}
	if (index) {
		if (!parsed.raw.empty())
			parsed.raw += ", ";
		parsed.raw += std::string("Index=") + index;
	}
	return parsed;
}

bool ReadSelector(const TiXmlElement &node, Selector &selector, ProjectError &error)
{
	const char *name = node.Attribute("MapAddress");
	const char *rva = node.Attribute("RVA");
	const char *index = node.Attribute("Index");
	Selector parsed = CaptureSelector(node);
	if ((!name && !rva) || (name && rva) || (name && !*name) || (rva && index))
		return Fail(error, parsed.location, "invalid-selector", "Expected exactly one MapAddress or RVA and Index only with MapAddress", parsed.raw);
	if (name) {
		parsed.has_index = index != NULL;
		if (index && !ParseUnsigned(index, parsed.index))
			return Fail(error, parsed.location, "invalid-selector", "Index must be a zero-based decimal integer", parsed.raw);
	} else if (!ParseRva(rva, parsed.rva)) {
		return Fail(error, parsed.location, "invalid-selector", "RVA must be a 0x-prefixed uint32 hexadecimal integer", parsed.raw);
	}

	selector = parsed;
	return true;
}

void SaveSelector(TiXmlElement &node, const Selector &selector)
{
	if (selector.map_address.empty()) {
		node.SetAttribute("RVA", FormatRva(selector.rva));
	} else {
		node.SetAttribute("MapAddress", selector.map_address);
		if (selector.has_index)
			node.SetAttribute("Index", std::to_string(selector.index));
	}
}

} // namespace project_xml
} // namespace regionvm
