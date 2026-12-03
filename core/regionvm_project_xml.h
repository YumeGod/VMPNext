#ifndef REGIONVM_PROJECT_XML_H
#define REGIONVM_PROJECT_XML_H

#include <cstdint>
#include <initializer_list>
#include <string>

class TiXmlElement;

namespace regionvm {

struct SourceLocation {
	std::string path;
	int row = 0;
	int column = 0;
};

struct ProjectDiagnosticSource {
	std::string region_id;
	std::string effect;
	uint32_t rva = 0;
	uint16_t width = 0;
	bool has_rva = false;
};

struct ProjectError {
	SourceLocation location;
	std::string reason;
	std::string detail;
	std::string selector;
	ProjectDiagnosticSource source;
	std::string project_sha256;
	bool regionvm_request = false;
};

struct Selector {
	std::string map_address;
	bool has_index = false;
	uint32_t index = 0;
	uint32_t rva = 0;
	std::string raw;
	SourceLocation location;

	bool operator<(const Selector &other) const;
};

namespace project_xml {

SourceLocation Location(const TiXmlElement &node);
bool Fail(ProjectError &error, const SourceLocation &location, const std::string &reason,
	const std::string &detail, const std::string &selector = std::string());
bool Fail(ProjectError &error, const TiXmlElement &node, const std::string &reason,
	const std::string &detail, const std::string &selector = std::string());
bool ValidateAttributes(const TiXmlElement &node, std::initializer_list<const char *> names, ProjectError &error);
bool ValidateContent(const TiXmlElement &node, ProjectError &error);
bool ParseUnsigned(const char *text, uint32_t &value, uint32_t maximum = uint32_t(-1));
bool ParseRva(const char *text, uint32_t &rva);
std::string FormatRva(uint32_t rva);
bool ReadSelector(const TiXmlElement &node, Selector &selector, ProjectError &error);
void SaveSelector(TiXmlElement &node, const Selector &selector);

} // namespace project_xml
} // namespace regionvm

#endif
