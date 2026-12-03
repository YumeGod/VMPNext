#ifndef REGIONVM_CONFIG_H
#define REGIONVM_CONFIG_H

#include "regionvm_interfaces.h"

#include <array>

class TiXmlDocument;

namespace regionvm {

enum class Backend { Legacy, RegionVM };
enum class ProjectLookup { Input, Associated, Explicit };
enum class ProjectFormat { Other, Xml, Ini, Error };

struct ProjectConfig {
	Backend backend = Backend::Legacy;
	bool random_seed = true;
	std::array<uint8_t, 32> seed = {};
	std::string source_sha256;
	std::vector<Region> regions;
	bool has_interfaces = false;
	InterfaceTable interfaces;
};

ProjectFormat ReadProject(const std::string &path, ProjectLookup lookup, TiXmlDocument &document,
	ProjectConfig &config, std::string &input_name, ProjectError &error);
void SaveProjectConfig(TiXmlElement &protection, const ProjectConfig &config);

} // namespace regionvm

#endif
