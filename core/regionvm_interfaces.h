#ifndef REGIONVM_INTERFACES_H
#define REGIONVM_INTERFACES_H

#include "regionvm_project_xml.h"

#include <vector>

namespace regionvm {

enum class InterfaceAbi { Win64 };
enum class InterfaceType { Void, I8, U8, I16, U16, I32, U32, I64, U64, F32, F64, Pointer, FunctionPointer };
enum class MemoryAccess { Unknown, NoAccess, Read, Write, ReadWrite };
enum class EffectPossibility { Unknown, May, Never };
enum class CallbackLifetime { Unknown, Call, Module };
enum class ExternalTargetKind { CallSite, ImportName, ImportOrdinal, Rva };

struct InterfaceArgument {
	InterfaceType type = InterfaceType::Void;
	uint32_t bytes = 0;
	uint32_t alignment = 0;
	MemoryAccess access = MemoryAccess::Unknown;
	EffectPossibility escape = EffectPossibility::Unknown;
	bool relocatable_sync_borrow = false;
	std::string callback;
	SourceLocation location;
};

struct InterfaceSignature {
	InterfaceAbi abi = InterfaceAbi::Win64;
	InterfaceType returns = InterfaceType::Void;
	bool var_args = false;
	uint32_t fixed_count = 0;
	uint32_t sret_bytes = 0;
	std::vector<InterfaceArgument> arguments;
};

struct ExternalTarget {
	ExternalTargetKind kind = ExternalTargetKind::CallSite;
	std::string dll;
	std::string name;
	uint16_t ordinal = 0;
	uint32_t rva = 0;
};

struct EvidenceReference {
	std::string file;
	std::string sha256;
	SourceLocation location;
};

struct CallDescriptor {
	std::string id;
	InterfaceSignature signature;
	ExternalTarget target;
	MemoryAccess memory = MemoryAccess::Unknown;
	EffectPossibility fault = EffectPossibility::Unknown;
	EffectPossibility unwind = EffectPossibility::Unknown;
	EffectPossibility reenter = EffectPossibility::Unknown;
	std::vector<EvidenceReference> evidence;
	SourceLocation location;
};

struct CallbackDescriptor {
	std::string id;
	std::string region;
	Selector entry;
	InterfaceSignature signature;
	CallbackLifetime lifetime = CallbackLifetime::Unknown;
	std::vector<EvidenceReference> evidence;
	SourceLocation location;
};

struct InterfaceTable {
	std::vector<CallDescriptor> calls;
	std::vector<CallbackDescriptor> callbacks;
};

struct CallSite {
	uint32_t rva = 0;
	std::string descriptor;
	std::string raw;
	std::vector<InterfaceArgument> arguments;
	SourceLocation location;
};

struct Region {
	std::string id;
	std::vector<Selector> members;
	std::vector<CallSite> call_sites;
	SourceLocation location;
};

bool ParseInterfaceTable(const TiXmlElement &node, InterfaceTable &table, ProjectError &error);
void SaveInterfaceTable(TiXmlElement &node, const InterfaceTable &table);
bool ParseCallSite(const TiXmlElement &node, CallSite &site, ProjectError &error);
void SaveCallSite(TiXmlElement &node, const CallSite &site);
bool ValidateInterfaceReferences(const InterfaceTable &table, const std::vector<Region> &regions, ProjectError &error);
void RebaseEvidencePaths(InterfaceTable &table, const std::string &old_directory, const std::string &new_directory);

} // namespace regionvm

#endif
