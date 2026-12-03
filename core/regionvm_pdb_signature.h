#ifndef REGIONVM_PDB_SIGNATURE_H
#define REGIONVM_PDB_SIGNATURE_H

#include "regionvm_interfaces.h"

class PEArchitecture;

namespace regionvm {

struct CompilerCallbackSignature {
	uint32_t argument = 0;
	InterfaceSignature signature;
};

bool ReadWin64PdbSignature(PEArchitecture &image, const std::string &path, const std::string &sha256,
	uint32_t entry_rva, InterfaceSignature &signature, std::string &error,
	std::vector<CompilerCallbackSignature> *callbacks = nullptr);

} // namespace regionvm

#endif
