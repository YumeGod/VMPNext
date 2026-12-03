#ifndef REGIONVM_PDB_SIGNATURE_H
#define REGIONVM_PDB_SIGNATURE_H

#include "regionvm_interfaces.h"

class PEArchitecture;

namespace regionvm {

bool ReadWin64PdbSignature(PEArchitecture &image, const std::string &path, const std::string &sha256,
	uint32_t export_rva, InterfaceSignature &signature, std::string &error);

} // namespace regionvm

#endif
