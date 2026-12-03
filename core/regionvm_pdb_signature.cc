#include "precompiled.h"
#include "regionvm_pdb_signature.h"

#ifdef _WIN32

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

#include <dbghelp.h>

#include <array>
#include <cstring>
#include <limits>
#include <mutex>

#pragma comment(lib, "dbghelp.lib")

namespace regionvm {
namespace {

struct CodeViewIdentity {
	char signature[4];
	GUID guid;
	DWORD age;
};

bool ReadCodeViewIdentity(PEArchitecture &image, CodeViewIdentity &identity)
{
	const auto *directory = image.command_list()->GetCommandByType(IMAGE_DIRECTORY_ENTRY_DEBUG);
	if (!directory || !directory->size() || directory->size() % sizeof(IMAGE_DEBUG_DIRECTORY) || !image.AddressSeek(directory->address()))
		return false;
	AbstractStream &stream = *image.owner()->stream();
	const uint64_t file_size = stream.Size();
	if (stream.Tell() > file_size || directory->size() > file_size - stream.Tell())
		return false;
	std::vector<IMAGE_DEBUG_DIRECTORY> entries(directory->size() / sizeof(IMAGE_DEBUG_DIRECTORY));
	if (stream.Read(entries.data(), directory->size()) != directory->size())
		return false;
	bool found = false;
	for (const IMAGE_DEBUG_DIRECTORY &entry : entries) {
		if (entry.Type != IMAGE_DEBUG_TYPE_CODEVIEW || entry.SizeOfData < sizeof(CodeViewIdentity) ||
			uint64_t(entry.PointerToRawData) + entry.SizeOfData > file_size)
			continue;
		CodeViewIdentity candidate{};
		if (!image.AddressSeek(image.image_base() + entry.AddressOfRawData) || stream.Tell() != entry.PointerToRawData ||
			stream.Read(&candidate, sizeof(candidate)) != sizeof(candidate) || std::memcmp(candidate.signature, "RSDS", 4) != 0)
			continue;
		if (found && (std::memcmp(&identity.guid, &candidate.guid, sizeof(candidate.guid)) != 0 || identity.age != candidate.age))
			return false;
		identity = candidate;
		found = true;
	}
	return found;
}

DWORD GetImageSpan(const PEArchitecture &image)
{
	uint64_t span = 0;
	const ISectionList *sections = image.segment_list();
	for (size_t index = 0; index < sections->count(); ++index) {
		const ISection &entry = *sections->item(index);
		if (entry.address() < image.image_base())
			continue;
		if (entry.address() - image.image_base() > std::numeric_limits<DWORD>::max() ||
			entry.size() > std::numeric_limits<DWORD>::max())
			return 0;
		span = std::max(span, entry.address() - image.image_base() + entry.size());
	}
	return span <= std::numeric_limits<DWORD>::max() ? static_cast<DWORD>(span) : 0;
}

class OpenPdb {
public:
	explicit OpenPdb(const std::wstring &path) : file_(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
		OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)) {}
	~OpenPdb() { if (file_ != INVALID_HANDLE_VALUE) CloseHandle(file_); }
	HANDLE file() const { return file_; }
private:
	HANDLE file_;
};

std::mutex dbghelp_mutex;

class SymbolSession {
public:
	SymbolSession() : lock_(dbghelp_mutex), prior_options_(SymGetOptions()) {}
	~SymbolSession();
	bool Load(HANDLE pdb, const std::wstring &path, DWORD span, const CodeViewIdentity &identity, std::string &error);
	bool ReadSignature(uint32_t rva, InterfaceSignature &signature, std::vector<CompilerCallbackSignature> *callbacks,
		std::string &error) const;
private:
	bool Query(ULONG type, IMAGEHLP_SYMBOL_TYPE_INFO query, void *value) const
	{
		return SymGetTypeInfo(session_, base_, type, query, value) != FALSE;
	}
	bool PeelTypedef(ULONG &index, DWORD &tag) const;
	bool ReadType(ULONG index, InterfaceType &type, ULONG *pointed_procedure = nullptr) const;
	bool PlainStructureSize(ULONG type, DWORD64 &bytes) const;
	bool ReadReturnType(ULONG type, InterfaceSignature &signature, std::string *error) const;
	bool ReadProcedure(ULONG procedure, InterfaceSignature &signature, std::vector<CompilerCallbackSignature> *callbacks,
		std::string *error = nullptr) const;
	std::unique_lock<std::mutex> lock_;
	DWORD prior_options_;
	HANDLE session_ = nullptr;
	bool initialized_ = false;
	DWORD64 base_ = 0;
};

SymbolSession::~SymbolSession()
{
	if (initialized_)
		SymCleanup(session_);
	if (session_)
		CloseHandle(session_);
	SymSetOptions(prior_options_);
}

bool SymbolSession::Load(HANDLE pdb, const std::wstring &path, DWORD span, const CodeViewIdentity &identity, std::string &error)
{
	if (!span || !DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &session_, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
		error = "Cannot establish a compiler type reader for the callee image span";
		return false;
	}
	SymSetOptions(SYMOPT_EXACT_SYMBOLS | SYMOPT_FAIL_CRITICAL_ERRORS | SYMOPT_NO_PROMPTS | SYMOPT_IGNORE_NT_SYMPATH);
	initialized_ = SymInitializeW(session_, L"", FALSE) != FALSE;
	if (!initialized_) {
		error = "Cannot initialize the compiler type reader";
		return false;
	}
	base_ = SymLoadModuleExW(session_, pdb, path.c_str(), nullptr, 0x10000000, span, nullptr, 0);
	IMAGEHLP_MODULEW64 module{};
	module.SizeOfStruct = sizeof(module);
	if (!base_ || !SymGetModuleInfoW64(session_, base_, &module)) {
		error = "Cannot read loaded compiler PDB module information";
		return false;
	}
	// DbgHelp has no executable to match against when the loaded module is
	// an explicit PDB. Compare its actual GUID and age with the held PE.
	if (std::memcmp(&module.PdbSig70, &identity.guid, sizeof(identity.guid)) != 0 || module.PdbAge != identity.age) {
		error = "Compiler PDB does not match the callee PE RSDS identity";
		return false;
	}
	return true;
}

// DbgHelp exposes CodeView's SymTagEnum and BasicType values even when the
// separate DIA SDK headers are not installed on the build machine.
enum CodeViewTag : DWORD {
	Function = 5, Data = 7, UserDefinedType = 11, FunctionType = 13, PointerType = 14,
	BaseType = 16, Typedef = 17, FunctionArgument = 20
};

bool SymbolSession::PeelTypedef(ULONG &index, DWORD &tag) const
{
	for (unsigned nesting = 0; nesting < 16; ++nesting) {
		if (!index || !Query(index, TI_GET_SYMTAG, &tag))
			return false;
		if (tag != Typedef)
			return true;
		if (!Query(index, TI_GET_TYPEID, &index))
			return false;
	}
	return false;
}

bool SymbolSession::ReadType(ULONG index, InterfaceType &type, ULONG *pointed_procedure) const
{
	DWORD tag = 0;
	if (!PeelTypedef(index, tag))
		return false;
	DWORD64 bytes = 0;
	if (!Query(index, TI_GET_LENGTH, &bytes))
		return false;
	if (tag == PointerType) {
		DWORD pointed = 0;
		DWORD pointed_tag = 0;
		BOOL reference = FALSE;
		if (bytes != 8 || (Query(index, TI_GET_IS_REFERENCE, &reference) && reference) ||
			!Query(index, TI_GET_TYPEID, &pointed) || !PeelTypedef(pointed, pointed_tag))
			return false;
		type = pointed_tag == FunctionType ? InterfaceType::FunctionPointer : InterfaceType::Pointer;
		if (pointed_procedure && type == InterfaceType::FunctionPointer)
			*pointed_procedure = pointed;
		return true;
	}
	DWORD basic = 0;
	if (tag != BaseType || !Query(index, TI_GET_BASETYPE, &basic))
		return false;
	if (basic == 1 && !bytes) {
		type = InterfaceType::Void;
		return true;
	}
	if (basic == 8 && (bytes == 4 || bytes == 8)) {
		type = bytes == 4 ? InterfaceType::F32 : InterfaceType::F64;
		return true;
	}
	const bool signed_integer = basic == 6 || basic == 13;
	if (!signed_integer && basic != 7 && basic != 14)
		return false;
	switch (bytes) {
	case 1: type = signed_integer ? InterfaceType::I8 : InterfaceType::U8; return true;
	case 2: type = signed_integer ? InterfaceType::I16 : InterfaceType::U16; return true;
	case 4: type = signed_integer ? InterfaceType::I32 : InterfaceType::U32; return true;
	case 8: type = signed_integer ? InterfaceType::I64 : InterfaceType::U64; return true;
	default: return false;
	}
}

bool SymbolSession::PlainStructureSize(ULONG type, DWORD64 &bytes) const
{
	constexpr DWORD udt_struct = 0;
	constexpr DWORD data_member = 7;
	DWORD kind = 0, fields = 0;
	if (!Query(type, TI_GET_UDTKIND, &kind) || kind != udt_struct || !Query(type, TI_GET_LENGTH, &bytes) ||
		!bytes || bytes > std::numeric_limits<uint32_t>::max() || !Query(type, TI_GET_CHILDRENCOUNT, &fields) ||
		!fields || fields > bytes || fields > std::numeric_limits<uint16_t>::max())
		return false;
	std::vector<ULONG> storage(2 + fields);
	auto *children = reinterpret_cast<TI_FINDCHILDREN_PARAMS *>(storage.data());
	children->Count = fields;
	if (!Query(type, TI_FINDCHILDREN, children))
		return false;
	uint64_t end = 0;
	for (DWORD index = 0; index < fields; ++index) {
		const ULONG field = children->ChildId[index];
		DWORD tag = 0, offset = 0, field_type = 0, bit_position = 0;
		DWORD64 width = 0;
		InterfaceType scalar = InterfaceType::Void;
		if (!Query(field, TI_GET_SYMTAG, &tag) || tag != Data || !Query(field, TI_GET_DATAKIND, &kind) || kind != data_member ||
			Query(field, TI_GET_BITPOSITION, &bit_position) || !Query(field, TI_GET_OFFSET, &offset) || offset < end || offset > bytes ||
			!Query(field, TI_GET_TYPEID, &field_type) || !ReadType(field_type, scalar) || scalar == InterfaceType::Void ||
			scalar == InterfaceType::Pointer || scalar == InterfaceType::FunctionPointer ||
			!Query(field_type, TI_GET_LENGTH, &width) || !width || width > bytes - offset)
			return false;
		end = offset + width;
	}
	return true;
}

bool SymbolSession::ReadReturnType(ULONG type, InterfaceSignature &signature, std::string *error) const
{
	if (ReadType(type, signature.returns))
		return true;
	DWORD tag = 0;
	if (!PeelTypedef(type, tag) || tag != UserDefinedType)
		return false;
	DWORD64 bytes = 0;
	if (!PlainStructureSize(type, bytes)) {
		if (error)
			*error = "Compiler PDB aggregate return is outside the supported plain C struct shapes";
		return false;
	}
	if (bytes <= 8) {
		if (error)
			*error = (bytes & (bytes - 1)) ? "Small aggregate return is outside the supported hidden-buffer sizes" :
				"Compiler PDB small struct is returned in a register, outside hidden-buffer support";
		return false;
	}
	signature.returns = InterfaceType::Pointer;
	signature.sret_bytes = static_cast<uint32_t>(bytes);
	return true;
}

bool SymbolSession::ReadSignature(uint32_t rva, InterfaceSignature &signature, std::vector<CompilerCallbackSignature> *callbacks,
	std::string &error) const
{
	alignas(SYMBOL_INFO) std::array<char, sizeof(SYMBOL_INFO) + MAX_SYM_NAME> storage{};
	auto *symbol = reinterpret_cast<SYMBOL_INFO *>(storage.data());
	symbol->SizeOfStruct = sizeof(SYMBOL_INFO);
	symbol->MaxNameLen = MAX_SYM_NAME;
	DWORD64 displacement = 0;
	if (!SymFromAddr(session_, base_ + rva, &displacement, symbol) || displacement || symbol->Tag != Function || !symbol->TypeIndex)
		return false;
	return ReadProcedure(symbol->TypeIndex, signature, callbacks, &error);
}

bool SymbolSession::ReadProcedure(ULONG procedure, InterfaceSignature &signature, std::vector<CompilerCallbackSignature> *callbacks,
	std::string *error) const
{
	DWORD tag = 0, convention = 0, return_type = 0, number_of_parameters = 0, number_of_children = 0;
	InterfaceSignature result;
	std::vector<CompilerCallbackSignature> callback_types;
	if (!Query(procedure, TI_GET_SYMTAG, &tag) || tag != FunctionType ||
		!Query(procedure, TI_GET_CALLING_CONVENTION, &convention) || convention != 0 ||
		!Query(procedure, TI_GET_TYPEID, &return_type) || !ReadReturnType(return_type, result, error) ||
		!Query(procedure, TI_GET_COUNT, &number_of_parameters) || !Query(procedure, TI_GET_CHILDRENCOUNT, &number_of_children) ||
		number_of_parameters != number_of_children || number_of_parameters > std::numeric_limits<uint16_t>::max())
		return false;
	if (number_of_parameters) {
		std::vector<ULONG> storage(2 + number_of_children);
		auto *children = reinterpret_cast<TI_FINDCHILDREN_PARAMS *>(storage.data());
		children->Count = number_of_children;
		if (!Query(procedure, TI_FINDCHILDREN, children))
			return false;
		for (DWORD index = 0; index < number_of_children; ++index) {
			const ULONG child = children->ChildId[index];
			DWORD argument_type = 0, pointed_procedure = 0;
			InterfaceArgument argument;
			if (!Query(child, TI_GET_SYMTAG, &tag) || tag != FunctionArgument || !Query(child, TI_GET_TYPEID, &argument_type) ||
				!argument_type)
				return false;
			if (!ReadType(argument_type, argument.type, &pointed_procedure)) {
				// MSVC's terminal ellipsis is exposed as BaseType with btNoType and length zero.
				DWORD basic = 0;
				DWORD64 bytes = 0;
				if (index + 1 != number_of_children || !Query(argument_type, TI_GET_SYMTAG, &tag) || tag != BaseType ||
					!Query(argument_type, TI_GET_BASETYPE, &basic) || basic != 0 || !Query(argument_type, TI_GET_LENGTH, &bytes) || bytes)
					return false;
				result.var_args = true;
				result.fixed_count = index;
				break;
			}
			if (argument.type == InterfaceType::Void)
				return false;
			if (callbacks && pointed_procedure) {
				CompilerCallbackSignature callback;
				callback.argument = index;
				if (!ReadProcedure(pointed_procedure, callback.signature, nullptr))
					return false;
				callback_types.push_back(std::move(callback));
			}
			result.arguments.push_back(argument);
		}
	}
	signature = std::move(result);
	if (callbacks)
		*callbacks = std::move(callback_types);
	return true;
}

} // namespace

bool ReadWin64PdbSignature(PEArchitecture &image, const std::string &path, const std::string &sha256,
	uint32_t entry_rva, InterfaceSignature &signature, std::string &error,
	std::vector<CompilerCallbackSignature> *callbacks)
{
	CodeViewIdentity identity{};
	AbstractStream *stream = image.owner()->stream();
	const uint64_t position = stream ? stream->Tell() : uint64_t(-1);
	bool identified = false;
	if (position <= uint64_t(std::numeric_limits<int64_t>::max())) {
		try {
			identified = ReadCodeViewIdentity(image, identity);
		} catch (const std::runtime_error &) {
			identified = false;
		}
		if (stream->Seek(static_cast<int64_t>(position), soBeginning) != position)
			identified = false;
	}
	if (!identified) {
		error = "PE has no unique RSDS identity for compiler type evidence";
		return false;
	}
	const std::wstring path_wide = os::FromUTF8(path);
	const OpenPdb pdb(path_wide);
	std::string observed;
	if (pdb.file() == INVALID_HANDLE_VALUE || !Sha256(pdb.file(), observed) || observed != sha256) {
		error = "Compiler PDB SHA-256 does not match its held bytes";
		return false;
	}
	SymbolSession symbols;
	if (!symbols.Load(pdb.file(), path_wide, GetImageSpan(image), identity, error)) {
		return false;
	}
	// DbgHelp can resolve a function type even when the module's TypeInfo flag is clear.
	std::string type_error;
	if (!symbols.ReadSignature(entry_rva, signature, callbacks, type_error)) {
		error = type_error.empty() ? "Compiler PDB does not supply a supported Win64 signature at the actual entry RVA" : type_error;
		return false;
	}
	return true;
}

} // namespace regionvm

#else

namespace regionvm {

bool ReadWin64PdbSignature(PEArchitecture &, const std::string &, const std::string &, uint32_t, InterfaceSignature &, std::string &error,
	std::vector<CompilerCallbackSignature> *)
{
	error = "Win64 compiler type evidence requires the Windows Debug Help reader";
	return false;
}

} // namespace regionvm

#endif
