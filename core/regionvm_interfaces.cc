#include "precompiled.h"
#include "regionvm_interfaces.h"
#include "osutils.h"
#include "../third-party/tinyxml/tinyxml.h"

#include <cstring>
#include <map>
#include <set>
#include <utility>

namespace regionvm {
namespace {

using namespace project_xml;

enum class ArgumentContext { Call, Callback, CallSite };

template <typename T>
struct Choice {
	const char *name;
	T value;
};

const Choice<InterfaceAbi> abi_names[] = {{"win64", InterfaceAbi::Win64}};
const Choice<InterfaceType> type_names[] = {
	{"void", InterfaceType::Void}, {"i8", InterfaceType::I8}, {"u8", InterfaceType::U8},
	{"i16", InterfaceType::I16}, {"u16", InterfaceType::U16}, {"i32", InterfaceType::I32},
	{"u32", InterfaceType::U32}, {"i64", InterfaceType::I64}, {"u64", InterfaceType::U64},
	{"f32", InterfaceType::F32}, {"f64", InterfaceType::F64}, {"ptr", InterfaceType::Pointer},
	{"fnptr", InterfaceType::FunctionPointer},
};
const Choice<bool> bool_names[] = {{"false", false}, {"true", true}};
const Choice<MemoryAccess> access_names[] = {
	{"unknown", MemoryAccess::Unknown}, {"none", MemoryAccess::NoAccess},
	{"read", MemoryAccess::Read}, {"write", MemoryAccess::Write}, {"readwrite", MemoryAccess::ReadWrite},
};
const Choice<EffectPossibility> effect_names[] = {
	{"unknown", EffectPossibility::Unknown}, {"may", EffectPossibility::May}, {"never", EffectPossibility::Never},
};
const Choice<CallbackLifetime> lifetime_names[] = {
	{"unknown", CallbackLifetime::Unknown}, {"call", CallbackLifetime::Call}, {"module", CallbackLifetime::Module},
};

std::string AttributeText(const char *name, const char *value)
{
	return value ? std::string(name) + "=" + value : std::string(name);
}

bool HasValue(const char *text)
{
	return text && text[std::strspn(text, " \t\r\n")] != '\0';
}

bool ReadString(const TiXmlElement &node, const char *name, std::string &result, ProjectError &error)
{
	const char *text = node.Attribute(name);
	if (!HasValue(text))
		return Fail(error, node, "invalid-attribute", std::string("Expected nonempty ") + name, AttributeText(name, text));
	result = text;
	return true;
}

template <typename T, size_t N>
bool ReadChoice(const TiXmlElement &node, const char *name, const Choice<T> (&choices)[N], T &result,
	ProjectError &error, bool required = false)
{
	const char *text = node.Attribute(name);
	if (!text && !required)
		return true;
	if (text) {
		for (const Choice<T> &choice : choices) {
			if (std::strcmp(text, choice.name) == 0) {
				result = choice.value;
				return true;
			}
		}
	}
	return Fail(error, node, "invalid-attribute", std::string("Invalid ") + name, AttributeText(name, text));
}

template <typename T, size_t N>
const char *ChoiceName(const Choice<T> (&choices)[N], T value)
{
	for (const Choice<T> &choice : choices) {
		if (choice.value == value)
			return choice.name;
	}
	assert(false);
	return "";
}

bool ReadPositive(const TiXmlElement &node, const char *name, uint32_t &result, ProjectError &error)
{
	const char *text = node.Attribute(name);
	if (text && (!ParseUnsigned(text, result) || !result))
		return Fail(error, node, "invalid-attribute", std::string("Expected positive uint32 ") + name, AttributeText(name, text));
	return true;
}

bool ValidateLeaf(const TiXmlElement &node, ProjectError &error)
{
	return ValidateContent(node, error) &&
		(!node.FirstChildElement() || Fail(error, *node.FirstChildElement(), "unexpected-element", "Expected a leaf element"));
}

bool ReadArgument(const TiXmlElement &node, ArgumentContext context, InterfaceArgument &arg, ProjectError &error)
{
	arg.location = Location(node);
	if (!ValidateAttributes(node, {"Type", "Bytes", "Align", "Access", "Escape", "StackBorrow", "Callback"}, error) ||
		!ValidateLeaf(node, error) || !ReadChoice(node, "Type", type_names, arg.type, error, true))
		return false;
	if (arg.type == InterfaceType::Void)
		return Fail(error, node, "unsupported-call-shape", "Void is only a return type", "Type=void");
	for (const char *field : {"Bytes", "Align", "Access", "Escape", "StackBorrow"}) {
		const char *value = node.Attribute(field);
		if (value && arg.type != InterfaceType::Pointer)
			return Fail(error, node, "unsupported-call-shape", "Pointer attribute on a non-pointer argument", AttributeText(field, value));
	}
	if (arg.type == InterfaceType::FunctionPointer) {
		if (!ReadString(node, "Callback", arg.callback, error))
			return false;
	} else if (const char *callback = node.Attribute("Callback")) {
		return Fail(error, node, "unsupported-call-shape", "Callback requires a function-pointer argument", AttributeText("Callback", callback));
	}
	if (!ReadPositive(node, "Bytes", arg.bytes, error) || !ReadPositive(node, "Align", arg.alignment, error) ||
		!ReadChoice(node, "Access", access_names, arg.access, error) || !ReadChoice(node, "Escape", effect_names, arg.escape, error))
		return false;
	if (arg.alignment && (arg.alignment & (arg.alignment - 1)))
		return Fail(error, node, "invalid-attribute", "Align must be a power of two", AttributeText("Align", node.Attribute("Align")));
	if (const char *borrow = node.Attribute("StackBorrow")) {
		if (context != ArgumentContext::Call || std::strcmp(borrow, "relocatable-sync") != 0)
			return Fail(error, node, "unsupported-call-shape", "StackBorrow accepts relocatable-sync on CallDescriptor pointer arguments", AttributeText("StackBorrow", borrow));
		arg.relocatable_sync_borrow = true;
	}
	return true;
}

bool ReadSignature(const TiXmlElement &node, InterfaceSignature &signature, ProjectError &error)
{
	if (!ReadChoice(node, "ABI", abi_names, signature.abi, error, true) ||
		!ReadChoice(node, "Returns", type_names, signature.returns, error, true) ||
		!ReadChoice(node, "VarArgs", bool_names, signature.var_args, error, true) ||
		!ReadPositive(node, "SRetBytes", signature.sret_bytes, error))
		return false;
	const char *fixed = node.Attribute("FixedCount");
	if (signature.var_args ? !ParseUnsigned(fixed, signature.fixed_count) : fixed != NULL)
		return Fail(error, node, "invalid-attribute", "FixedCount is required exactly for variadic signatures", AttributeText("FixedCount", fixed));
	if (signature.sret_bytes && signature.returns != InterfaceType::Pointer)
		return Fail(error, node, "unsupported-call-shape", "SRetBytes requires Returns=ptr", AttributeText("SRetBytes", node.Attribute("SRetBytes")));
	return true;
}

bool ReadEvidence(const TiXmlElement &node, EvidenceReference &evidence, ProjectError &error)
{
	evidence.location = Location(node);
	if (!ValidateAttributes(node, {"File", "SHA256"}, error) || !ValidateLeaf(node, error) ||
		!ReadString(node, "File", evidence.file, error) || !ReadString(node, "SHA256", evidence.sha256, error))
		return false;
	if (evidence.sha256.size() != 64 || evidence.sha256.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos)
		return Fail(error, node, "invalid-evidence-hash", "SHA256 must contain 64 hexadecimal digits", evidence.file);
	for (char &digit : evidence.sha256) {
		if (digit >= 'A' && digit <= 'F')
			digit = static_cast<char>('a' + (digit - 'A'));
	}
	return true;
}

bool ReadImport(const TiXmlElement &node, ExternalTarget &target, ProjectError &error)
{
	if (!ValidateAttributes(node, {"DLL", "Name", "Ordinal"}, error) || !ValidateLeaf(node, error) ||
		!ReadString(node, "DLL", target.dll, error))
		return false;
	const char *name = node.Attribute("Name");
	const char *ordinal = node.Attribute("Ordinal");
	if ((name == NULL) == (ordinal == NULL))
		return Fail(error, node, "invalid-import", "Expected exactly one import Name or Ordinal", target.dll);
	if (name) {
		target.kind = ExternalTargetKind::ImportName;
		return ReadString(node, "Name", target.name, error);
	}
	uint32_t value = 0;
	if (!ParseUnsigned(ordinal, value, 0xffff))
		return Fail(error, node, "invalid-import", "Ordinal must be a decimal uint16", AttributeText("Ordinal", ordinal));
	target.kind = ExternalTargetKind::ImportOrdinal;
	target.ordinal = static_cast<uint16_t>(value);
	return true;
}

bool ReadExternalRva(const TiXmlElement &node, ExternalTarget &target, ProjectError &error)
{
	if (!ValidateAttributes(node, {"RVA"}, error) || !ValidateLeaf(node, error))
		return false;
	const char *rva = node.Attribute("RVA");
	if (!ParseRva(rva, target.rva))
		return Fail(error, node, "invalid-selector", "ExternalRVA requires a 0x-prefixed uint32 RVA", AttributeText("RVA", rva));
	target.kind = ExternalTargetKind::Rva;
	return true;
}

bool ReadDescriptorChildren(const TiXmlElement &node, InterfaceSignature &signature, std::vector<EvidenceReference> &evidence,
	ExternalTarget *target, ProjectError &error)
{
	std::set<std::string> evidence_files;
	const ArgumentContext context = target ? ArgumentContext::Call : ArgumentContext::Callback;
	for (const TiXmlElement *child = node.FirstChildElement(); child; child = child->NextSiblingElement()) {
		const std::string name = child->Value();
		if (name == "Arg") {
			InterfaceArgument argument;
			if (!ReadArgument(*child, context, argument, error))
				return false;
			signature.arguments.push_back(std::move(argument));
		} else if (name == "Evidence") {
			EvidenceReference reference;
			if (!ReadEvidence(*child, reference, error))
				return false;
			if (!evidence_files.insert(reference.file).second)
				return Fail(error, *child, "duplicate-evidence", "Repeated evidence file", reference.file);
			evidence.push_back(std::move(reference));
		} else if (target && (name == "Import" || name == "ExternalRVA")) {
			if (target->kind != ExternalTargetKind::CallSite)
				return Fail(error, *child, "duplicate-target", "A call descriptor has at most one explicit target", node.Attribute("Id"));
			if (!(name == "Import" ? ReadImport(*child, *target, error) : ReadExternalRva(*child, *target, error)))
				return false;
		} else {
			return Fail(error, *child, "unexpected-element", "Unexpected interface descriptor child", name);
		}
	}
	if (signature.var_args && signature.fixed_count != signature.arguments.size())
		return Fail(error, node, "unsupported-call-shape", "FixedCount must equal the number of fixed explicit arguments", node.Attribute("Id"));
	return true;
}

bool ReadCallDescriptor(const TiXmlElement &node, CallDescriptor &call, ProjectError &error)
{
	call.location = Location(node);
	return ValidateAttributes(node, {"Id", "ABI", "Returns", "VarArgs", "FixedCount", "SRetBytes", "Memory", "Fault", "Unwind", "Reenter"}, error) &&
		ValidateContent(node, error) && ReadString(node, "Id", call.id, error) && ReadSignature(node, call.signature, error) &&
		ReadChoice(node, "Memory", access_names, call.memory, error) && ReadChoice(node, "Fault", effect_names, call.fault, error) &&
		ReadChoice(node, "Unwind", effect_names, call.unwind, error) && ReadChoice(node, "Reenter", effect_names, call.reenter, error) &&
		ReadDescriptorChildren(node, call.signature, call.evidence, &call.target, error);
}

bool ReadCallbackDescriptor(const TiXmlElement &node, CallbackDescriptor &callback, ProjectError &error)
{
	callback.location = Location(node);
	return ValidateAttributes(node, {"Id", "Region", "MapAddress", "RVA", "Index", "ABI", "Returns", "VarArgs", "FixedCount", "SRetBytes", "Lifetime"}, error) &&
		ValidateContent(node, error) && ReadString(node, "Id", callback.id, error) && ReadString(node, "Region", callback.region, error) &&
		ReadSelector(node, callback.entry, error) && ReadSignature(node, callback.signature, error) &&
		ReadChoice(node, "Lifetime", lifetime_names, callback.lifetime, error) &&
		ReadDescriptorChildren(node, callback.signature, callback.evidence, NULL, error);
}

TiXmlElement &Append(TiXmlElement &parent, const char *name)
{
	TiXmlElement *child = new TiXmlElement(name);
	parent.LinkEndChild(child);
	return *child;
}

void ClearElement(TiXmlElement &node)
{
	node.Clear();
	while (node.FirstAttribute())
		node.RemoveAttribute(node.FirstAttribute()->Name());
}

void SaveArguments(TiXmlElement &node, const std::vector<InterfaceArgument> &arguments)
{
	for (const InterfaceArgument &argument : arguments) {
		TiXmlElement &arg = Append(node, "Arg");
		arg.SetAttribute("Type", ChoiceName(type_names, argument.type));
		if (argument.type == InterfaceType::Pointer) {
			if (argument.bytes)
				arg.SetAttribute("Bytes", std::to_string(argument.bytes));
			if (argument.alignment)
				arg.SetAttribute("Align", std::to_string(argument.alignment));
			if (argument.access != MemoryAccess::Unknown)
				arg.SetAttribute("Access", ChoiceName(access_names, argument.access));
			if (argument.escape != EffectPossibility::Unknown)
				arg.SetAttribute("Escape", ChoiceName(effect_names, argument.escape));
			if (argument.relocatable_sync_borrow)
				arg.SetAttribute("StackBorrow", "relocatable-sync");
		} else if (argument.type == InterfaceType::FunctionPointer) {
			arg.SetAttribute("Callback", argument.callback);
		}
	}
}

void SaveSignature(TiXmlElement &node, const InterfaceSignature &signature)
{
	node.SetAttribute("ABI", ChoiceName(abi_names, signature.abi));
	node.SetAttribute("Returns", ChoiceName(type_names, signature.returns));
	node.SetAttribute("VarArgs", ChoiceName(bool_names, signature.var_args));
	if (signature.var_args)
		node.SetAttribute("FixedCount", std::to_string(signature.fixed_count));
	if (signature.sret_bytes)
		node.SetAttribute("SRetBytes", std::to_string(signature.sret_bytes));
}

void SaveEvidence(TiXmlElement &node, const std::vector<EvidenceReference> &evidence)
{
	for (const EvidenceReference &reference : evidence) {
		TiXmlElement &child = Append(node, "Evidence");
		child.SetAttribute("File", reference.file);
		child.SetAttribute("SHA256", reference.sha256);
	}
}

void SaveExternalTarget(TiXmlElement &node, const ExternalTarget &target)
{
	switch (target.kind) {
	case ExternalTargetKind::CallSite:
		return;
	case ExternalTargetKind::Rva:
		Append(node, "ExternalRVA").SetAttribute("RVA", FormatRva(target.rva));
		return;
	case ExternalTargetKind::ImportName:
	case ExternalTargetKind::ImportOrdinal:
		TiXmlElement &child = Append(node, "Import");
		child.SetAttribute("DLL", target.dll);
		if (target.kind == ExternalTargetKind::ImportName)
			child.SetAttribute("Name", target.name);
		else
			child.SetAttribute("Ordinal", std::to_string(target.ordinal));
		return;
	}
}

bool ValidateCallbackArguments(const std::vector<InterfaceArgument> &arguments, const std::set<std::string> &callback_ids,
	ProjectError &error)
{
	for (const auto &argument : arguments) {
		if (argument.type == InterfaceType::FunctionPointer && !callback_ids.count(argument.callback))
			return Fail(error, argument.location, "unknown-callback-descriptor", "Function-pointer argument references an unknown callback", argument.callback);
	}
	return true;
}

bool NeedsDefaultPromotion(InterfaceType type)
{
	return type == InterfaceType::F32 || type == InterfaceType::I8 || type == InterfaceType::U8 ||
		type == InterfaceType::I16 || type == InterfaceType::U16;
}

bool ValidateCallSiteArguments(const CallSite &site, const InterfaceSignature &signature, ProjectError &error)
{
	const size_t fixed = signature.arguments.size();
	if (!signature.var_args && site.arguments.empty())
		return true;
	if (site.arguments.size() < fixed || (!signature.var_args && site.arguments.size() != fixed))
		return Fail(error, site.location, "unsupported-call-shape", "CallSite arguments must include its complete fixed signature", site.raw);
	for (size_t i = 0; i < site.arguments.size(); ++i) {
		const InterfaceArgument &actual = site.arguments[i];
		if (i < fixed) {
			const InterfaceArgument &expected = signature.arguments[i];
			if (actual.type != expected.type || actual.callback != expected.callback)
				return Fail(error, actual.location, "unsupported-call-shape", "CallSite argument disagrees with the fixed descriptor signature", site.raw);
		} else if (NeedsDefaultPromotion(actual.type)) {
			return Fail(error, actual.location, "unsupported-call-shape", "Variadic argument requires its C default-promoted type", site.raw);
		}
	}
	return true;
}

void RebaseEvidence(std::vector<EvidenceReference> &references, const std::string &old_directory, const std::string &new_prefix)
{
	for (EvidenceReference &reference : references) {
		const std::string absolute = os::CombinePaths(old_directory.c_str(), reference.file.c_str());
		reference.file = os::SubtractPath(new_prefix.c_str(), absolute.c_str());
	}
}

} // namespace

bool ParseInterfaceTable(const TiXmlElement &node, InterfaceTable &table, ProjectError &error)
{
	if (!ValidateAttributes(node, {"Version"}, error) || !ValidateContent(node, error))
		return false;
	const char *version = node.Attribute("Version");
	if (!version || std::strcmp(version, "1") != 0)
		return Fail(error, node, "invalid-interface-version", "RegionVMInterfaces requires Version=1", AttributeText("Version", version));

	InterfaceTable parsed;
	std::set<std::string> ids;
	for (const TiXmlElement *child = node.FirstChildElement(); child; child = child->NextSiblingElement()) {
		const std::string name = child->Value();
		if (name == "CallDescriptor") {
			CallDescriptor call;
			if (!ReadCallDescriptor(*child, call, error))
				return false;
			if (!ids.insert(call.id).second)
				return Fail(error, *child, "duplicate-interface-id", "Repeated interface descriptor Id", call.id);
			parsed.calls.push_back(std::move(call));
		} else if (name == "CallbackDescriptor") {
			CallbackDescriptor callback;
			if (!ReadCallbackDescriptor(*child, callback, error))
				return false;
			if (!ids.insert(callback.id).second)
				return Fail(error, *child, "duplicate-interface-id", "Repeated interface descriptor Id", callback.id);
			parsed.callbacks.push_back(std::move(callback));
		} else {
			return Fail(error, *child, "unexpected-element", "Unexpected element in the interface table", name);
		}
	}
	table = std::move(parsed);
	return true;
}

void SaveInterfaceTable(TiXmlElement &node, const InterfaceTable &table)
{
	ClearElement(node);
	node.SetAttribute("Version", "1");
	for (const CallDescriptor &call : table.calls) {
		TiXmlElement &child = Append(node, "CallDescriptor");
		child.SetAttribute("Id", call.id);
		SaveSignature(child, call.signature);
		if (call.memory != MemoryAccess::Unknown)
			child.SetAttribute("Memory", ChoiceName(access_names, call.memory));
		if (call.fault != EffectPossibility::Unknown)
			child.SetAttribute("Fault", ChoiceName(effect_names, call.fault));
		if (call.unwind != EffectPossibility::Unknown)
			child.SetAttribute("Unwind", ChoiceName(effect_names, call.unwind));
		if (call.reenter != EffectPossibility::Unknown)
			child.SetAttribute("Reenter", ChoiceName(effect_names, call.reenter));
		SaveExternalTarget(child, call.target);
		SaveArguments(child, call.signature.arguments);
		SaveEvidence(child, call.evidence);
	}
	for (const CallbackDescriptor &callback : table.callbacks) {
		TiXmlElement &child = Append(node, "CallbackDescriptor");
		child.SetAttribute("Id", callback.id);
		child.SetAttribute("Region", callback.region);
		SaveSelector(child, callback.entry);
		SaveSignature(child, callback.signature);
		if (callback.lifetime != CallbackLifetime::Unknown)
			child.SetAttribute("Lifetime", ChoiceName(lifetime_names, callback.lifetime));
		SaveArguments(child, callback.signature.arguments);
		SaveEvidence(child, callback.evidence);
	}
}

bool ParseCallSite(const TiXmlElement &node, CallSite &site, ProjectError &error)
{
	if (!ValidateAttributes(node, {"RVA", "Descriptor"}, error) || !ValidateContent(node, error))
		return false;
	CallSite parsed;
	parsed.location = Location(node);
	const char *rva = node.Attribute("RVA");
	parsed.raw = AttributeText("RVA", rva) + ", " + AttributeText("Descriptor", node.Attribute("Descriptor"));
	if (!ParseRva(rva, parsed.rva))
		return Fail(error, node, "invalid-selector", "CallSite requires a 0x-prefixed uint32 RVA", parsed.raw);
	if (!ReadString(node, "Descriptor", parsed.descriptor, error))
		return false;
	for (const TiXmlElement *child = node.FirstChildElement(); child; child = child->NextSiblingElement()) {
		if (std::strcmp(child->Value(), "Arg") != 0)
			return Fail(error, *child, "unexpected-element", "Expected a CallSite argument", parsed.raw);
		InterfaceArgument argument;
		if (!ReadArgument(*child, ArgumentContext::CallSite, argument, error))
			return false;
		parsed.arguments.push_back(std::move(argument));
	}
	site = std::move(parsed);
	return true;
}

void SaveCallSite(TiXmlElement &node, const CallSite &site)
{
	ClearElement(node);
	node.SetAttribute("RVA", FormatRva(site.rva));
	node.SetAttribute("Descriptor", site.descriptor);
	SaveArguments(node, site.arguments);
}

bool ValidateInterfaceReferences(const InterfaceTable &table, const std::vector<Region> &regions, ProjectError &error)
{
	std::set<std::string> callback_ids;
	for (const CallbackDescriptor &callback : table.callbacks)
		callback_ids.insert(callback.id);

	std::map<std::string, const Region *> regions_by_id;
	for (const Region &region : regions)
		regions_by_id.emplace(region.id, &region);
	for (const CallbackDescriptor &callback : table.callbacks) {
		const auto region = regions_by_id.find(callback.region);
		if (region == regions_by_id.end())
			return Fail(error, callback.location, "invalid-callback-binding", "Callback references an unknown region", callback.region);
		const auto &members = region->second->members;
		const auto matches = std::count_if(members.begin(), members.end(), [&callback](const Selector &member) {
			return !(member < callback.entry) && !(callback.entry < member);
		});
		if (matches != 1)
			return Fail(error, callback.entry.location, "invalid-callback-binding", "Callback must select exactly one member of its region", callback.entry.raw);
		if (!ValidateCallbackArguments(callback.signature.arguments, callback_ids, error))
			return false;
	}

	std::map<std::string, const CallDescriptor *> calls_by_id;
	for (const CallDescriptor &call : table.calls) {
		calls_by_id.emplace(call.id, &call);
		if (!ValidateCallbackArguments(call.signature.arguments, callback_ids, error))
			return false;
	}
	for (const Region &region : regions) {
		std::set<std::pair<uint32_t, std::string>> sites;
		for (const CallSite &site : region.call_sites) {
			if (!sites.emplace(site.rva, site.descriptor).second)
				return Fail(error, site.location, "duplicate-call-site", "Repeated CallSite RVA and descriptor in a region", site.raw);
			const auto call = calls_by_id.find(site.descriptor);
			if (call == calls_by_id.end())
				return Fail(error, site.location, "unknown-call-descriptor", "CallSite references an unknown call descriptor", site.raw);
			if (!ValidateCallbackArguments(site.arguments, callback_ids, error) || !ValidateCallSiteArguments(site, call->second->signature, error))
				return false;
		}
	}
	return true;
}

void RebaseEvidencePaths(InterfaceTable &table, const std::string &old_directory, const std::string &new_directory)
{
	if (old_directory == new_directory)
		return;
	// A directory separator prevents SubtractPath from matching a sibling with the same prefix.
	std::string new_prefix = os::CombinePaths(new_directory.c_str(), ".");
	new_prefix.pop_back();
	for (auto &call : table.calls)
		RebaseEvidence(call.evidence, old_directory, new_prefix);
	for (auto &callback : table.callbacks)
		RebaseEvidence(callback.evidence, old_directory, new_prefix);
}

} // namespace regionvm
