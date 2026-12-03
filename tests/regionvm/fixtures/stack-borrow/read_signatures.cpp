#include <windows.h>
#include <dia2.h>
#include <cvconst.h>
#include <wrl/client.h>

#include <cstring>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <type_traits>

namespace {
using Microsoft::WRL::ComPtr;

void Check(HRESULT value, const char *operation)
{
    if (value != S_OK)
        throw std::runtime_error(std::string(operation) + " HRESULT " + std::to_string(value));
}

class ComApartment {
public:
    ComApartment()
    {
        const auto status = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        if (FAILED(status))
            Check(status, "CoInitializeEx");
    }
    ~ComApartment()
    {
        CoUninitialize();
    }
};

void EmitType(IDiaSymbol *symbol);

void EmitSignature(IDiaSymbol *symbol)
{
    DWORD convention = 0;
    Check(symbol->get_callingConvention(&convention), "DIA calling convention");
    ComPtr<IDiaSymbol> returned;
    Check(symbol->get_type(returned.GetAddressOf()), "DIA return type");
    std::wcout << L"{\"kind\":\"function\",\"calling_convention\":" << convention << L",\"return\":";
    EmitType(returned.Get());
    std::wcout << L",\"arguments\":[";
    ComPtr<IDiaEnumSymbols> list;
    const auto status = symbol->findChildren(SymTagFunctionArgType, nullptr, nsNone, list.GetAddressOf());
    if (FAILED(status))
        Check(status, "DIA enumerate function arguments");
    bool first = true;
    while (list) {
        ComPtr<IDiaSymbol> child;
        ULONG fetched = 0;
        const auto result = list->Next(1, child.GetAddressOf(), &fetched);
        if (FAILED(result))
            Check(result, "DIA argument item");
        if (!fetched)
            break;
        ComPtr<IDiaSymbol> argument;
        Check(child->get_type(argument.GetAddressOf()), "DIA argument type");
        if (!first)
            std::wcout << L',';
        EmitType(argument.Get());
        first = false;
    }
    std::wcout << L"]}";
}

const wchar_t *BaseKind(DWORD base)
{
    switch (base) {
    case btVoid: return L"void";
    case btWChar:
    case btChar: return L"character";
    case btInt:
    case btLong: return L"signed";
    case btUInt:
    case btULong: return L"unsigned";
    case btFloat: return L"float";
    case btBool: return L"bool";
    default: return L"other";
    }
}

void EmitType(IDiaSymbol *symbol)
{
    DWORD tag = 0;
    Check(symbol->get_symTag(&tag), "DIA type tag");
    if (tag == SymTagFunctionType) {
        EmitSignature(symbol);
        return;
    }
    ULONGLONG length = 0;
    const auto length_result = symbol->get_length(&length);
    if (FAILED(length_result))
        Check(length_result, "DIA type length");
    if (tag == SymTagPointerType) {
        ComPtr<IDiaSymbol> pointee;
        Check(symbol->get_type(pointee.GetAddressOf()), "DIA pointee type");
        std::wcout << L"{\"kind\":\"pointer\",\"bits\":" << length * 8 << L",\"pointee\":";
        EmitType(pointee.Get());
        std::wcout << L'}';
        return;
    }
    const wchar_t *kind = L"other";
    if (tag == SymTagBaseType) {
        DWORD base = 0;
        Check(symbol->get_baseType(&base), "DIA base type");
        kind = BaseKind(base);
    }
    std::wcout << L"{\"kind\":\"" << kind << L"\",\"bits\":" << length * 8 << L",\"tag\":" << tag << L'}';
}

void EmitFunction(IDiaSymbol *scope, const wchar_t *name)
{
    ComPtr<IDiaEnumSymbols> functions;
    Check(scope->findChildren(SymTagFunction, name, nsCaseSensitive, functions.GetAddressOf()), "DIA function query");
    LONG count = 0;
    Check(functions->get_Count(&count), "DIA function match count");
    if (count != 1)
        throw std::runtime_error("expected one exact named function in the PDB");
    ComPtr<IDiaSymbol> function;
    Check(functions->Item(0, function.GetAddressOf()), "DIA named function");
    DWORD rva = 0;
    Check(function->get_relativeVirtualAddress(&rva), "DIA function RVA");
    ComPtr<IDiaSymbol> type;
    Check(function->get_type(type.GetAddressOf()), "DIA function type");
    std::wcout << L"{\"name\":\"" << name << L"\",\"rva\":" << rva << L",\"type\":";
    EmitType(type.Get());
    std::wcout << L'}';
}

void ReadSignatures(int count, wchar_t **args)
{
    ComApartment apartment;
    const std::unique_ptr<std::remove_pointer_t<HMODULE>, decltype(&FreeLibrary)> library(
        LoadLibraryExW(args[1], nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS), FreeLibrary);
    if (!library)
        throw std::runtime_error("could not load Visual Studio DIA");
    const auto address = GetProcAddress(library.get(), "DllGetClassObject");
    if (!address)
        throw std::runtime_error("DIA class factory is unavailable");
    using GetClassObject = HRESULT (STDAPICALLTYPE *)(REFCLSID, REFIID, LPVOID *);
    GetClassObject get_factory = nullptr;
    static_assert(sizeof(get_factory) == sizeof(address));
    std::memcpy(&get_factory, &address, sizeof(get_factory));
    ComPtr<IClassFactory> factory;
    Check(get_factory(__uuidof(DiaSource), IID_PPV_ARGS(factory.GetAddressOf())), "DIA class factory");
    ComPtr<IDiaDataSource> source;
    Check(factory->CreateInstance(nullptr, IID_PPV_ARGS(source.GetAddressOf())), "DIA data source");
    GUID guid{};
    Check(CLSIDFromString(args[3], &guid), "RSDS GUID");
    const auto age = std::stoul(args[4]);
    Check(source->loadAndValidateDataFromPdb(args[2], &guid, 0, age), "DIA validate PDB GUID and age");
    ComPtr<IDiaSession> session;
    Check(source->openSession(session.GetAddressOf()), "DIA open PDB");
    ComPtr<IDiaSymbol> global;
    Check(session->get_globalScope(global.GetAddressOf()), "DIA global scope");
    std::wcout << L"[\n";
    for (int index = 5; index < count; ++index) {
        if (index != 5)
            std::wcout << L",\n";
        EmitFunction(global.Get(), args[index]);
    }
    std::wcout << L"\n]\n";
}
}

int wmain(int count, wchar_t **args)
{
    if (count < 6) {
        std::cerr << "Usage: read_signatures dia.dll file.pdb {RSDS-GUID} age symbol ...\n";
        return 2;
    }
    try {
        ReadSignatures(count, args);
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return 0;
}
