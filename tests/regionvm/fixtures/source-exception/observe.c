#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__declspec(dllimport) int __cdecl FixtureSync(int divisor);
__declspec(dllimport) int __cdecl FixtureFiltered(int divisor);

static uintptr_t caller_base;
static uintptr_t caller_end;
static volatile unsigned fault_count;
static volatile unsigned long fault_code;
static volatile uintptr_t fault_address;

static LONG CALLBACK ObserveException(EXCEPTION_POINTERS *exception)
{
    const EXCEPTION_RECORD *record = exception->ExceptionRecord;
    const uintptr_t address = (uintptr_t)record->ExceptionAddress;
    if (address >= caller_base && address < caller_end) {
        ++fault_count;
        fault_code = record->ExceptionCode;
        fault_address = address;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

int main(int argc, char **argv)
{
    if (argc != 3 || (strcmp(argv[1], "FixtureSync") && strcmp(argv[1], "FixtureFiltered")))
        return 2;
    char *end;
    const long divisor = strtol(argv[2], &end, 10);
    if (!argv[2][0] || *end)
        return 2;
    const BYTE *caller = (const BYTE *)GetModuleHandleW(L"caller.dll");
    if (!caller)
        return 3;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)caller;
    const IMAGE_NT_HEADERS64 *pe = (const IMAGE_NT_HEADERS64 *)(caller + dos->e_lfanew);
    caller_base = (uintptr_t)caller;
    caller_end = caller_base + pe->OptionalHeader.SizeOfImage;
    PVOID observer = AddVectoredExceptionHandler(1, ObserveException);
    if (!observer)
        return 4;
    const int result = strcmp(argv[1], "FixtureSync") ? FixtureFiltered(divisor) : FixtureSync(divisor);
    if (!RemoveVectoredExceptionHandler(observer))
        return 5;
    printf("%d %u %lx %llx\n", result, fault_count, fault_code,
           (unsigned long long)(fault_count ? fault_address - caller_base : 0));
    return 0;
}
