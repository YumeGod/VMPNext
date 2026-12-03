#include <windows.h>

using Transform = int (*)(int);

extern "C" int M2Entry(int value);
extern "C" Transform const M2RelocatedEntry = &M2Entry;

static volatile LONG tls_stamp;
static constexpr DWORD fixture_exception = 0xe04d3201;

extern "C" void NTAPI M2TlsCallback(PVOID, DWORD reason, PVOID)
{
    if (reason == DLL_PROCESS_ATTACH)
        tls_stamp = 0x4d32;
}

#pragma section(".CRT$XLB", long, read)
extern "C" __declspec(allocate(".CRT$XLB")) PIMAGE_TLS_CALLBACK const M2TlsSlot = M2TlsCallback;
#pragma comment(linker, "/include:_tls_used")
#pragma comment(linker, "/include:M2TlsSlot")

extern "C" int M2ReadTls()
{
    return tls_stamp;
}

extern "C" __declspec(noinline) int M2UnknownDispatch(Transform callback, int value)
{
    return callback(value) + 1;
}

extern "C" __declspec(noinline) int M2Unwind(int value)
{
    __try {
        if (value < 0)
            RaiseException(fixture_exception, 0, 0, nullptr);
        return value + 3;
    } __except (GetExceptionCode() == fixture_exception ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        return 172;
    }
}
