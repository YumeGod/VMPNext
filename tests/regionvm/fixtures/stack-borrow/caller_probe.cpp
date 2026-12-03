#include <windows.h>

#include <cstdint>

extern "C" {
std::uint32_t ReenterStackFixture(std::uint32_t stamp);
std::uint32_t M23CallFault(std::uint32_t *written, const volatile std::uint8_t *input);
extern std::uint32_t M23Depth;
extern std::uint32_t M23InnerResult;
extern std::uint32_t M23CallbackCount;
}

extern "C" void M23ObserveStack(std::uint32_t *outer, std::uint32_t *inner, std::uint32_t *calls, std::uint32_t *depth)
{
    M23Depth = 0;
    M23InnerResult = 0;
    M23CallbackCount = 0;
    *outer = ReenterStackFixture(0x01020304);
    *inner = M23InnerResult;
    *calls = M23CallbackCount;
    *depth = M23Depth;
}

struct FaultObservation {
    std::uint32_t written;
    std::uint32_t kind;
    std::uintptr_t address;
    std::uintptr_t fault_pc;
};

static int CaptureFixtureFault(const EXCEPTION_POINTERS *pointers, FaultObservation *out, const void *expected_address)
{
    const auto *exception = pointers->ExceptionRecord;
    if (exception->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || exception->NumberParameters < 2 ||
        exception->ExceptionInformation[0] != 0 ||
        exception->ExceptionInformation[1] != reinterpret_cast<std::uintptr_t>(expected_address))
        return EXCEPTION_CONTINUE_SEARCH;
    out->kind = exception->ExceptionCode;
    out->address = exception->ExceptionInformation[1];
    out->fault_pc = reinterpret_cast<std::uintptr_t>(exception->ExceptionAddress);
    return EXCEPTION_EXECUTE_HANDLER;
}

extern "C" bool M23ObserveFault(FaultObservation *out)
{
    const auto *page = static_cast<const std::uint8_t *>(VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS));
    if (!page)
        return false;
    __try {
        M23CallFault(&out->written, page);
    }
    __except (CaptureFixtureFault(GetExceptionInformation(), out, page)) {
    }
    const auto released = VirtualFree(const_cast<std::uint8_t *>(page), 0, MEM_RELEASE);
    return released != 0 && out->kind == EXCEPTION_ACCESS_VIOLATION;
}
