#include <windows.h>

#include <cstddef>
#include <cstdint>

struct Observation {
    uint64_t value;
    uint64_t auxiliary;
    uint64_t flags;
    DWORD exception_code;
    uintptr_t exception_pc;
    uint64_t pre_flags;
    uint64_t fault_flags;
};

static_assert(offsetof(Observation, flags) == 16, "flags offset");
static_assert(offsetof(Observation, exception_pc) == 32, "exception PC offset");
static_assert(offsetof(Observation, pre_flags) == 40, "pre-instruction flags offset");
static_assert(sizeof(Observation) == 56, "observation size");

extern "C" void M22Divide(uint64_t numerator, uint64_t denominator, Observation *result);

static LONG RecordDivideFault(EXCEPTION_POINTERS *exception, Observation *result)
{
    const auto &record = *exception->ExceptionRecord;
    if (record.ExceptionCode != EXCEPTION_INT_DIVIDE_BY_ZERO)
        return EXCEPTION_CONTINUE_SEARCH;
    result->exception_code = record.ExceptionCode;
    result->exception_pc = reinterpret_cast<uintptr_t>(record.ExceptionAddress);
    result->fault_flags = exception->ContextRecord->EFlags;
    return EXCEPTION_EXECUTE_HANDLER;
}

extern "C" void M22ObserveDivide(uint64_t numerator, uint64_t denominator, Observation *result)
{
    __try {
        M22Divide(numerator, denominator, result);
    } __except (RecordDivideFault(GetExceptionInformation(), result)) {
        // The fault site writes its result only after DIV returns.
    }
}

struct PageObservation {
    Observation instruction;
    uint64_t memory_after;
    uintptr_t fault_address;
    uintptr_t access;
    uint64_t fault_rax;
    uint32_t completed;
};

static_assert(offsetof(PageObservation, completed) == 88, "page completion offset");
static_assert(sizeof(PageObservation) == 96, "page observation size");

using PageInstruction = void (*)(uint64_t *, uint64_t, uint64_t, Observation *);
extern "C" void M22CompareExchangeDword(uint64_t *, uint64_t, uint64_t, Observation *);
extern "C" void M22CompareExchange(uint64_t *, uint64_t, uint64_t, Observation *);
extern "C" void M22ConditionalRead(uint64_t *, uint64_t, uint64_t, Observation *);

static LONG RecordPageFault(EXCEPTION_POINTERS *exception, PageObservation *result, const uint64_t *page)
{
    const auto &record = *exception->ExceptionRecord;
    if (record.ExceptionCode != EXCEPTION_ACCESS_VIOLATION || record.NumberParameters < 2 ||
        record.ExceptionInformation[1] != reinterpret_cast<uintptr_t>(page))
        return EXCEPTION_CONTINUE_SEARCH;
    result->instruction.exception_code = record.ExceptionCode;
    result->instruction.exception_pc = reinterpret_cast<uintptr_t>(record.ExceptionAddress);
    result->instruction.fault_flags = exception->ContextRecord->EFlags;
    result->fault_address = record.ExceptionInformation[1];
    result->access = record.ExceptionInformation[0];
    result->fault_rax = exception->ContextRecord->Rax;
    return EXCEPTION_EXECUTE_HANDLER;
}

extern "C" bool M22ObservePageEffect(uint32_t operation, DWORD protection, uint64_t memory_initial,
                                    uint64_t initial_rax, uint64_t source, PageObservation *result)
{
    const PageInstruction instructions[] = {M22CompareExchangeDword, M22CompareExchange, M22ConditionalRead};
    if (operation >= sizeof(instructions) / sizeof(*instructions))
        return false;
    auto *page = static_cast<uint64_t *>(VirtualAlloc(nullptr, sizeof(uint64_t), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!page)
        return false;
    *page = memory_initial;
    DWORD previous = 0;
    if (!VirtualProtect(page, sizeof(*page), protection, &previous)) {
        VirtualFree(page, 0, MEM_RELEASE);
        return false;
    }
    __try {
        instructions[operation](page, initial_rax, source, &result->instruction);
        result->completed = 1;
    } __except (RecordPageFault(GetExceptionInformation(), result, page)) {
    }
    const auto restored = VirtualProtect(page, sizeof(*page), PAGE_READWRITE, &previous) != 0;
    if (restored)
        result->memory_after = *page;
    const auto released = VirtualFree(page, 0, MEM_RELEASE) != 0;
    return restored && released;
}
