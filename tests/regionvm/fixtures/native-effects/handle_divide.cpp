#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <cstring>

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
    uint32_t written_pages;
};

static_assert(offsetof(PageObservation, completed) == 88, "page completion offset");
static_assert(sizeof(PageObservation) == 96, "page observation size");

using PageInstruction = void (*)(uint64_t *, uint64_t, uint64_t, Observation *);
extern "C" void M22CompareExchangeDword(uint64_t *, uint64_t, uint64_t, Observation *);
extern "C" void M22CompareExchange(uint64_t *, uint64_t, uint64_t, Observation *);
extern "C" void M22ConditionalRead(uint64_t *, uint64_t, uint64_t, Observation *);

#define DECLARE_SHIFT(name) extern "C" void name(uint64_t *, uint64_t, uint64_t, Observation *);
#define DECLARE_SHIFT_WIDTHS(name) DECLARE_SHIFT(name##8) DECLARE_SHIFT(name##16) DECLARE_SHIFT(name##32) DECLARE_SHIFT(name##64)
DECLARE_SHIFT_WIDTHS(M22MemoryRol)
DECLARE_SHIFT_WIDTHS(M22MemoryRor)
DECLARE_SHIFT_WIDTHS(M22MemoryShl)
DECLARE_SHIFT_WIDTHS(M22MemoryShr)
DECLARE_SHIFT_WIDTHS(M22MemorySar)
DECLARE_SHIFT(M22MemoryRorImmediate)
DECLARE_SHIFT(M22MemorySarOne)
#undef DECLARE_SHIFT_WIDTHS
#undef DECLARE_SHIFT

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

static bool ObservePageInstruction(PageInstruction instruction, DWORD protection, uint64_t memory_initial,
                                   uint64_t initial_rax, uint64_t source, PageObservation *result, uint8_t *observed_bytes)
{
    constexpr size_t page_size = 4096;
    constexpr size_t shift_operand_offset = 7;
    const DWORD allocation = MEM_COMMIT | MEM_RESERVE | (observed_bytes ? MEM_WRITE_WATCH : 0);
    auto *page = static_cast<uint8_t *>(VirtualAlloc(nullptr, page_size, allocation, PAGE_READWRITE));
    if (!page)
        return false;
    auto *operand = reinterpret_cast<uint64_t *>(page + (observed_bytes ? shift_operand_offset : 0));
    std::memcpy(operand, &memory_initial, sizeof(memory_initial));
    DWORD previous = 0;
    if ((observed_bytes && ResetWriteWatch(page, page_size) != 0) || !VirtualProtect(page, page_size, protection, &previous)) {
        VirtualFree(page, 0, MEM_RELEASE);
        return false;
    }
    __try {
        instruction(operand, initial_rax, source, &result->instruction);
        result->completed = 1;
    } __except (RecordPageFault(GetExceptionInformation(), result, operand)) {
    }
    bool monitored = true;
    if (observed_bytes) {
        void *addresses[1]{};
        ULONG_PTR writes = 1;
        DWORD granularity = 0;
        monitored = GetWriteWatch(0, page, page_size, addresses, &writes, &granularity) == 0 &&
            (writes == 0 || (writes == 1 && addresses[0] == page));
        result->written_pages = static_cast<uint32_t>(writes);
    }
    const auto restored = VirtualProtect(page, page_size, PAGE_READWRITE, &previous) != 0;
    if (restored) {
        std::memcpy(&result->memory_after, operand, sizeof(result->memory_after));
        if (observed_bytes)
            std::memcpy(observed_bytes, page, 16);
    }
    const auto released = VirtualFree(page, 0, MEM_RELEASE) != 0;
    return monitored && restored && released;
}

extern "C" bool M22ObservePageEffect(uint32_t operation, DWORD protection, uint64_t memory_initial,
                                    uint64_t initial_rax, uint64_t source, PageObservation *result)
{
    const PageInstruction instructions[] = {M22CompareExchangeDword, M22CompareExchange, M22ConditionalRead};
    return operation < sizeof(instructions) / sizeof(*instructions) &&
        ObservePageInstruction(instructions[operation], protection, memory_initial, initial_rax, source, result, nullptr);
}

struct MemoryShiftObservation {
    PageObservation page;
    uint8_t bytes_after[16];
};

extern "C" bool M22ObserveMemoryShift(uint32_t operation, DWORD protection, uint64_t memory_initial,
                                     uint64_t initial_rax, uint64_t count, MemoryShiftObservation *result)
{
    const PageInstruction instructions[] = {
        M22MemoryRol8, M22MemoryRol16, M22MemoryRol32, M22MemoryRol64,
        M22MemoryRor8, M22MemoryRor16, M22MemoryRor32, M22MemoryRor64,
        M22MemoryShl8, M22MemoryShl16, M22MemoryShl32, M22MemoryShl64,
        M22MemoryShr8, M22MemoryShr16, M22MemoryShr32, M22MemoryShr64,
        M22MemorySar8, M22MemorySar16, M22MemorySar32, M22MemorySar64,
        M22MemoryRorImmediate, M22MemorySarOne
    };
    return operation < sizeof(instructions) / sizeof(*instructions) &&
        ObservePageInstruction(instructions[operation], protection, memory_initial, initial_rax, count, &result->page, result->bytes_after);
}
