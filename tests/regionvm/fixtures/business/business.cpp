#include "business.h"

#include <windows.h>

extern "C" __declspec(noinline)
std::uint32_t FixtureNormalize(std::uint32_t key, std::uint32_t amount)
{
    if ((key & 1u) == 0)
        return amount * 3u + (key << 5);
    return (amount ^ key) * 5u + 7u;
}

extern "C" __declspec(noinline)
std::uint32_t FixtureChecksum(std::uint32_t previous, std::uint32_t key, std::uint32_t score)
{
    const auto rotated = (previous << 5) | (previous >> 27);
    return (rotated ^ score) + key * 31u;
}

extern "C" __declspec(noinline)
std::uint64_t FixtureProcessBatch(FixtureRecord *input, FixtureRecord *output, std::uint32_t count, FixtureLedger *ledger)
{
    std::uint32_t checksum = 0;
    for (std::uint32_t index = 0; index < count; ++index) {
        const auto key = input[index].key;
        const auto amount = input[index].amount;
        const auto flags = input[index].flags;
        if (flags & fixture_stop)
            return (UINT64_C(1) << 56) | (std::uint64_t(index) << 32) | checksum;
        if ((flags & fixture_invalid) || key == 0)
            return (UINT64_C(2) << 56) | (std::uint64_t(index) << 32) | checksum;
        const auto score = FixtureNormalize(key, amount);
        checksum = FixtureChecksum(checksum, key, score);
        output[index].key = key;
        output[index].amount = score;
        output[index].flags = flags;
        if (flags & fixture_audit) {
            auto *next = index + 1 < count ? &input[index + 1] : nullptr;
            if (FixturePostLedger(ledger, next, score, FixtureProcessBatch, flags))
                return (UINT64_C(3) << 56) | (std::uint64_t(index + 1) << 32) | checksum;
        }
    }
    return (std::uint64_t(count) << 32) | checksum;
}

extern "C" __declspec(noinline)
std::uint64_t FixtureMiniNested(FixtureMiniContext *context)
{
    return FixtureMini(3u, 9u, 0u, nullptr, context);
}

static LONG CaptureMiniFault(const EXCEPTION_POINTERS *fault, FixtureMiniObservation *result, const void *address)
{
    const auto &event = *fault->ExceptionRecord;
    if (event.ExceptionCode != EXCEPTION_ACCESS_VIOLATION || event.NumberParameters < 2 ||
        event.ExceptionInformation[0] != 0 || event.ExceptionInformation[1] != reinterpret_cast<std::uintptr_t>(address))
        return EXCEPTION_CONTINUE_SEARCH;
    result->fault_code = event.ExceptionCode;
    result->exception_access = static_cast<std::uint32_t>(event.ExceptionInformation[0]);
    result->exception_pc = reinterpret_cast<std::uintptr_t>(event.ExceptionAddress);
    return EXCEPTION_EXECUTE_HANDLER;
}

extern "C"
bool FixtureProbeMini(std::uint32_t a, std::uint32_t b, std::uint32_t count, std::uint32_t value, bool readable,
                      bool nested, FixtureMiniObservation *result)
{
    auto *page = static_cast<std::uint32_t *>(VirtualAlloc(nullptr, sizeof(std::uint32_t), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!page)
        return false;
    *page = value;
    DWORD old_protection = 0;
    if (!readable && !VirtualProtect(page, sizeof(*page), PAGE_NOACCESS, &old_protection)) {
        VirtualFree(page, 0, MEM_RELEASE);
        return false;
    }
    result->context.reenter = nested;
    result->thread_id = GetCurrentThreadId();
    __try {
        result->returned = FixtureMini(a, b, count, page, &result->context);
    } __except (CaptureMiniFault(GetExceptionInformation(), result, page)) {
    }
    return VirtualFree(page, 0, MEM_RELEASE) != 0;
}
