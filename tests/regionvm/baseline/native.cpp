#include <windows.h>
#include <intrin.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "VMProtectSDK.h"

struct StockEvent {
    uint32_t level;
    bool accepted;
};

extern "C" __declspec(noinline) uint32_t shipping_charge(uint32_t zone, uint32_t weight,
                                                        uint32_t fuel) {
    const uint32_t base = 120 + zone * 31;
    const uint32_t freight = weight <= 5 ? weight * 11 : 55 + (weight - 5) * 7;
    const uint32_t subtotal = base + freight;
    return subtotal + (subtotal * fuel + 99) / 100;
}

extern "C" __declspec(noinline) uint32_t post_stock_change(uint32_t level, uint32_t capacity,
                                                           int32_t change, StockEvent *event) {
    const int32_t candidate = static_cast<int32_t>(level) + change;
    event->accepted = candidate >= 0 && static_cast<uint32_t>(candidate) <= capacity;
    event->level = event->accepted ? static_cast<uint32_t>(candidate) : level;
    return event->level;
}

extern "C" __declspec(noinline) uint32_t stock_batch(uint32_t level, uint32_t capacity,
                                                    const int32_t *changes, uint32_t count,
                                                    StockEvent *events) {
    for (uint32_t i = 0; i < count; ++i)
        level = post_stock_change(level, capacity, changes[i], &events[i]);
    return level;
}

extern "C" __declspec(noinline) uint32_t payment_rebate(uint32_t total, uint32_t tier) {
    VMProtectBegin("baseline payment rebate");
    const uint32_t limit = 1000 + tier * 500;
    const uint32_t rate = 2 + tier;
    const uint32_t eligible = total <= limit ? total : limit;
    volatile uint32_t rebate = eligible * rate / 100;
    VMProtectEnd();
    return rebate;
}

extern "C" __declspec(noinline) void write_frame(unsigned char *output, const unsigned char *payload,
                                                 size_t size) {
    output[0] = static_cast<unsigned char>(size);
    if (size != 0)
        __movsb(output + 1, payload, size);
}

static uintptr_t access_pc;
static uintptr_t guarded_address;
static unsigned guard_events;
static bool observed_instruction;

static LONG CALLBACK ObserveSourceRead(EXCEPTION_POINTERS *exception) {
    const EXCEPTION_RECORD &record = *exception->ExceptionRecord;
    if (record.ExceptionCode != STATUS_GUARD_PAGE_VIOLATION || record.NumberParameters < 2 ||
        record.ExceptionInformation[0] != 0 || record.ExceptionInformation[1] != guarded_address)
        return EXCEPTION_CONTINUE_SEARCH;

    access_pc = reinterpret_cast<uintptr_t>(record.ExceptionAddress);
    const auto *instruction = reinterpret_cast<const unsigned char *>(access_pc);
    observed_instruction = instruction[0] == 0xf3 && instruction[1] == 0xa4;
    ++guard_events;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static bool ParseInteger(const char *text, long minimum, long maximum, long &value) {
    const char *digits = text[0] == '-' ? text + 1 : text;
    if (*digits == '\0' || digits[std::strspn(digits, "0123456789")] != '\0')
        return false;
    errno = 0;
    value = std::strtol(text, nullptr, 10);
    return errno == 0 && value >= minimum && value <= maximum;
}

static int InvalidInput() {
    std::fputs("invalid arguments\n", stderr);
    return 2;
}

static int FixtureError() {
    std::fputs("frame observation setup failed\n", stderr);
    return 3;
}

static int RunFrame(bool guard, const unsigned char *payload, unsigned size) {
    void *registration = nullptr;
    unsigned char *page = nullptr;
    if (guard && size != 0) {
        page = static_cast<unsigned char *>(VirtualAlloc(nullptr, 1, MEM_COMMIT | MEM_RESERVE,
                                                        PAGE_READWRITE));
        if (!page)
            return FixtureError();
        std::memcpy(page, payload, size);
        guarded_address = reinterpret_cast<uintptr_t>(page);
        DWORD old_protect;
        registration = AddVectoredExceptionHandler(1, ObserveSourceRead);
        if (!registration || !VirtualProtect(page, 1, PAGE_READWRITE | PAGE_GUARD, &old_protect)) {
            if (registration)
                RemoveVectoredExceptionHandler(registration);
            VirtualFree(page, 0, MEM_RELEASE);
            return FixtureError();
        }
    }

    unsigned char frame[9]{};
    write_frame(frame, page ? page : payload, size);
    if (registration) {
        RemoveVectoredExceptionHandler(registration);
        VirtualFree(page, 0, MEM_RELEASE);
    }

    if (guard) {
        const auto base = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
        std::fprintf(stderr, "observation %u %llx %llx %u\n", guard_events,
                     static_cast<unsigned long long>(base), static_cast<unsigned long long>(access_pc),
                     observed_instruction ? 1u : 0u);
    }

    std::printf("frame");
    for (unsigned i = 0; i <= size; ++i)
        std::printf(" %02x", static_cast<unsigned>(frame[i]));
    std::puts("");
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2)
        return InvalidInput();

    if (std::strcmp(argv[1], "shipping") == 0) {
        long zone, weight, fuel;
        if (argc != 5 || !ParseInteger(argv[2], 0, 5, zone) ||
            !ParseInteger(argv[3], 1, 100, weight) || !ParseInteger(argv[4], 0, 10, fuel))
            return InvalidInput();
        std::printf("shipping %u\n", shipping_charge(zone, weight, fuel));
    } else if (std::strcmp(argv[1], "stock") == 0) {
        long level, capacity;
        if (argc < 4 || argc > 12 || !ParseInteger(argv[2], 0, 1000, level) ||
            !ParseInteger(argv[3], level, 1000, capacity))
            return InvalidInput();
        int32_t changes[8]{};
        StockEvent events[8]{};
        const uint32_t count = static_cast<uint32_t>(argc - 4);
        for (uint32_t i = 0; i < count; ++i) {
            long delta;
            if (!ParseInteger(argv[i + 4], -1000, 1000, delta))
                return InvalidInput();
            changes[i] = delta;
        }
        const uint32_t final_level = stock_batch(level, capacity, changes, count, events);
        std::printf("stock %u", final_level);
        for (uint32_t i = 0; i < count; ++i)
            std::printf(" %c%u", events[i].accepted ? '+' : '!', events[i].level);
        std::puts("");
    } else if (std::strcmp(argv[1], "payment") == 0) {
        long total, tier;
        if (argc != 4 || !ParseInteger(argv[2], 0, 10000, total) ||
            !ParseInteger(argv[3], 0, 3, tier))
            return InvalidInput();
        const uint32_t rebate = payment_rebate(total, tier);
        std::printf("payment %u %u\n", rebate, static_cast<uint32_t>(total) - rebate);
    } else if (std::strcmp(argv[1], "frame") == 0) {
        long guard;
        if (argc < 3 || argc > 11 || !ParseInteger(argv[2], 0, 1, guard))
            return InvalidInput();
        unsigned char payload[8]{};
        const unsigned size = static_cast<unsigned>(argc - 3);
        for (unsigned i = 0; i < size; ++i) {
            long value;
            if (!ParseInteger(argv[i + 3], 0, 255, value))
                return InvalidInput();
            payload[i] = static_cast<unsigned char>(value);
        }
        return RunFrame(guard != 0, payload, size);
    } else {
        return InvalidInput();
    }
    return 0;
}
