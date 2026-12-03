#include "business.h"

#include <windows.h>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <vector>

static std::uint64_t Number(const char *text)
{
    char *end = nullptr;
    errno = 0;
    const auto value = std::strtoull(text, &end, 0);
    if (errno || end == text || *end || text[0] == '-')
        throw std::runtime_error("expected an unsigned fixture value");
    return value;
}

static std::uint32_t Dword(const char *text)
{
    const auto value = Number(text);
    if (value > UINT32_MAX)
        throw std::runtime_error("fixture operand exceeds 32 bits");
    return static_cast<std::uint32_t>(value);
}

static void Records(const std::vector<FixtureRecord> &rows)
{
    std::printf("[");
    const char *separator = "";
    for (const auto &row : rows) {
        std::printf("%s[%u,%u,%u]", separator, row.key, row.amount, row.flags);
        separator = ",";
    }
    std::printf("]");
}

static void Batch(int argc, char **argv)
{
    if (argc < 4)
        throw std::runtime_error("batch expects alias and count");
    const auto alias = Dword(argv[2]);
    const auto count = Dword(argv[3]);
    if (alias > 1 || count > 16 || argc != 4 + 3 * static_cast<int>(count))
        throw std::runtime_error("invalid batch count or alias state");
    std::vector<FixtureRecord> input, output(count, {0xaaaaaaaa, 0xbbbbbbbb, 0xcccccccc});
    for (std::uint32_t i = 0; i < count; ++i)
        input.push_back({Dword(argv[4 + 3 * i]), Dword(argv[5 + 3 * i]), Dword(argv[6 + 3 * i])});
    FixtureLedger ledger{};
    const auto result = FixtureProcessBatch(input.data(), alias ? input.data() : output.data(), count, &ledger);
    std::printf("{\"returned\":\"0x%llx\",\"input\":", static_cast<unsigned long long>(result));
    Records(input);
    std::printf(",\"output\":");
    Records(alias ? input : output);
    std::printf(",\"events\":[");
    for (std::uint32_t i = 0; i < ledger.event_count; ++i)
        std::printf("%s%u", i ? "," : "", ledger.events[i]);
    std::printf("],\"reentries\":%u,\"depth_after\":%u,\"nested_result\":\"0x%llx\"}\n",
                ledger.reentries, ledger.depth, static_cast<unsigned long long>(ledger.nested_result));
}

static void Mini(char **argv)
{
    FixtureMiniObservation observed{};
    observed.returned = UINT64_C(0xfedcba9876543210);
    if (!FixtureProbeMini(Dword(argv[2]), Dword(argv[3]), Dword(argv[4]), Dword(argv[5]), Dword(argv[6]) != 0,
                          Dword(argv[7]) != 0, &observed))
        throw std::runtime_error("Windows could not allocate or release a private fixture page");
    const auto base = reinterpret_cast<std::uintptr_t>(GetModuleHandleW(nullptr));
    std::printf("{\"returned\":\"0x%llx\",\"calls\":%u,\"reentries\":%u,\"depth_after\":%u,"
                "\"nested_result\":\"0x%llx\",\"exception_code\":\"0x%lx\",\"exception_access\":%u,"
                "\"fault_rva\":%llu,\"thread_id\":%u}\n",
                static_cast<unsigned long long>(observed.returned), observed.context.calls, observed.context.reentries,
                observed.context.depth, static_cast<unsigned long long>(observed.context.nested_result),
                static_cast<unsigned long>(observed.fault_code), observed.exception_access,
                static_cast<unsigned long long>(observed.exception_pc ? observed.exception_pc - base : 0), observed.thread_id);
}

int main(int argc, char **argv)
{
    try {
        if (argc >= 2 && std::strcmp(argv[1], "batch") == 0) {
            Batch(argc, argv);
            return 0;
        }
        if (argc == 8 && std::strcmp(argv[1], "mini") == 0) {
            Mini(argv);
            return 0;
        }
        std::uint64_t result = 0;
        if (argc == 7 && std::strcmp(argv[1], "control") == 0) {
            const auto run = Dword(argv[2]) ? FixtureControlAlternate : FixtureControl;
            result = run(Dword(argv[3]), Dword(argv[4]), Dword(argv[5]), Dword(argv[6]));
        } else if (argc == 5 && std::strcmp(argv[1], "circuit") == 0) {
            result = FixtureCircuit(Dword(argv[2]), Dword(argv[3]), Dword(argv[4]));
        } else if (argc == 5 && std::strcmp(argv[1], "diamond") == 0) {
            result = FixtureDiamond(Dword(argv[2]), Dword(argv[3]), Dword(argv[4]));
        } else if (argc == 6 && std::strcmp(argv[1], "private") == 0) {
            result = FixturePrivateObject(Dword(argv[2]), Dword(argv[3]), Number(argv[4]), Dword(argv[5]));
        } else {
            throw std::runtime_error("expected a named fixture mode with its operands");
        }
        std::printf("{\"returned\":\"0x%llx\"}\n", static_cast<unsigned long long>(result));
        return 0;
    } catch (const std::exception &error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 2;
    }
}
