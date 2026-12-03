#include <windows.h>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" std::uint32_t FixtureCallFrames(std::uint32_t, std::uint32_t, std::uint64_t *, std::uint32_t);

static bool Dword(const char *text, std::uint32_t &out)
{
    char *end = nullptr;
    errno = 0;
    const auto value = std::strtoull(text, &end, 0);
    if (errno || end == text || *end || text[0] == '-' || value > UINT32_MAX)
        return false;
    out = static_cast<std::uint32_t>(value);
    return true;
}

int main(int argc, char **argv)
{
    std::uint32_t seed, depth, selector;
    if (argc != 5 || std::strcmp(argv[1], "call-frames") ||
        !Dword(argv[2], seed) || !Dword(argv[3], depth) || !Dword(argv[4], selector))
        return 2;
    const auto remaining = selector & 0xff;
    if (depth > 6 || selector > 0x1ff || (remaining > depth && remaining != 0xff))
        return 2;
    std::uint64_t slots[8]{};
    const auto value = FixtureCallFrames(seed, depth, slots, selector);
    const auto base = reinterpret_cast<std::uintptr_t>(GetModuleHandleW(nullptr));
    std::printf("{\"returned\":%u,\"image_base\":%llu,\"slots\":[", value, static_cast<unsigned long long>(base));
    const char *separator = "";
    for (const auto slot : slots) {
        std::printf("%s%llu", separator, static_cast<unsigned long long>(slot));
        separator = ",";
    }
    std::printf("]}\n");
    return 0;
}
