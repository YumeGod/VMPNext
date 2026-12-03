#define FIXTURE_BUILD_LEDGER
#include "business.h"

static void AppendEvent(FixtureLedger *ledger, std::uint32_t value)
{
    if (ledger->event_count < 16)
        ledger->events[ledger->event_count++] = value;
}

extern "C" __declspec(dllexport)
std::uint32_t FixturePostLedger(FixtureLedger *ledger, FixtureRecord *next, std::uint32_t score,
                                BatchCallback callback, std::uint32_t flags)
{
    AppendEvent(ledger, 0x10000000u | (score & 0xffffu));
    if (next) {
        next->amount += (score & 7u) + 1u;
        AppendEvent(ledger, 0x20000000u | (next->amount & 0xffffu));
    }
    if ((flags & fixture_reenter) && ledger->depth == 0) {
        ++ledger->depth;
        ++ledger->reentries;
        AppendEvent(ledger, 0x30000000u);
        FixtureRecord input{17, 3, 0};
        FixtureRecord output{};
        ledger->nested_result = callback(&input, &output, 1, ledger);
        AppendEvent(ledger, 0x40000000u | (output.amount & 0xffffu));
        --ledger->depth;
    }
    if (flags & fixture_audit_error) {
        AppendEvent(ledger, 0x50000000u);
        return 1;
    }
    return 0;
}

extern "C" __declspec(dllexport)
std::uint64_t FixtureMiniFinalize(std::uint32_t a, std::uint32_t b, FixtureMiniContext *context, MiniCallback callback)
{
    ++context->calls;
    if (context->reenter && context->depth == 0) {
        ++context->depth;
        ++context->reentries;
        context->nested_result = callback(context);
        --context->depth;
    }
    return (std::uint64_t(a + 0x23u) << 32) | (b ^ 0xa5u);
}
