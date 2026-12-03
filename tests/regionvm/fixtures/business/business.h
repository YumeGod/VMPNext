#pragma once

#include <cstdint>

struct FixtureRecord {
    std::uint32_t key;
    std::uint32_t amount;
    std::uint32_t flags;
};

struct FixtureLedger {
    std::uint32_t events[16];
    std::uint32_t event_count;
    std::uint32_t reentries;
    std::uint32_t depth;
    std::uint64_t nested_result;
};

struct FixtureMiniContext {
    std::uint32_t calls;
    std::uint32_t reentries;
    std::uint32_t depth;
    std::uint32_t reenter;
    std::uint64_t nested_result;
};

struct FixtureMiniObservation {
    std::uint64_t returned;
    FixtureMiniContext context;
    std::uint32_t fault_code;
    std::uint32_t exception_access;
    std::uintptr_t exception_pc;
    std::uint32_t thread_id;
};

using BatchCallback = std::uint64_t (*)(FixtureRecord *, FixtureRecord *, std::uint32_t, FixtureLedger *);
using MiniCallback = std::uint64_t (*)(FixtureMiniContext *);

constexpr std::uint32_t fixture_audit = 1;
constexpr std::uint32_t fixture_stop = 2;
constexpr std::uint32_t fixture_invalid = 4;
constexpr std::uint32_t fixture_reenter = 8;
constexpr std::uint32_t fixture_audit_error = 16;

extern "C" {
std::uint64_t FixtureProcessBatch(FixtureRecord *, FixtureRecord *, std::uint32_t, FixtureLedger *);
std::uint64_t FixtureMini(std::uint32_t, std::uint32_t, std::uint32_t, const std::uint32_t *, FixtureMiniContext *);
std::uint64_t FixtureMiniNested(FixtureMiniContext *);
bool FixtureProbeMini(std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t, bool, bool, FixtureMiniObservation *);
std::uint64_t FixtureControl(std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t);
std::uint64_t FixtureControlAlternate(std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t);
std::uint64_t FixtureCircuit(std::uint32_t, std::uint32_t, std::uint32_t);
std::uint64_t FixtureDiamond(std::uint32_t, std::uint32_t, std::uint32_t);
std::uint64_t FixturePrivateObject(std::uint32_t, std::uint32_t, std::uint64_t, std::uint32_t);
}

#ifndef FIXTURE_BUILD_LEDGER
extern "C" __declspec(dllimport)
std::uint32_t FixturePostLedger(FixtureLedger *, FixtureRecord *, std::uint32_t, BatchCallback, std::uint32_t);
extern "C" __declspec(dllimport)
std::uint64_t FixtureMiniFinalize(std::uint32_t, std::uint32_t, FixtureMiniContext *, MiniCallback);
#endif
