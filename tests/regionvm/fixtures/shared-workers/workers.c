#include "workers.h"

#include <intrin.h>

uint64_t PublishWork(WorkState *state)
{
    const uint32_t previous_count = (uint32_t)_InterlockedExchangeAdd(&state->count, 1);
    const uint32_t previous_ready = (uint32_t)_InterlockedExchange(&state->ready, 1);
    return ((uint64_t)previous_count << 32) | previous_ready;
}

uint64_t AcquireWork(WorkState *state)
{
    const uint32_t observed_ready = (uint32_t)_InterlockedCompareExchange(&state->ready, 0, 0);
    const uint32_t previous_count = (uint32_t)_InterlockedExchangeAdd(&state->count, 10);
    return ((uint64_t)previous_count << 32) | observed_ready;
}
