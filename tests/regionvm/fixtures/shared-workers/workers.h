#ifndef REGIONVM_FIXTURE_SHARED_WORKERS_H
#define REGIONVM_FIXTURE_SHARED_WORKERS_H

#include <stdint.h>

typedef struct {
    volatile long count;
    volatile long ready;
} WorkState;

uint64_t PublishWork(WorkState *state);
uint64_t AcquireWork(WorkState *state);

#endif
