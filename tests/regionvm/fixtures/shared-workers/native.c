#include "workers.h"

#include <windows.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    WorkState *state;
    uint64_t (*call)(WorkState *);
    HANDLE start;
    uint64_t result;
    DWORD thread_id;
} Worker;

static DWORD WINAPI RunWorker(void *opaque)
{
    Worker *worker = (Worker *)opaque;
    if (WaitForSingleObject(worker->start, 5000) != WAIT_OBJECT_0)
        return 1;
    worker->thread_id = GetCurrentThreadId();
    worker->result = worker->call(worker->state);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 2 || (strcmp(argv[1], "publish") != 0 && strcmp(argv[1], "acquire") != 0))
        return 2;
    static WorkState state = {0, 0};
    static Worker workers[2] = {{&state, PublishWork, NULL, 0, 0}, {&state, AcquireWork, NULL, 0, 0}};
    HANDLE threads[2];
    for (unsigned index = 0; index < 2; ++index) {
        workers[index].start = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (!workers[index].start)
            return 3;
        threads[index] = CreateThread(NULL, 0, RunWorker, &workers[index], 0, NULL);
        if (!threads[index])
            return 4;
    }
    const unsigned first = strcmp(argv[1], "publish") == 0 ? 0 : 1;
    for (unsigned step = 0; step < 2; ++step) {
        const unsigned worker = first ^ step;
        DWORD exit_code = 1;
        if (!SetEvent(workers[worker].start) || WaitForSingleObject(threads[worker], 5000) != WAIT_OBJECT_0 ||
            !GetExitCodeThread(threads[worker], &exit_code) || exit_code)
            return 5;
    }
    printf("%ld %ld %llx %llx %lu %lu\n", state.count, state.ready, workers[0].result, workers[1].result,
           workers[0].thread_id, workers[1].thread_id);
    for (unsigned index = 0; index < 2; ++index) {
        CloseHandle(workers[index].start);
        CloseHandle(threads[index]);
    }
    return 0;
}
