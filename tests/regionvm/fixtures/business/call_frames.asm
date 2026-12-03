OPTION CASEMAP:NONE

.code

; The native driver requests one activation per run. The observer writes eight
; qwords: entry slot and value, exit slot and value, resumed RSP and site tag,
; entry RSP of the outer caller, and (result << 32) | saved input.
ObserveEntry MACRO
    lea r10, [rsp+38h]
    mov qword ptr [r8], r10
    mov r11, qword ptr [r10]
    mov qword ptr [r8+8], r11
ENDM

ObserveResume MACRO
    mov qword ptr [r8+20h], rsp
    mov qword ptr [r8+28h], r11
ENDM

ObserveResult MACRO
    mov r10d, dword ptr [rsp+28h]
    mov r11d, eax
    shl r11, 32
    or r10, r11
    mov qword ptr [r8+38h], r10
ENDM

ObserveExit MACRO
    mov qword ptr [r8+10h], rsp
    mov r10, qword ptr [rsp]
    mov qword ptr [r8+18h], r10
ENDM

PUBLIC FixtureCallFrames, FixtureCallFramesWorker
PUBLIC FixtureCallFramesSiteA, FixtureCallFramesSiteB, FixtureCallFramesSiteRecursive
PUBLIC FixtureCallFramesResumeA, FixtureCallFramesResumeB, FixtureCallFramesResumeRecursive
PUBLIC FixtureCallFramesRet, FixtureCallFramesUnobservedRet
PUBLIC FixtureCallFramesWorkerRet, FixtureCallFramesUnobservedWorkerRet

FixtureCallFrames PROC FRAME
    sub rsp, 38h
    .allocstack 38h
    .endprolog
    mov qword ptr [rsp+20h], r8
    mov dword ptr [rsp+28h], ecx
    lea r10, [rsp+38h]
    mov qword ptr [r8+30h], r10
    cmp r9b, 0ffh
    jne OuterChooseCall
    ObserveEntry
OuterChooseCall:
    test r9d, 100h
    jnz OuterCallB
FixtureCallFramesSiteA::
    call FixtureCallFramesWorker
FixtureCallFramesResumeA::
    mov r11d, 1
    xor eax, 141h
    jmp OuterResume
OuterCallB:
FixtureCallFramesSiteB::
    call FixtureCallFramesWorker
FixtureCallFramesResumeB::
    mov r11d, 2
    add eax, 23h
OuterResume:
    cmp r9b, 0ffh
    jne OuterUnobserved
    mov r8, qword ptr [rsp+20h]
    ObserveResume
    ObserveResult
    add rsp, 38h
    ObserveExit
FixtureCallFramesRet::
    ret
OuterUnobserved:
    add rsp, 38h
FixtureCallFramesUnobservedRet::
    ret
FixtureCallFrames ENDP

FixtureCallFramesWorker PROC FRAME
    sub rsp, 38h
    .allocstack 38h
    .endprolog
    mov qword ptr [rsp+20h], r8
    mov dword ptr [rsp+28h], ecx
    mov dword ptr [rsp+2ch], edx
    cmp dl, r9b
    jne WorkerChooseCall
    ObserveEntry
WorkerChooseCall:
    mov eax, ecx
    test edx, edx
    jz WorkerFinish
    add ecx, 3
    dec edx
FixtureCallFramesSiteRecursive::
    call FixtureCallFramesWorker
FixtureCallFramesResumeRecursive::
    mov r11d, 3
    mov r8, qword ptr [rsp+20h]
    mov edx, dword ptr [rsp+2ch]
    cmp dl, r9b
    jne WorkerResume
    ObserveResume
WorkerResume:
    add eax, 5
WorkerFinish:
    cmp dl, r9b
    jne WorkerUnobserved
    mov r8, qword ptr [rsp+20h]
    ObserveResult
    add rsp, 38h
    ObserveExit
FixtureCallFramesWorkerRet::
    ret
WorkerUnobserved:
    add rsp, 38h
FixtureCallFramesUnobservedWorkerRet::
    ret
FixtureCallFramesWorker ENDP

END
