OPTION CASEMAP:NONE

EXTERN __imp_FixtureMiniFinalize:QWORD
EXTERN FixtureMiniNested:PROC

.code

PUBLIC FixtureMini, FixtureMiniLoop, FixtureMiniPure, FixtureMiniLoad32, FixtureMiniMerge, FixtureMiniInternalCall
PUBLIC FixtureMiniBackedge, FixtureMiniExternalCall, FixtureMiniFold
FixtureMini PROC FRAME
    push rbx
    .pushreg rbx
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    push r14
    .pushreg r14
    push r15
    .pushreg r15
    sub rsp, 20h
    .allocstack 20h
    .endprolog
    mov r12d, ecx
    mov r13d, edx
    mov r14d, r8d
    mov r15, r9
    mov rbx, qword ptr [rsp+70h]
    test r14d, r14d
    jz MiniFinalize
FixtureMiniLoop::
    mov eax, r12d
    xor eax, r13d
    test al, 1
    jnz MiniLoadArm
FixtureMiniPure::
    lea eax, [r13+r13*2+5]
    add r12d, eax
    rol r12d, 3
    jmp FixtureMiniMerge
MiniLoadArm:
    lea eax, [r12+7]
    xor r13d, eax
FixtureMiniLoad32::
    add r13d, dword ptr [r15]
FixtureMiniMerge::
    mov ecx, r12d
    mov edx, r13d
FixtureMiniInternalCall::
    call FixtureMiniFold
    mov r12d, eax
    dec r14d
FixtureMiniBackedge::
    jne FixtureMiniLoop
MiniFinalize:
    mov ecx, r12d
    mov edx, r13d
    mov r8, rbx
    lea r9, FixtureMiniNested
FixtureMiniExternalCall::
    call qword ptr [__imp_FixtureMiniFinalize]
    add rsp, 20h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
FixtureMini ENDP

FixtureMiniFold PROC
    mov eax, edx
    shr eax, 3
    xor eax, edx
    add eax, ecx
    ret
FixtureMiniFold ENDP

END
