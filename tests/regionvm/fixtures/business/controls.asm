OPTION CASEMAP:NONE

.code

PUBLIC FixtureControl, FixtureControlAlternate, FixtureControlLoop, FixtureControlDiamond, FixtureControlMerge
PUBLIC FixtureControlSwap, FixtureControlBackedge, FixtureControlCallA, FixtureControlCallB
PUBLIC FixtureControlHelper, FixtureControlRecursive, FixtureControlRecursionCall
FixtureControl PROC FRAME
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    push r14
    .pushreg r14
    push r15
    .pushreg r15
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov r12d, ecx
    mov r13d, edx
    mov r14d, r8d
    mov r15d, r9d
    test r14d, r14d
    jz ControlReturn
FixtureControlLoop::
    lea eax, [r12+r14]
    test al, 1
FixtureControlDiamond::
    jnz ControlOdd
    lea r12d, [r12+r13*2+3]
    rol r12d, 3
    jmp FixtureControlMerge
ControlOdd:
    test r15b, 2
    jnz FixtureControlMerge
    lea r13d, [r13+r12*2+7]
    xor r13d, r14d
FixtureControlMerge::
    mov ecx, r12d
    xor ecx, r13d
    test r15b, 1
    jnz ControlSecondCall
FixtureControlCallA::
    call FixtureControlHelper
    add r12d, eax
    jmp ControlAfterCall
ControlSecondCall:
FixtureControlCallB::
    call FixtureControlHelper
    xor r13d, eax
ControlAfterCall:
FixtureControlSwap::
    mov eax, r12d
    mov r12d, r13d
    mov r13d, eax
    test r15b, 4
    jnz ControlEarlyReturn
    dec r14d
FixtureControlBackedge::
    jnz FixtureControlLoop
ControlReturn:
    mov eax, r13d
    shl r12, 32
    or rax, r12
    add rsp, 28h
    pop r15
    pop r14
    pop r13
    pop r12
    ret
ControlEarlyReturn:
    mov eax, r13d
    shl r12, 32
    or rax, r12
    add rsp, 28h
    pop r15
    pop r14
    pop r13
    pop r12
    ret
FixtureControl ENDP

FixtureControlAlternate PROC
    xor ecx, 2
    xor edx, 4
    jmp FixtureControl
FixtureControlAlternate ENDP

FixtureControlHelper PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov edx, 2
    call FixtureControlRecursive
    xor eax, 141h
    add rsp, 28h
    ret
FixtureControlHelper ENDP

FixtureControlRecursive PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov eax, ecx
    test edx, edx
    jz RecursionEnd
    add ecx, 3
    dec edx
FixtureControlRecursionCall::
    call FixtureControlRecursive
    add eax, 5
RecursionEnd:
    add rsp, 28h
    ret
FixtureControlRecursive ENDP

PUBLIC FixtureCircuit, FixtureCircuitCarry, FixtureCircuitBranch
FixtureCircuit PROC
    mov eax, ecx
    add eax, edx
FixtureCircuitCarry::
    adc r8d, 0
FixtureCircuitBranch::
    jo CircuitOverflow
    rol eax, 7
    jmp CircuitJoin
CircuitOverflow:
    xor eax, 10000h
CircuitJoin:
    shl r8, 32
    or rax, r8
    ret
FixtureCircuit ENDP

PUBLIC FixtureDiamond, FixtureDiamondEven, FixtureDiamondOdd, FixtureDiamondMerge, FixtureDiamondBackedge
FixtureDiamond PROC
    test r8d, r8d
    jz DiamondExit
DiamondHead:
    test cl, 1
    jnz FixtureDiamondOdd
FixtureDiamondEven::
    lea eax, [rdx*4]
    add ecx, 3
    xor ecx, eax
    jmp FixtureDiamondMerge
FixtureDiamondOdd::
    lea eax, [rcx*2]
    add edx, 7
    xor edx, eax
FixtureDiamondMerge::
    lea eax, [r8+r8*2]
    add ecx, eax
    xor edx, ecx
    dec r8d
FixtureDiamondBackedge::
    jnz DiamondHead
DiamondExit:
    mov eax, edx
    shl rcx, 32
    or rax, rcx
    ret
FixtureDiamond ENDP

PUBLIC FixturePrivateObject, FixturePrivateStore8, FixturePrivateStore16, FixturePrivateStore32, FixturePrivateStore64
FixturePrivateObject PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov edx, edx
    mov rax, -1
    cmp ecx, 32
    ja PrivateDone
    cmp edx, ecx
    jae PrivateDone
    cmp r9d, 8
    ja PrivateDone
    lea r11d, [rdx+r9]
    cmp r11d, ecx
    ja PrivateDone
    mov r10, 7766554433221100h
    mov qword ptr [rsp], r10
    not r10
    mov qword ptr [rsp+8], r10
    rol r10, 8
    mov qword ptr [rsp+16], r10
    not r10
    mov qword ptr [rsp+24], r10
    cmp r9d, 1
    je FixturePrivateStore8
    cmp r9d, 2
    je FixturePrivateStore16
    cmp r9d, 4
    je FixturePrivateStore32
    cmp r9d, 8
    jne PrivateDone
FixturePrivateStore64::
    mov qword ptr [rsp+rdx], r8
    jmp PrivateDigest
FixturePrivateStore32::
    mov dword ptr [rsp+rdx], r8d
    jmp PrivateDigest
FixturePrivateStore16::
    mov word ptr [rsp+rdx], r8w
    jmp PrivateDigest
FixturePrivateStore8::
    mov byte ptr [rsp+rdx], r8b
PrivateDigest:
    mov rax, qword ptr [rsp]
    rol rax, 3
    xor rax, qword ptr [rsp+8]
    rol rax, 7
    xor rax, qword ptr [rsp+16]
    rol rax, 11
    xor rax, qword ptr [rsp+24]
PrivateDone:
    add rsp, 28h
    ret
FixturePrivateObject ENDP

END
