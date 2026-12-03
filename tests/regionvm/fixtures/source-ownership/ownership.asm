OPTION CASEMAP:NONE

PUBLIC M2Entry, M2EntryEnd, M2EntryZeroBranch, M2Loop, M2EvenBranch, M2Even
PUBLIC M2OddJoin, M2PrivateCall, M2CallContinuation, M2Backedge, M2Finish
PUBLIC M2Alternate, M2AlternateCall, M2PrivateHelper, M2PrivateHelperEnd
PUBLIC M2ShareLeft, M2ShareRight, M2ShareLeftJump, M2ShareRightJump, M2SharedTail, M2SharedTailEnd
PUBLIC M2InteriorOwner, M2Interior, M2OutsideJump, M2OutsideJumpSite
PUBLIC M2OutsidePublic, M2OutsidePublicCall
PUBLIC M2Finite, M2FiniteBound, M2FiniteOutOfRange, M2FiniteJump, M2FiniteTable, M2CaseA, M2CaseB, M2Default

.code

ALIGN 16
M2Entry PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp, 20h
    .allocstack 20h
    .endprolog
    mov ebx, ecx
    xor edx, edx
    test ebx, ebx
M2EntryZeroBranch::
    jz M2Finish
M2Loop::
    mov ecx, ebx
    test ecx, 1
M2EvenBranch::
    jz M2Even
    add ecx, 2
M2OddJoin::
    jmp M2PrivateCall
M2Even::
    add ecx, 4
M2PrivateCall::
    call M2PrivateHelper
M2CallContinuation::
    add edx, eax
    dec ebx
M2Backedge::
    jnz M2Loop
M2Finish::
    mov eax, edx
    add rsp, 20h
    pop rbx
    ret
M2EntryEnd::
M2Entry ENDP

ALIGN 16
M2Alternate PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
M2AlternateCall::
    call M2PrivateHelper
    add eax, 7
    add rsp, 28h
    ret
M2Alternate ENDP

ALIGN 16
M2PrivateHelper PROC
    lea eax, [rcx + rcx * 2 + 1]
    ret
M2PrivateHelperEnd::
M2PrivateHelper ENDP

ALIGN 16
M2ShareLeft PROC
    lea eax, [rcx + 1]
M2ShareLeftJump::
    jmp M2SharedTail
M2ShareLeft ENDP

ALIGN 16
M2ShareRight PROC
    lea eax, [rcx + 2]
M2ShareRightJump::
    jmp M2SharedTail
M2ShareRight ENDP

ALIGN 16
M2SharedTail PROC
    add eax, 5
    ret
M2SharedTailEnd::
M2SharedTail ENDP

ALIGN 16
M2InteriorOwner PROC
    lea eax, [rcx + 5]
M2Interior::
    add eax, 2
    ret
M2InteriorOwner ENDP

ALIGN 16
M2OutsideJump PROC
    xor eax, eax
M2OutsideJumpSite::
    jmp M2Interior
M2OutsideJump ENDP

ALIGN 16
M2OutsidePublic PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
M2OutsidePublicCall::
    call M2Alternate
    add rsp, 28h
    ret
M2OutsidePublic ENDP

ALIGN 16
M2Finite PROC
    mov ecx, ecx
M2FiniteBound::
    cmp ecx, 2
M2FiniteOutOfRange::
    ja M2Default
    lea rdx, M2FiniteTable
M2FiniteJump::
    jmp qword ptr [rdx + rcx * 8]
M2CaseA::
    mov eax, 101
    ret
M2CaseB::
    mov eax, 203
    ret
M2Default::
    mov eax, 307
    ret
M2Finite ENDP

.const
ALIGN 8
M2FiniteTable LABEL QWORD
    DQ OFFSET M2CaseA, OFFSET M2CaseA, OFFSET M2CaseB

END
