OPTION CASEMAP:NONE

.code

PUBLIC FixtureStackAddressDifference, FixtureStackDifferenceSite
FixtureStackAddressDifference PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov dword ptr [rsp+10h], 12345678h
    lea rax, [rsp+10h]
FixtureStackDifferenceSite::
    sub rax, rcx
    add rsp, 28h
    ret
FixtureStackAddressDifference ENDP

PUBLIC FixtureMachineReturnObservation, FixtureMachineReturnRead
FixtureMachineReturnObservation PROC
FixtureMachineReturnRead::
    mov rax, [rsp]
    mov [rcx], rax
    xor eax, eax
    ret
FixtureMachineReturnObservation ENDP

PUBLIC FixtureFrameAccess
FixtureFrameAccess PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov dword ptr [rsp+10h], ecx
    lea r11, [rsp+10h]
    mov edx, dword ptr [r11]
    lea rax, [r11+2]
    sub rax, r11
    add eax, edx
    add rsp, 28h
    ret
FixtureFrameAccess ENDP

PUBLIC ProbeStackAddressDifference
ProbeStackAddressDifference PROC FRAME
    sub rsp, 38h
    .allocstack 38h
    .endprolog
    lea rcx, [rsp+28h]
    call FixtureStackAddressDifference
    add rsp, 38h
    ret
ProbeStackAddressDifference ENDP

PUBLIC ProbeMachineReturnObservation
ProbeMachineReturnObservation PROC FRAME
    sub rsp, 38h
    .allocstack 38h
    .endprolog
    lea rcx, [rsp+28h]
    call FixtureMachineReturnObservation
resume:
    lea rdx, resume
    xor eax, eax
    cmp [rsp+28h], rdx
    sete al
    add rsp, 38h
    ret
ProbeMachineReturnObservation ENDP

PUBLIC FixtureDiscardStackTemporary
FixtureDiscardStackTemporary PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    lea rax, [rsp+10h]
    cmp rax, rcx
    ; Void caller ignores RAX. ADD overwrites the CMP flags.
    add rsp, 28h
    ret
FixtureDiscardStackTemporary ENDP

END
