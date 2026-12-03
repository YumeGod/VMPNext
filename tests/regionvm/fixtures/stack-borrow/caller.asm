OPTION CASEMAP:NONE

EXTERN __imp_WriteAndReenter:QWORD
EXTERN __imp_WriteCaller:QWORD
EXTERN __imp_WriteBorrowWithFifth:QWORD
EXTERN __imp_RememberBorrow:QWORD
EXTERN __imp_RememberCallback:QWORD
EXTERN __imp_WriteThenRead:QWORD

.data
PUBLIC M23Depth, M23InnerResult, M23CallbackCount
M23Depth DWORD 0
M23InnerResult DWORD 0
M23CallbackCount DWORD 0

.code
PUBLIC ReenterStackFixture, M23AliasBase, M23AliasTail, M23BorrowCall
ReenterStackFixture PROC FRAME
    sub rsp, 38h
    .allocstack 38h
    .endprolog
    mov dword ptr [rsp+28h], ecx
M23AliasBase::
    lea rcx, [rsp+28h]
M23AliasTail::
    lea rdx, [rsp+2ah]
    lea r8, M23StackReenter
M23BorrowCall::
    call qword ptr [__imp_WriteAndReenter]
    mov eax, dword ptr [rsp+28h]
    add rsp, 38h
    ret
ReenterStackFixture ENDP

PUBLIC M23StackReenter, M23ChildCall
M23StackReenter PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    inc dword ptr [M23CallbackCount]
    cmp dword ptr [M23Depth], 0
    jne Done
    inc dword ptr [M23Depth]
    mov ecx, 11223347h
M23ChildCall::
    call ReenterStackFixture
    mov dword ptr [M23InnerResult], eax
    dec dword ptr [M23Depth]
Done:
    add rsp, 28h
    ret
M23StackReenter ENDP

PUBLIC M23CallerState, M23ScalarWidth, M23FifthArg, M23CallerStateCall
M23CallerState PROC FRAME
    sub rsp, 38h
    .allocstack 38h
    .endprolog
M23ScalarWidth::
    mov ecx, ecx
    lea r8, M23CallerCallback
    mov r9d, 9
M23FifthArg::
    mov dword ptr [rsp+20h], 13
M23CallerStateCall::
    call qword ptr [__imp_WriteCaller]
    add rsp, 38h
    ret
M23CallerState ENDP

PUBLIC M23CallerCallback
M23CallerCallback PROC
    mov eax, dword ptr [rdx]
    lea eax, [rax+rax*2]
    add eax, ecx
    ret
M23CallerCallback ENDP

PUBLIC M23OutgoingAlias, M23OutgoingArg, M23OutgoingAliasBase, M23OutgoingAliasTail, M23OutgoingCall
M23OutgoingAlias PROC FRAME
    sub rsp, 38h
    .allocstack 38h
    .endprolog
M23OutgoingArg::
    mov dword ptr [rsp+20h], 01020304h
M23OutgoingAliasBase::
    lea rcx, [rsp+20h]
M23OutgoingAliasTail::
    lea rdx, [rsp+22h]
    lea r8, M23BorrowLeaf
    xor r9d, r9d
M23OutgoingCall::
    call qword ptr [__imp_WriteBorrowWithFifth]
    add rsp, 38h
    ret
M23OutgoingAlias ENDP

PUBLIC M23EscapedBorrow, M23EscapedBorrowBase, M23EscapedBorrowTail, M23EscapedBorrowCall
M23EscapedBorrow PROC FRAME
    sub rsp, 38h
    .allocstack 38h
    .endprolog
    mov dword ptr [rsp+28h], 01020304h
M23EscapedBorrowBase::
    lea rcx, [rsp+28h]
M23EscapedBorrowTail::
    lea rdx, [rsp+2ah]
    lea r8, M23BorrowLeaf
M23EscapedBorrowCall::
    call qword ptr [__imp_RememberBorrow]
    add rsp, 38h
    ret
M23EscapedBorrow ENDP

PUBLIC M23BorrowLeaf
M23BorrowLeaf PROC
    ret
M23BorrowLeaf ENDP

PUBLIC M23RetainCallback, M23RetainCallbackCall
M23RetainCallback PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    lea rcx, M23CallerCallback
M23RetainCallbackCall::
    call qword ptr [__imp_RememberCallback]
    add rsp, 28h
    ret
M23RetainCallback ENDP

PUBLIC M23CallFault, M23FaultCallSite
M23CallFault PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
M23FaultCallSite::
    call qword ptr [__imp_WriteThenRead]
    add rsp, 28h
    ret
M23CallFault ENDP

PUBLIC M23LocalCall, M23LocalCallSite, M23LocalHelper
M23LocalCall PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
M23LocalCallSite::
    call M23LocalHelper
    add rsp, 28h
    ret
M23LocalCall ENDP

M23LocalHelper PROC
    lea eax, [rcx+7]
    ret
M23LocalHelper ENDP

END
