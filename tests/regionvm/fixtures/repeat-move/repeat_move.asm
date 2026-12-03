OPTION CASEMAP:NONE
.code

PUBLIC M3RepMove, M3RepMoveSite
M3RepMove PROC FRAME
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    .endprolog
    mov rsi, rcx
    mov rdi, rdx
    mov rcx, r8
    cld
    test r9b, r9b
    jz M3RepMoveSite
    std
M3RepMoveSite::
    rep movsb
    cld
    pop rdi
    pop rsi
    ret
M3RepMove ENDP

PUBLIC M3RepFill, M3RepFillSite
M3RepFill PROC FRAME
    push rdi
    .pushreg rdi
    .endprolog
    mov rax, rcx
    mov rdi, rdx
    mov rcx, r8
    cld
M3RepFillSite::
    rep stosb
    pop rdi
    ret
M3RepFill ENDP

END
