OPTION CASEMAP:NONE

.code

RECORD_PRE_FLAGS MACRO result_reg
    pushfq
    pop r10
    mov qword ptr [result_reg+40], r10
ENDM

RECORD_REGISTER MACRO
    pushfq
    pop r9
    mov qword ptr [r8], rax
    mov qword ptr [r8+16], r9
    lahf
    movzx eax, ah
    mov qword ptr [r8+8], rax
ENDM

ADD_FORM MACRO routine, effect, left_reg, right_reg
PUBLIC routine, effect
routine PROC
    mov rax, rcx
effect::
    add left_reg, right_reg
    RECORD_REGISTER
    ret
routine ENDP
ENDM

ADD_FORM M22Add8, M22Add8Effect, al, dl
ADD_FORM M22Add16, M22Add16Effect, ax, dx
ADD_FORM M22Add32, M22Add32Effect, eax, edx
ADD_FORM M22Add64, M22Add64Effect, rax, rdx

WRITE_FORM MACRO routine, effect, target_reg, source_reg
PUBLIC routine, effect
routine PROC
    mov rax, rcx
    xor r9d, r9d
    stc
effect::
    mov target_reg, source_reg
    RECORD_REGISTER
    ret
routine ENDP
ENDM

WRITE_FORM M22WriteLowByte, M22WriteLowByteEffect, al, dl
WRITE_FORM M22WriteHighByte, M22WriteHighByteEffect, ah, dl
WRITE_FORM M22WriteWord, M22WriteWordEffect, ax, dx
WRITE_FORM M22WriteDword, M22WriteDwordEffect, eax, edx

SHIFT_FORM MACRO routine, effect, target_reg
PUBLIC routine, effect
routine PROC
    mov rax, rcx
    mov ecx, edx
    xor r9d, r9d
    stc
effect::
    shl target_reg, cl
    RECORD_REGISTER
    ret
routine ENDP
ENDM

SHIFT_FORM M22Shift8, M22Shift8Effect, al
SHIFT_FORM M22Shift16, M22Shift16Effect, ax
SHIFT_FORM M22Shift32, M22Shift32Effect, eax
SHIFT_FORM M22Shift64, M22Shift64Effect, rax

MEMORY_SHIFT_FORM MACRO routine, effect, operation, operand_size, count
PUBLIC routine, effect
routine PROC
    mov rax, rdx
    mov r11, rcx
    mov ecx, r8d
    xor r10d, r10d
    stc
    RECORD_PRE_FLAGS r9
effect::
    operation operand_size ptr [r11], count
    pushfq
    pop r10
    mov rdx, qword ptr [r11]
    mov qword ptr [r9], rax
    mov qword ptr [r9+8], rdx
    mov qword ptr [r9+16], r10
    ret
routine ENDP
ENDM

MEMORY_SHIFT_FORM M22MemoryRol8, M22MemoryRol8Effect, rol, byte, cl
MEMORY_SHIFT_FORM M22MemoryRol16, M22MemoryRol16Effect, rol, word, cl
MEMORY_SHIFT_FORM M22MemoryRol32, M22MemoryRol32Effect, rol, dword, cl
MEMORY_SHIFT_FORM M22MemoryRol64, M22MemoryRol64Effect, rol, qword, cl
MEMORY_SHIFT_FORM M22MemoryRor8, M22MemoryRor8Effect, ror, byte, cl
MEMORY_SHIFT_FORM M22MemoryRor16, M22MemoryRor16Effect, ror, word, cl
MEMORY_SHIFT_FORM M22MemoryRor32, M22MemoryRor32Effect, ror, dword, cl
MEMORY_SHIFT_FORM M22MemoryRor64, M22MemoryRor64Effect, ror, qword, cl
MEMORY_SHIFT_FORM M22MemoryShl8, M22MemoryShl8Effect, shl, byte, cl
MEMORY_SHIFT_FORM M22MemoryShl16, M22MemoryShl16Effect, shl, word, cl
MEMORY_SHIFT_FORM M22MemoryShl32, M22MemoryShl32Effect, shl, dword, cl
MEMORY_SHIFT_FORM M22MemoryShl64, M22MemoryShl64Effect, shl, qword, cl
MEMORY_SHIFT_FORM M22MemoryShr8, M22MemoryShr8Effect, shr, byte, cl
MEMORY_SHIFT_FORM M22MemoryShr16, M22MemoryShr16Effect, shr, word, cl
MEMORY_SHIFT_FORM M22MemoryShr32, M22MemoryShr32Effect, shr, dword, cl
MEMORY_SHIFT_FORM M22MemoryShr64, M22MemoryShr64Effect, shr, qword, cl
MEMORY_SHIFT_FORM M22MemorySar8, M22MemorySar8Effect, sar, byte, cl
MEMORY_SHIFT_FORM M22MemorySar16, M22MemorySar16Effect, sar, word, cl
MEMORY_SHIFT_FORM M22MemorySar32, M22MemorySar32Effect, sar, dword, cl
MEMORY_SHIFT_FORM M22MemorySar64, M22MemorySar64Effect, sar, qword, cl
MEMORY_SHIFT_FORM M22MemoryRorImmediate, M22MemoryRorImmediateEffect, ror, dword, 33
MEMORY_SHIFT_FORM M22MemorySarOne, M22MemorySarOneEffect, sar, word, 1

PUBLIC M22Direction, M22DirectionSet, M22DirectionRestore, M22Divide, M22DivideSite
M22Direction PROC
    cld
    test ecx, ecx
    jz DirectionSnapshot
M22DirectionSet::
    std
DirectionSnapshot:
    pushfq
    pop r9
M22DirectionRestore::
    cld
    pushfq
    pop r10
    mov qword ptr [rdx+16], r9
    mov qword ptr [rdx+8], r10
    ret
M22Direction ENDP

M22Divide PROC
    mov rax, rcx
    mov r9, rdx
    xor edx, edx
    cld
    RECORD_PRE_FLAGS r8
M22DivideSite::
    div r9
    mov qword ptr [r8], rax
    mov qword ptr [r8+8], rdx
    ret
M22Divide ENDP

SIGNED_DIVIDE_FORM MACRO routine, effect, divisor_operand
PUBLIC routine, effect
routine PROC
    mov rax, rcx
    xor r10d, r10d
    cld
    stc
    RECORD_PRE_FLAGS r9
effect::
    idiv divisor_operand
    pushfq
    pop r10
    mov qword ptr [r9], rax
    mov qword ptr [r9+8], rdx
    mov qword ptr [r9+16], r10
    ret
routine ENDP
ENDM

SIGNED_DIVIDE_FORM M22SignedDivide8, M22SignedDivide8Effect, r8b
SIGNED_DIVIDE_FORM M22SignedDivide16, M22SignedDivide16Effect, r8w
SIGNED_DIVIDE_FORM M22SignedDivide32, M22SignedDivide32Effect, r8d
SIGNED_DIVIDE_FORM M22SignedDivide64, M22SignedDivide64Effect, r8
SIGNED_DIVIDE_FORM M22SignedDivideMemory8, M22SignedDivideMemory8Effect, <byte ptr [r8]>
SIGNED_DIVIDE_FORM M22SignedDivideMemory16, M22SignedDivideMemory16Effect, <word ptr [r8]>
SIGNED_DIVIDE_FORM M22SignedDivideMemory32, M22SignedDivideMemory32Effect, <dword ptr [r8]>
SIGNED_DIVIDE_FORM M22SignedDivideMemory64, M22SignedDivideMemory64Effect, <qword ptr [r8]>

STORE_FORM MACRO routine, effect, word_size, source_reg
PUBLIC routine, effect
routine PROC
effect::
    mov word_size ptr [rcx+1], source_reg
    ret
routine ENDP
ENDM

STORE_FORM M22Store8, M22Store8Effect, byte, dl
STORE_FORM M22Store16, M22Store16Effect, word, dx
STORE_FORM M22Store32, M22Store32Effect, dword, edx
STORE_FORM M22Store64, M22Store64Effect, qword, rdx

ALIAS_FORM MACRO routine, read_first, write_value, read_again, move_read, word_size, first_reg, next_reg, source_reg
PUBLIC routine, read_first, write_value, read_again
routine PROC
read_first::
    move_read first_reg, word_size ptr [rcx]
write_value::
    mov word_size ptr [rdx], source_reg
read_again::
    move_read next_reg, word_size ptr [rcx]
    mov qword ptr [r9], rax
    mov qword ptr [r9+8], r10
    ret
routine ENDP
ENDM

ALIAS_FORM M22Alias8, M22Alias8Read, M22Alias8Write, M22Alias8ReadAgain, movzx, byte, eax, r10d, r8b
ALIAS_FORM M22Alias16, M22Alias16Read, M22Alias16Write, M22Alias16ReadAgain, movzx, word, eax, r10d, r8w
ALIAS_FORM M22Alias32, M22Alias32Read, M22Alias32Write, M22Alias32ReadAgain, mov, dword, eax, r10d, r8d
ALIAS_FORM M22Alias64, M22Alias64Read, M22Alias64Write, M22Alias64ReadAgain, mov, qword, rax, r10, r8

PUBLIC M22ExchangeAdd, M22ExchangeAddEffect, M22Exchange, M22ExchangeEffect
PUBLIC M22CompareExchange, M22CompareExchangeEffect
PUBLIC M22CompareExchangeDword, M22CompareExchangeDwordEffect, M22ConditionalRead, M22ConditionalReadEffect
M22ExchangeAdd PROC
    mov eax, edx
M22ExchangeAddEffect::
    lock xadd dword ptr [rcx], eax
    pushfq
    pop r9
    mov qword ptr [r8], rax
    mov qword ptr [r8+16], r9
    ret
M22ExchangeAdd ENDP

M22Exchange PROC
    mov rax, rdx
    xor r9d, r9d
    stc
M22ExchangeEffect::
    xchg qword ptr [rcx], rax
    pushfq
    pop r9
    mov qword ptr [r8], rax
    mov qword ptr [r8+16], r9
    ret
M22Exchange ENDP

M22CompareExchange PROC
    mov rax, rdx
    xor r10d, r10d
    stc
    cld
    RECORD_PRE_FLAGS r9
M22CompareExchangeEffect::
    lock cmpxchg qword ptr [rcx], r8
    pushfq
    pop r10
    mov qword ptr [r9], rax
    mov qword ptr [r9+16], r10
    ret
M22CompareExchange ENDP

M22CompareExchangeDword PROC
    mov rax, rdx
    xor r10d, r10d
    stc
    cld
    RECORD_PRE_FLAGS r9
M22CompareExchangeDwordEffect::
    lock cmpxchg dword ptr [rcx], r8d
    pushfq
    pop r10
    mov qword ptr [r9], rax
    mov qword ptr [r9+16], r10
    ret
M22CompareExchangeDword ENDP

M22ConditionalRead PROC
    mov rax, rdx
    test r8d, r8d
    cld
    RECORD_PRE_FLAGS r9
M22ConditionalReadEffect::
    cmovne rax, qword ptr [rcx]
    pushfq
    pop r10
    mov qword ptr [r9], rax
    mov qword ptr [r9+16], r10
    ret
M22ConditionalRead ENDP

END
