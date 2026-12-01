; precall_thunk.asm - shared entry for "log, then continue" export hooks (x64).
;
; Used for functions whose signature we cannot (or do not want to) re-declare, such as the
; variadic NDR client entry points (NdrClientCall2/3, Ndr64AsyncClientCall). Each hooked export
; goes to a small per-hook thunk:  mov r11d, <index> ; jmp WbPreEntry
; WbPreEntry saves every argument register (integer and the xmm copies variadic calls carry),
; calls WbPreLog(index, arg1, arg2, returnAddress) and then jumps to the original function with
; the stack and registers exactly as the caller left them.

EXTERN WbPreLog:PROC
EXTERN g_preOriginal:QWORD

.code

WbPreEntry PROC FRAME
    push    rcx
    .pushreg rcx
    push    rdx
    .pushreg rdx
    push    r8
    .pushreg r8
    push    r9
    .pushreg r9
    push    r11
    .pushreg r11
    sub     rsp, 60h                ; entry rsp is 8 mod 16; 5 pushes + 60h -> 16-byte aligned
    .allocstack 60h
    .endprolog

    movdqa  [rsp+20h], xmm0
    movdqa  [rsp+30h], xmm1
    movdqa  [rsp+40h], xmm2
    movdqa  [rsp+50h], xmm3

    mov     ecx, r11d               ; index
    mov     rdx, [rsp+80h]          ; caller's rcx (argument 1)
    mov     r8,  [rsp+78h]          ; caller's rdx (argument 2)
    mov     r9,  [rsp+88h]          ; return address into the caller
    call    WbPreLog

    movdqa  xmm0, [rsp+20h]
    movdqa  xmm1, [rsp+30h]
    movdqa  xmm2, [rsp+40h]
    movdqa  xmm3, [rsp+50h]
    add     rsp, 60h
    pop     r11
    pop     r9
    pop     r8
    pop     rdx
    pop     rcx
    lea     rax, g_preOriginal
    jmp     qword ptr [rax+r11*8]
WbPreEntry ENDP

END
