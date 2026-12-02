; generic_thunk.asm - shared entry for log-only syscall hooks (x64).
;
; Each hooked stub jumps to a small per-syscall thunk:  mov r11d, <index> ; jmp WbGenericEntry
; We do not know the callee's signature, so we pass the 4 register arguments through and copy
; 14 stack argument slots (arguments 5..18) from the caller's frame - reading a little more of
; the caller's stack than it may have used is harmless, and no syscall takes more than 17
; arguments (NtAccessCheckByTypeResultListAndAuditAlarmByHandle).
; After the real call we hand index, status, the first four arguments and the return address to
; WbGenericLog (C++), then return the status.

EXTERN WbGenericLog:PROC
EXTERN g_genericOriginal:QWORD

.code

WbGenericEntry PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 0C0h               ; entry rsp = rsp + 0D8h  (16-byte aligned for calls)
    .allocstack 0C0h
    .endprolog

    mov     ebx, r11d               ; hook index
    mov     [rsp+90h], rcx
    mov     [rsp+98h], rdx
    mov     [rsp+0A0h], r8
    mov     [rsp+0A8h], r9

    lea     rsi, [rsp+0D8h+28h]     ; caller's argument 5
    lea     rdi, [rsp+20h]          ; our outgoing argument 5
    mov     ecx, 14                 ; arguments 5..18 (fills [rsp+20h, rsp+90h))
    rep     movsq

    mov     rcx, [rsp+90h]
    mov     rdx, [rsp+98h]
    mov     r8,  [rsp+0A0h]
    mov     r9,  [rsp+0A8h]
    lea     rax, g_genericOriginal
    call    qword ptr [rax+rbx*8]   ; the real syscall (engine trampoline)
    mov     [rsp+0B0h], rax

    mov     ecx, ebx                ; index
    mov     rdx, rax                ; status
    lea     r8,  [rsp+90h]          ; first four arguments
    mov     r9,  [rsp+0D8h]         ; return address of the Nt* call
    call    WbGenericLog

    mov     rax, [rsp+0B0h]
    add     rsp, 0C0h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
WbGenericEntry ENDP

END
