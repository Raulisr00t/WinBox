; monitor_thunk.asm - process instrumentation callback entry (x64).
;
; Windows enters this on every return from kernel to user mode with:
;   r10 = address user mode resumes at, rax = return value, rsp = the user stack at that point.
; We preserve every volatile register, call the C handler, then resume at r10.
; The frame is described with unwind codes, so stack walks from inside the handler see the
; interrupted code's frames normally.

EXTERN WbInstrumentationHandler:PROC

.code

WbInstrumentationThunk PROC FRAME
    push    rbp
    .pushreg rbp
    mov     rbp, rsp
    .setframe rbp, 0
    .endprolog

    and     rsp, -16                ; entry alignment is unknown
    sub     rsp, 0D0h
    mov     [rsp+20h], rax
    mov     [rsp+28h], rcx
    mov     [rsp+30h], rdx
    mov     [rsp+38h], r8
    mov     [rsp+40h], r9
    mov     [rsp+48h], r10
    mov     [rsp+50h], r11
    movdqa  [rsp+60h], xmm0
    movdqa  [rsp+70h], xmm1
    movdqa  [rsp+80h], xmm2
    movdqa  [rsp+90h], xmm3
    movdqa  [rsp+0A0h], xmm4
    movdqa  [rsp+0B0h], xmm5

    mov     rcx, r10                ; arg 1: resume address
    lea     rdx, [rbp+8]            ; arg 2: user rsp at entry
    call    WbInstrumentationHandler

    movdqa  xmm5, [rsp+0B0h]
    movdqa  xmm4, [rsp+0A0h]
    movdqa  xmm3, [rsp+90h]
    movdqa  xmm2, [rsp+80h]
    movdqa  xmm1, [rsp+70h]
    movdqa  xmm0, [rsp+60h]
    mov     r11, [rsp+50h]
    mov     r10, [rsp+48h]
    mov     r9,  [rsp+40h]
    mov     r8,  [rsp+38h]
    mov     rdx, [rsp+30h]
    mov     rcx, [rsp+28h]
    mov     rax, [rsp+20h]
    mov     rsp, rbp
    pop     rbp
    jmp     r10
WbInstrumentationThunk ENDP

END
