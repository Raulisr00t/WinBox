; gate32.asm - WoW64 syscall gate check (x86 sensor).
;
; Every 32-bit syscall leaves through wow64cpu's far jump to 64-bit mode (reached through
; ntdll!Wow64Transition and TEB->WOW32Reserved = fs:[0C0h]). The sensor patches the start of
; that far jump to come here first: if the caller of the gate is not inside ntdll's or win32u's
; code, the program issued the syscall itself ("direct syscall" in WoW64 terms) and
; WbGateHandler reports it. Then the original far jump runs (a copy, g_gateContinue).
; Registers, flags and the stack are exactly as the caller left them.
.686
.model flat, C

EXTERN WbGateHandler:PROC
EXTERN g_gateLo1:DWORD
EXTERN g_gateHi1:DWORD
EXTERN g_gateLo2:DWORD
EXTERN g_gateHi2:DWORD
EXTERN g_gateContinue:DWORD
EXTERN g_gateTicks:DWORD

.code

WbGate32 PROC
    pushfd
    push    eax
    inc     dword ptr [g_gateTicks]
    mov     eax, [esp+8]            ; return address of whoever called the gate
    cmp     eax, [g_gateLo1]
    jb      check2
    cmp     eax, [g_gateHi1]
    jb      pass
check2:
    cmp     eax, [g_gateLo2]
    jb      report
    cmp     eax, [g_gateHi2]
    jb      pass
report:
    pop     eax
    pushad                          ; [esp+20h] = flags, [esp+24h] = return address
    push    eax                     ; eax = SSN
    push    dword ptr [esp+28h]     ; return address (24h + 4)
    call    WbGateHandler
    add     esp, 8
    popad
    popfd
    jmp     dword ptr [g_gateContinue]
pass:
    pop     eax
    popfd
    jmp     dword ptr [g_gateContinue]
WbGate32 ENDP

END
