; gate32.asm - WoW64 syscall gate check (x86 sensor).
;
; Every 32-bit syscall leaves through wow64cpu's far jump to 64-bit mode (reached through
; ntdll!Wow64Transition and TEB->WOW32Reserved = fs:[0C0h]). The sensor patches the start of
; that far jump to come here first: if the caller of the gate is not inside ntdll's or win32u's
; code, the program issued the syscall itself ("direct syscall" in WoW64 terms) and
; WbGateHandler reports it. Then the original far jump runs (a copy, g_gateContinue).
; Registers, flags and the stack are exactly as the caller left them.
;
; Indirect syscalls. A system stub is  B8 <SSN> | BA <gate> | FF D2 (call edx) | C2 <n> (ret n),
; so a gate entered from a stub has [esp] = stub+12. Two checks, both without leaving assembly
; for ordinary calls:
;   unhooked stub (still starts with B8)  its SSN must be the one in eax - otherwise someone jumped
;                                         to its `mov edx ; call edx` with their own number
;   hooked stub (starts with our E9 jmp)  it can only be entered past the jmp from our trampoline,
;                                         so the stub's caller must be the sensor
; Either violation calls WbGateIndirect(stub return, stub caller, eax).
.686
.model flat, C

EXTERN WbGateHandler:PROC
EXTERN WbGateIndirect:PROC
EXTERN g_gateSelfLo:DWORD
EXTERN g_gateSelfHi:DWORD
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
    jb      stub
check2:
    cmp     eax, [g_gateLo2]
    jb      report
    cmp     eax, [g_gateHi2]
    jb      stub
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
stub:                               ; eax = return address inside ntdll / win32u code
    cmp     word ptr [eax-2], 0D2FFh    ; returned from a stub's `call edx`?
    jne     pass                        ; other system code using the gate
    cmp     byte ptr [eax-12], 0B8h
    jne     hooked
    mov     eax, [eax-11]               ; the stub's own service number ...
    cmp     eax, [esp]                  ; ... is the one being called?
    je      pass
    jmp     indirect
hooked:
    cmp     byte ptr [eax-12], 0E9h
    jne     pass
    mov     eax, [esp+12]               ; return address of the stub's caller
    cmp     eax, [g_gateSelfLo]
    jb      indirect
    cmp     eax, [g_gateSelfHi]
    jb      pass
indirect:
    pop     eax
    pushad                          ; [esp+20h] = flags, +24h = stub return, +28h = stub caller
    push    eax                     ; eax = SSN
    push    dword ptr [esp+2Ch]     ; stub caller (28h + 4)
    push    dword ptr [esp+2Ch]     ; stub return (24h + 8)
    call    WbGateIndirect
    add     esp, 12
    popad
    popfd
    jmp     dword ptr [g_gateContinue]
pass:
    pop     eax
    popfd
    jmp     dword ptr [g_gateContinue]
WbGate32 ENDP

END
