; precall_thunk32.asm - shared entry for "log, then continue" export hooks (x86 sensor).
;
; Per-hook thunk:  push <index> ; jmp WbPreEntry
; Calls WbPreLog(index, arg1, arg2, returnAddress) and continues in the original function with
; the stack and registers exactly as the caller left them (works for cdecl varargs).
.686
.model flat, C

EXTERN WbPreLog:PROC
EXTERN g_preOriginal:DWORD

.code

WbPreEntry PROC
    pushad                          ; [esp+20h] = index, +24h = return, +28h = arg1, +2Ch = arg2
    pushfd                          ; everything +4
    mov     eax, [esp+24h]          ; index
    push    dword ptr [esp+28h]     ; return address
    push    dword ptr [esp+34h]     ; arg2  (30h + 4)
    push    dword ptr [esp+34h]     ; arg1  (2Ch + 8)
    push    eax
    call    WbPreLog
    add     esp, 16
    popfd
    popad
    xchg    eax, [esp]              ; eax = index, [esp] = caller's eax
    mov     eax, g_preOriginal[eax*4]
    xchg    eax, [esp]              ; eax restored, [esp] = original function
    ret                             ; -> original, return address on top of the stack again
WbPreEntry ENDP

END
