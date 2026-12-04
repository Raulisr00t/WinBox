; generic_thunk32.asm - shared entry for log-only syscall hooks (x86 / WoW64 sensor).
;
; Per-hook thunk:  push <index> ; jmp WbGenericEntry
; Entry stack: [esp] = index, [esp+4] = return address, [esp+8] = arguments (stdcall).
; The argument count comes from the stub's own `ret N` (g_genericArgc). We copy the arguments,
; call the real syscall (its trampoline pops them), log, and return popping the caller's
; arguments like the original stub would.
.686
.model flat, C

EXTERN WbGenericLog:PROC
EXTERN g_genericOriginal:DWORD
EXTERN g_genericArgc:DWORD

.code

WbGenericEntry PROC
    push    ebp
    mov     ebp, esp                ; [ebp+4] = index, [ebp+8] = return, [ebp+12] = arguments
    push    ebx
    push    esi
    push    edi
    mov     ebx, [ebp+4]
    mov     ecx, g_genericArgc[ebx*4]
    lea     esi, [ebp+12]
    mov     eax, ecx
    shl     eax, 2
    sub     esp, eax
    mov     edi, esp
    cld
    rep     movsd
    call    dword ptr g_genericOriginal[ebx*4]   ; stdcall: pops the copies
    push    eax                     ; keep the status
    push    dword ptr [ebp+8]       ; return address
    lea     ecx, [ebp+12]
    push    ecx                     ; arguments
    push    eax                     ; status
    push    ebx                     ; index
    call    WbGenericLog
    add     esp, 16
    pop     eax
    mov     ecx, g_genericArgc[ebx*4]
    pop     edi
    pop     esi
    pop     ebx
    pop     ebp
    mov     edx, [esp+4]            ; return address
    lea     esp, [esp+8+ecx*4]      ; drop index, return address and the arguments
    jmp     edx
WbGenericEntry ENDP

END
