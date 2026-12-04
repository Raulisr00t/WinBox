// evasion.cpp - exception handlers registered by the program.
//
// Hook-free interception works through exceptions: a hardware breakpoint (debug registers, see
// the NtSetContextThread detour) or a PAGE_GUARD page (NtProtectVirtualMemory detour) raises an
// exception on the target function, and a vectored exception handler (VEH) then rewrites the
// thread's context - skipping AmsiScanBuffer, faking a syscall result, redirecting to shellcode.
// VEH registration is not a syscall (ntdll keeps the list), so it is hooked at ntdll's exports.
// Registrations by Windows' own code (the .NET runtime, ...) are recorded, not flagged; a
// handler that lives in private memory (shellcode) is.
#include "sensor.h"
#include <intrin.h>

#pragma intrinsic(_ReturnAddress)

namespace {

typedef PVOID(NTAPI* AddHandler_t)(ULONG first, PVECTORED_EXCEPTION_HANDLER handler);
AddHandler_t O_RtlAddVectoredExceptionHandler = nullptr, O_RtlAddVectoredContinueHandler = nullptr;

void Log(const char* api, PVOID result, ULONG first, PVECTORED_EXCEPTION_HANDLER handler, void* ret)
{
    WbGuard g;
    if (!g)
        return;
    WbEv ev;
    ev.Begin(api, WB_CAT_SYS, result ? 0 : (NTSTATUS)0xC0000001, ret);
    WbModInfo mi;
    const bool backed = WbLookupAddress((const void*)handler, &mi);
    if (backed)
        ev.Add(L"handler=%ls+0x%llx first=%lu", mi.name, (unsigned long long)((uintptr_t)handler - mi.base), first);
    else
        ev.Add(L"handler=0x%p (private memory) first=%lu", (void*)handler, first);
    if (!backed && !WbInTrustedRegion((const void*)handler))
        ev.Flag(WB_F_SUSPICIOUS, L"exception handler in private memory (exception-based hooking / anti-analysis)", "T1562.001");
    else if (ev.systemOrigin)
        ev.e.flags |= WB_F_TRACE;
    ev.Send();
}

PVOID NTAPI H_RtlAddVectoredExceptionHandler(ULONG first, PVECTORED_EXCEPTION_HANDLER handler)
{
    PVOID r = O_RtlAddVectoredExceptionHandler(first, handler);
    Log("RtlAddVectoredExceptionHandler", r, first, handler, _ReturnAddress());
    return r;
}

PVOID NTAPI H_RtlAddVectoredContinueHandler(ULONG first, PVECTORED_EXCEPTION_HANDLER handler)
{
    PVOID r = O_RtlAddVectoredContinueHandler(first, handler);
    Log("RtlAddVectoredContinueHandler", r, first, handler, _ReturnAddress());
    return r;
}

}  // namespace

void WbEvasionInit()
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    WbHookExport(ntdll, "RtlAddVectoredExceptionHandler", (void*)H_RtlAddVectoredExceptionHandler,
                 (void**)&O_RtlAddVectoredExceptionHandler);
    WbHookExport(ntdll, "RtlAddVectoredContinueHandler", (void*)H_RtlAddVectoredContinueHandler,
                 (void**)&O_RtlAddVectoredContinueHandler);
}
