// selfprotect.cpp - the sensor defends its own code and threads against the program it watches.
//
// Without a kernel component a sample can always reach the sensor from inside its own process;
// what it cannot do is reach it unnoticed. Calls made by the program (guard depth 0) that would
//   * make the sensor's code or its syscall relay slots / generic thunks writable, write to,
//     free or unmap them   (NtProtectVirtualMemory, NtWriteVirtualMemory, NtFreeVirtualMemory,
//                           NtUnmapViewOfSection on this process)
//   * suspend, terminate, redirect or queue APCs to the sensor's threads (event sender, watchdog,
//     simulated user)       (NtSuspendThread, NtTerminateThread, NtSetContextThread, NtQueueApcThread)
// are refused with STATUS_ACCESS_DENIED and reported once per kind as Sensor.Tamper (T1562.001).
// The sensor's own calls run at depth > 0 and are never affected. Export-hook stubs are not
// guarded: GetProcAddress returns them, so patching "an API" means patching them - the AMSI / ETW
// / unhooking detections report that, and the watchdog restores them. Unloading is already impossible:
// the sensor pins itself (dllmain.cpp). Direct syscalls bypass these checks; the monitor reports
// those, and the watchdog restores patched stubs.
#include "sensor.h"

namespace {

struct Range {
    uintptr_t lo, hi;
};
Range         g_ranges[96];
volatile LONG g_rangeCount = 0;
DWORD         g_threads[16];
volatile LONG g_threadCount = 0;
SRWLOCK       g_lock = SRWLOCK_INIT;
volatile LONG g_reported = 0;  // bit per kind

void AddRange(uintptr_t lo, uintptr_t hi)
{
    if (hi <= lo)
        return;
    AcquireSRWLockExclusive(&g_lock);
    if (g_rangeCount < (LONG)_countof(g_ranges))
        g_ranges[g_rangeCount++] = {lo, hi};
    ReleaseSRWLockExclusive(&g_lock);
}

bool Overlaps(uintptr_t lo, uintptr_t hi)
{
    bool hit = false;
    AcquireSRWLockShared(&g_lock);
    for (LONG i = 0; i < g_rangeCount && !hit; ++i)
        hit = lo < g_ranges[i].hi && hi > g_ranges[i].lo;
    ReleaseSRWLockShared(&g_lock);
    return hit;
}

bool IsSensorThread(DWORD tid)
{
    bool hit = false;
    AcquireSRWLockShared(&g_lock);
    for (LONG i = 0; i < g_threadCount && !hit; ++i)
        hit = g_threads[i] == tid;
    ReleaseSRWLockShared(&g_lock);
    return tid && hit;
}

bool ThisProcess(HANDLE process)
{
    return process == (HANDLE)(LONG_PTR)-1 || GetProcessId(process) == GetCurrentProcessId();
}

void Report(int kind, const char* api, const wchar_t* what, const void* target, void* ret)
{
    if (InterlockedOr(&g_reported, 1 << kind) & (1 << kind))
        return;  // once per kind
    WbEv ev;
    ev.Begin("Sensor.Tamper", kind < 4 ? WB_CAT_MEM : WB_CAT_PROC, (NTSTATUS)0xC0000022, ret);
    ev.Add(L"%hs on %ls 0x%p - refused", api, what, target);
    ev.Flag(WB_F_SUSPICIOUS | WB_F_BLOCKED, L"attack on the sandbox's sensor", "T1562.001");
    ev.Send();
}

}  // namespace

// The sensor's executable sections (its data is the loader's business: imports, TLS, ...).
void WbSelfProtectInit()
{
    const uintptr_t base = (uintptr_t)g_self;
    auto* nt = (IMAGE_NT_HEADERS*)(base + ((IMAGE_DOS_HEADER*)base)->e_lfanew);
    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec)
        if (sec->Characteristics & IMAGE_SCN_MEM_EXECUTE)
            AddRange(base + sec->VirtualAddress, base + sec->VirtualAddress + sec->Misc.VirtualSize);
}

void WbProtectRegion(const void* base, size_t size) { AddRange((uintptr_t)base, (uintptr_t)base + size); }

void WbProtectThread(HANDLE thread)
{
    const DWORD tid = GetThreadId(thread);
    AcquireSRWLockExclusive(&g_lock);
    if (tid && g_threadCount < (LONG)_countof(g_threads))
        g_threads[g_threadCount++] = tid;
    ReleaseSRWLockExclusive(&g_lock);
}

// true: refuse the call (the program is going after the sensor's memory)
bool WbTamperMemory(const char* api, HANDLE process, const void* address, size_t size, void* ret)
{
    if (!g_active || !g_rangeCount)
        return false;
    WbGuard g;  // depth 0 only: the sensor's own calls are not checked
    if (!g || !address || !ThisProcess(process))
        return false;
    const uintptr_t lo = (uintptr_t)address;
    if (!Overlaps(lo, lo + (size ? size : 1)))
        return false;
    const int kind = strcmp(api, "NtProtectVirtualMemory") == 0 ? 0 : strcmp(api, "NtWriteVirtualMemory") == 0 ? 1
                   : strcmp(api, "NtFreeVirtualMemory") == 0    ? 2 : 3;
    Report(kind, api, L"the sensor's code at", address, ret);
    return true;
}

bool WbTamperThread(const char* api, HANDLE thread, void* ret)
{
    if (!g_active || !g_threadCount || !thread)
        return false;
    WbGuard g;
    if (!g)
        return false;
    const DWORD tid = GetThreadId(thread);
    if (!IsSensorThread(tid) || GetProcessIdOfThread(thread) != GetCurrentProcessId())
        return false;
    const int kind = strcmp(api, "NtSuspendThread") == 0 ? 4 : strcmp(api, "NtTerminateThread") == 0 ? 5
                   : strcmp(api, "NtSetContextThread") == 0 ? 6 : 7;
    Report(kind, api, L"the sensor's thread, tid", (const void*)(uintptr_t)tid, ret);
    return true;
}
