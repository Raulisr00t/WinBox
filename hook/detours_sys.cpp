// detours_sys.cpp - sleeps, waits, timers, system / process information, drivers, mutexes (see detours.h).
#include "detours.h"

using namespace wbd;

// ======================================================================= system / evasion

WB_HOOK(NTSTATUS, NtDelayExecution, (BOOLEAN Alertable, PLARGE_INTEGER DelayInterval))
{
    LARGE_INTEGER iv{};
    const bool relative = WbSafeRead(DelayInterval, iv) && iv.QuadPart < 0;
    const LONGLONG ms = relative ? -iv.QuadPart / 10000 : -1;

    LARGE_INTEGER capped{};
    LONGLONG requested = 0;
    bool cap = false;
    {
        WbGuard g;  // released before the wait so APCs run with logging enabled; the sensor's
                    // own threads (guard already held) are never capped
        if (g) {
            cap = WbTimeCap(DelayInterval, &capped, &requested, 0);
            if (ms >= 500 || cap) {
                WbEv ev;
                ev.Begin("NtDelayExecution", WB_CAT_SYS, 0, RET_ADDR);
                ev.e.flags |= WB_F_PRECALL;
                ev.Add(L"%lld ms alertable=%d", ms, (int)Alertable);
                if (cap)
                    ev.Add(L" -> capped to %lu ms (clocks advanced)", g_cfg.sleepCapMs), ev.e.flags |= WB_F_MODIFIED;
                if (ms >= 60000 && !ev.systemOrigin && !ev.viaLibrary)  // system code (thread pools, ...) waits long legitimately
                    ev.Flag(WB_F_SUSPICIOUS, L"long sleep (sandbox evasion?)", "T1497.003");
                ev.Send();
            }
        }
    }
    const LONGLONG start = cap ? WbTimeVirtualNow() : 0;
    const NTSTATUS st = O_NtDelayExecution(Alertable, cap ? &capped : DelayInterval);
    if (cap && st == WB_STATUS_SUCCESS)  // not when an APC / alert cut the sleep short
        WbTimeAdvance(start, requested);
    return st;
}

// Long timeouts on waits and timers are the other way to "sleep" past a sandbox.
static NTSTATUS CappedWait(const char* api, PLARGE_INTEGER timeout, void* ret,
                           NTSTATUS (*call)(PLARGE_INTEGER, void*), void* ctx)
{
    LARGE_INTEGER capped{};
    LONGLONG requested = 0;
    bool cap = false;
    {
        WbGuard g;
        if (g) {
            cap = WbTimeCap(timeout, &capped, &requested, 5000);
            if (cap) {
                WbEv ev;
                ev.Begin(api, WB_CAT_SYS, 0, ret);
                ev.e.flags |= WB_F_PRECALL | WB_F_MODIFIED;
                ev.Add(L"timeout %lld ms -> capped to %lu ms (clocks advanced)", requested / 10000, g_cfg.sleepCapMs);
                if (requested / 10000 >= 60000 && !ev.systemOrigin && !ev.viaLibrary)
                    ev.Flag(WB_F_SUSPICIOUS, L"long wait (sandbox evasion?)", "T1497.003");
                ev.Send();
            }
        }
    }
    const LONGLONG start = cap ? WbTimeVirtualNow() : 0;
    const NTSTATUS st = call(cap ? &capped : timeout, ctx);
    if (cap && st == (NTSTATUS)0x102 /*STATUS_TIMEOUT*/)
        WbTimeAdvance(start, requested);
    return st;
}

WB_HOOK(NTSTATUS, NtWaitForSingleObject, (HANDLE Handle, BOOLEAN Alertable, PLARGE_INTEGER Timeout))
{
    if (!Timeout || !g_cfg.sleepCapMs)
        return O_NtWaitForSingleObject(Handle, Alertable, Timeout);
    struct Ctx { HANDLE h; BOOLEAN a; } ctx{Handle, Alertable};
    return CappedWait("NtWaitForSingleObject", Timeout, RET_ADDR,
                      [](PLARGE_INTEGER t, void* p) { auto* c = (Ctx*)p; return O_NtWaitForSingleObject(c->h, c->a, t); }, &ctx);
}

WB_HOOK(NTSTATUS, NtWaitForMultipleObjects, (ULONG Count, PHANDLE Handles, ULONG WaitType, BOOLEAN Alertable, PLARGE_INTEGER Timeout))
{
    if (!Timeout || !g_cfg.sleepCapMs)
        return O_NtWaitForMultipleObjects(Count, Handles, WaitType, Alertable, Timeout);
    struct Ctx { ULONG n; PHANDLE h; ULONG type; BOOLEAN a; } ctx{Count, Handles, WaitType, Alertable};
    return CappedWait("NtWaitForMultipleObjects", Timeout, RET_ADDR,
                      [](PLARGE_INTEGER t, void* p) {
                          auto* c = (Ctx*)p;
                          return O_NtWaitForMultipleObjects(c->n, c->h, c->type, c->a, t);
                      }, &ctx);
}

WB_HOOK(NTSTATUS, NtSignalAndWaitForSingleObject, (HANDLE Signal, HANDLE Wait, BOOLEAN Alertable, PLARGE_INTEGER Timeout))
{
    if (!Timeout || !g_cfg.sleepCapMs)
        return O_NtSignalAndWaitForSingleObject(Signal, Wait, Alertable, Timeout);
    struct Ctx { HANDLE s, w; BOOLEAN a; } ctx{Signal, Wait, Alertable};
    return CappedWait("NtSignalAndWaitForSingleObject", Timeout, RET_ADDR,
                      [](PLARGE_INTEGER t, void* p) {
                          auto* c = (Ctx*)p;
                          return O_NtSignalAndWaitForSingleObject(c->s, c->w, c->a, t);
                      }, &ctx);
}

// Waitable / thread-pool timers: shorten long relative due times. The clock is advanced right
// away to where it will be when the timer fires (minus the cap).
static bool CapDueTime(const char* api, PLARGE_INTEGER due, LARGE_INTEGER* out, void* ret)
{
    if (!g_cfg.sleepCapMs)
        return false;
    WbGuard g;
    LONGLONG requested = 0;
    if (!g || !WbTimeCap(due, out, &requested, 5000))
        return false;
    WbTimeAdvance(WbTimeVirtualNow(), requested - (LONGLONG)g_cfg.sleepCapMs * 10000);
    WbEv ev;
    ev.Begin(api, WB_CAT_SYS, 0, ret);
    ev.e.flags |= WB_F_PRECALL | WB_F_MODIFIED;
    ev.Add(L"due in %lld ms -> capped to %lu ms (clocks advanced)", requested / 10000, g_cfg.sleepCapMs);
    if (requested / 10000 >= 60000 && !ev.systemOrigin && !ev.viaLibrary)
        ev.Flag(WB_F_SUSPICIOUS, L"long timer (sandbox evasion?)", "T1497.003");
    ev.Send();
    return true;
}

WB_HOOK(NTSTATUS, NtSetTimer, (HANDLE Timer, PLARGE_INTEGER DueTime, PVOID Apc, PVOID Ctx, BOOLEAN Resume, LONG Period, PBOOLEAN Previous))
{
    LARGE_INTEGER capped;
    const bool cap = CapDueTime("NtSetTimer", DueTime, &capped, RET_ADDR);
    return O_NtSetTimer(Timer, cap ? &capped : DueTime, Apc, Ctx, Resume, Period, Previous);
}

WB_HOOK(NTSTATUS, NtSetTimer2, (HANDLE Timer, PLARGE_INTEGER DueTime, PLARGE_INTEGER Period, PVOID Parameters))
{
    LARGE_INTEGER capped;
    const bool cap = CapDueTime("NtSetTimer2", DueTime, &capped, RET_ADDR);
    return O_NtSetTimer2(Timer, cap ? &capped : DueTime, Period, Parameters);
}

WB_HOOK(NTSTATUS, NtQuerySystemInformation, (ULONG SystemInformationClass, PVOID SystemInformation, ULONG Length, PULONG ReturnLength))
{
    NTSTATUS st = O_NtQuerySystemInformation(SystemInformationClass, SystemInformation, Length, ReturnLength);
    const ULONG c = SystemInformationClass;
    // Process lists: the fake internet runs in the same container, hide it (a process called
    // winbox_fakenet.exe next to the sample would give the sandbox away).
    if (NT_SUCCESS(st) && g_cfg.fakenetPid && (c == WB_SystemProcessInformation || c == 57 /*Extended*/ || c == 148 /*Full*/))
        HideProcess(SystemInformation, Length, g_cfg.fakenetPid);
    if (NT_SUCCESS(st))
        WbHwFixSystemInformation(c, SystemInformation, Length);  // believable hardware, no VM traces
    const wchar_t* what = nullptr;
    const wchar_t* tag = nullptr;
    const char* attack = nullptr;
    switch (c) {
    case WB_SystemProcessInformation:        what = L"SystemProcessInformation"; attack = "T1057"; break;
    case WB_SystemModuleInformation:         what = L"SystemModuleInformation"; tag = L"driver enumeration"; attack = "T1082"; break;
    case WB_SystemKernelDebuggerInformation: what = L"SystemKernelDebuggerInformation"; tag = L"anti-debug"; attack = "T1622"; break;
    case WB_SystemFirmwareTableInformation:  what = L"SystemFirmwareTableInformation"; tag = L"vm-check (firmware tables)"; attack = "T1497.001"; break;
    case WB_SystemCodeIntegrityInformation:  what = L"SystemCodeIntegrityInformation"; break;  // queried by Wldp in every process
    default: return st;
    }
    WbGuard g;
    if (g) {
        WbEv ev;
        ev.Begin("NtQuerySystemInformation", WB_CAT_SYS, st, RET_ADDR);
        ev.AddStr(what);
        if (tag)
            ev.Flag(WB_F_SUSPICIOUS, tag, attack);
        else if (attack)
            ev.Attack(attack);
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtQueryInformationProcess, (HANDLE ProcessHandle, ULONG ProcessInformationClass, PVOID ProcessInformation,
                                              ULONG Length, PULONG ReturnLength))
{
    NTSTATUS st = O_NtQueryInformationProcess(ProcessHandle, ProcessInformationClass, ProcessInformation, Length, ReturnLength);
    const ULONG c = ProcessInformationClass;
    const bool antiDebug = c == WB_ProcessDebugPort || c == WB_ProcessDebugObjectHandle || c == WB_ProcessDebugFlags;
    const bool remoteBasic = c == WB_ProcessBasicInformation && ProcessHandle != kCurrentProcess;
    if (!antiDebug && !remoteBasic)
        return st;
    WbGuard g;
    if (g) {
        DWORD pid = 0;
        bool remote = IsRemoteProcess(ProcessHandle, &pid);
        if (!antiDebug && !remote)
            return st;
        WbEv ev;
        ev.Begin("NtQueryInformationProcess", WB_CAT_SYS, st, RET_ADDR);
        ev.e.targetPid = pid;
        ev.Add(L"class=%lu", c);
        if (antiDebug)
            ev.Flag(WB_F_SUSPICIOUS, L"anti-debug", "T1622");
        if (remote) {
            ev.AddProcess(pid);
            ev.Flag(WB_F_REMOTE, L"remote PEB lookup");
            if (WbInCreateProcess())
                ev.e.flags |= WB_F_INTERNAL;
        }
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtSetInformationProcess, (HANDLE ProcessHandle, ULONG ProcessInformationClass,
                                            PVOID ProcessInformation, ULONG Length))
{
    WbGuard g;
    const ULONG c = ProcessInformationClass;
    if (g && c == 40 /*ProcessInstrumentationCallback*/) {
        // The program tries to install or clear an instrumentation callback - the usual way to
        // blind syscall monitoring. Report it and keep ours (the call "succeeds").
        DWORD pid = 0;
        const bool remote = IsRemoteProcess(ProcessHandle, &pid);
        WbEv ev;
        ev.Begin("NtSetInformationProcess", WB_CAT_SYS, 0, RET_ADDR);
        ev.e.targetPid = pid;
        ev.Add(L"ProcessInstrumentationCallback");
        if (remote)
            ev.AddProcess(pid);
        ev.Flag(WB_F_SUSPICIOUS | WB_F_MODIFIED, L"anti-monitoring: instrumentation callback replaced (ignored)", "T1562.001");
        ev.Send();
        return WB_STATUS_SUCCESS;
    }
    NTSTATUS st = O_NtSetInformationProcess(ProcessHandle, c, ProcessInformation, Length);
    if (g && (c == 29 /*BreakOnTermination*/ || c == 52 /*MitigationPolicy*/ || c == 12 /*DefaultHardErrorMode*/)) {
        DWORD pid = 0;
        const bool remote = IsRemoteProcess(ProcessHandle, &pid);
        WbEv ev;
        ev.Begin("NtSetInformationProcess", WB_CAT_SYS, st, RET_ADDR);
        ev.e.targetPid = pid;
        ev.Add(L"%ls", c == 29 ? L"ProcessBreakOnTermination" : c == 52 ? L"ProcessMitigationPolicy" : L"ProcessDefaultHardErrorMode");
        if (c == 52 && Length >= 8) {
            ULONG policy[2] = {};
            WbSafeCopy(policy, ProcessInformation, sizeof(policy));
            ev.Add(L" policy=%lu flags=0x%X", policy[0], policy[1]);
        }
        if (remote)
            ev.AddProcess(pid);
        if (c == 29)
            ev.Flag(WB_F_SUSPICIOUS, L"marks process critical (BSOD on kill)");
        else if (c == 52)
            ev.Flag(WB_F_SUSPICIOUS, L"mitigation policy change (e.g. blocking non-Microsoft DLLs)", "T1562.001");
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtLoadDriver, (PUNICODE_STRING DriverServiceName))
{
    NTSTATUS st = O_NtLoadDriver(DriverServiceName);
    WbGuard g;
    if (g) {
        WbEv ev;
        ev.Begin("NtLoadDriver", WB_CAT_SYS, st, RET_ADDR);
        ev.AddUS(DriverServiceName);
        ev.Flag(WB_F_SUSPICIOUS, L"driver load", "T1014");
        ev.Send();
    }
    return st;
}

static void LogMutant(const char* api, NTSTATUS st, void* ret, POBJECT_ATTRIBUTES oa)
{
    wchar_t name[300];
    if (!WbFormatObjectPath(oa, name, _countof(name)))
        return;  // anonymous mutex
    WbEv ev;
    ev.Begin(api, WB_CAT_SYS, st, ret);
    ev.AddStr(name);
    ev.Send();
}

WB_HOOK(NTSTATUS, NtCreateMutant, (PHANDLE MutantHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, BOOLEAN InitialOwner))
{
    NTSTATUS st = O_NtCreateMutant(MutantHandle, DesiredAccess, ObjectAttributes, InitialOwner);
    WbGuard g;
    if (g)
        LogMutant("NtCreateMutant", st, RET_ADDR, ObjectAttributes);
    return st;
}

WB_HOOK(NTSTATUS, NtOpenMutant, (PHANDLE MutantHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes))
{
    NTSTATUS st = O_NtOpenMutant(MutantHandle, DesiredAccess, ObjectAttributes);
    WbGuard g;
    if (g)
        LogMutant("NtOpenMutant", st, RET_ADDR, ObjectAttributes);
    return st;
}


// ======================================================================= installation table

const WbDetourDef g_sysDetours[] = {
    WB_DEF(NtDelayExecution),
    WB_DEF_TIMING(NtWaitForSingleObject),
    WB_DEF_TIMING(NtWaitForMultipleObjects),
    WB_DEF_TIMING(NtSignalAndWaitForSingleObject),
    WB_DEF_TIMING(NtSetTimer),
    WB_DEF_TIMING(NtSetTimer2),
    WB_DEF(NtQuerySystemInformation),
    WB_DEF(NtQueryInformationProcess),
    WB_DEF(NtSetInformationProcess),
    WB_DEF(NtLoadDriver),
    WB_DEF(NtCreateMutant),
    WB_DEF(NtOpenMutant),
};
const size_t g_sysDetourCount = _countof(g_sysDetours);
