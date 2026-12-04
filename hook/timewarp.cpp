// timewarp.cpp - keeps the program's clocks consistent with shortened sleeps and waits.
//
// --sleep-cap shortens long sleeps, waits and timers so time-bomb malware runs on. On its own
// that is easy to detect: compare GetTickCount() before and after Sleep(600000) and only 100 ms
// have passed. So every shortened wait advances a per-process "virtual clock" offset (skew) by
// the time that was skipped, and the clock APIs add the skew:
//
//   GetTickCount / GetTickCount64, QueryPerformanceCounter (ntdll!RtlQueryPerformanceCounter),
//   GetSystemTimeAsFileTime / GetSystemTimePreciseAsFileTime, GetSystemTime / GetLocalTime,
//   timeGetTime (winmm)
//
// Concurrent sleeps do not add up: the skew only grows to the largest virtual time any waiter
// expects to have reached ("thread A slept 10 min, thread B slept 10 min at the same time" ->
// 10 minutes of skew, not 20).
//
// Limits (documented in the README): RDTSC and direct reads of KUSER_SHARED_DATA are not
// adjusted from user mode.
#include "sensor.h"

namespace {

volatile LONG64 g_skew = 0;   // 100 ns units

LONGLONG NowReal() { return WbRealNow(); }

typedef DWORD(WINAPI* GetTickCount_t)();
typedef ULONGLONG(WINAPI* GetTickCount64_t)();
typedef BOOL(WINAPI* QpcK_t)(LARGE_INTEGER*);
typedef VOID(WINAPI* GetFt_t)(LPFILETIME);
typedef VOID(WINAPI* GetSt_t)(LPSYSTEMTIME);
typedef DWORD(WINAPI* TimeGetTime_t)();

// one set of originals per module that exports the function
struct Orig {
    GetTickCount_t   tick = nullptr;
    GetTickCount64_t tick64 = nullptr;
    GetFt_t          ft = nullptr;
    GetFt_t          ftPrecise = nullptr;
    GetSt_t          st = nullptr;
    GetSt_t          lt = nullptr;
};
Orig g_k32, g_kb;
QpcK_t        O_RtlQpc = nullptr;
TimeGetTime_t O_timeGetTime = nullptr;
LONGLONG      g_qpcFreq = 0;

LONGLONG Skew() { return g_skew; }
DWORD SkewMs() { return (DWORD)(g_skew / 10000); }
// Tick clocks (time since boot) also carry the hardware profile's uptime boost.
LONGLONG TickAdd() { return g_skew + WbHwUptimeBoost(); }
DWORD TickAddMs() { return (DWORD)(TickAdd() / 10000); }

GetFt_t AnyFt()
{
    return g_kb.ftPrecise ? g_kb.ftPrecise : g_k32.ftPrecise ? g_k32.ftPrecise : nullptr;
}

void AddSkew(LPFILETIME f)
{
    if (!g_skew || !f)
        return;
    ULONGLONG v = ((ULONGLONG)f->dwHighDateTime << 32) | f->dwLowDateTime;
    v += (ULONGLONG)g_skew;
    f->dwLowDateTime = (DWORD)v;
    f->dwHighDateTime = (DWORD)(v >> 32);
}

// Clock hooks can nest (kernel32!GetSystemTimeAsFileTime calls kernelbase's through kernel32's
// import table, which is patched as well): only the outermost hook on a thread adds the skew.
thread_local int t_timeNest = 0;
struct TimeNest {
    bool tls, outer;
    TimeNest() : tls(WbTlsReady()), outer(true)
    {
        if (tls)
            outer = t_timeNest++ == 0;
    }
    ~TimeNest()
    {
        if (tls)
            --t_timeNest;
    }
    TimeNest(const TimeNest&) = delete;
    TimeNest& operator=(const TimeNest&) = delete;
};

void VirtualFileTime(LPFILETIME f)
{
    const ULONGLONG v = (ULONGLONG)(WbRealNow() + g_skew);
    f->dwLowDateTime = (DWORD)v;
    f->dwHighDateTime = (DWORD)(v >> 32);
}

#define TICK_HOOKS(o)                                                                                        \
    DWORD WINAPI H_GetTickCount_##o()                                                                        \
    {                                                                                                        \
        TimeNest n;                                                                                          \
        const DWORD v = g_##o.tick();                                                                        \
        return n.outer ? v + TickAddMs() : v;                                                                \
    }                                                                                                        \
    ULONGLONG WINAPI H_GetTickCount64_##o()                                                                  \
    {                                                                                                        \
        TimeNest n;                                                                                          \
        const ULONGLONG v = g_##o.tick64();                                                                  \
        return n.outer ? v + (ULONGLONG)(TickAdd() / 10000) : v;                                             \
    }                                                                                                        \
    VOID WINAPI H_GetSystemTimeAsFileTime_##o(LPFILETIME f)                                                  \
    {                                                                                                        \
        TimeNest n;                                                                                          \
        g_##o.ft(f);                                                                                         \
        if (n.outer)                                                                                         \
            AddSkew(f);                                                                                      \
    }                                                                                                        \
    VOID WINAPI H_GetSystemTimePreciseAsFileTime_##o(LPFILETIME f)                                           \
    {                                                                                                        \
        TimeNest n;                                                                                          \
        g_##o.ftPrecise(f);                                                                                  \
        if (n.outer)                                                                                         \
            AddSkew(f);                                                                                      \
    }                                                                                                        \
    VOID WINAPI H_GetSystemTime_##o(LPSYSTEMTIME s)                                                          \
    {                                                                                                        \
        TimeNest n;                                                                                          \
        if (!g_skew || !n.outer)                                                                             \
            return g_##o.st(s);                                                                              \
        FILETIME f;                                                                                          \
        VirtualFileTime(&f);                                                                                 \
        FileTimeToSystemTime(&f, s);                                                                         \
    }                                                                                                        \
    VOID WINAPI H_GetLocalTime_##o(LPSYSTEMTIME s)                                                           \
    {                                                                                                        \
        TimeNest n;                                                                                          \
        if (!g_skew || !n.outer)                                                                             \
            return g_##o.lt(s);                                                                              \
        FILETIME f, l;                                                                                       \
        VirtualFileTime(&f);                                                                                 \
        FileTimeToLocalFileTime(&f, &l);                                                                     \
        FileTimeToSystemTime(&l, s);                                                                         \
    }
TICK_HOOKS(k32)
TICK_HOOKS(kb)

BOOL WINAPI H_RtlQueryPerformanceCounter(LARGE_INTEGER* c)
{
    TimeNest n;
    const BOOL r = O_RtlQpc(c);
    if (r && n.outer && TickAdd() && c && g_qpcFreq)
        c->QuadPart += (LONGLONG)((double)TickAdd() * (double)g_qpcFreq / 1e7);
    return r;
}

DWORD WINAPI H_timeGetTime()
{
    TimeNest n;
    const DWORD v = O_timeGetTime();
    return n.outer ? v + TickAddMs() : v;
}

void HookSet(HMODULE m, Orig& o, void* tick, void* tick64, void* ft, void* ftp, void* st, void* lt)
{
    WbHookExport(m, "GetTickCount", tick, (void**)&o.tick);
    WbHookExport(m, "GetTickCount64", tick64, (void**)&o.tick64);
    WbHookExport(m, "GetSystemTimeAsFileTime", ft, (void**)&o.ft);
    WbHookExport(m, "GetSystemTimePreciseAsFileTime", ftp, (void**)&o.ftPrecise);
    WbHookExport(m, "GetSystemTime", st, (void**)&o.st);
    WbHookExport(m, "GetLocalTime", lt, (void**)&o.lt);
}

}  // namespace

// Real (un-warped) system time. Never call the Win32 clock APIs for this inside the sensor:
// kernel32 reaches kernelbase through its import table, which the time warp patches.
LONGLONG WbRealNow()
{
    typedef LARGE_INTEGER(NTAPI * RtlTime_t)();
    static RtlTime_t rtl = (RtlTime_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetSystemTimePrecise");
    if (rtl)
        return rtl().QuadPart;
    // KUSER_SHARED_DATA.SystemTime (KSYSTEM_TIME at 0x7FFE0014): read until High1 == High2
    volatile LONG* t = (volatile LONG*)0x7FFE0014;
    for (;;) {
        const LONG high = t[1];
        const ULONG low = (ULONG)t[0];
        if (high == t[2])
            return ((LONGLONG)high << 32) | low;
    }
}

// Shortens a relative timeout longer than the cap. Returns true (and fills *out) when shortened;
// *requested receives the original duration (100 ns units, positive).
bool WbTimeCap(const LARGE_INTEGER* timeout, LARGE_INTEGER* out, LONGLONG* requested, LONGLONG minMs)
{
    LARGE_INTEGER t{};
    if (!g_active || !g_cfg.sleepCapMs || !timeout || !WbSafeRead(timeout, t) || t.QuadPart >= 0)
        return false;  // no cap configured, infinite or absolute
    const LONGLONG ms = -t.QuadPart / 10000;
    if (ms <= (LONGLONG)g_cfg.sleepCapMs || ms < minMs)
        return false;
    out->QuadPart = -(LONGLONG)g_cfg.sleepCapMs * 10000;
    *requested = -t.QuadPart;
    return true;
}

// Called after a shortened wait: the program should now see `requested` elapsed since `startVirtual`.
void WbTimeAdvance(LONGLONG startVirtual, LONGLONG requested)
{
    if (!(g_cfg.flags & WB_CFG_TIMEWARP))
        return;
    const LONGLONG needed = startVirtual + requested - NowReal();
    for (;;) {
        LONG64 cur = g_skew;
        if (needed <= cur || InterlockedCompareExchange64(&g_skew, needed, cur) == cur)
            break;
    }
}

LONGLONG WbTimeVirtualNow() { return NowReal() + Skew(); }

void WbTimeInit()
{
    const bool warp = (g_cfg.flags & WB_CFG_TIMEWARP) && g_cfg.sleepCapMs;
    if (!warp && !WbHwUptimeBoost())
        return;  // without capped sleeps or an uptime boost the clocks never need to move
    LARGE_INTEGER f{};
    QueryPerformanceFrequency(&f);
    g_qpcFreq = f.QuadPart;
    HookSet(GetModuleHandleW(L"kernelbase.dll"), g_kb, (void*)H_GetTickCount_kb, (void*)H_GetTickCount64_kb,
            (void*)H_GetSystemTimeAsFileTime_kb, (void*)H_GetSystemTimePreciseAsFileTime_kb, (void*)H_GetSystemTime_kb,
            (void*)H_GetLocalTime_kb);
    HookSet(GetModuleHandleW(L"kernel32.dll"), g_k32, (void*)H_GetTickCount_k32, (void*)H_GetTickCount64_k32,
            (void*)H_GetSystemTimeAsFileTime_k32, (void*)H_GetSystemTimePreciseAsFileTime_k32, (void*)H_GetSystemTime_k32,
            (void*)H_GetLocalTime_k32);
    WbHookExport(GetModuleHandleW(L"ntdll.dll"), "RtlQueryPerformanceCounter", (void*)H_RtlQueryPerformanceCounter, (void**)&O_RtlQpc);
    if (HMODULE w = GetModuleHandleW(L"winmm.dll"))
        WbHookExport(w, "timeGetTime", (void*)H_timeGetTime, (void**)&O_timeGetTime);
    if (warp)
        WbInfo(L"time warp active: clocks advance by the time skipped in shortened sleeps and waits");
}

void WbTimeOnModule(HMODULE module, const wchar_t* baseName)
{
    if (g_qpcFreq && _wcsicmp(baseName, L"winmm.dll") == 0)
        WbHookExport(module, "timeGetTime", (void*)H_timeGetTime, (void**)&O_timeGetTime);
}
