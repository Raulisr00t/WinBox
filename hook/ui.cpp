// ui.cpp - keyboard, clipboard, screen and window activity (win32u syscall stubs).
//
// Spyware behaviour lives in win32k, not in ntdll: keyloggers poll GetAsyncKeyState, install
// low-level keyboard hooks or register raw-input sinks; stealers read the clipboard and take
// screenshots; evasive samples look for analysis tools by window class. win32u's NtUser* /
// NtGdi* exports are the same syscall stub shape as ntdll's, so the hook engine handles them.
#include "sensor.h"
#include <wchar.h>
#include <intrin.h>

#pragma intrinsic(_ReturnAddress)

#define WB_HOOK(ret, name, params)          \
    typedef ret(NTAPI* name##_t) params;    \
    static name##_t O_##name = nullptr;     \
    static ret NTAPI D_##name params

namespace {

volatile LONG g_asyncCalls = 0;
volatile LONG g_asyncDistinct = 0;
volatile LONG g_asyncReported = 0;
volatile LONG g_asyncSeen[8];  // 256-bit set of polled virtual keys

HDC     g_screenDcs[16];
LONG    g_screenDcCount = 0;
SRWLOCK g_dcLock = SRWLOCK_INIT;

bool IsScreenDc(HDC dc)
{
    bool found = false;
    AcquireSRWLockShared(&g_dcLock);
    for (LONG i = 0; i < g_screenDcCount; ++i)
        if (g_screenDcs[i] == dc)
            found = true;
    ReleaseSRWLockShared(&g_dcLock);
    return found;
}

void AddScreenDc(HDC dc)
{
    AcquireSRWLockExclusive(&g_dcLock);
    g_screenDcs[g_screenDcCount++ % _countof(g_screenDcs)] = dc;
    if (g_screenDcCount > (LONG)_countof(g_screenDcs))
        g_screenDcCount = _countof(g_screenDcs);
    ReleaseSRWLockExclusive(&g_dcLock);
}

const wchar_t* HookName(int id)
{
    switch (id) {
    case 2:  return L"WH_KEYBOARD";
    case 3:  return L"WH_GETMESSAGE";
    case 4:  return L"WH_CALLWNDPROC";
    case 5:  return L"WH_CBT";
    case 7:  return L"WH_MOUSE";
    case 13: return L"WH_KEYBOARD_LL";
    case 14: return L"WH_MOUSE_LL";
    default: return nullptr;
    }
}

// window classes / titles of analysis tools that samples look for
const wchar_t* const kAnalysisWindows[] = {
    L"OLLYDBG", L"WinDbgFrameClass", L"ImmunityDebugger", L"Zeta Debugger", L"Rock Debugger", L"ObsidianGUI",
    L"PROCMON_WINDOW_CLASS", L"PROCEXPL", L"TCPViewClass", L"dbgviewClass", L"FilemonClass", L"RegmonClass",
    L"Process Monitor", L"Process Explorer", L"Wireshark", L"x64dbg", L"x32dbg", L"IDA", L"Ghidra", L"Fiddler",
    L"Process Hacker", L"System Informer", L"API Monitor", L"Sysinternals", L"pestudio", L"Autoruns",
};

bool LooksLikeAnalysisTool(const wchar_t* s)
{
    if (!s || !*s)
        return false;
    for (const wchar_t* w : kAnalysisWindows)
        if (WbContainsI(s, w))
            return true;
    return false;
}

}  // namespace

WB_HOOK(HANDLE, NtUserSetWindowsHookEx, (HINSTANCE Mod, PUNICODE_STRING ModuleName, DWORD ThreadId, int HookId, PVOID Proc, DWORD Flags))
{
    HANDLE h = O_NtUserSetWindowsHookEx(Mod, ModuleName, ThreadId, HookId, Proc, Flags);
    WbGuard g;
    if (g) {
        WbEv ev;
        ev.Begin("NtUserSetWindowsHookEx", WB_CAT_UI, h ? 0 : (NTSTATUS)0xC0000001, _ReturnAddress());
        const wchar_t* n = HookName(HookId);
        if (n)
            ev.Add(L"%ls", n);
        else
            ev.Add(L"id=%d", HookId);
        ev.Add(L" thread=%lu proc=0x%p module=", ThreadId, Proc);
        ev.AddUS(ModuleName);
        if (HookId == 13 || HookId == 2)
            ev.Flag(WB_F_SUSPICIOUS, L"keyboard hook (keylogger?)", "T1056.001");
        else if (HookId == 14 || HookId == 7)
            ev.Flag(WB_F_SUSPICIOUS, L"mouse hook", "T1056");
        else if (ThreadId == 0 && Mod)
            ev.Flag(WB_F_SUSPICIOUS, L"global hook with a DLL (injection into other GUI processes)", "T1055");
        ev.Send();
    }
    return h;
}

WB_HOOK(SHORT, NtUserGetAsyncKeyState, (INT Key))
{
    const SHORT r = O_NtUserGetAsyncKeyState(Key);
    InterlockedIncrement(&g_asyncCalls);
    const int k = Key & 0xFF;
    const LONG bit = 1L << (k & 31);
    if (!(InterlockedOr(&g_asyncSeen[k >> 5], bit) & bit))
        InterlockedIncrement(&g_asyncDistinct);
    // Many different keys polled over and over: keylogger pattern (games and editors check a few)
    if (g_asyncDistinct >= 40 && g_asyncCalls >= 200 && !InterlockedExchange(&g_asyncReported, 1)) {
        WbGuard g;
        if (g) {
            WbEv ev;
            ev.Begin("NtUserGetAsyncKeyState", WB_CAT_UI, 0, _ReturnAddress());
            ev.Add(L"%ld calls polling %ld different keys", g_asyncCalls, g_asyncDistinct);
            ev.Flag(WB_F_SUSPICIOUS, L"keyboard state polling (keylogger?)", "T1056.001");
            ev.Send();
        }
    }
    return r;
}

WB_HOOK(BOOL, NtUserRegisterRawInputDevices, (const void* Devices, UINT Count, UINT Size))
{
    const BOOL r = O_NtUserRegisterRawInputDevices(Devices, Count, Size);
    WbGuard g;
    if (g && Devices && Size >= 16) {
        bool keyboard = false, sink = false;
        for (UINT i = 0; i < Count && i < 16; ++i) {
            struct { USHORT page, usage; DWORD flags; HWND target; } d{};
            if (!WbSafeCopy(&d, (const BYTE*)Devices + (size_t)i * Size, 16))
                break;
            if (d.page == 1 && d.usage == 6)
                keyboard = true;
            if (d.flags & 0x100)  // RIDEV_INPUTSINK: receive input while in the background
                sink = true;
        }
        WbEv ev;
        ev.Begin("NtUserRegisterRawInputDevices", WB_CAT_UI, r ? 0 : (NTSTATUS)0xC0000001, _ReturnAddress());
        ev.Add(L"%u device(s)%ls%ls", Count, keyboard ? L" keyboard" : L"", sink ? L" background-sink" : L"");
        if (keyboard && sink)
            ev.Flag(WB_F_SUSPICIOUS, L"background keyboard capture (keylogger?)", "T1056.001");
        ev.Send();
    }
    return r;
}

WB_HOOK(HANDLE, NtUserGetClipboardData, (UINT Format, PVOID Params))
{
    HANDLE h = O_NtUserGetClipboardData(Format, Params);
    WbGuard g;
    if (g) {
        WbEv ev;
        ev.Begin("NtUserGetClipboardData", WB_CAT_UI, h ? 0 : (NTSTATUS)0xC0000022, _ReturnAddress());
        ev.Add(L"format=%u", Format);
        ev.Flag(WB_F_SUSPICIOUS, L"clipboard read", "T1115");
        ev.Send();
    }
    return h;
}

WB_HOOK(HWND, NtUserFindWindowEx, (HWND Parent, HWND ChildAfter, PUNICODE_STRING ClassName, PUNICODE_STRING WindowName, DWORD Type))
{
    HWND h = O_NtUserFindWindowEx(Parent, ChildAfter, ClassName, WindowName, Type);
    WbGuard g;
    if (g) {
        wchar_t cls[128], name[128];
        WbSafeCopyUS(ClassName, cls, _countof(cls));
        WbSafeCopyUS(WindowName, name, _countof(name));
        if (LooksLikeAnalysisTool(cls) || LooksLikeAnalysisTool(name)) {
            WbEv ev;
            ev.Begin("NtUserFindWindowEx", WB_CAT_UI, h ? 0 : (NTSTATUS)0xC0000034, _ReturnAddress());
            ev.Add(L"class=\"%ls\" title=\"%ls\"", cls, name);
            ev.Flag(WB_F_SUSPICIOUS, L"looks for analysis tools", "T1497.001,T1622");
            ev.Send();
        }
    }
    return h;
}

WB_HOOK(BOOL, NtUserBlockInput, (BOOL Block))
{
    const BOOL r = O_NtUserBlockInput(Block);
    WbGuard g;
    if (g) {
        WbEv ev;
        ev.Begin("NtUserBlockInput", WB_CAT_UI, r ? 0 : (NTSTATUS)0xC0000022, _ReturnAddress());
        ev.Add(L"block=%d", Block);
        ev.Flag(WB_F_SUSPICIOUS, L"blocks user input", "T1622");
        ev.Send();
    }
    return r;
}

WB_HOOK(HDC, NtUserGetDC, (HWND Window))
{
    HDC dc = O_NtUserGetDC(Window);
    if (!Window && dc)
        AddScreenDc(dc);
    return dc;
}

WB_HOOK(HDC, NtUserGetDCEx, (HWND Window, HANDLE Clip, ULONG Flags))
{
    HDC dc = O_NtUserGetDCEx(Window, Clip, Flags);
    if (!Window && dc)
        AddScreenDc(dc);
    return dc;
}

WB_HOOK(BOOL, NtGdiBitBlt, (HDC Dst, int X, int Y, int Cx, int Cy, HDC Src, int XSrc, int YSrc, DWORD Rop, DWORD Back, ULONG Fl))
{
    const BOOL r = O_NtGdiBitBlt(Dst, X, Y, Cx, Cy, Src, XSrc, YSrc, Rop, Back, Fl);
    if (Src && IsScreenDc(Src)) {
        WbGuard g;
        if (g) {
            WbEv ev;
            ev.Begin("NtGdiBitBlt", WB_CAT_UI, r ? 0 : (NTSTATUS)0xC0000001, _ReturnAddress());
            ev.Add(L"copies %dx%d pixels from the screen", Cx, Cy);
            ev.Flag(WB_F_SUSPICIOUS, L"screen capture", "T1113");
            ev.Send();
        }
    }
    return r;
}

namespace {
volatile LONG g_uiInstalled = 0;
}

static void InstallUi(HMODULE win32u)
{
    if (!(g_cfg.flags & WB_CFG_UI) || InterlockedExchange(&g_uiInstalled, 1))
        return;
    struct Def {
        const char* name;
        void*       detour;
        void**      original;
    };
#define DEF(n) {#n, (void*)D_##n, (void**)&O_##n}
    const Def defs[] = {
        DEF(NtUserSetWindowsHookEx), DEF(NtUserGetAsyncKeyState), DEF(NtUserRegisterRawInputDevices),
        DEF(NtUserGetClipboardData), DEF(NtUserFindWindowEx), DEF(NtUserBlockInput), DEF(NtUserGetDC),
        DEF(NtUserGetDCEx), DEF(NtGdiBitBlt),
    };
#undef DEF
    int prepared = 0;
    for (const Def& d : defs)
        prepared += WbHookPrepareIn(win32u, d.name, d.detour, d.original);
    const int installed = WbHookCommit();
    WbInfo(L"UI hooks: %d of %d win32u functions hooked (keyboard, clipboard, screen, window probing)", installed,
           (int)_countof(defs));
    (void)prepared;
}

namespace {
volatile LONG g_win32uTraced = 0;
}

// dedicated UI detours first, then log-only traces for every other win32u syscall
static void InstallWin32u(HMODULE m)
{
    InstallUi(m);
    if (!InterlockedExchange(&g_win32uTraced, 1)) {
        const int n = WbGenericHooksForWin32u(m);
        if (n)
            WbInfo(L"win32u: %d more GUI system calls traced", n);
    }
}

void WbUiInit()
{
    if (HMODULE m = GetModuleHandleW(L"win32u.dll"))
        InstallWin32u(m);
}

void WbUiOnModule(HMODULE module, const wchar_t* baseName)
{
    if (_wcsicmp(baseName, L"win32u.dll") == 0)
        InstallWin32u(module);
}
