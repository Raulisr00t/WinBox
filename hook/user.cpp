// user.cpp - a user at the machine, and the clipboard (user32 exports).
//
// Simulated activity (WB_CFG_HW_PROFILE): malware waits for signs of a human before it acts -
// a cursor that moves, recent keyboard / mouse input. Inside the sandbox nobody touches the
// program's desktop, so:
//   GetCursorPos / GetPhysicalCursorPos  a cursor drifting slowly across the screen
//   GetLastInputInfo                     input a moment ago
//   a clicker thread                     answers the process' own dialogs and message boxes
//                                        (OK / Yes / Next / Install / Run / Enable Content ...)
//                                        once it has user32: same process, same desktop
//
// Clipboard: the job object keeps the program away from the user's clipboard (reads and
// writes fail). What it tries is recorded:
//   SetClipboardData with a crypto-wallet address  -> a clipper (swaps copied wallet addresses)
//   AddClipboardFormatListener / SetClipboardViewer -> clipboard monitoring
#include "sensor.h"
#include <math.h>
#include <wchar.h>
#include <intrin.h>

#pragma intrinsic(_ReturnAddress)

namespace {

typedef BOOL(WINAPI* GetCursorPos_t)(LPPOINT);
typedef BOOL(WINAPI* GetLastInputInfo_t)(PLASTINPUTINFO);
typedef HANDLE(WINAPI* SetClipboardData_t)(UINT, HANDLE);
typedef BOOL(WINAPI* AddClipboardFormatListener_t)(HWND);
typedef HWND(WINAPI* SetClipboardViewer_t)(HWND);
GetCursorPos_t               O_GetCursorPos = nullptr, O_GetPhysicalCursorPos = nullptr;
GetLastInputInfo_t           O_GetLastInputInfo = nullptr;
SetClipboardData_t           O_SetClipboardData = nullptr;
AddClipboardFormatListener_t O_AddClipboardFormatListener = nullptr;
SetClipboardViewer_t         O_SetClipboardViewer = nullptr;

typedef int(WINAPI* GetSystemMetrics_t)(int);
GetSystemMetrics_t g_metrics = nullptr;  // user32's, resolved at hook time (the sensor does not import user32)

bool Simulate() { return (g_cfg.flags & WB_CFG_HW_PROFILE) != 0; }

void Drift(LPPOINT p)
{
    // a slow Lissajous path around the screen centre: always moving, never jumping
    const double t = (double)GetTickCount64() / 1000.0;
    const int w = g_metrics ? g_metrics(SM_CXSCREEN) : 1920, h = g_metrics ? g_metrics(SM_CYSCREEN) : 1080;
    __try {
        p->x = (LONG)(w / 2 + sin(t / 1.7) * w / 4 + sin(t * 1.3) * 12);
        p->y = (LONG)(h / 2 + cos(t / 2.3) * h / 5 + cos(t * 1.1) * 9);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

BOOL WINAPI H_GetCursorPos(LPPOINT p)
{
    const BOOL r = O_GetCursorPos(p);
    if (Simulate() && p)
        Drift(p);
    return Simulate() && p ? TRUE : r;
}

BOOL WINAPI H_GetPhysicalCursorPos(LPPOINT p)
{
    const BOOL r = O_GetPhysicalCursorPos(p);
    if (Simulate() && p)
        Drift(p);
    return Simulate() && p ? TRUE : r;
}

BOOL WINAPI H_GetLastInputInfo(PLASTINPUTINFO lii)
{
    const BOOL r = O_GetLastInputInfo(lii);
    if (Simulate() && lii) {
        __try {
            // the program's clock: kernel32's export (time-warped), not the sensor's own import
            typedef DWORD(WINAPI * Tick_t)();
            static Tick_t tick = (Tick_t)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetTickCount");
            const DWORD now = tick ? tick() : GetTickCount();
            lii->dwTime = now - (now % 1700);  // input within the last two seconds
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return r;
        }
        return TRUE;
    }
    return r;
}

bool Base58(wchar_t c) { return iswalnum(c) && c != L'0' && c != L'O' && c != L'I' && c != L'l'; }

// A crypto-wallet address (the whole clipboard text, trimmed).
const wchar_t* WalletKind(const wchar_t* s, size_t n)
{
    while (n && iswspace(s[n - 1]))
        --n;
    while (n && iswspace(*s))
        ++s, --n;
    auto all = [&](size_t from, bool (*ok)(wchar_t)) {
        for (size_t i = from; i < n; ++i)
            if (!ok(s[i]))
                return false;
        return true;
    };
    if (n == 42 && s[0] == L'0' && (s[1] == L'x' || s[1] == L'X') && all(2, [](wchar_t c) { return iswxdigit(c) != 0; }))
        return L"Ethereum";
    if (n >= 42 && n <= 62 && _wcsnicmp(s, L"bc1", 3) == 0 && all(3, [](wchar_t c) { return iswalnum(c) != 0; }))
        return L"Bitcoin";
    if (n >= 26 && n <= 35 && (s[0] == L'1' || s[0] == L'3') && all(0, Base58))
        return L"Bitcoin";
    if (n == 34 && s[0] == L'T' && all(0, Base58))
        return L"Tron";
    if (n == 34 && (s[0] == L'L' || s[0] == L'M') && all(0, Base58))
        return L"Litecoin";
    if (n == 34 && s[0] == L'D' && all(0, Base58))
        return L"Dogecoin";
    if (n == 95 && (s[0] == L'4' || s[0] == L'8') && all(0, Base58))
        return L"Monero";
    return nullptr;
}

void ClipboardText(UINT format, HANDLE h, wchar_t* out, size_t cch)
{
    out[0] = 0;
    if (!h || (format != CF_UNICODETEXT && format != CF_TEXT))
        return;
    __try {
        const void* p = GlobalLock(h);
        if (!p)
            return;
        if (format == CF_UNICODETEXT)
            wcsncpy_s(out, cch, (const wchar_t*)p, _TRUNCATE);
        else
            MultiByteToWideChar(CP_ACP, 0, (const char*)p, -1, out, (int)cch);
        out[cch - 1] = 0;
        GlobalUnlock(h);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

HANDLE WINAPI H_SetClipboardData(UINT format, HANDLE h)
{
    wchar_t text[160];
    ClipboardText(format, h, text, _countof(text));
    const HANDLE r = O_SetClipboardData(format, h);
    WbGuard g;
    if (g) {
        WbEv ev;
        ev.Begin("SetClipboardData", WB_CAT_UI, r ? 0 : (NTSTATUS)0xC0000022, _ReturnAddress());
        ev.Add(L"format=%u", format);
        if (text[0]) {
            ev.Add(L" text=\"%.80ls\"", text);
            if (const wchar_t* kind = WalletKind(text, wcslen(text))) {
                wchar_t tag[96];
                _snwprintf_s(tag, _TRUNCATE, L"clipboard set to a %ls wallet address (clipper)", kind);
                ev.Flag(WB_F_SUSPICIOUS, tag, "T1565.002,T1115");
            }
        }
        if (!r)
            ev.Flag(WB_F_BLOCKED, L"the job object keeps the program off the clipboard");
        ev.Send();
    }
    return r;
}

void LogMonitor(const char* api, void* ret)
{
    WbGuard g;
    if (!g)
        return;
    WbEv ev;
    ev.Begin(api, WB_CAT_UI, 0, ret);
    ev.Add(L"the program asks to be told about every clipboard change");
    if (!ev.systemOrigin)
        ev.Flag(WB_F_SUSPICIOUS, L"clipboard monitoring", "T1115");
    ev.Send();
}

BOOL WINAPI H_AddClipboardFormatListener(HWND w)
{
    const BOOL r = O_AddClipboardFormatListener(w);
    LogMonitor("AddClipboardFormatListener", _ReturnAddress());
    return r;
}

HWND WINAPI H_SetClipboardViewer(HWND w)
{
    const HWND r = O_SetClipboardViewer(w);
    LogMonitor("SetClipboardViewer", _ReturnAddress());
    return r;
}

// ---- the clicker
typedef BOOL(WINAPI* EnumWindows_t)(WNDENUMPROC, LPARAM);
typedef BOOL(WINAPI* EnumChildWindows_t)(HWND, WNDENUMPROC, LPARAM);
typedef DWORD(WINAPI* GetWindowThreadProcessId_t)(HWND, LPDWORD);
typedef int(WINAPI* GetText_t)(HWND, LPWSTR, int);
typedef BOOL(WINAPI* IsWindow_t)(HWND);
typedef HWND(WINAPI* GetAncestor_t)(HWND, UINT);
typedef BOOL(WINAPI* PostMessage_t)(HWND, UINT, WPARAM, LPARAM);
struct UserApi {
    EnumWindows_t              enumWindows;
    EnumChildWindows_t         enumChildren;
    GetWindowThreadProcessId_t owner;
    GetText_t                  className, text;
    IsWindow_t                 visible, enabled;
    GetAncestor_t              ancestor;
    PostMessage_t              post;
} g_u;
HWND g_clicked[64];
int  g_clickedCount = 0;

// A person reads a dialog before answering it: a window is clicked only 1.5 - 3.5 s after it first
// showed (an instant answer is a sandbox tell, and the screenshot recorder needs the time too).
// Real time from the kernel's interrupt clock, which the sleep capping / clock warp never changes.
struct Seen { HWND w; ULONGLONG at; };
Seen g_seen[64];
int  g_seenCount = 0;

ULONGLONG RealMs()
{
    volatile ULONG* kuser = (volatile ULONG*)0x7FFE0008;  // KUSER_SHARED_DATA.InterruptTime (100 ns)
    ULONG hi, lo;
    do {
        hi = kuser[1];
        lo = kuser[0];
    } while (hi != kuser[2]);
    return (((ULONGLONG)hi << 32) | lo) / 10000;
}

bool ReadLongEnough(HWND top)
{
    const ULONGLONG now = RealMs();
    for (int i = 0; i < g_seenCount; ++i)
        if (g_seen[i].w == top)
            return now - g_seen[i].at >= 1500 + ((ULONG_PTR)top >> 4) % 2000;
    if (g_seenCount < (int)_countof(g_seen))
        g_seen[g_seenCount++] = {top, now};
    else
        g_seen[(ULONG_PTR)top % _countof(g_seen)] = {top, now};
    return false;
}

bool Accepting(const wchar_t* label)
{
    wchar_t t[64];
    size_t n = 0;
    for (const wchar_t* p = label; *p && n + 1 < _countof(t); ++p)
        if (*p != L'&')
            t[n++] = (wchar_t)towlower(*p);
    while (n && (t[n - 1] == L' ' || t[n - 1] == L'.' || t[n - 1] == L'>'))
        --n;
    t[n] = 0;
    static const wchar_t* const kYes[] = {L"ok", L"yes", L"next", L"install", L"run", L"allow", L"accept", L"i agree", L"agree",
                                          L"i accept", L"continue", L"enable content", L"enable editing", L"finish", L"open",
                                          L"start", L"retry"};
    for (const wchar_t* y : kYes)
        if (wcscmp(t, y) == 0)
            return true;
    return false;
}

BOOL CALLBACK OnButton(HWND w, LPARAM)
{
    wchar_t cls[32] = L"", text[64] = L"";
    g_u.className(w, cls, _countof(cls));
    if (_wcsicmp(cls, L"Button") != 0 || !g_u.visible(w) || !g_u.enabled(w))
        return TRUE;
    g_u.text(w, text, _countof(text));
    if (!Accepting(text))
        return TRUE;
    const HWND top = g_u.ancestor(w, GA_ROOT);
    for (int i = 0; i < g_clickedCount; ++i)
        if (g_clicked[i] == top)
            return FALSE;
    if (g_clickedCount < (int)_countof(g_clicked))
        g_clicked[g_clickedCount++] = top;
    wchar_t title[96] = L"";
    g_u.text(top, title, _countof(title));
    g_u.post(w, BM_CLICK, 0, 0);
    WbEv ev;
    ev.Begin("Sim.Click", WB_CAT_UI, 0, nullptr);
    ev.Add(L"clicked \"%ls\" in \"%ls\" (simulated user)", text, title);
    ev.e.flags |= WB_F_MODIFIED;
    ev.Send();
    return FALSE;  // one button per window
}

BOOL CALLBACK OnWindow(HWND w, LPARAM)
{
    DWORD pid = 0;
    g_u.owner(w, &pid);
    if (pid == GetCurrentProcessId() && g_u.visible(w) && ReadLongEnough(w))
        g_u.enumChildren(w, OnButton, 0);
    return TRUE;
}

DWORD WINAPI ClickerThread(LPVOID)
{
    WbEnterForce();  // its own calls are never logged as the program's
    for (;;) {
        Sleep(300);
        g_u.enumWindows(OnWindow, 0);
    }
}

}  // namespace

void WbUserOnModule(HMODULE m, const wchar_t* baseName)
{
    if (_wcsicmp(baseName, L"user32.dll") != 0)
        return;
    g_metrics = (GetSystemMetrics_t)GetProcAddress(m, "GetSystemMetrics");
    static volatile LONG clicker = 0;
    if ((g_cfg.flags & WB_CFG_CLICKER) && !InterlockedExchange(&clicker, 1)) {
        g_u.enumWindows = (EnumWindows_t)GetProcAddress(m, "EnumWindows");
        g_u.enumChildren = (EnumChildWindows_t)GetProcAddress(m, "EnumChildWindows");
        g_u.owner = (GetWindowThreadProcessId_t)GetProcAddress(m, "GetWindowThreadProcessId");
        g_u.className = (GetText_t)GetProcAddress(m, "GetClassNameW");
        g_u.text = (GetText_t)GetProcAddress(m, "GetWindowTextW");
        g_u.visible = (IsWindow_t)GetProcAddress(m, "IsWindowVisible");
        g_u.enabled = (IsWindow_t)GetProcAddress(m, "IsWindowEnabled");
        g_u.ancestor = (GetAncestor_t)GetProcAddress(m, "GetAncestor");
        g_u.post = (PostMessage_t)GetProcAddress(m, "PostMessageW");
        if (g_u.enumWindows && g_u.enumChildren && g_u.owner && g_u.className && g_u.text && g_u.visible && g_u.enabled &&
            g_u.ancestor && g_u.post)
            if (HANDLE t = CreateThread(nullptr, 0, ClickerThread, nullptr, 0, nullptr)) {
                WbProtectThread(t);
                CloseHandle(t);
                WbInfo(L"simulated user: dialogs are answered");
            }
    }
    WbHookExport(m, "GetCursorPos", (void*)H_GetCursorPos, (void**)&O_GetCursorPos);
    WbHookExport(m, "GetPhysicalCursorPos", (void*)H_GetPhysicalCursorPos, (void**)&O_GetPhysicalCursorPos);
    WbHookExport(m, "GetLastInputInfo", (void*)H_GetLastInputInfo, (void**)&O_GetLastInputInfo);
    if (g_cfg.flags & WB_CFG_UI) {
        WbHookExport(m, "SetClipboardData", (void*)H_SetClipboardData, (void**)&O_SetClipboardData);
        WbHookExport(m, "AddClipboardFormatListener", (void*)H_AddClipboardFormatListener, (void**)&O_AddClipboardFormatListener);
        WbHookExport(m, "SetClipboardViewer", (void*)H_SetClipboardViewer, (void**)&O_SetClipboardViewer);
    }
}

void WbUserInit()
{
    if (HMODULE m = GetModuleHandleW(L"user32.dll"))
        WbUserOnModule(m, L"user32.dll");
}
