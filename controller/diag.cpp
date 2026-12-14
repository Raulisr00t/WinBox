// diag.cpp - see diag.h.
#include "diag.h"

#include <windows.h>
#include <dbghelp.h>
#include <TraceLoggingProvider.h>
#include <stdio.h>
#include <stdlib.h>

#include <exception>
#include <mutex>

#pragma comment(lib, "dbghelp.lib")
#pragma comment(lib, "advapi32.lib")

// {7c1d6bd2-7c2a-5e0b-9f86-1f6c2f6f0d8a}
TRACELOGGING_DEFINE_PROVIDER(g_wbProvider, "WinBox", (0x7c1d6bd2, 0x7c2a, 0x5e0b, 0x9f, 0x86, 0x1f, 0x6c, 0x2f, 0x6f, 0x0d, 0x8a));

namespace {

wchar_t    g_tool[64] = L"winbox";
std::mutex g_mu;
bool       g_registered = false;

constexpr DWORD kTerminate = 0xE0574201, kInvalidParameter = 0xE0574202, kPureCall = 0xE0574203;  // ".WB" + reason

std::wstring EnvVar(const wchar_t* n)
{
    wchar_t b[MAX_PATH];
    const DWORD k = GetEnvironmentVariableW(n, b, MAX_PATH);
    return k && k < MAX_PATH ? std::wstring(b, k) : std::wstring();
}

std::wstring Folder(const wchar_t* overrideVar, const wchar_t* leaf)
{
    std::wstring d = EnvVar(overrideVar);
    if (d.empty()) {
        d = EnvVar(L"LOCALAPPDATA") + L"\\WinBox";
        CreateDirectoryW(d.c_str(), nullptr);
        d += leaf;
    }
    CreateDirectoryW(d.c_str(), nullptr);
    return d;
}

std::string Utf8(const std::wstring& w)
{
    if (w.empty())
        return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

std::string Json(const std::string& s)
{
    std::string o = "\"";
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') o += '\\', o += (char)c;
        else if (c < 0x20) { char b[8]; sprintf_s(b, "\\u%04x", c); o += b; }
        else o += (char)c;
    }
    return o + "\"";
}

// logs older than 14 days go
void Prune(const std::wstring& dir)
{
    FILETIME now;
    GetSystemTimeAsFileTime(&now);
    const ULONGLONG cutoff = (((ULONGLONG)now.dwHighDateTime << 32) | now.dwLowDateTime) - 14ull * 24 * 3600 * 10000000;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\winbox-*.jsonl").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE)
        return;
    do {
        const ULONGLONG t = ((ULONGLONG)fd.ftLastWriteTime.dwHighDateTime << 32) | fd.ftLastWriteTime.dwLowDateTime;
        if (t < cutoff)
            DeleteFileW((dir + L"\\" + fd.cFileName).c_str());
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

LONG WINAPI OnCrash(EXCEPTION_POINTERS* ep)
{
    static volatile LONG once = 0;
    if (InterlockedExchange(&once, 1))
        return EXCEPTION_CONTINUE_SEARCH;
    const DWORD code = ep && ep->ExceptionRecord ? ep->ExceptionRecord->ExceptionCode : 0;
    const void* where = ep && ep->ExceptionRecord ? ep->ExceptionRecord->ExceptionAddress : nullptr;
    SYSTEMTIME t;
    GetLocalTime(&t);
    wchar_t name[160];
    swprintf_s(name, L"%ls-%04u%02u%02u-%02u%02u%02u-%lu.dmp", g_tool, t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond,
               GetCurrentProcessId());
    const std::wstring path = DiagCrashDir() + L"\\" + name;
    HANDLE f = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    bool written = false;
    if (f != INVALID_HANDLE_VALUE) {
        MINIDUMP_EXCEPTION_INFORMATION mei{GetCurrentThreadId(), ep, FALSE};
        written = MiniDumpWriteDump(GetCurrentProcess(), GetCurrentProcessId(), f,
                                    (MINIDUMP_TYPE)(MiniDumpWithThreadInfo | MiniDumpWithIndirectlyReferencedMemory | MiniDumpWithUnloadedModules |
                                                    MiniDumpWithHandleData | MiniDumpWithProcessThreadData),
                                    ep ? &mei : nullptr, nullptr, nullptr) != FALSE;
        CloseHandle(f);
        if (!written)
            DeleteFileW(path.c_str());
    }
    const wchar_t* why = code == kTerminate ? L"C++ terminate" : code == kInvalidParameter ? L"CRT invalid parameter"
                       : code == kPureCall ? L"pure virtual call" : L"exception";
    fwprintf(stderr, L"\n[%ls] crashed (%ls 0x%08lX at %p)%ls%ls\n", g_tool, why, code, where,
             written ? L" - crash dump: " : L" - no crash dump could be written", written ? path.c_str() : L"");
    fflush(stderr);
    wchar_t msg[160];
    swprintf_s(msg, L"%ls 0x%08lX at %p", why, code, where);
    DiagLog(DiagLevel::Error, "crash", msg, {{"dump", written ? path : L""}});
    TerminateProcess(GetCurrentProcess(), code ? code : 1);
    return EXCEPTION_EXECUTE_HANDLER;
}

void InvalidParameter(const wchar_t*, const wchar_t*, const wchar_t*, unsigned, uintptr_t)
{
    RaiseException(kInvalidParameter, EXCEPTION_NONCONTINUABLE, 0, nullptr);
}

void PureCall()
{
    RaiseException(kPureCall, EXCEPTION_NONCONTINUABLE, 0, nullptr);
}

}  // namespace

std::wstring DiagCrashDir()
{
    return Folder(L"WINBOX_CRASH_DIR", L"\\crashes");
}

void DiagInit(const wchar_t* tool)
{
    wcsncpy_s(g_tool, tool, _TRUNCATE);
    SetUnhandledExceptionFilter(OnCrash);
    std::set_terminate([] { RaiseException(kTerminate, EXCEPTION_NONCONTINUABLE, 0, nullptr); });
    _set_invalid_parameter_handler(InvalidParameter);
    _set_purecall_handler(PureCall);
    if (!g_registered && SUCCEEDED(TraceLoggingRegister(g_wbProvider)))
        g_registered = true;
    if (GetEnvironmentVariableW(L"WINBOX_CRASH_TEST", nullptr, 0)) {  // internal: the suite proves the dump is written
        volatile int* nothing = nullptr;
        *nothing = 1;
    }
}

void DiagLog(DiagLevel level, const char* event, const std::wstring& message, const DiagFields& fields)
{
    SYSTEMTIME t;
    GetSystemTime(&t);
    char when[40];
    sprintf_s(when, "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds);
    const char* lv = level == DiagLevel::Error ? "error" : level == DiagLevel::Warning ? "warning" : "info";
    std::string line = std::string("{\"time\":\"") + when + "\",\"pid\":" + std::to_string(GetCurrentProcessId()) + ",\"tool\":" +
                       Json(Utf8(g_tool)) + ",\"level\":\"" + lv + "\",\"event\":" + Json(event) + ",\"message\":" + Json(Utf8(message));
    std::wstring flat;
    for (const auto& [k, v] : fields) {
        line += "," + Json(k) + ":" + Json(Utf8(v));
        flat += (flat.empty() ? L"" : L"; ") + std::wstring(k.begin(), k.end()) + L"=" + v;
    }
    line += "}\n";
    if (g_registered)
        TraceLoggingWrite(g_wbProvider, "Log", TraceLoggingString(lv, "Level"), TraceLoggingString(event, "Event"),
                          TraceLoggingWideString(message.c_str(), "Message"), TraceLoggingWideString(flat.c_str(), "Fields"));
    std::lock_guard<std::mutex> l(g_mu);
    static std::wstring dir;
    if (dir.empty()) {
        dir = Folder(L"WINBOX_LOG_DIR", L"\\logs");
        Prune(dir);
    }
    wchar_t day[16];
    swprintf_s(day, L"%04u%02u%02u", t.wYear, t.wMonth, t.wDay);
    // appended by every WinBox process at once (batch, API, micro-VM): one write per line
    HANDLE f = CreateFileW((dir + L"\\winbox-" + day + L".jsonl").c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_ALWAYS, 0, nullptr);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(f, line.data(), (DWORD)line.size(), &w, nullptr);
        CloseHandle(f);
    }
}
