// ipc.cpp - named-pipe client and event builder.
#include "sensor.h"
#include <wchar.h>
#include <stdarg.h>
#include <stdio.h>

static HANDLE        g_pipe = INVALID_HANDLE_VALUE;
static volatile LONG g_pipeDead = 0;
static volatile LONG64 g_seq = 0;

bool WbIpcConnect(const WbHello& hello)
{
    for (int attempt = 0; attempt < 50; ++attempt) {
        g_pipe = CreateFileW(WB_PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (g_pipe != INVALID_HANDLE_VALUE)
            break;
        if (GetLastError() != ERROR_PIPE_BUSY)
            return false;  // no controller running
        WaitNamedPipeW(WB_PIPE_NAME, 200);
    }
    if (g_pipe == INVALID_HANDLE_VALUE)
        return false;

    DWORD mode = PIPE_READMODE_MESSAGE;
    SetNamedPipeHandleState(g_pipe, &mode, nullptr, nullptr);

    DWORD io = 0;
    if (!WriteFile(g_pipe, &hello, sizeof(hello), &io, nullptr))
        return false;
    WbConfig cfg{};
    if (!ReadFile(g_pipe, &cfg, sizeof(cfg), &io, nullptr) || io != sizeof(cfg) ||
        cfg.h.kind != WB_MSG_CONFIG || cfg.h.version != WB_PROTOCOL_VERSION)
        return false;
    g_cfg = cfg;
    return true;
}

bool WbIpcRequest(const void* request, DWORD requestSize, void* reply, DWORD replySize)
{
    HANDLE pipe = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 25 && pipe == INVALID_HANDLE_VALUE; ++attempt) {
        pipe = CreateFileW(WB_PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (pipe == INVALID_HANDLE_VALUE) {
            if (GetLastError() != ERROR_PIPE_BUSY)
                return false;
            WaitNamedPipeW(WB_PIPE_NAME, 200);
        }
    }
    if (pipe == INVALID_HANDLE_VALUE)
        return false;
    DWORD mode = PIPE_READMODE_MESSAGE, io = 0;
    SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr);
    const bool ok = WriteFile(pipe, request, requestSize, &io, nullptr) &&
                    ReadFile(pipe, reply, replySize, &io, nullptr) && io == replySize;
    CloseHandle(pipe);
    return ok;
}

void WbIpcSend(const void* msg, DWORD size)
{
    if (g_pipeDead || g_pipe == INVALID_HANDLE_VALUE)
        return;
    // Our own WriteFile reaches the NtWriteFile detour; raise the depth so it is not logged.
    const bool tls = WbTlsReady();
    if (tls)
        WbEnterForce();
    DWORD written = 0;
    if (!WriteFile(g_pipe, msg, size, &written, nullptr))
        InterlockedExchange(&g_pipeDead, 1);  // controller went away: stay silent from now on
    if (tls)
        WbLeave();
}

// ======================================================================= event builder

void WbEv::Begin(const char* api, uint16_t category, NTSTATUS status, void* ret, bool stackWalk)
{
    memset(&e, 0, sizeof(e));
    n = 0;
    e.h.size = sizeof(WbEvent);
    e.h.kind = WB_MSG_EVENT;
    e.h.version = WB_PROTOCOL_VERSION;
    e.pid = GetCurrentProcessId();
    e.tid = GetCurrentThreadId();
    e.seq = (uint64_t)InterlockedIncrement64(&g_seq);
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    e.time = ((int64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    e.status = status;
    e.category = category;
    e.caller = (uint64_t)ret;
    strncpy_s(e.api, api, _TRUNCATE);

    if (!ret) {
        wcscpy_s(e.origin, L"-");
        return;
    }

    // Origin attribution: start at the return address of the Nt* call and walk outwards
    // until we leave the system "plumbing" DLLs. Any frame outside every image is flagged.
    void* frames[48];
    USHORT count = 0;
    if (stackWalk && (g_cfg.flags & WB_CFG_STACKWALK))
        count = RtlCaptureStackBackTrace(0, _countof(frames), frames, nullptr);
    USHORT start = count;
    for (USHORT i = 0; i < count; ++i)
        if (frames[i] == ret) {
            start = i + 1;
            break;
        }
    if (start == count)  // return address not found in the walk - use it alone
        count = 0, start = 0;

    WbModInfo mi{}, last{};
    bool haveLast = false;
    const void* addr = ret;
    for (USHORT i = start;; ++i) {
        if (!WbLookupAddress(addr, &mi)) {
            e.flags |= WB_F_UNBACKED;
            _snwprintf_s(e.origin, _TRUNCATE, L"unbacked:0x%p", addr);
            return;
        }
        if (!mi.plumbing) {
            _snwprintf_s(e.origin, _TRUNCATE, L"%ls+0x%llx", mi.name, (unsigned long long)((uintptr_t)addr - mi.base));
            return;
        }
        last = mi;
        haveLast = true;
        if (i >= count)
            break;
        addr = frames[i];
    }
    if (haveLast)
        _snwprintf_s(e.origin, _TRUNCATE, L"%ls+0x%llx", last.name, (unsigned long long)((uintptr_t)addr - last.base));
}

void WbEv::Add(const wchar_t* fmt, ...)
{
    const size_t cap = _countof(e.detail);
    if (n + 1 >= cap)
        return;
    va_list a;
    va_start(a, fmt);
    int r = _vsnwprintf_s(e.detail + n, cap - n, _TRUNCATE, fmt, a);
    va_end(a);
    n = r < 0 ? wcslen(e.detail) : n + (size_t)r;
}

void WbEv::AddStr(const wchar_t* s)
{
    Add(L"%ls", s ? s : L"");
}

void WbEv::AddUS(PCUNICODE_STRING us)
{
    const size_t cap = _countof(e.detail);
    if (n + 1 >= cap)
        return;
    n += WbSafeCopyUS(us, e.detail + n, cap - n);
}

void WbEv::AddHex(const void* p, size_t len, size_t max)
{
    BYTE buf[64];
    size_t take = len < max ? len : max;
    if (take > sizeof(buf))
        take = sizeof(buf);
    if (!take || !WbSafeCopy(buf, p, take))
        return;
    for (size_t i = 0; i < take; ++i)
        Add(L"%02X", buf[i]);
    if (take < len)
        Add(L"..");
}

void WbEv::AddAscii(const void* p, size_t len, size_t max)
{
    BYTE buf[96];
    size_t take = len < max ? len : max;
    if (take > sizeof(buf))
        take = sizeof(buf);
    if (!take || !WbSafeCopy(buf, p, take))
        return;
    wchar_t text[100];
    for (size_t i = 0; i < take; ++i)
        text[i] = (buf[i] >= 0x20 && buf[i] < 0x7F) ? (wchar_t)buf[i] : L'.';
    text[take] = 0;
    Add(L"\"%ls%ls\"", text, take < len ? L"..." : L"");
}

void WbEv::AddProcess(DWORD pid)
{
    Add(L" pid=%lu", pid);
    if (!pid)
        return;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h)
        return;
    wchar_t path[MAX_PATH];
    DWORD size = MAX_PATH;
    if (QueryFullProcessImageNameW(h, 0, path, &size))
        Add(L"(%ls)", WbBaseName(path));
    CloseHandle(h);
}

void WbEv::Flag(uint32_t f, const wchar_t* tag)
{
    e.flags |= f;
    if (tag)
        Add(L" [%ls]", tag);
}

void WbEv::Send()
{
    WbIpcSend(&e, sizeof(e));
}

void WbInfo(const wchar_t* fmt, ...)
{
    WbEv ev;
    ev.Begin("sensor", WB_CAT_SANDBOX, 0, nullptr);
    va_list a;
    va_start(a, fmt);
    _vsnwprintf_s(ev.e.detail, _TRUNCATE, fmt, a);
    va_end(a);
    ev.Send();
}
