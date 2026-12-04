// ipc.cpp - named-pipe client, event queue and event builder.
//
// Events are variable-length (WbEventSize) and normally go through an in-process queue that a
// sender thread packs into WB_MSG_EVENTS batches: detours never wait for the controller. The
// queue falls back to a synchronous write when
//   * the sender thread is not running yet (process initialisation runs under the loader lock;
//     new threads only start once it is released, so waiting for the sender there would hang),
//   * the queue is full (no event is ever dropped), or
//   * the process is exiting (NtTerminateProcess(NULL) kills the sender thread).
#include "sensor.h"
#include <wchar.h>
#include <stdarg.h>
#include <stdio.h>

wchar_t g_pipeName[64] = L"";

static HANDLE        g_pipe = INVALID_HANDLE_VALUE;
static volatile LONG g_pipeDead = 0;
static volatile LONG64 g_seq = 0;

// ---------------------------------------------------------------- queue
namespace {

constexpr ULONG kSlots = 2048;
struct Slot {
    uint32_t size;
    BYTE     data[sizeof(WbEvent)];
};
Slot*         g_slots = nullptr;
ULONG         g_head = 0, g_tail = 0;   // guarded by g_qLock; head = next to send, tail = next free
SRWLOCK       g_qLock = SRWLOCK_INIT;
SRWLOCK       g_writeLock = SRWLOCK_INIT;  // keeps batch writes and synchronous writes apart
HANDLE        g_qEvent = nullptr;
volatile LONG g_senderRunning = 0;

void RawWrite(const void* msg, DWORD size)
{
    if (g_pipeDead || g_pipe == INVALID_HANDLE_VALUE)
        return;
    // Our own WriteFile reaches the NtWriteFile detour; raise the depth so it is not logged.
    const bool tls = WbTlsReady();
    if (tls)
        WbEnterForce();
    DWORD written = 0;
    AcquireSRWLockExclusive(&g_writeLock);
    if (!WriteFile(g_pipe, msg, size, &written, nullptr))
        InterlockedExchange(&g_pipeDead, 1);  // controller went away: stay silent from now on
    ReleaseSRWLockExclusive(&g_writeLock);
    if (tls)
        WbLeave();
}

// Packs queued events into one message. Returns bytes in buf (0 = queue empty).
DWORD PackBatch(BYTE* buf, DWORD cap)
{
    DWORD used = sizeof(WbHeader);
    AcquireSRWLockExclusive(&g_qLock);
    while (g_head != g_tail) {
        Slot& s = g_slots[g_head % kSlots];
        if (used + s.size > cap)
            break;
        memcpy(buf + used, s.data, s.size);
        used += s.size;
        ++g_head;
    }
    ReleaseSRWLockExclusive(&g_qLock);
    if (used == sizeof(WbHeader))
        return 0;
    auto* h = (WbHeader*)buf;
    h->size = used;
    h->kind = WB_MSG_EVENTS;
    h->version = WB_PROTOCOL_VERSION;
    return used;
}

BYTE* g_batch = nullptr;  // sender thread's buffer

DWORD WINAPI Sender(LPVOID)
{
    WbEnterForce();  // the sender's own syscalls are never logged
    InterlockedExchange(&g_senderRunning, 1);
    for (;;) {
        WaitForSingleObject(g_qEvent, 50);
        while (DWORD n = PackBatch(g_batch, WB_MAX_MESSAGE))
            RawWrite(g_batch, n);
        if (g_pipeDead)
            break;
    }
    InterlockedExchange(&g_senderRunning, 0);
    return 0;
}

void SendEvent(const WbEvent& e)
{
    const uint32_t size = e.h.size;
    // batch layout: header + records; a single record is sent as a batch of one
    if (g_slots && g_senderRunning) {
        bool queued = false;
        AcquireSRWLockExclusive(&g_qLock);
        if (g_tail - g_head < kSlots) {
            Slot& s = g_slots[g_tail % kSlots];
            s.size = size;
            memcpy(s.data, &e, size);
            ++g_tail;
            queued = true;
        }
        ReleaseSRWLockExclusive(&g_qLock);
        if (queued) {
            if (((g_tail - g_head) & 63) == 0)
                SetEvent(g_qEvent);
            return;
        }
    }
    // synchronous: [header][event]
    struct {
        WbHeader h;
        BYTE     ev[sizeof(WbEvent)];
    } msg;
    msg.h = {(uint32_t)sizeof(WbHeader) + size, WB_MSG_EVENTS, WB_PROTOCOL_VERSION};
    memcpy(msg.ev, &e, size);
    RawWrite(&msg, msg.h.size);
}

}  // namespace

void WbIpcStartSender()
{
    g_slots = (Slot*)VirtualAlloc(nullptr, sizeof(Slot) * kSlots, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_batch = (BYTE*)VirtualAlloc(nullptr, WB_MAX_MESSAGE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_qEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (!g_slots || !g_batch || !g_qEvent)
        return;
    if (HANDLE t = CreateThread(nullptr, 0, Sender, nullptr, 0, nullptr)) {
        WbProtectThread(t);
        CloseHandle(t);
    }
}

// Sends everything still queued from the calling thread and switches to synchronous writes
// (the sender thread is about to be killed).
void WbIpcDrain(bool final)
{
    if (final)
        InterlockedExchange(&g_senderRunning, 0);
    if (!g_slots)
        return;
    struct Buf {
        BYTE b[WB_MAX_MESSAGE];
    };
    static Buf* local = nullptr;  // allocated once, outside the heap
    if (!local)
        local = (Buf*)VirtualAlloc(nullptr, sizeof(Buf), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!local)
        return;
    while (DWORD n = PackBatch(local->b, WB_MAX_MESSAGE))
        RawWrite(local->b, n);
}

bool WbIpcConnect(const WbHello& hello)
{
    for (int attempt = 0; attempt < 50; ++attempt) {
        g_pipe = CreateFileW(g_pipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (g_pipe != INVALID_HANDLE_VALUE)
            break;
        if (GetLastError() != ERROR_PIPE_BUSY)
            return false;  // no controller running
        WaitNamedPipeW(g_pipeName, 200);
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
    cfg.sessionDir[_countof(cfg.sessionDir) - 1] = 0;
    cfg.regRoot[_countof(cfg.regRoot) - 1] = 0;
    g_cfg = cfg;
    return true;
}

bool WbIpcRequest(const void* request, DWORD requestSize, void* reply, DWORD replySize)
{
    HANDLE pipe = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 25 && pipe == INVALID_HANDLE_VALUE; ++attempt) {
        pipe = CreateFileW(g_pipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (pipe == INVALID_HANDLE_VALUE) {
            if (GetLastError() != ERROR_PIPE_BUSY)
                return false;
            WaitNamedPipeW(g_pipeName, 200);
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

// Like WbIpcRequest, but the reply may be shorter than the buffer (variable-size answers).
bool WbIpcRequestVar(const void* request, DWORD requestSize, void* reply, DWORD cap, DWORD* got)
{
    *got = 0;
    HANDLE pipe = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 25 && pipe == INVALID_HANDLE_VALUE; ++attempt) {
        pipe = CreateFileW(g_pipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (pipe == INVALID_HANDLE_VALUE) {
            if (GetLastError() != ERROR_PIPE_BUSY)
                return false;
            WaitNamedPipeW(g_pipeName, 200);
        }
    }
    if (pipe == INVALID_HANDLE_VALUE)
        return false;
    DWORD mode = PIPE_READMODE_MESSAGE, io = 0;
    SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr);
    const bool ok = WriteFile(pipe, request, requestSize, &io, nullptr) && ReadFile(pipe, reply, cap, got, nullptr);
    CloseHandle(pipe);
    return ok;
}

bool WbIpcCapture(uint32_t kind, const void* addr, uint64_t size, const char* reason, const wchar_t* name,
                  WbCaptureReply* reply)
{
    WbCapture req{};
    req.h = {sizeof(req), WB_MSG_CAPTURE, WB_PROTOCOL_VERSION};
    req.kind = kind;
    req.addr = (uint64_t)addr;
    req.size = size;
    strncpy_s(req.reason, reason ? reason : "", _TRUNCATE);
    if (name)
        wcsncpy_s(req.name, name, _TRUNCATE);
    WbCaptureReply local{};
    WbCaptureReply* r = reply ? reply : &local;
    WbIpcDrain(false);  // events that led here are logged before the capture result
    const bool tls = WbTlsReady();
    if (tls)
        WbEnterForce();
    const bool ok = WbIpcRequest(&req, sizeof(req), r, sizeof(*r)) && r->ok;
    if (tls)
        WbLeave();
    r->file[_countof(r->file) - 1] = 0;
    return ok;
}

// ======================================================================= event builder

// ---- call-stack spoofing
//
// A return address always points right behind a call instruction. Stack spoofing (fake frames
// that make shellcode look like it was called from a DLL, "return address spoofing" through a
// `ret` / `jmp [reg]` gadget) puts addresses there that do not. Frames the kernel enters
// directly (exception / APC / callback dispatchers, thread start) are not calls and are skipped.
static bool FollowsCall(uintptr_t r)
{
    BYTE b[8];  // b[8 - k] is the byte k positions before r
    if (r < 0x10000 || !WbSafeCopy(b, (const void*)(r - 8), sizeof(b)))
        return true;  // unreadable: no verdict
    return b[3] == 0xE8 ||                                   // call rel32
           (b[6] == 0x0F && b[7] == 0x05) ||                 // syscall: kernel -> user callbacks return here
           (b[6] == 0xCD && b[7] == 0x2E) ||                 // int 2Eh
           (b[2] == 0xFF && b[3] == 0x15) ||                 // call [rip+disp32] / [abs32]
           (b[6] == 0xFF && (b[7] & 0xF8) == 0xD0) ||        // call reg   (also REX-prefixed)
           (b[6] == 0xFF && (b[7] & 0xF8) == 0x10) ||        // call [reg]
           (b[5] == 0xFF && b[6] == 0x14) ||                 // call [reg+reg*s]
           (b[5] == 0xFF && (b[6] & 0xF8) == 0x50) ||        // call [reg+disp8]
           (b[4] == 0xFF && b[5] == 0x54) ||                 // call [reg+reg*s+disp8]
           (b[2] == 0xFF && (b[3] & 0xF8) == 0x90) ||        // call [reg+disp32]
           (b[1] == 0xFF && (b[2] == 0x94 || b[2] == 0x14)); // call [sib+disp32]
}

static bool KernelEnteredFrame(uintptr_t r)
{
    static uintptr_t starts[8];
    static LONG ready = 0;
    if (!ready) {
        HMODULE nt = GetModuleHandleW(L"ntdll.dll");
        const char* const names[] = {"KiUserExceptionDispatcher", "KiUserApcDispatcher", "KiUserCallbackDispatcher",
                                     "LdrInitializeThunk",        "RtlUserThreadStart",  "KiRaiseUserExceptionDispatcher"};
        for (size_t i = 0; i < _countof(names); ++i)
            starts[i] = (uintptr_t)GetProcAddress(nt, names[i]);
        ready = 1;
    }
    for (uintptr_t s : starts)
        if (s && r >= s && r < s + 0x200)
            return true;
    return false;
}

// Flags the event when a return address on its stack does not follow a call (once per address).
static void CheckReturnAddresses(WbEv& ev, void* const* frames, USHORT count)
{
    static uintptr_t seen[64];
    static LONG seenCount = 0;
    static SRWLOCK lock = SRWLOCK_INIT;
    for (USHORT i = 0; i < count && i < 24; ++i) {
        const uintptr_t r = (uintptr_t)frames[i];
        if (!r || FollowsCall(r) || KernelEnteredFrame(r) || WbIsSelf(r))
            continue;
        bool fresh = true;
        AcquireSRWLockExclusive(&lock);
        for (LONG k = 0; k < seenCount && fresh; ++k)
            fresh = seen[k] != r;
        if (fresh && seenCount < (LONG)_countof(seen))
            seen[seenCount++] = r;
        ReleaseSRWLockExclusive(&lock);
        if (!fresh)
            return;
        WbModInfo mi;
        wchar_t where[160];
        if (WbLookupAddress((void*)r, &mi))
            _snwprintf_s(where, _TRUNCATE, L"%ls+0x%llx", mi.name, (unsigned long long)(r - mi.base));
        else
            _snwprintf_s(where, _TRUNCATE, L"0x%p", (void*)r);
        wchar_t tag[220];
        _snwprintf_s(tag, _TRUNCATE, L"call stack spoofing: return address %ls does not follow a call", where);
        ev.e.flags &= ~WB_F_TRACE;
        ev.Flag(WB_F_SUSPICIOUS, tag, "T1562.001");
        return;
    }
}

void WbEv::Begin(const char* api, uint16_t category, NTSTATUS status, void* ret, bool stackWalk)
{
    memset(&e, 0, offsetof(WbEvent, detail) + sizeof(wchar_t));
    n = 0;
    e.h.kind = WB_MSG_EVENTS;
    e.h.version = WB_PROTOCOL_VERSION;
    e.pid = GetCurrentProcessId();
    e.tid = GetCurrentThreadId();
    e.seq = (uint64_t)InterlockedIncrement64(&g_seq);
    e.time = WbRealNow();  // never the warped clock
    e.status = status;
    systemOrigin = true;
    viaLibrary = false;
    e.category = category;
    e.caller = (uint64_t)ret;
    strncpy_s(e.api, api, _TRUNCATE);

    if (!ret) {
        wcscpy_s(e.origin, L"-");
        return;
    }

    // Origin attribution: start at the return address of the call and walk outwards until we
    // leave the system "plumbing" DLLs. Any frame outside every image is flagged.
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
    {
        void* chain[25];
        USHORT k = 0;
        chain[k++] = ret;
        for (USHORT i = start; i < count && k < _countof(chain); ++i)
            chain[k++] = frames[i];
        CheckReturnAddresses(*this, chain, k);
    }

    WbModInfo mi{}, last{};
    bool haveLast = false;
    const void* addr = ret;
    for (USHORT i = start;; ++i) {
        if (!WbLookupAddress(addr, &mi)) {
            systemOrigin = false;
            if (WbInTrustedRegion(addr)) {  // JIT-compiled code (.NET, script engines): the program's own code
                _snwprintf_s(e.origin, _TRUNCATE, L"jit:0x%p", addr);
                return;
            }
            e.flags |= WB_F_UNBACKED;
            _snwprintf_s(e.origin, _TRUNCATE, L"unbacked:0x%p", addr);
            return;
        }
        if (!mi.plumbing) {
            // a non-plumbing Windows DLL (amsi.dll, mshtml.dll, ...) acting on its own behalf
            systemOrigin = mi.system;
            if (mi.system)
                e.flags |= WB_F_SYSORIGIN;
            _snwprintf_s(e.origin, _TRUNCATE, L"%ls+0x%llx", mi.name, (unsigned long long)((uintptr_t)addr - mi.base));
            return;
        }
        if (_wcsicmp(mi.name, L"ntdll.dll") && _wcsicmp(mi.name, L"kernelbase.dll") && _wcsicmp(mi.name, L"kernel32.dll"))
            viaLibrary = true;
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

void WbEv::Flag(uint32_t f, const wchar_t* tag, const char* attack)
{
    e.flags |= f;
    if (tag)
        Add(L" [%ls]", tag);
    if (attack && *attack)
        Attack(attack);
}

void WbEv::Attack(const char* technique)
{
    if (!technique || !*technique || strstr(e.attack, technique))
        return;
    const size_t used = strlen(e.attack);
    const size_t need = strlen(technique) + (used ? 1 : 0);
    if (used + need + 1 > sizeof(e.attack))
        return;
    if (used)
        strcat_s(e.attack, ",");
    strcat_s(e.attack, technique);
}

void WbEv::Send()
{
    if (n >= _countof(e.detail))
        n = _countof(e.detail) - 1;
    e.detail[n] = 0;
    e.detailLen = (uint16_t)n;
    e.h.size = WbEventSize(e.detailLen);
    SendEvent(e);
}

void WbInfo(const wchar_t* fmt, ...)
{
    WbEv ev;
    ev.Begin("sensor", WB_CAT_SANDBOX, 0, nullptr);
    va_list a;
    va_start(a, fmt);
    int r = _vsnwprintf_s(ev.e.detail, _TRUNCATE, fmt, a);
    va_end(a);
    ev.n = r < 0 ? wcslen(ev.e.detail) : (size_t)r;
    ev.Send();
}
