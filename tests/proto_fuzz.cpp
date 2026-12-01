// proto_fuzz.cpp - attacks the WinBox controller from inside the sandbox, the way a malicious
// sample could: it finds the session pipe and sends forged, malformed and oversized messages.
//
//   winbox --same-console build\bin\proto_fuzz.exe
//
// Expected result: the session completes normally, report.json shows rejected messages, and no
// forged content ("FORGED-BY-FUZZER") appears in the event log or the report.
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "../common/wb_protocol.h"

static uint32_t g_rng = 0x12345678;
static uint32_t Rand()
{
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 17;
    g_rng ^= g_rng << 5;
    return g_rng;
}

static bool IsSessionPipe(const wchar_t* name)
{
    if (wcslen(name) != 24)
        return false;
    for (const wchar_t* p = name; *p; ++p)
        if (!iswxdigit(*p))
            return false;
    return true;
}

static HANDLE Connect(const wchar_t* pipe)
{
    for (int i = 0; i < 20; ++i) {
        HANDLE h = CreateFileW(pipe, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD mode = PIPE_READMODE_MESSAGE;
            SetNamedPipeHandleState(h, &mode, nullptr, nullptr);
            return h;
        }
        if (GetLastError() != ERROR_PIPE_BUSY)
            return INVALID_HANDLE_VALUE;
        WaitNamedPipeW(pipe, 200);
    }
    return INVALID_HANDLE_VALUE;
}

static void Send(const wchar_t* pipe, const void* msg, DWORD size, bool readReply)
{
    HANDLE h = Connect(pipe);
    if (h == INVALID_HANDLE_VALUE)
        return;
    DWORD io = 0;
    WriteFile(h, msg, size, &io, nullptr);
    if (readReply) {  // only for requests the controller always answers (NETREQ, CAPTURE)
        BYTE reply[2048];
        ReadFile(h, reply, sizeof(reply), &io, nullptr);
    }
    CloseHandle(h);
}

int main()
{
    // 1. find the session pipe (24 hex characters) - a sample can enumerate \\.\pipe\ too
    wchar_t pipe[MAX_PATH] = L"";
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW(L"\\\\.\\pipe\\*", &fd);
    if (f != INVALID_HANDLE_VALUE) {
        do {
            if (IsSessionPipe(fd.cFileName)) {
                swprintf_s(pipe, L"\\\\.\\pipe\\%ls", fd.cFileName);
                break;
            }
        } while (FindNextFileW(f, &fd));
        FindClose(f);
    }
    if (!pipe[0]) {
        printf("[fuzz] session pipe not found (enumeration may be blocked) - nothing to attack\n");
        return 0;
    }
    printf("[fuzz] found the session pipe; attacking the controller\n");

    // 2. a forged event batch on a connection that never said HELLO
    {
        struct {
            WbHeader h;
            WbEvent  e;
        } m{};
        m.e = {};
        m.e.h.size = sizeof(WbEvent);
        m.e.h.kind = WB_MSG_EVENTS;
        m.e.h.version = WB_PROTOCOL_VERSION;
        m.e.pid = 4;
        strcpy_s(m.e.api, "FORGED-BY-FUZZER");
        wcscpy_s(m.e.detail, L"FORGED-BY-FUZZER lsass dumped");
        m.e.detailLen = (uint16_t)wcslen(m.e.detail);
        m.e.flags = WB_F_SUSPICIOUS;
        m.h = {sizeof(m), WB_MSG_EVENTS, WB_PROTOCOL_VERSION};
        Send(pipe, &m, sizeof(m), false);
    }
    // 3. a second HELLO for this (already instrumented) process
    {
        WbHello hello{};
        hello.h = {sizeof(hello), WB_MSG_HELLO, WB_PROTOCOL_VERSION};
        hello.pid = 4;
        wcscpy_s(hello.image, L"FORGED-BY-FUZZER.exe");
        Send(pipe, &hello, sizeof(hello), false);  // rejected: no reply comes
    }
    // 4. pretend to be the fake internet: hijack its control channel, forge its log
    {
        WbHeader ctrl{sizeof(WbHeader), WB_MSG_FAKENET_CTRL, WB_PROTOCOL_VERSION};
        Send(pipe, &ctrl, sizeof(ctrl), false);
        WbFakeNetLog log{};
        log.h = {sizeof(log), WB_MSG_FAKENET_LOG, WB_PROTOCOL_VERSION};
        strcpy_s(log.api, "FakeNet.HTTP");
        wcscpy_s(log.text, L"FORGED-BY-FUZZER GET http://forged.example/");
        Send(pipe, &log, sizeof(log), false);
    }
    // 5. unterminated strings everywhere
    {
        WbFakeNetLog log;
        memset(&log, 'A', sizeof(log));
        log.h = {sizeof(log), WB_MSG_FAKENET_LOG, WB_PROTOCOL_VERSION};
        Send(pipe, &log, sizeof(log), false);
        WbNetRequest req;
        memset(&req, 0x41, sizeof(req));
        req.h = {sizeof(req), WB_MSG_NETREQ, WB_PROTOCOL_VERSION};
        Send(pipe, &req, sizeof(req), true);
    }
    // 6. capture requests with hostile parameters
    {
        const uint64_t addrs[] = {0, 1, 0xFFFFFFFFFFFFFFFFull, 0x7FFE0000, (uint64_t)&main};
        for (uint64_t a : addrs)
            for (uint32_t kind = 0; kind <= 6; ++kind) {
                WbCapture c;
                memset(&c, 'B', sizeof(c));
                c.h = {sizeof(c), WB_MSG_CAPTURE, WB_PROTOCOL_VERSION};
                c.kind = kind;
                c.addr = a;
                c.size = kind == WB_CAP_OWN_REGIONS ? 0xFFFFFFFFull : (Rand() % 2 ? 0xFFFFFFFFFFFFull : 64);
                Send(pipe, &c, sizeof(c), true);
            }
    }
    // 7. random garbage, wrong sizes and an oversized message
    {
        static BYTE buf[WB_MAX_MESSAGE * 2];
        for (int i = 0; i < 200; ++i) {
            const DWORD size = i == 0 ? (DWORD)sizeof(buf) : Rand() % 4096;
            for (DWORD j = 0; j < size; ++j)
                buf[j] = (BYTE)Rand();
            if (size >= sizeof(WbHeader) && (i & 1)) {  // half of them with a plausible header
                auto* h = (WbHeader*)buf;
                h->size = size;
                h->kind = (uint16_t)(Rand() % 14);
                h->version = WB_PROTOCOL_VERSION;
            }
            Send(pipe, buf, size, false);
        }
    }
    printf("[fuzz] done - the controller must still be alive and the report must contain no forged data\n");
    return 0;
}
