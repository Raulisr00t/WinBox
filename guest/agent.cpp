// agent.cpp - winbox_guest.exe, WinBox's agent inside its micro-VM (controller/microvm.h).
//
// Started at logon in the guest image (winbox_image.exe). Listens on a Hyper-V socket
// (AF_HYPERV, service id WB_VM_SERVICE_ID_STR) - reachable only from the host partition over
// VMBus; the guest has no network device - and serves exactly one session:
//   HELLO (token) -> PUT files -> RUN: winbox.exe --no-vm on the sample, its console streamed back
//   (OUT), real downloads relayed to the host (FETCH / FETCHED: the guest's WinBox asks through a
//   named pipe), EXIT, the session folder file by file (FILE_BEGIN + FILE ...), DONE.
// Self-test mode: --tcp <port> --token <t> --workdir <dir> listens on 127.0.0.1 instead.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <hvsocket.h>
#include <stdio.h>
#include <atomic>
#include <map>
#include <mutex>
#include <condition_variable>
#include <string>
#include <thread>
#include <vector>
#include "../common/wb_vmchan.h"
#include "firstlogon.h"
#include "../controller/diag.h"

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "ole32.lib")

namespace {

std::wstring g_work = L"C:\\WinBoxGuest";

std::wstring W(const std::string& s)
{
    std::wstring w(MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), (int)w.size());
    return w;
}

void Log(const char* fmt, const char* a = "")
{
    char line[512];
    sprintf_s(line, fmt, a);
    OutputDebugStringA(line);
    printf("[winbox-guest] %s\n", line);
    fflush(stdout);
}

bool MakeDirs(const std::wstring& path)
{
    for (size_t i = 3; i <= path.size(); ++i)
        if (i == path.size() || path[i] == L'\\')
            CreateDirectoryW(path.substr(0, i).c_str(), nullptr);
    return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

// a relative path that stays inside the work folder
bool SafeRelative(const std::wstring& p)
{
    if (p.empty() || p[0] == L'\\' || p[0] == L'/' || p.find(L':') != std::wstring::npos)
        return false;
    size_t start = 0;
    for (size_t i = 0; i <= p.size(); ++i)
        if (i == p.size() || p[i] == L'\\' || p[i] == L'/') {
            if (p.compare(start, i - start, L"..") == 0)
                return false;
            start = i + 1;
        }
    return true;
}

bool WriteFileAll(const std::wstring& path, const char* d, size_t n)
{
    const size_t slash = path.find_last_of(L'\\');
    if (slash != std::wstring::npos)
        MakeDirs(path.substr(0, slash));
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return false;
    DWORD w = 0;
    const bool ok = !n || (WriteFile(h, d, (DWORD)n, &w, nullptr) && w == n);
    CloseHandle(h);
    return ok;
}

std::wstring Quote(const std::wstring& s)
{
    if (!s.empty() && s.find_first_of(L" \t\"") == std::wstring::npos)
        return s;
    std::wstring o = L"\"";
    size_t bs = 0;
    for (wchar_t c : s) {
        if (c == L'\\') {
            ++bs;
            continue;
        }
        o.append(c == L'"' ? bs * 2 + 1 : bs, L'\\');
        bs = 0;
        o += c;
    }
    o.append(bs * 2, L'\\');
    return o + L"\"";
}

// ---- real downloads: the guest's WinBox asks through a named pipe, the host fetches
struct Pending {
    bool              done = false;
    std::string       reply;  // FETCHED payload after the id
};
std::mutex                       g_fetchMu;
std::condition_variable          g_fetchCv;
std::map<uint32_t, Pending>      g_fetches;
std::atomic<uint32_t>            g_nextFetch{1};

void ServeFetchPipe(WbVmChannel* ch, std::wstring pipeName, std::atomic<bool>* stop)
{
    while (!*stop) {
        HANDLE p = CreateNamedPipeW(pipeName.c_str(), PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                    PIPE_UNLIMITED_INSTANCES, 1 << 20, 1 << 20, 0, nullptr);
        if (p == INVALID_HANDLE_VALUE)
            return;
        if (!ConnectNamedPipe(p, nullptr) && GetLastError() != ERROR_PIPE_CONNECTED) {
            CloseHandle(p);
            continue;
        }
        std::thread([ch, p] {
            char buf[16384];
            DWORD n = 0;
            if (ReadFile(p, buf, sizeof(buf), &n, nullptr) && n) {
                const uint32_t id = g_nextFetch++;
                std::string req;
                WbVmPut32(req, id);
                req.append(buf, n);
                {
                    std::lock_guard<std::mutex> lock(g_fetchMu);
                    g_fetches[id];
                }
                ch->Send(WB_VM_FETCH, req);
                std::unique_lock<std::mutex> lock(g_fetchMu);
                g_fetchCv.wait_for(lock, std::chrono::seconds(180), [&] { return g_fetches[id].done; });
                std::string reply = std::move(g_fetches[id].reply);
                g_fetches.erase(id);
                lock.unlock();
                // to the guest's WinBox in pieces (a message pipe holds the reply whole)
                for (size_t off = 0; off < reply.size() || off == 0; off += 1 << 20) {
                    DWORD w = 0;
                    WriteFile(p, reply.data() + off, (DWORD)std::min<size_t>(1 << 20, reply.size() - off), &w, nullptr);
                    if (reply.empty())
                        break;
                }
                FlushFileBuffers(p);
            }
            DisconnectNamedPipe(p);
            CloseHandle(p);
        }).detach();
    }
}

bool g_realVm = true;  // false in the loopback self-test: never touch the test machine's clock

// The host's time (CLOCK): a VM resumed from the image's saved state wakes up at the snapshot's time.
void SetClock(const std::string& msg)
{
    if (!g_realVm || msg.size() < 8)
        return;
    uint64_t ft = 0;
    for (int i = 7; i >= 0; --i)
        ft = (ft << 8) | (uint8_t)msg[i];
    HANDLE tok = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) {
        TOKEN_PRIVILEGES tp{1};
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        if (LookupPrivilegeValueW(nullptr, SE_SYSTEMTIME_NAME, &tp.Privileges[0].Luid))
            AdjustTokenPrivileges(tok, FALSE, &tp, 0, nullptr, nullptr);
        CloseHandle(tok);
    }
    FILETIME f{(DWORD)ft, (DWORD)(ft >> 32)};
    SYSTEMTIME st;
    if (!FileTimeToSystemTime(&f, &st) || !SetSystemTime(&st))
        Log("could not set the clock");
}

// The session folder, file by file: FILE_BEGIN (size, relative name) then FILE chunks. Links are
// not followed; a file that shrinks while read is padded to its announced size.
bool SendTree(WbVmChannel& ch, const std::wstring& root, const std::wstring& rel)
{
    const std::wstring dir = rel.empty() ? root : root + L"\\" + rel;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE)
        return true;
    bool ok = true;
    do {
        const std::wstring n = fd.cFileName;
        if (n == L"." || n == L".." || (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
            continue;
        const std::wstring child = rel.empty() ? n : rel + L"\\" + n;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            ok = SendTree(ch, root, child);
            continue;
        }
        HANDLE f = CreateFileW((root + L"\\" + child).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                               FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (f == INVALID_HANDLE_VALUE)
            continue;
        LARGE_INTEGER size{};
        GetFileSizeEx(f, &size);
        std::string name;
        for (wchar_t c : child) {  // UTF-8, '/' separated
            if (c == L'\\') { name += '/'; continue; }
            char u[8];
            const int k = WideCharToMultiByte(CP_UTF8, 0, &c, 1, u, sizeof(u), nullptr, nullptr);
            name.append(u, k > 0 ? k : 0);
        }
        std::string begin;
        WbVmPut64(begin, (uint64_t)size.QuadPart);
        begin += (char)(name.size() & 0xFF), begin += (char)(name.size() >> 8);
        begin += name;
        ok = ch.Send(WB_VM_FILE_BEGIN, begin);
        std::vector<char> buf(4u << 20);
        uint64_t left = (uint64_t)size.QuadPart;
        while (ok && left) {
            DWORD want = (DWORD)(left < buf.size() ? left : buf.size()), got = 0;
            if (!ReadFile(f, buf.data(), want, &got, nullptr) || !got) {
                memset(buf.data(), 0, want);  // shrank meanwhile: keep the announced size
                got = want;
            }
            ok = ch.Send(WB_VM_FILE, buf.data(), got);
            left -= got;
        }
        CloseHandle(f);
    } while (ok && FindNextFileW(h, &fd));
    FindClose(h);
    return ok;
}

// ---- the session. true: keep listening (a ping, a refused connection); false: done.
bool Serve(SOCKET s, const std::string& token)
{
    WbVmChannel ch(s);
    uint32_t type = 0;
    std::string msg;
    if (!ch.Receive(&type, &msg) || type != WB_VM_HELLO) {
        Log("rejected a connection (no valid HELLO)");
        return true;
    }
    if (msg == "__ping__") {  // image warm-up: the agent is up; the host saves the VM in this state
        ch.Send(WB_VM_DONE, nullptr, 0);
        return true;
    }
    if (msg == "__shutdown__") {  // image preparation finished: power the guest off cleanly
        Log("shutting down");
        ch.Send(WB_VM_DONE, nullptr, 0);
        wchar_t cmd[] = L"shutdown.exe /s /t 0 /f";
        STARTUPINFOW si{sizeof(si)};
        PROCESS_INFORMATION pi{};
        if (CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
        return false;
    }
    if (!token.empty() && msg != token) {
        Log("rejected a connection (wrong token)");
        return true;
    }
    const std::wstring in = g_work + L"\\in";
    MakeDirs(in);
    std::wstring sample;
    std::vector<std::wstring> args;
    uint32_t timeoutSec = 120, flags = 0;
    // files, then RUN; FETCHED replies are handled on this thread later
    for (;;) {
        if (!ch.Receive(&type, &msg))
            return false;
        if (type == WB_VM_CLOCK) {
            SetClock(msg);
            continue;
        }
        if (type == WB_VM_PUT) {
            const uint32_t nameLen = msg.size() >= 2 ? (uint8_t)msg[0] | ((uint8_t)msg[1] << 8) : 0;
            if (msg.size() < 2 + nameLen) {
                ch.Send(WB_VM_ERROR, std::string("bad PUT"));
                return false;
            }
            std::wstring name = W(msg.substr(2, nameLen));
            for (wchar_t& c : name)
                if (c == L'/')
                    c = L'\\';
            if (!SafeRelative(name) || !WriteFileAll(in + L"\\" + name, msg.data() + 2 + nameLen, msg.size() - 2 - nameLen)) {
                ch.Send(WB_VM_ERROR, "cannot write " + msg.substr(2, nameLen));
                return false;
            }
        } else if (type == WB_VM_RUN) {
            timeoutSec = WbVmGet32(msg, 0);
            flags = WbVmGet32(msg, 4);
            size_t start = 8;
            for (size_t i = 8; i <= msg.size(); ++i)
                if (i == msg.size() || msg[i] == '\0') {
                    if (i > start || sample.empty()) {
                        if (sample.empty())
                            sample = W(msg.substr(start, i - start));
                        else
                            args.push_back(W(msg.substr(start, i - start)));
                    }
                    start = i + 1;
                }
            break;
        }
    }
    if (sample.empty() || !SafeRelative(sample)) {
        ch.Send(WB_VM_ERROR, std::string("no sample"));
        return false;
    }

    // fetch relay + the analysis
    wchar_t pipe[96];
    swprintf_s(pipe, L"\\\\.\\pipe\\winbox-guest-fetch-%lu", GetCurrentProcessId());
    std::atomic<bool> stop{false};
    std::thread fetchPipe(ServeFetchPipe, &ch, std::wstring(pipe), &stop);
    SetEnvironmentVariableW(L"WINBOX_FETCH_RELAY", pipe);
    SetEnvironmentVariableW(L"WINBOX_ISOLATION", L"microvm");  // recorded in the guest's report
    const std::wstring session = g_work + L"\\session";
    std::wstring cmd = Quote(in + L"\\bin\\winbox.exe") + L" --no-vm --same-console --plain-console" +
                       ((flags & 1) ? L" -q" : (flags & 2) ? L" -v" : L"") + L" --timeout " + std::to_wstring(timeoutSec) +
                       L" --session-dir " + Quote(session) + L" " + Quote(in + L"\\" + sample);
    for (const auto& a : args)
        cmd += L" " + Quote(a);
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE outR, outW;
    CreatePipe(&outR, &outW, &sa, 0);
    SetHandleInformation(outR, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{sizeof(si)};
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = si.hStdError = outW;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, g_work.c_str(), &si, &pi)) {
        ch.Send(WB_VM_ERROR, "winbox.exe did not start (" + std::to_string(GetLastError()) + ")");
        stop = true;
        fetchPipe.detach();
        return false;
    }
    CloseHandle(outW);
    std::thread pump([&] {  // console -> host
        char buf[16384];
        DWORD n = 0;
        while (ReadFile(outR, buf, sizeof(buf), &n, nullptr) && n)
            ch.Send(WB_VM_OUT, buf, n);
    });
    std::thread replies([&] {  // FETCHED from the host while the analysis runs
        uint32_t t = 0;
        std::string m;
        while (ch.Receive(&t, &m)) {
            if (t != WB_VM_FETCHED || m.size() < 4)
                continue;
            std::lock_guard<std::mutex> lock(g_fetchMu);
            auto it = g_fetches.find(WbVmGet32(m, 0));
            if (it != g_fetches.end()) {
                it->second.reply = m.substr(4);
                it->second.done = true;
            }
            g_fetchCv.notify_all();
        }
    });
    WaitForSingleObject(pi.hProcess, (timeoutSec + 600) * 1000);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    TerminateProcess(pi.hProcess, 1);
    pump.join();
    CloseHandle(outR);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    stop = true;
    {  // wake the pipe listener so it can end
        HANDLE poke = CreateFileW(pipe, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (poke != INVALID_HANDLE_VALUE)
            CloseHandle(poke);
    }
    fetchPipe.join();
    std::string exitMsg;
    WbVmPut32(exitMsg, code);
    ch.Send(WB_VM_EXIT, exitMsg);

    // the session, file by file
    if (SendTree(ch, session, L""))
        ch.Send(WB_VM_DONE, nullptr, 0);
    shutdown(s, SD_SEND);
    replies.join();
    return false;
}

}  // namespace

int wmain(int argc, wchar_t** argv)
{
    DiagInit(L"winbox_guest");
    int tcpPort = 0;
    std::string token;
    for (int i = 1; i < argc; ++i) {
        const std::wstring a = argv[i];
        if (a == L"--tcp" && i + 1 < argc)
            tcpPort = _wtoi(argv[++i]);
        else if (a == L"--token" && i + 1 < argc) {
            for (const wchar_t* t = argv[++i]; *t; ++t)
                token += (char)(*t < 128 ? *t : '?');
        } else if (a == L"--workdir" && i + 1 < argc)
            g_work = argv[++i];
    }
    // --app-plan <dir>: what the first logon would run for these installers (tests)
    if (argc >= 3 && wcscmp(argv[1], L"--app-plan") == 0) {
        for (const auto& a : PlanAppInstalls(argv[2]))
            wprintf(L"%d\t%ls\t%ls\n", a.order, a.file.c_str(), a.skipped.empty() ? a.args.c_str() : (L"SKIP " + a.skipped).c_str());
        return 0;
    }
    // --first-logon [--root <dir> --no-system --seed N]: the image's one-time setup (firstlogon.h)
    for (int i = 1; i < argc; ++i)
        if (wcscmp(argv[i], L"--first-logon") == 0) {
            std::wstring root;
            bool noSystem = false;
            uint32_t seed = 0;
            for (int k = 1; k < argc; ++k) {
                if (wcscmp(argv[k], L"--root") == 0 && k + 1 < argc) root = argv[++k];
                else if (wcscmp(argv[k], L"--no-system") == 0) noSystem = true;
                else if (wcscmp(argv[k], L"--seed") == 0 && k + 1 < argc) seed = (uint32_t)_wtoi(argv[++k]);
            }
            return RunFirstLogon(root, noSystem, seed);
        }
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    MakeDirs(g_work);
    SOCKET ls;
    if (tcpPort) {
        ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons((u_short)tcpPort);
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(ls, (sockaddr*)&a, sizeof(a)) != 0) {
            Log("cannot listen on the test port");
            return 1;
        }
    } else {
        // Hyper-V socket: only the host partition can connect (VMBus); the service id is
        // configured in the VM's HvSocket service table by the host
        ls = socket(AF_HYPERV, SOCK_STREAM, HV_PROTOCOL_RAW);
        SOCKADDR_HV a{};
        a.Family = AF_HYPERV;
        a.VmId = HV_GUID_WILDCARD;
        CLSIDFromString(L"{" WB_VM_SERVICE_ID_STR L"}", &a.ServiceId);
        if (ls == INVALID_SOCKET || bind(ls, (sockaddr*)&a, sizeof(a)) != 0) {
            Log("cannot listen on the Hyper-V socket");
            return 1;
        }
    }
    g_realVm = tcpPort == 0;
    listen(ls, 1);
    Log("ready");
    // pings (image warm-up) and refused connections leave the agent listening; one analysis ends it
    // (the VM is thrown away after it)
    for (;;) {
        SOCKET s = accept(ls, nullptr, nullptr);
        if (s == INVALID_SOCKET)
            break;
        const bool again = Serve(s, token);
        closesocket(s);
        if (!again)
            break;
    }
    closesocket(ls);
    return 0;
}
