// session.cpp - pipe server, event processing, console output and summary.
//
// Every message comes from inside the AppContainer and is untrusted:
//   * the sender's pid is the pipe client's pid (GetNamedPipeClientProcessId), never a field of
//     the message, and the sender must be a process of this session's job;
//   * fakenet messages are accepted from the fakenet process only;
//   * event records are size-checked one by one and every string is force-terminated;
//   * everything written to JSON is escaped.
#include "session.h"
#include "util.h"
#include "../common/wb_inject.h"
#include <stdio.h>
#include <softpub.h>
#include <wintrust.h>
#include <algorithm>
#include <math.h>
#include <tuple>
#include <thread>

namespace {

const char* kReset   = "\x1b[0m";
const char* kDim     = "\x1b[90m";
const char* kRed     = "\x1b[91m";
const char* kYellow  = "\x1b[93m";
const char* kMagenta = "\x1b[95m";
const char* kCyan    = "\x1b[96m";
const char* kGreen   = "\x1b[92m";
const char* kBlue    = "\x1b[94m";
const char* kBold    = "\x1b[1m";

const wchar_t* StatusName(int32_t st)
{
    switch ((uint32_t)st) {
    case 0x00000000: return L"SUCCESS";
    case 0x00000102: return L"TIMEOUT";
    case 0x00000103: return L"PENDING";
    case 0x40000000: return L"OBJECT_NAME_EXISTS";
    case 0x80000005: return L"BUFFER_OVERFLOW";
    case 0x8000001A: return L"NO_MORE_ENTRIES";
    case 0xC0000004: return L"INFO_LENGTH_MISMATCH";
    case 0xC0000008: return L"INVALID_HANDLE";
    case 0xC000000D: return L"INVALID_PARAMETER";
    case 0xC0000022: return L"ACCESS_DENIED";
    case 0xC0000023: return L"BUFFER_TOO_SMALL";
    case 0xC0000024: return L"OBJECT_TYPE_MISMATCH";
    case 0xC0000034: return L"NAME_NOT_FOUND";
    case 0xC0000035: return L"NAME_COLLISION";
    case 0xC000003A: return L"PATH_NOT_FOUND";
    case 0xC0000043: return L"SHARING_VIOLATION";
    case 0xC0000056: return L"DELETE_PENDING";
    case 0xC00000BA: return L"FILE_IS_A_DIRECTORY";
    case 0xC00000BB: return L"NOT_SUPPORTED";
    case 0xC0000103: return L"NOT_A_DIRECTORY";
    case 0xC0000120: return L"CANCELLED";
    case 0xC0000225: return L"NOT_FOUND";
    case 0xC0000236: return L"CONNECTION_REFUSED";
    case 0xC000023C: return L"NETWORK_UNREACHABLE";
    case 0xC0000353: return L"PORT_NOT_SET";
    default:         return nullptr;
    }
}

std::wstring StatusText(int32_t st)
{
    if (const wchar_t* n = StatusName(st))
        return n;
    wchar_t b[16];
    swprintf_s(b, L"0x%08X", (uint32_t)st);
    return b;
}

const wchar_t* CatName(uint16_t c)
{
    static const wchar_t* const k[] = {L"BOX ", L"FILE", L"REG ", L"PROC", L"MEM ", L"NET ", L"SYS ", L"IMG ", L"UI  ", L"RPC ", L"SCPT"};
    return c < _countof(k) ? k[c] : L"?   ";
}

const char* CatColor(uint16_t c)
{
    switch (c) {
    case WB_CAT_FILE:   return kCyan;
    case WB_CAT_REG:    return kGreen;
    case WB_CAT_PROC:   return kMagenta;
    case WB_CAT_MEM:    return kYellow;
    case WB_CAT_NET:    return kBold;
    case WB_CAT_IMAGE:  return kDim;
    case WB_CAT_SCRIPT: return kBlue;
    default:            return "";
    }
}

std::wstring LocalTime(int64_t ft)
{
    FILETIME f{(DWORD)ft, (DWORD)(ft >> 32)}, lf;
    SYSTEMTIME st{};
    FileTimeToLocalFileTime(&f, &lf);
    FileTimeToSystemTime(&lf, &st);
    wchar_t b[32];
    swprintf_s(b, L"%02u:%02u:%02u.%03u", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    return b;
}

std::string IsoTime(int64_t ft)
{
    FILETIME f{(DWORD)ft, (DWORD)(ft >> 32)};
    SYSTEMTIME st{};
    FileTimeToSystemTime(&f, &st);
    char b[40];
    snprintf(b, sizeof(b), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ", st.wYear, st.wMonth, st.wDay, st.wHour,
             st.wMinute, st.wSecond, st.wMilliseconds);
    return b;
}

int64_t Now()
{
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    return ((int64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
}

std::wstring Before(const std::wstring& s, const wchar_t* marker)
{
    size_t p = s.find(marker);
    return p == std::wstring::npos ? s : s.substr(0, p);
}

std::wstring PrettyPath(std::wstring p)
{
    for (size_t pos; (pos = p.find(L"\\??\\")) != std::wstring::npos;)
        p.erase(pos, 4);
    return p;
}

bool StartsWith(const char* s, const char* prefix) { return strncmp(s, prefix, strlen(prefix)) == 0; }

// Events hidden from the default console view (they are always in the JSONL log).
bool IsNoisy(const WbEvent& e)
{
    if (e.flags & (WB_F_INTERNAL | WB_F_TRACE))
        return true;
    if (e.flags & (WB_F_SUSPICIOUS | WB_F_UNBACKED | WB_F_REMOTE | WB_F_BLOCKED | WB_F_EVIDENCE))
        return false;
    // plumbing the default view does not need: thread-pool timers, socket endpoints, console
    // output, Windows' own mutexes and RPC, per-process call statistics (all still in the log)
    static const char* const kQuiet[] = {"NtSetTimer", "NtSetTimer2", "RPC.Call", "Trace.Summary", "COM.CoGetClassObject"};
    for (const char* q : kQuiet)
        if (strcmp(e.api, q) == 0)
            return true;
    if (strncmp(e.api, "NtWaitFor", 9) == 0 && (e.flags & WB_F_SYSORIGIN))
        return true;
    if ((strcmp(e.api, "NtOpenFile") == 0 || strcmp(e.api, "NtCreateFile") == 0) && wcsstr(e.detail, L"\\Device\\Afd"))
        return true;
    if (strcmp(e.api, "NtWriteFile") == 0 && wcsncmp(e.detail, L"<pipe", 5) == 0)
        return true;
    if ((strcmp(e.api, "NtCreateMutant") == 0 || strcmp(e.api, "NtOpenMutant") == 0) &&
        (wcsstr(e.detail, L"\\SM0:") || wcsstr(e.detail, L"DBWinMutex") || wcsstr(e.detail, L"Microsoft.Windows.")))
        return true;
    if (strcmp(e.api, "NtWriteFile") == 0 && wcsncmp(e.detail, L"<console>", 9) == 0)
        return true;
    static const char* const kNoisy[] = {"ImageLoad", "ImageUnload", "NtOpenKey", "NtOpenKeyEx", "NtQueryValueKey",
                                         "NtQueryAttributesFile", "NtQueryFullAttributesFile", "NtOpenFile",
                                         "NtReadFile", "NtCreateKey", "NtCreateSection", "NtOpenSection",
                                         "NtWaitForSingleObject", "NtWaitForMultipleObjects", "COM.CoCreateInstance"};
    for (const char* n : kNoisy)
        if (strcmp(e.api, n) == 0)
            return !(strcmp(e.api, "NtCreateKey") == 0 && wcsstr(e.detail, L"(created)"));
    if (strcmp(e.api, "NtCreateFile") == 0 && (e.status < 0 || !(e.flags & WB_F_MODIFIED)))
        return e.status < 0 || wcsstr(e.detail, L"disp=OPEN ") != nullptr;
    if (strcmp(e.api, "NtWriteFile") == 0 && wcsstr(e.detail, L"\\Device\\ConDrv"))
        return true;
    return false;
}

// Events shown by --quiet.
bool IsImportant(const WbEvent& e)
{
    if (e.category == WB_CAT_SANDBOX)
        return true;
    if (e.flags & WB_F_INTERNAL)
        return false;
    return (e.flags & (WB_F_SUSPICIOUS | WB_F_UNBACKED | WB_F_BLOCKED | WB_F_EVIDENCE)) != 0;
}

// Pulls "http(s)://host/path" out of a FakeNet.HTTP detail.
std::wstring ExtractUrl(const std::wstring& d)
{
    size_t p = d.find(L"http://");
    if (p == std::wstring::npos)
        p = d.find(L"https://");
    if (p == std::wstring::npos)
        return {};
    size_t e = d.find_first_of(L" \t\"", p);
    return d.substr(p, e == std::wstring::npos ? std::wstring::npos : e - p);
}

}  // namespace

// ======================================================================= lifecycle

bool Session::Start(const SessionOptions& opts, SECURITY_ATTRIBUTES* pipeSa, std::wstring* error)
{
    opts_ = opts;
    sa_ = pipeSa;

    out_ = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    outIsConsole_ = GetConsoleMode(out_, &mode) != 0;
    if (outIsConsole_)
        vt_ = SetConsoleMode(out_, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0;

    // shared for reading (the end-of-run passes - Sigma - and anyone tailing the log); writers excluded
    jsonl_ = _wfsopen(opts_.jsonlPath.c_str(), L"wb", _SH_DENYWR);
    if (!jsonl_) {
        *error = L"cannot create log file " + opts_.jsonlPath;
        return false;
    }
    setvbuf(jsonl_, nullptr, _IOFBF, 1 << 20);  // flushed by Flush() a few times a second

    if (!opts_.rulesPath.empty()) {
        std::vector<std::wstring> files;  // rulesPath is a *.rules file or a folder of them
        const DWORD attr = GetFileAttributesW(opts_.rulesPath.c_str());
        if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) {
            WIN32_FIND_DATAW fd;
            HANDLE h = FindFirstFileW((opts_.rulesPath + L"\\*.rules").c_str(), &fd);
            if (h != INVALID_HANDLE_VALUE) {
                do
                    files.push_back(opts_.rulesPath + L"\\" + fd.cFileName);
                while (FindNextFileW(h, &fd));
                FindClose(h);
            }
            std::sort(files.begin(), files.end());
        } else {
            files.push_back(opts_.rulesPath);
        }
        for (const auto& f : files) {
            std::wstring err;
            if (!rules_.Load(f, &err)) {
                *error = L"rules: " + err;
                return false;
            }
        }
    }
    evidence_.Init(opts_.sessionDir);

    HANDLE first = CreateNamedPipeW(opts_.pipeName.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                    PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                                    PIPE_UNLIMITED_INSTANCES, WB_MAX_MESSAGE, WB_MAX_MESSAGE, 0, sa_);
    if (first == INVALID_HANDLE_VALUE) {
        *error = L"CreateNamedPipe failed, error " + Win32Error(GetLastError());
        return false;
    }
    std::thread(&Session::AcceptLoop, this, first).detach();
    if (rules_.Count())
        Note(L"detection rules loaded: " + std::to_wstring(rules_.Count()) + L" from " + opts_.rulesPath);
    return true;
}

void Session::Flush()
{
    std::lock_guard<std::mutex> lock(mu_);
    if (jsonl_)
        fflush(jsonl_);
}

void Session::Close()
{
    std::lock_guard<std::mutex> lock(mu_);
    if (jsonl_) {
        fclose(jsonl_);
        jsonl_ = nullptr;
    }
}

bool Session::SensorSeen(uint32_t pid)
{
    std::lock_guard<std::mutex> lock(mu_);
    return hello_.count(pid) != 0;
}

void Session::AcceptLoop(HANDLE pipe)
{
    for (;;) {
        BOOL ok = ConnectNamedPipe(pipe, nullptr) || GetLastError() == ERROR_PIPE_CONNECTED;
        if (ok) {
            connected_++;
            std::thread(&Session::ClientLoop, this, pipe).detach();
        } else {
            CloseHandle(pipe);
        }
        // Next instance; clients that connect in the gap get ERROR_PIPE_BUSY and wait for it.
        while ((pipe = CreateNamedPipeW(opts_.pipeName.c_str(), PIPE_ACCESS_DUPLEX,
                                        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                                        PIPE_UNLIMITED_INSTANCES, WB_MAX_MESSAGE, WB_MAX_MESSAGE, 0, sa_)) == INVALID_HANDLE_VALUE)
            Sleep(200);
    }
}

bool Session::InJob(uint32_t pid)
{
    if (!pid || !job_)
        return false;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h)
        return false;
    BOOL in = FALSE;
    const bool ok = IsProcessInJob(h, job_, &in) && in;
    CloseHandle(h);
    return ok;
}

void Session::ClientLoop(HANDLE pipe)
{
    ULONG clientPid = 0;
    GetNamedPipeClientProcessId(pipe, &clientPid);
    const bool isFakenet = clientPid && clientPid == fakenetPid_.load();
    bool parkForever = false;
    uint32_t helloPid = 0;  // set once this connection completed HELLO (event connection)

    if (!isFakenet && !InJob(clientPid)) {
        std::lock_guard<std::mutex> lock(mu_);
        ++rejected_;
    } else {
        std::vector<BYTE> buf(WB_MAX_MESSAGE + 64);
        for (;;) {
            DWORD n = 0;
            if (!ReadFile(pipe, buf.data(), (DWORD)buf.size(), &n, nullptr)) {
                if (GetLastError() == ERROR_MORE_DATA) {  // oversized message: discard the rest
                    while (!ReadFile(pipe, buf.data(), (DWORD)buf.size(), &n, nullptr) && GetLastError() == ERROR_MORE_DATA) {
                    }
                    std::lock_guard<std::mutex> lock(mu_);
                    ++rejected_;
                    continue;
                }
                break;
            }
            if (n < sizeof(WbHeader))
                continue;
            const auto* h = (const WbHeader*)buf.data();
            if (h->version != WB_PROTOCOL_VERSION || h->size != n)
                break;

            switch (h->kind) {
            case WB_MSG_HELLO: {
                if (isFakenet || helloPid || n != sizeof(WbHello))
                    break;
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (hello_.count(clientPid)) {  // one sensor per process
                        ++rejected_;
                        break;
                    }
                    hello_.insert(clientPid);
                }
                WbHello hello = *(const WbHello*)buf.data();
                hello.image[_countof(hello.image) - 1] = 0;
                hello.cmdline[_countof(hello.cmdline) - 1] = 0;
                WbConfig cfg{};
                cfg.h = {sizeof(WbConfig), WB_MSG_CONFIG, WB_PROTOCOL_VERSION};
                cfg.flags = opts_.configFlags;
                cfg.sleepCapMs = opts_.sleepCapMs;
                cfg.netPolicy = opts_.netPolicy;
                cfg.dnsPolicy = opts_.dnsPolicy;
                cfg.fakenetPid = fakenetPid_.load();
                wcsncpy_s(cfg.sessionDir, opts_.sessionDir.c_str(), _TRUNCATE);
                wcsncpy_s(cfg.regRoot, opts_.regRoot.c_str(), _TRUNCATE);
                cfg.traceLimit = opts_.traceLimit;
                cfg.hwCores = opts_.hwCores;
                cfg.hwRamMB = opts_.hwRamMB;
                cfg.hwDiskGB = opts_.hwDiskGB;
                cfg.hwUptimeSec = opts_.hwUptimeSec;
                cfg.idSeed = opts_.idSeed;
                {
                    std::lock_guard<std::mutex> nlock(netMu_);
                    memcpy(cfg.tlsKeyId, fnTlsKeyId_, sizeof(cfg.tlsKeyId));
                }
                cfg.view = opts_.view;
                for (int d = 0; d < 26; ++d) {
                    const wchar_t drive[3] = {(wchar_t)(L'A' + d), L':', 0};
                    if (!QueryDosDeviceW(drive, cfg.volumes[d], _countof(cfg.volumes[d])))
                        cfg.volumes[d][0] = 0;
                }
                DWORD w = 0;
                WriteFile(pipe, &cfg, sizeof(cfg), &w, nullptr);
                helloPid = clientPid;
                OnHello(clientPid, hello);
                break;
            }
            case WB_MSG_EVENTS: {
                if (!helloPid)
                    break;  // events only on a sensor's own connection
                size_t off = sizeof(WbHeader);
                while (off + WB_EVENT_MIN_SIZE <= n) {
                    const uint32_t sz = ((const WbHeader*)(buf.data() + off))->size;
                    if (sz < WB_EVENT_MIN_SIZE || sz > sizeof(WbEvent) || off + sz > n) {
                        std::lock_guard<std::mutex> lock(mu_);
                        ++rejected_;
                        break;
                    }
                    WbEvent e{};
                    memcpy(&e, buf.data() + off, sz);
                    e.api[sizeof(e.api) - 1] = 0;
                    e.attack[sizeof(e.attack) - 1] = 0;
                    e.origin[_countof(e.origin) - 1] = 0;
                    const size_t maxChars = (sz - offsetof(WbEvent, detail)) / sizeof(wchar_t);  // incl. terminator
                    if (e.detailLen >= maxChars)
                        e.detailLen = (uint16_t)(maxChars - 1);
                    if (e.detailLen >= _countof(e.detail))
                        e.detailLen = (uint16_t)(_countof(e.detail) - 1);
                    e.detail[e.detailLen] = 0;
                    e.pid = clientPid;
                    if (e.category >= WB_CAT_COUNT)
                        e.category = WB_CAT_SYS;
                    OnEvent(e);
                    off += sz;
                }
                break;
            }
            case WB_MSG_NETREQ:
                if (!isFakenet && n == sizeof(WbNetRequest)) {
                    WbNetRequest req = *(const WbNetRequest*)buf.data();
                    req.host[_countof(req.host) - 1] = 0;
                    WbNetReply reply = OnNetRequest(clientPid, req);
                    DWORD w = 0;
                    WriteFile(pipe, &reply, sizeof(reply), &w, nullptr);
                }
                break;
            case WB_MSG_DIRLIST:
                if (!isFakenet && n == sizeof(WbDirListRequest)) {
                    const std::vector<BYTE> reply = OnDirList(*(const WbDirListRequest*)buf.data());
                    DWORD w = 0;
                    WriteFile(pipe, reply.data(), (DWORD)reply.size(), &w, nullptr);
                }
                break;
            case WB_MSG_INJECT:
                if (!isFakenet && helloPid == 0 && n == sizeof(WbInjectRequest)) {
                    const WbInjectReply reply = OnInject(clientPid, *(const WbInjectRequest*)buf.data());
                    DWORD w = 0;
                    WriteFile(pipe, &reply, sizeof(reply), &w, nullptr);
                }
                break;
            case WB_MSG_CAPTURE:
                if (!isFakenet && n == sizeof(WbCapture)) {
                    std::vector<EvidenceItem> items;
                    WbCaptureReply reply = evidence_.Capture(clientPid, *(const WbCapture*)buf.data(), &items);
                    OnEvidence(items);
                    DWORD w = 0;
                    WriteFile(pipe, &reply, sizeof(reply), &w, nullptr);
                }
                break;
            case WB_MSG_FAKENET_HELLO:
                if (isFakenet && n == sizeof(WbFakeNetHello)) {
                    const auto* hello = (const WbFakeNetHello*)buf.data();
                    {
                        std::lock_guard<std::mutex> lock(netMu_);
                        memcpy(fnPorts_, hello->ports, sizeof(fnPorts_));
                        memcpy(fnTlsKeyId_, hello->tlsKeyId, sizeof(fnTlsKeyId_));
                    }
                    if (fakenetCtrl_ != INVALID_HANDLE_VALUE)
                        fakenetReady_ = true;
                }
                break;
            case WB_MSG_FAKENET_CTRL:
                if (isFakenet) {
                    // We only ever write MAP messages on this connection. A pending read here
                    // would serialise with those writes, so this thread stops reading and parks.
                    {
                        std::lock_guard<std::mutex> lock(netMu_);
                        fakenetCtrl_ = pipe;
                    }
                    if (fnPorts_[WB_FN_TCP4][0])
                        fakenetReady_ = true;
                    parkForever = true;
                }
                break;
            case WB_MSG_FETCH:
                if (isFakenet && n == sizeof(WbFetchRequest)) {
                    WbFetchRequest req = *(const WbFetchRequest*)buf.data();
                    req.method[sizeof(req.method) - 1] = 0;
                    req.url[_countof(req.url) - 1] = 0;
                    req.userAgent[_countof(req.userAgent) - 1] = 0;
                    req.accept[_countof(req.accept) - 1] = 0;
                    OnFetch(pipe, req);
                }
                break;
            case WB_MSG_FAKENET_LOG:
                if (isFakenet && n == sizeof(WbFakeNetLog)) {
                    WbFakeNetLog log = *(const WbFakeNetLog*)buf.data();
                    log.api[sizeof(log.api) - 1] = 0;
                    log.text[_countof(log.text) - 1] = 0;
                    OnFakeNetLog(log);
                }
                break;
            default:
                break;
            }
            if (parkForever)
                break;
        }
    }
    if (parkForever) {
        connected_--;
        Sleep(INFINITE);
    }
    if (helloPid)
        OnDisconnect(helloPid);
    DisconnectNamedPipe(pipe);
    CloseHandle(pipe);
    connected_--;
}

// ======================================================================= output

void Session::WriteConsoleLine(const std::wstring& line, const char* color)
{
    std::wstring text;
    if (vt_ && color && *color)
        text = Widen(color) + line + Widen(kReset) + L"\n";
    else
        text = line + L"\n";
    if (outIsConsole_) {
        DWORD w;
        WriteConsoleW(out_, text.data(), (DWORD)text.size(), &w, nullptr);
    } else {
        std::string s = Utf8(text);
        DWORD w;
        WriteFile(out_, s.data(), (DWORD)s.size(), &w, nullptr);
    }
}

void Session::WriteJson(const std::string& line)
{
    if (jsonl_) {
        fwrite(line.data(), 1, line.size(), jsonl_);
        fputc('\n', jsonl_);
    }
}

void Session::Note(const std::wstring& text)
{
    std::lock_guard<std::mutex> lock(mu_);
    PrintNote(text);
    WriteJson("{\"type\":\"note\",\"time\":\"" + IsoTime(Now()) + "\",\"text\":" + JsonStr(text) + "}");
}

// ======================================================================= sensor messages

void Session::OnHello(uint32_t pid, const WbHello& hello)
{
    std::lock_guard<std::mutex> lock(mu_);
    Proc& p = procs_[pid];
    p.ppid = hello.ppid;
    p.image = hello.image;
    p.cmdline = hello.cmdline;
    p.instrumented = true;

    PrintProcessLine(pid, hello.ppid, p.image);
    WriteJson("{\"type\":\"process\",\"time\":\"" + IsoTime(Now()) + "\",\"pid\":" + std::to_string(pid) +
              ",\"ppid\":" + std::to_string(hello.ppid) + ",\"image\":" + JsonStr(p.image) +
              ",\"cmdline\":" + JsonStr(p.cmdline) + "}");
}

WbNetReply Session::OnNetRequest(uint32_t pid, const WbNetRequest& req)
{
    WbNetReply reply{};
    reply.h = {sizeof(reply), WB_MSG_NETREPLY, WB_PROTOCOL_VERSION};
    if (!fakenetReady_ || (req.family != 2 && req.family != 23))
        return reply;
    const bool v6 = req.family == 23;
    const int kind = req.proto == 17 ? (v6 ? WB_FN_UDP6 : WB_FN_UDP4) : (v6 ? WB_FN_TCP6 : WB_FN_TCP4);

    std::lock_guard<std::mutex> lock(netMu_);
    std::string key((const char*)&req.family, 4);
    key.append((const char*)&req.port, 2);
    key.append((const char*)req.addr, 16);
    int index;
    auto it = fnAssigned_.find(key);
    if (it != fnAssigned_.end()) {
        index = it->second;
    } else {
        index = -1;
        for (int tries = 0; tries < WB_FAKENET_POOL && index < 0; ++tries) {  // round robin over live listeners
            int i = fnNext_[kind]++ % WB_FAKENET_POOL;
            if (fnPorts_[kind][i])
                index = i;
        }
        if (index < 0)
            return reply;
        std::string& owner = fnOwner_[kind][index];  // listener reused: forget its previous destination
        if (!owner.empty())
            fnAssigned_.erase(owner);
        owner = key;
        fnAssigned_[key] = index;
    }

    WbFakeNetMap map{};
    map.h = {sizeof(map), WB_MSG_FAKENET_MAP, WB_PROTOCOL_VERSION};
    map.kind = kind;
    map.index = index;
    map.requesterPid = pid;
    map.family = req.family;
    map.port = req.port;
    memcpy(map.addr, req.addr, sizeof(map.addr));
    memcpy(map.host, req.host, sizeof(map.host));
    DWORD w = 0;
    if (!WriteFile(fakenetCtrl_, &map, sizeof(map), &w, nullptr))
        return reply;
    reply.ok = 1;
    reply.port = fnPorts_[kind][index];
    return reply;
}

namespace {

std::wstring Lower(std::wstring s)
{
    for (wchar_t& c : s)
        c = (wchar_t)towlower(c);
    return s;
}

}  // namespace

// Lists a real directory for a sandboxed program that may not list it itself. By default the
// program gets a CLEAN view (common/wb_view.h): the real Windows installation, but none of the
// user's own files - a fresh-looking profile, a C:\ with only the standard folders. With
// --real-listings it sees the real machine. Only names and metadata leave this function - never
// file contents - and WinBox's own folders are always left out.
// A sensor asks us to instrument its new child (other bitness). Only a suspended, not yet
// initialised child of the asking process, inside the job and without a sensor, qualifies.
WbInjectReply Session::OnInject(uint32_t clientPid, const WbInjectRequest& req)
{
    WbInjectReply rep{};
    rep.h = {sizeof(rep), WB_MSG_INJECT_REPLY, WB_PROTOCOL_VERSION};
    rep.error = ERROR_ACCESS_DENIED;
    if (!req.pid || req.pid == clientPid || !InJob(req.pid) || SensorSeen(req.pid))
        return rep;
    HANDLE h = OpenProcess(PROCESS_ALL_ACCESS, FALSE, req.pid);
    if (!h) {
        rep.error = GetLastError();
        return rep;
    }
    typedef NTSTATUS(NTAPI * Nqip_t)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
    static Nqip_t nqip = (Nqip_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
    PROCESS_BASIC_INFORMATION pbi{};
    wchar_t dll[MAX_PATH];
    if (nqip && nqip(h, ProcessBasicInformation, &pbi, sizeof(pbi), nullptr) >= 0 &&
        (uint32_t)(ULONG_PTR)pbi.Reserved3 == clientPid &&  // InheritedFromUniqueProcessId
        WbSensorFor(h, opts_.sensorPath.c_str(), dll, _countof(dll))) {
        const wchar_t* method = L"?";
        const bool same = WbProcessBits(h) == 64;
        rep.error = WbInjectSensor(h, dll, opts_.pipeName.c_str(), same ? opts_.sensorStartRva : 0, 15000, &method);
        rep.ok = rep.error == ERROR_SUCCESS;
    }
    CloseHandle(h);
    return rep;
}

std::vector<BYTE> Session::OnDirList(const WbDirListRequest& in)
{
    WbDirListRequest req = in;
    req.path[_countof(req.path) - 1] = 0;
    req.pattern[_countof(req.pattern) - 1] = 0;
    std::vector<BYTE> out(sizeof(WbDirListReply));
    auto* rep = (WbDirListReply*)out.data();
    *rep = {};
    rep->h = {sizeof(WbDirListReply), WB_MSG_DIRLIST_REPLY, WB_PROTOCOL_VERSION};
    // only "\??\X:\..." on a lettered drive; patterns must not contain path separators
    std::wstring path = req.path, pattern = req.pattern[0] ? req.pattern : L"*";
    if (!(opts_.configFlags & WB_CFG_REAL_LISTINGS) || path.size() < 6 || path.compare(0, 4, L"\\??\\") ||
        !iswalpha(path[4]) || path[5] != L':' || pattern.find_first_of(L"\\/:") != std::wstring::npos ||
        path.find(L"\\..") != std::wstring::npos)
        return out;
    path = path.substr(4);
    if (path.size() == 2)
        path += L"\\";
    const std::wstring dir = path.back() == L'\\' ? path : path + L"\\";
    std::wstring key = Lower(dir);
    if (key.size() > 3)
        key.pop_back();
    // clean view: the same rule the sensor applies inside the program (common/wb_view.h)
    const bool clean = (opts_.configFlags & WB_CFG_CLEAN_VIEW) && !opts_.realListings;
    if (clean && !WbViewPathVisible(opts_.view, key.c_str()))
        return out;  // ok = 0: the folder does not exist for the program
    wchar_t local[MAX_PATH] = L"";
    GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH);
    const std::wstring hidden[] = {opts_.sessionDir, std::wstring(local) + L"\\WinBox"};

    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileExW((dir + pattern).c_str(), FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr,
                                FIND_FIRST_EX_LARGE_FETCH);
    if (h == INVALID_HANDLE_VALUE) {
        rep->ok = GetLastError() == ERROR_FILE_NOT_FOUND ? 1 : 0;  // existing dir, nothing matches
        return out;
    }
    uint32_t index = 0;
    do {
        const std::wstring name = fd.cFileName;
        bool skip = false;
        for (const auto& hd : hidden)
            if (!hd.empty() && _wcsicmp((dir + name).c_str(), hd.c_str()) == 0)
                skip = true;
        if (clean && !WbViewVisible(opts_.view, key.c_str(), Lower(name).c_str(), true))
            skip = true;
        if (skip)
            continue;
        if (index++ < req.start)
            continue;
        const size_t rec = (sizeof(WbDirEntry) + name.size() * sizeof(wchar_t) + 7) & ~(size_t)7;
        if (out.size() + rec > WB_MAX_MESSAGE) {
            ((WbDirListReply*)out.data())->next = index - 1;
            break;
        }
        const size_t at = out.size();
        out.resize(at + rec, 0);
        auto* e = (WbDirEntry*)(out.data() + at);
        auto ft = [](const FILETIME& f) { return (int64_t)(((uint64_t)f.dwHighDateTime << 32) | f.dwLowDateTime); };
        e->creation = ft(fd.ftCreationTime);
        e->access = ft(fd.ftLastAccessTime);
        e->write = ft(fd.ftLastWriteTime);
        e->change = e->write;
        e->size = ((int64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
        e->allocation = (e->size + 4095) & ~4095LL;
        e->attributes = fd.dwFileAttributes;
        e->nameLen = (uint16_t)name.size();
        memcpy(e + 1, name.data(), name.size() * sizeof(wchar_t));
        ((WbDirListReply*)out.data())->count++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    rep = (WbDirListReply*)out.data();
    rep->ok = 1;
    rep->h.size = (uint32_t)out.size();
    return out;
}

void Session::OnFakeNetLog(const WbFakeNetLog& log)
{
    WbEvent e{};
    e.pid = log.requesterPid;
    e.time = Now();
    e.flags = log.flags;
    e.category = WB_CAT_NET;
    strncpy_s(e.api, log.api, _TRUNCATE);
    wcscpy_s(e.origin, L"fakenet");
    wcsncpy_s(e.detail, log.text, _TRUNCATE);
    e.detailLen = (uint16_t)wcslen(e.detail);
    OnEvent(e);
}

// A real download for the fake internet: fetched here, outside the sandbox, saved as evidence and
// streamed back to fakenet (which answers the program with it).
void Session::OnFetch(HANDLE pipe, const WbFetchRequest& req)
{
    const uint64_t kMaxPerFile = 100ull << 20, kMaxPerSession = 1ull << 30;
    WbFetchReply reply{};
    reply.h = {sizeof(reply), WB_MSG_FETCH_REPLY, WB_PROTOCOL_VERSION};
    const std::wstring url = req.url;
    const std::wstring method = Widen(req.method);
    FetchResult r;
    if (fetchedBytes_.load() >= kMaxPerSession)
        r.error = L"session download budget used up";
    else if (method != L"GET" && method != L"HEAD")
        r.error = L"only GET / HEAD are fetched";
    else if (url.rfind(L"http://", 0) != 0 && url.rfind(L"https://", 0) != 0)
        r.error = L"not an http(s) URL";
    else
        r = FetchUrl(url, method, req.userAgent, req.accept, (size_t)kMaxPerFile, 30000);
    reply.status = r.status;
    if (r.status) {
        fetchedBytes_ += r.body.size();
        reply.length = r.body.size();
        strncpy_s(reply.contentType, r.contentType.c_str(), _TRUNCATE);
        if (!r.body.empty()) {
            std::wstring name = url.substr(0, url.find_first_of(L"?#"));
            name = name.substr(name.find_last_of(L'/') + 1);
            std::vector<EvidenceItem> items;
            evidence_.SaveDownload(req.requesterPid, url, name.empty() ? L"download" : name, r.body, &items);
            for (const auto& e : evidence_.All())  // the item (new, or the identical earlier download)
                if (e.kind == L"download" && e.size == r.body.size() && e.reason == L"real download " + url) {
                    wcsncpy_s(reply.sha256, e.sha256.c_str(), _TRUNCATE);
                    wcsncpy_s(reply.evidence, e.path.c_str(), _TRUNCATE);
                }
            ReportYara(items);
        }
    } else {
        wcsncpy_s(reply.error, r.error.c_str(), _TRUNCATE);
    }
    DWORD w = 0;
    if (!WriteFile(pipe, &reply, sizeof(reply), &w, nullptr))
        return;
    std::vector<BYTE> chunk(sizeof(WbHeader) + WB_FETCH_CHUNK);
    for (size_t off = 0; off < r.body.size(); off += WB_FETCH_CHUNK) {
        const size_t n = std::min((size_t)WB_FETCH_CHUNK, r.body.size() - off);
        WbHeader h{(uint32_t)(sizeof(WbHeader) + n), WB_MSG_FETCH_DATA, WB_PROTOCOL_VERSION};
        memcpy(chunk.data(), &h, sizeof(h));
        memcpy(chunk.data() + sizeof(h), r.body.data() + off, n);
        if (!WriteFile(pipe, chunk.data(), (DWORD)(sizeof(h) + n), &w, nullptr))
            return;
    }
}

void Session::OnDisconnect(uint32_t pid)
{
    std::lock_guard<std::mutex> lock(mu_);
    procs_[pid].disconnected = true;
    WriteJson("{\"type\":\"detach\",\"time\":\"" + IsoTime(Now()) + "\",\"pid\":" + std::to_string(pid) + "}");
}

// built-in YARA matches become indicators (high: a known-bad signature in what the program held)
void Session::ReportYara(const std::vector<EvidenceItem>& items)
{
    for (const EvidenceItem& it : items)
        for (const YaraHit& h : it.yara) {
            std::wstring text = L"rule " + Widen(h.rule.c_str()) + L" matched " + it.path;
            if (it.kind == L"file" && !it.note.empty())
                text += L" (" + it.note + L")";
            if (!h.description.empty())
                text += L" [" + WideFromUtf8(h.description) + L"]";
            ExternalIndicator(L"YARA.Match", text, h.attack.empty() ? nullptr : h.attack.c_str(), 3);
        }
}

void Session::OnCrash(uint32_t pid, DWORD code)
{
    std::wstring image;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = procs_.find(pid);
        if (it != procs_.end())
            image = BaseName(it->second.image);
    }
    const wchar_t* what = code == 0xC0000005 ? L"access violation" : code == 0xC00000FD ? L"stack overflow"
                        : code == 0xC0000374 ? L"heap corruption" : code == 0xC0000409 ? L"fail-fast / stack buffer overrun"
                        : code == 0xC000001D ? L"illegal instruction" : code == 0x80000003 ? L"breakpoint"
                        : code == 0xC0000094 ? L"divide by zero" : L"exception";
    wchar_t hex[16];
    swprintf_s(hex, L"0x%08lX", code);
    WbEvent e{};
    e.pid = pid;
    e.time = Now();
    e.category = WB_CAT_PROC;
    e.status = (int32_t)code;
    strcpy_s(e.api, "Process.Crash");
    wcscpy_s(e.origin, L"controller");
    const std::wstring d = (image.empty() ? L"pid " + std::to_wstring(pid) : image) + L" crashed: " + what + L" (" + hex +
                           L") - its analysis may be incomplete";
    wcsncpy_s(e.detail, d.c_str(), _TRUNCATE);
    e.detailLen = (uint16_t)wcslen(e.detail);
    OnEvent(e);
    Note(d);
}

void Session::OnEvidence(const std::vector<EvidenceItem>& items)
{
    ReportYara(items);
    for (const CodeFinding& f : evidence_.TakeFindings()) {
        bool skipped = false;  // did this process have sleeps shortened? Then it can see the skip.
        {
            std::lock_guard<std::mutex> lock(mu_);
            for (const Indicator& i : indicators_)
                if (i.pid == f.pid && (i.text.find(L"long sleep") != std::wstring::npos ||
                                       i.text.find(L"long wait") != std::wstring::npos ||
                                       i.text.find(L"long timer") != std::wstring::npos))
                    skipped = true;
        }
        ExternalIndicator(f.api, f.text + (skipped ? L" - this process had long sleeps shortened, which such code can notice" : L""),
                          f.attack.c_str(), skipped && f.severity < 3 ? f.severity + 1 : f.severity, f.pid);
    }
    for (const EvidenceItem& it : items) {
        if (it.kind == L"file" || it.kind == L"buffer" || it.kind == L"download")
            continue;  // buffers / downloads: the sensor's or fakenet's own event names the file
        WbEvent e{};
        e.pid = it.pid;
        e.time = Now();
        e.flags = WB_F_EVIDENCE;
        e.category = it.kind == L"script" ? WB_CAT_SCRIPT : WB_CAT_MEM;
        strcpy_s(e.api, it.kind == L"script" ? "Evidence.Script" : "Evidence.Memory");
        wcscpy_s(e.origin, L"controller");
        std::wstring d = it.reason;
        wchar_t addr[32];
        swprintf_s(addr, L" at 0x%llx", (unsigned long long)it.address);
        if (it.kind == L"memory")
            d += addr;
        if (!it.note.empty())  // the reason first: indicator texts are shortened from the end
            d += L" [" + it.note + L"]";
        d += L" size=" + std::to_wstring(it.size) + L" sha256=" + it.sha256 + L" -> " + it.path;
        if (it.pe) {
            d += L" [PE image in memory]";
            e.flags |= WB_F_SUSPICIOUS;
            strcpy_s(e.attack, "T1620");
        }
        if (!it.note.empty()) {
            e.flags |= WB_F_SUSPICIOUS;
            if (it.note.find(L"no file on disk") != std::wstring::npos)
                strcpy_s(e.attack, "T1055.013");
            else if (it.note.find(L"differ from the file") != std::wstring::npos)
                strcpy_s(e.attack, "T1055");
            else if (it.note.find(L"Heaven's Gate") != std::wstring::npos)
                strcpy_s(e.attack, "T1106,T1562.001");
            else if (it.note.find(L".NET assembly") != std::wstring::npos)
                strcpy_s(e.attack, "T1620");
            else if (it.pe)
                strcpy_s(e.attack, "T1620");
        }
        wcsncpy_s(e.detail, d.c_str(), _TRUNCATE);
        e.detailLen = (uint16_t)wcslen(e.detail);
        OnEvent(e);
    }
}

void Session::GraphNote(uint32_t pid, std::set<std::wstring> Proc::*what, const std::wstring& item)
{
    if (!pid || item.empty() || pid == fakenetPid_.load())
        return;
    auto& s = procs_[pid].*what;
    if (s.size() < 500)  // a mass-encrypting sample writes thousands: the graph shows the first ones
        s.insert(item);
}

void Session::AddIndicator(const std::wstring& text, const std::wstring& attack, const std::wstring& rule, int severity,
                           uint32_t pid)
{
    auto it = indicatorIndex_.find(text);
    if (it == indicatorIndex_.end()) {
        indicatorIndex_[text] = indicators_.size();
        Indicator ind;
        ind.text = text;
        ind.attack = attack;
        ind.rule = rule;
        ind.severity = severity;
        ind.pid = pid;
        ind.count = 1;
        indicators_.push_back(ind);
    } else {
        Indicator& ind = indicators_[it->second];
        ind.count++;
        if (severity > ind.severity)
            ind.severity = severity;
    }
}

void Session::TagPlanted(WbEvent& e) const
{
    if (!livedIn_)
        return;
    std::wstring tag;
    const char* attack = nullptr;
    const char* api = e.api;
    const bool ok = e.status >= 0;
    if (e.category == WB_CAT_FILE) {
        const PlantedFile* f = livedIn_->Match(e.detail);
        if (!f)
            return;
        const bool changes = strcmp(api, "NtWriteFile") == 0 || strstr(api, "Rename") || strstr(api, "Delete");
        const bool reads = strcmp(api, "NtCreateFile") == 0 || strcmp(api, "NtOpenFile") == 0 || strcmp(api, "NtReadFile") == 0;
        if (f->decoy && changes && ok) {
            tag = L"decoy document changed (ransomware?)";
            attack = "T1486";
        } else if (f->honey && (reads || changes) && ok) {
            tag = L"honeytoken: " + f->what;
            static thread_local std::string a;
            a = Utf8(f->attack);
            attack = a.c_str();
        } else {
            return;
        }
    } else if (e.category == WB_CAT_NET) {
        if (!livedIn_->Secret(Utf8(e.detail)))
            return;
        tag = L"honeytoken secret sent over the network (exfiltration)";
        attack = "T1041";
    } else {
        return;
    }
    e.flags |= WB_F_SUSPICIOUS;
    if (attack)
        strncpy_s(e.attack, attack, _TRUNCATE);
    std::wstring d = std::wstring(e.detail) + L" [" + tag + L"]";
    wcsncpy_s(e.detail, d.c_str(), _TRUNCATE);
    e.detailLen = (uint16_t)wcslen(e.detail);
}

// Ransomware: what one process does to many files. Reported once per process when
//   * 8+ different files were written with near-random content (entropy >= 7.5 bits/byte), or
//   * 8+ files were renamed to the same new extension (.locked, .encrypted, random ones ...),
// and ransom notes (README / DECRYPT / RECOVER / HOW_TO ... text or HTML files) are tagged.
void Session::TrackRansomware(const WbEvent& e)
{
    if (e.category != WB_CAT_FILE || e.status < 0)
        return;
    const std::wstring d = e.detail;
    Ransom& r = ransom_[e.pid];
    auto lower = [](std::wstring s) {
        for (wchar_t& c : s)
            c = (wchar_t)towlower(c);
        return s;
    };
    if (strcmp(e.api, "NtWriteFile") == 0) {
        const std::wstring path = Before(d, L" len=");
        const size_t ep = d.find(L" entropy=");
        if (ep != std::wstring::npos && _wtof(d.c_str() + ep + 9) >= 7.5 && path.find(L"<") != 0)
            r.encrypted.insert(lower(path));
        const std::wstring name = lower(path.substr(path.find_last_of(L'\\') + 1));
        static const wchar_t* const kNote[] = {L"readme", L"read_me", L"decrypt", L"recover", L"restore", L"how_to", L"howto",
                                               L"instruction", L"ransom", L"unlock", L"!!!"};
        const bool text = name.size() > 4 && (name.rfind(L".txt") == name.size() - 4 || name.rfind(L".html") == name.size() - 5 ||
                                               name.rfind(L".hta") == name.size() - 4);
        if (text)
            for (const wchar_t* k : kNote)
                if (name.find(k) != std::wstring::npos)
                    r.notes.insert(path);
    } else if (strcmp(e.api, "NtSetInformationFile.Rename") == 0) {
        const size_t arrow = d.find(L" -> ");
        if (arrow != std::wstring::npos) {
            const std::wstring from = lower(d.substr(0, arrow)), to = lower(Before(d.substr(arrow + 4), L" ["));
            const size_t dotTo = to.find_last_of(L'.'), slashTo = to.find_last_of(L'\\');
            if (dotTo != std::wstring::npos && (slashTo == std::wstring::npos || dotTo > slashTo) && to.rfind(from, 0) == 0)
                ++r.renamedTo[to.substr(dotTo)];  // "x.docx" -> "x.docx.locked": an extension appended
        }
    } else {
        return;
    }
    int worstRename = 0;
    std::wstring ext;
    for (const auto& [x, n] : r.renamedTo)
        if (n > worstRename)
            worstRename = n, ext = x;
    if (!r.reported && (r.encrypted.size() >= 8 || worstRename >= 8)) {
        r.reported = true;
        std::wstring text = L"Ransomware.Behaviour  ransomware-like behaviour: ";
        if (r.encrypted.size() >= 8)
            text += std::to_wstring(r.encrypted.size()) + L" files overwritten with encrypted-looking data";
        if (worstRename >= 8)
            text += (r.encrypted.size() >= 8 ? L", " : L"") + std::to_wstring(worstRename) + L" files renamed to *" + ext;
        AddIndicator(text, L"T1486", L"", 3, e.pid);
        WriteConsoleLine(L"‼ " + text, "\x1b[91m");
    }
    if (!r.noteReported && !r.notes.empty() && (r.reported || r.notes.size() >= 2)) {
        r.noteReported = true;
        AddIndicator(L"Ransomware.Note  ransom note written: " + PrettyPath(*r.notes.begin()), L"T1486", L"", 3, e.pid);
    }
}

void Session::OnEvent(const WbEvent& in)
{
    WbEvent e = in;
    TagPlanted(e);
    std::wstring detail = e.detail;
    const std::wstring origin = e.origin;
    const std::wstring attack = Widen(e.attack);
    const bool ok = e.status >= 0;
    std::vector<const Rule*> matched;
    rules_.Match(e, &matched);

    std::lock_guard<std::mutex> lock(mu_);
    ++totalEvents_;
    TrackRansomware(e);
    apiCounts_[e.api]++;

    // A signed program installed under Program Files / Windows that makes its own private memory
    // executable is running a JIT (V8, LuaJIT, CLR hosts ...), not unpacking.
    if ((e.flags & WB_F_SUSPICIOUS) && !(e.flags & WB_F_UNBACKED) && strcmp(e.api, "NtProtectVirtualMemory") == 0 &&
        detail.find(L" in=private") != std::wstring::npos) {
        auto it = procs_.find(e.pid);
        if (it != procs_.end() && !it->second.image.empty()) {
            const std::wstring base = BaseName(it->second.image);
            if (_wcsnicmp(origin.c_str(), base.c_str(), base.size()) == 0 && origin.size() > base.size() && origin[base.size()] == L'+' &&
                SignedInstalled(it->second.image)) {
                e.flags &= ~WB_F_SUSPICIOUS;
                detail += L" [JIT of a signed, installed program]";
            }
        }
    }

    // ---- severity: sensor heuristics, raised by matching rules
    int severity = (e.flags & (WB_F_SUSPICIOUS | WB_F_UNBACKED)) && !(e.flags & WB_F_INTERNAL)
                       ? SeverityFromAttack(attack, e.flags) : 0;
    for (const Rule* r : matched)
        severity = std::max(severity, r->severity);

    // ---- JSONL
    std::string flags;
    auto addFlag = [&](uint32_t bit, const char* name) {
        if (e.flags & bit)
            flags += (flags.empty() ? "\"" : ",\"") + std::string(name) + "\"";
    };
    addFlag(WB_F_UNBACKED, "unbacked");
    addFlag(WB_F_REMOTE, "remote");
    addFlag(WB_F_EXEC, "exec");
    addFlag(WB_F_SUSPICIOUS, "suspicious");
    addFlag(WB_F_MODIFIED, "modified");
    addFlag(WB_F_PRECALL, "precall");
    addFlag(WB_F_INTERNAL, "internal");
    addFlag(WB_F_BLOCKED, "blocked");
    addFlag(WB_F_TRACE, "trace");
    addFlag(WB_F_EVIDENCE, "evidence");
    addFlag(WB_F_SYSORIGIN, "system-origin");
    std::string ruleNames;
    std::wstring allAttack = attack;
    for (const Rule* r : matched) {
        ruleNames += (ruleNames.empty() ? "" : ",") + JsonStr(r->name);
        if (!r->attack.empty() && allAttack.find(r->attack) == std::wstring::npos)
            allAttack += (allAttack.empty() ? L"" : L",") + r->attack;
    }
    char head[256];
    snprintf(head, sizeof(head), "{\"type\":\"event\",\"seq\":%llu,\"pid\":%u,\"tid\":%u,\"cat\":%u,", (unsigned long long)e.seq,
             e.pid, e.tid, e.category);
    char mid[160];
    snprintf(mid, sizeof(mid), ",\"status\":\"0x%08X\",\"target_pid\":%u,\"caller\":\"0x%llx\",", (uint32_t)e.status,
             e.targetPid, (unsigned long long)e.caller);
    WriteJson(std::string(head) + "\"api\":" + JsonStrA(e.api) + mid + "\"time\":\"" + IsoTime(e.time) +
              "\",\"severity\":" + std::to_string(severity) + ",\"attack\":" + JsonStr(allAttack) + ",\"flags\":[" +
              flags + "],\"rules\":[" + ruleNames + "],\"origin\":" + JsonStr(origin) + ",\"detail\":" + JsonStr(detail) + "}");

    // ---- summary
    const char* api = e.api;
    if (ok) {
        if (strcmp(api, "NtWriteFile") == 0) {
            std::wstring path = Before(detail, L" len=");
            if (path.find(L"\\Device\\ConDrv") == std::wstring::npos && path.rfind(L"<", 0) != 0) {
                filesWritten_.insert(PrettyPath(path));
                GraphNote(e.pid, &Proc::wrote, PrettyPath(path));
            }
        } else if (strcmp(api, "NtDeleteFile") == 0 || strcmp(api, "NtSetInformationFile.Delete") == 0) {
            filesDeleted_.insert(PrettyPath(Before(detail, L" [")));
        } else if (strcmp(api, "NtSetInformationFile.Rename") == 0) {
            filesRenamed_.insert(PrettyPath(Before(detail, L" [")));
        } else if (strcmp(api, "NtSetValueKey") == 0) {
            regSet_.insert(Before(detail, L" ["));
            if (detail.find(L"persistence") != std::wstring::npos || allAttack.find(L"T1547") != std::wstring::npos)
                GraphNote(e.pid, &Proc::persist, Before(detail, L" type="));
        } else if (strcmp(api, "NtDeleteKey") == 0 || strcmp(api, "NtDeleteValueKey") == 0) {
            regDeleted_.insert(Before(detail, L" ["));
        } else if (strcmp(api, "NtCreateMutant") == 0) {
            std::wstring m = detail;
            if (size_t p = m.find(L"\\AppContainerNamedObjects\\"); p != std::wstring::npos)
                if (size_t q = m.find(L'\\', p + 26); q != std::wstring::npos)
                    m = L"<container>" + m.substr(q);
            mutexes_.insert(m);
        } else if ((strcmp(api, "NtCreateUserProcess") == 0 || strcmp(api, "NtCreateProcessEx") == 0) && e.targetPid) {
            Proc& child = procs_[e.targetPid];
            child.ppid = e.pid;
            if (child.image.empty())
                child.image = Before(detail, L" cmd=");
        }
    }
    if (StartsWith(api, "DNS.")) {
        dns_.insert(Before(detail, L" ["));
        std::wstring name = Before(Before(detail, L" "), L" ->");
        if (!name.empty() && name != L"(null)") {
            domains_.insert(name);
            if (dnsNames_.size() < 5000)
                dnsNames_.insert(name);
        }
    }
    if (strcmp(api, "FakeNet.DNS") == 0)  // "<endpoint>  query NAME -> ..."
        if (size_t q = detail.find(L"query "); q != std::wstring::npos && dnsNames_.size() < 5000)
            dnsNames_.insert(Before(detail.substr(q + 6), L" "));
    if (strcmp(api, "FakeNet.SMTP") == 0)
        if (size_t u = detail.find(L"AUTH user="); u != std::wstring::npos && accounts_.size() < 100) {
            std::wstring host = Before(Before(detail, L"  "), L" (");
            accounts_.insert(L"smtp " + Before(detail.substr(u + 10), L" password=") + L" @ " + host);
        }
    if (strcmp(api, "FakeNet.TLS") == 0)
        if (size_t j = detail.find(L"JA3="); j != std::wstring::npos && ja3_.size() < 200) {
            std::wstring sni;
            if (size_t p = detail.find(L"SNI="); p != std::wstring::npos)
                sni = Before(detail.substr(p + 4), L" ");
            ja3_.insert(detail.substr(j + 4, 32) + (sni.empty() || sni == L"<none>" ? L"" : L"  " + sni));
        }
    if ((strcmp(api, "AFD.Connect") == 0 || strcmp(api, "AFD.SendTo") == 0) && e.pid != fakenetPid_.load()) {
        std::wstring dest = Before(Before(detail, L" ["), L" ->");
        if (dest.rfind(L"udp ", 0) == 0)
            dest = dest.substr(4);
        if (!dest.empty() && dest[0] != L'<' && dest.rfind(L"127.", 0) != 0 && dest.find(L":53") == std::wstring::npos) {
            auto& times = contacts_[{e.pid, dest}];
            if (times.size() < 2000)
                times.push_back(e.time);
        }
    }
    if (StartsWith(api, "FakeNet.")) {
        simulated_.insert(Widen(api + 8) + L"  " + detail);
        if (std::wstring url = ExtractUrl(detail); !url.empty()) {
            urls_.insert(url);
            GraphNote(e.pid, &Proc::net, url);
        } else if (strcmp(api, "FakeNet.TLS") == 0 || strcmp(api, "FakeNet.DNS") == 0) {
            if (size_t p = detail.find(L"SNI="); p != std::wstring::npos)
                GraphNote(e.pid, &Proc::net, L"tls://" + Before(detail.substr(p + 4), L" "));
        }
        if (strcmp(api, "FakeNet.TLS") == 0)
            if (size_t p = detail.find(L"SNI="); p != std::wstring::npos)
                domains_.insert(Before(detail.substr(p + 4), L" "));
    }
    if (StartsWith(api, "AFD.Connect") || StartsWith(api, "AFD.Bind") || StartsWith(api, "AFD.SendTo")) {
        network_.insert(Widen(api) + L" " + Before(detail, L" [") + L" -> " + StatusText(e.status));
        std::wstring ep = Before(Before(detail, L" ("), L" [");
        if (StartsWith(api, "AFD.SendTo") && ep.rfind(L"udp ", 0) == 0)
            ep = ep.substr(4);
        if (!ep.empty() && ep[0] != L'<' && ep.rfind(L"127.", 0) != 0) {
            ips_.insert(ep);
            if (StartsWith(api, "AFD.Connect") || StartsWith(api, "AFD.SendTo"))
                GraphNote(e.pid, &Proc::net, ep);
        }
    }
    // cross-process code / memory / threads: injection edges
    if (e.targetPid && e.targetPid != e.pid && (e.flags & WB_F_SUSPICIOUS) && procs_.count(e.pid) &&
        e.pid != fakenetPid_.load() &&
        (strstr(api, "VirtualMemory") || strstr(api, "Thread") || strstr(api, "Apc") || strstr(api, "ViewOfSection") ||
         strstr(api, "Context")))
        procs_[e.pid].injected.insert(e.targetPid);
    if (e.category == WB_CAT_SCRIPT && strcmp(api, "Evidence.Script") != 0) {
        scripts_.insert(detail.substr(0, 160));
        if (scriptLayers_.size() < 500)
            scriptLayers_.push_back({e.time, e.pid, detail});
    }

    if (severity > 0) {
        std::wstring key = Widen(api) + L"  " + detail.substr(0, 180);
        if (e.flags & WB_F_UNBACKED)
            key += L"  <- called from " + origin;
        std::wstring ruleName;
        for (const Rule* r : matched)
            ruleName += (ruleName.empty() ? L"" : L", ") + r->name;
        if (!ruleName.empty())
            key = L"{" + ruleName + L"} " + key;
        AddIndicator(key, allAttack, ruleName, severity, e.pid);
    }

    // A process that dies during start-up looks like "WinBox killed it": say what happened.
    // (the loader ends a process that fails to initialise from inside ntdll; a program exiting
    // with such a code itself, e.g. cmd passing on a child's errorlevel, is not a start failure)
    if (strcmp(api, "NtTerminateProcess") == 0 && detail.find(L"(self)") != std::wstring::npos &&
        origin.rfind(L"ntdll.dll", 0) == 0 &&
        (detail.find(L"exit=0xC0000142") != std::wstring::npos || detail.find(L"exit=0xC0000135") != std::wstring::npos ||
         detail.find(L"exit=0xC0000022") != std::wstring::npos)) {
        const std::wstring image = procs_.count(e.pid) ? procs_[e.pid].image : L"?";
        const wchar_t* why = detail.find(L"0xC0000142") != std::wstring::npos ? L"DLL initialization failed (0xC0000142)"
                             : detail.find(L"0xC0000135") != std::wstring::npos ? L"a DLL was not found (0xC0000135)"
                                                                                 : L"access denied (0xC0000022)";
        WriteConsoleLine(L"[winbox] pid " + std::to_wstring(e.pid) + L" (" + PrettyPath(image) + L") failed to start: " + why +
                             L" - it needs something the AppContainer does not allow (e.g. MSYS/Cygwin tools such as "
                             L"Git's whoami.exe). WinBox did not terminate it.",
                         kYellow);
    }

    // Store (packaged) apps are started by a broker outside the sandbox; the container may not ask it.
    if (strncmp(api, "COM.", 4) == 0 && (uint32_t)e.status == 0x80070005 &&
        (detail.find(L"Packaged app activation") != std::wstring::npos || detail.find(L"ApplicationActivationManager") != std::wstring::npos) &&
        storeNoted_.insert(e.pid).second) {
        const std::wstring image = procs_.count(e.pid) ? procs_[e.pid].image : L"?";
        WriteConsoleLine(L"[winbox] " + PrettyPath(image) + L" tried to start a Store (packaged) app, e.g. the Windows 11 "
                             L"Calculator or Notepad. Those are launched by a Windows broker OUTSIDE the sandbox, so the "
                             L"AppContainer is not allowed to ask for it. Classic programs (charmap, mspaint from System32 "
                             L"on older builds, your own .exe files) run normally.",
                         kYellow);
    }

    // ---- console
    // quiet: flagged events and rule matches of medium severity or more; default: every rule match
    if (opts_.console == ConsoleMode::Quiet && !IsImportant(e) && severity < 2)
        return;
    if (opts_.console == ConsoleMode::Default && IsNoisy(e) && matched.empty())
        return;

    RenderEvent(e, severity, matched, allAttack);
}

void Session::ScanLive(const std::vector<DWORD>& pids)
{
    typedef LONG(NTAPI * Suspend_t)(HANDLE);
    static auto suspend = (Suspend_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSuspendProcess");
    for (DWORD pid : pids) {
        if (pid == fakenetPid_.load())
            continue;
        if (HANDLE h = OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, pid)) {
            if (suspend)
                suspend(h);
            CloseHandle(h);
        }
        std::vector<EvidenceItem> items;
        evidence_.ExitScan(pid, &items);
        OnEvidence(items);
    }
}

// ======================================================================= summary

void Session::ExternalIndicator(const std::wstring& api, const std::wstring& text, const char* attack, int severity,
                                uint32_t pid)
{
    WbEvent e{};
    e.pid = pid;
    e.time = Now();
    e.flags = WB_F_SUSPICIOUS | WB_F_EVIDENCE;
    e.category = WB_CAT_SANDBOX;
    strncpy_s(e.api, Utf8(api).c_str(), _TRUNCATE);
    if (attack)
        strncpy_s(e.attack, attack, _TRUNCATE);
    wcscpy_s(e.origin, L"controller");
    wcsncpy_s(e.detail, text.c_str(), _TRUNCATE);
    e.detailLen = (uint16_t)wcslen(e.detail);
    OnEvent(e);
    std::lock_guard<std::mutex> lock(mu_);
    // make sure the configured severity wins even without ATT&CK mapping
    std::wstring key = api + L"  " + text.substr(0, 180);
    if (auto it = indicatorIndex_.find(key); it != indicatorIndex_.end() && indicators_[it->second].severity < severity)
        indicators_[it->second].severity = severity;
}

// Authenticode-signed (embedded signature, chain to a trusted root, no revocation lookups) and
// installed in Program Files or Windows. Cached per path.
bool Session::SignedInstalled(const std::wstring& image)
{
    std::wstring path = PrettyPath(image);
    if (path.find(L"\\Program Files") == std::wstring::npos && path.find(L"\\Windows\\") == std::wstring::npos)
        return false;
    if (auto it = signedCache_.find(path); it != signedCache_.end())
        return it->second;
    WINTRUST_FILE_INFO file{sizeof(file)};
    file.pcwszFilePath = path.c_str();
    WINTRUST_DATA wd{sizeof(wd)};
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &file;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const bool ok = WinVerifyTrust(nullptr, &action, &wd) == ERROR_SUCCESS;
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &action, &wd);
    signedCache_[path] = ok;
    return ok;
}

// Network behaviour that only shows over time:
//   beaconing       5+ connections from one process to one destination at a regular interval
//                   (coefficient of variation of the gaps <= 0.25): a C2 poll loop
//   DNS tunnelling  8+ distinct long (16+ chars), high-entropy (3.2+ bits/char) subdomains of one
//                   domain: data encoded into names (exfiltration, DNS C2)
void Session::AnalyzeNetwork()
{
    std::vector<std::tuple<std::wstring, std::string, int, uint32_t>> found;  // text, attack, severity, pid
    {
        std::lock_guard<std::mutex> lock(mu_);
        for (auto& [key, times] : contacts_) {
            if (times.size() < 5)
                continue;
            std::sort(times.begin(), times.end());
            std::vector<double> gaps;
            for (size_t i = 1; i < times.size(); ++i)
                gaps.push_back((double)(times[i] - times[i - 1]) / 1e7);
            double mean = 0, var = 0;
            for (double g : gaps)
                mean += g;
            mean /= (double)gaps.size();
            for (double g : gaps)
                var += (g - mean) * (g - mean);
            const double cv = mean > 0 ? sqrt(var / (double)gaps.size()) / mean : 1;
            if (mean < 0.1 || cv > 0.25)
                continue;
            wchar_t text[400];
            swprintf_s(text, L"%zu connections to %ls every %.1f s (jitter %.0f%%) - a C2 poll loop%ls", times.size(), key.second.c_str(),
                       mean, cv * 100, opts_.sleepCapMs ? L"; sleeps were shortened, the real interval may be longer" : L"");
            found.emplace_back(text, key.second.find(L":443") != std::wstring::npos ? "T1071.001,T1573" : "T1071", 2, key.first);
        }
        std::map<std::wstring, std::set<std::wstring>> bySuffix;  // registrable part -> long random-looking subdomains
        for (const auto& n : dnsNames_) {
            std::wstring name = n;
            for (wchar_t& c : name)
                c = (wchar_t)towlower(c);
            size_t dots = 0, cut = std::wstring::npos;
            for (size_t i = name.size(); i-- > 0;)
                if (name[i] == L'.' && ++dots == 2) {
                    cut = i;
                    break;
                }
            if (cut == std::wstring::npos)
                continue;
            const std::wstring sub = name.substr(0, cut), suffix = name.substr(cut + 1);
            size_t longest = 0, run = 0;
            int counts[128] = {};
            size_t total = 0;
            for (wchar_t c : sub) {
                run = c == L'.' ? 0 : run + 1;
                longest = std::max(longest, run);
                if (c != L'.' && c < 128)
                    ++counts[c], ++total;
            }
            double entropy = 0;
            for (int k : counts)
                if (k)
                    entropy -= (double)k / (double)total * log2((double)k / (double)total);
            if (longest >= 16 && entropy >= 3.2)
                bySuffix[suffix].insert(sub);
        }
        for (const auto& [suffix, subs] : bySuffix)
            if (subs.size() >= 8)
                found.emplace_back(std::to_wstring(subs.size()) + L" long random-looking names under " + suffix + L" (e.g. " + *subs.begin() +
                                       L") - data carried in DNS queries (tunnel / exfiltration)",
                                   "T1071.004,T1048.003", 3, 0u);
    }
    for (const auto& [text, attack, severity, pid] : found)
        ExternalIndicator(severity == 3 ? L"Net.DnsTunnel" : L"Net.Beacon", text, attack.c_str(), severity, pid);
}

// Configurations and hidden indicators in everything collected (config.cpp): indicators, IOCs,
// evidence\configs.json.
void Session::ExtractFromEvidence()
{
    Extraction x = ExtractConfigs(opts_.sessionDir, evidence_.All());
    for (const ExtractedConfig& c : x.configs) {
        std::wstring text = c.family + L" configuration in " + c.source + L":";
        for (const auto& [k, v] : c.fields)
            if (k == L"C2Server" || k == L"BeaconType" || k == L"Port" || k == L"UserAgent")
                text += L" " + k + L"=" + v;
        ExternalIndicator(L"Config.Extracted", text, "T1071.001", 3);
    }
    for (const ExtractedFinding& f : x.findings) {
        if (f.kind == L"hidden-url")
            ExternalIndicator(L"Config.HiddenUrl", L"URL hidden with " + f.detail + L" in " + f.source + L": " + f.value, "T1027", 2);
        else if (f.kind == L"telegram")
            ExternalIndicator(L"Config.Exfil", L"Telegram bot token in " + f.source + L": " + f.value, "T1102.002,T1567", 3);
        else if (f.kind == L"discord")
            ExternalIndicator(L"Config.Exfil", L"Discord webhook in " + f.source + L": " + f.value, "T1102.002,T1567", 3);
        else if (f.kind == L"wallet")
            ExternalIndicator(L"Config.Wallet", f.detail + L" wallet address in " + f.source + L": " + f.value, "T1657", 1);
    }
    std::lock_guard<std::mutex> lock(mu_);
    std::string j = "{\"configs\":[";
    for (size_t i = 0; i < x.configs.size(); ++i) {
        j += std::string(i ? "," : "") + "\n {\"family\":" + JsonStr(x.configs[i].family) + ",\"source\":" + JsonStr(x.configs[i].source) +
             ",\"fields\":{";
        for (size_t k = 0; k < x.configs[i].fields.size(); ++k)
            j += std::string(k ? "," : "") + JsonStr(x.configs[i].fields[k].first) + ":" + JsonStr(x.configs[i].fields[k].second);
        j += "}}";
    }
    j += "\n],\"findings\":[";
    for (size_t i = 0; i < x.findings.size(); ++i) {
        const ExtractedFinding& f = x.findings[i];
        j += std::string(i ? "," : "") + "\n {\"kind\":" + JsonStr(f.kind) + ",\"value\":" + JsonStr(f.value) + ",\"source\":" +
             JsonStr(f.source) + ",\"detail\":" + JsonStr(f.detail) + "}";
        if (f.kind == L"url" || f.kind == L"hidden-url" || f.kind == L"discord") {
            urls_.insert(f.value);
            const size_t s = f.value.find(L"://");
            if (s != std::wstring::npos) {
                std::wstring host = f.value.substr(s + 3);
                host = host.substr(0, host.find_first_of(L":/?#"));
                if (!host.empty() && !iswdigit(host[0]))
                    domains_.insert(host);
            }
        } else if (f.kind == L"endpoint") {
            ips_.insert(f.value);
        }
    }
    j += "\n]}\n";
    WriteWholeFile(opts_.sessionDir + L"\\evidence\\configs.json", j.data(), j.size());
    extraction_ = std::move(x);
}

void Session::Finish(const std::wstring& samplePath, const std::wstring& sampleSha, DWORD exitCode, bool killed)
{
    if (!droppedCollected_) {
        std::vector<EvidenceItem> files;
        evidence_.CollectDroppedFiles(&files);
    }
    ExtractFromEvidence();
    AnalyzeNetwork();

    int score = 0;
    {
        std::lock_guard<std::mutex> lock(mu_);
        for (const Indicator& ind : indicators_)
            score += ind.severity >= 3 ? 12 : ind.severity == 2 ? 4 : 1;
    }
    if (score > 100)
        score = 100;
    const std::wstring verdict = score >= 50 ? L"malicious behaviour" : score >= 20 ? L"suspicious" : score > 0 ? L"low risk" : L"no indicators";
    PrintSummary(score, verdict);
    WriteReports(samplePath, sampleSha, exitCode, killed, score, verdict);
}

