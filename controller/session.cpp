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
#include <stdio.h>
#include <algorithm>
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

// Pulls "http://host/path" out of a FakeNet.HTTP detail.
std::wstring ExtractUrl(const std::wstring& d)
{
    size_t p = d.find(L"http://");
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

    if (_wfopen_s(&jsonl_, opts_.jsonlPath.c_str(), L"wb") != 0 || !jsonl_) {
        *error = L"cannot create log file " + opts_.jsonlPath;
        return false;
    }
    setvbuf(jsonl_, nullptr, _IOFBF, 1 << 20);  // flushed by Flush() a few times a second

    if (!opts_.rulesPath.empty()) {
        std::wstring err;
        if (!rules_.Load(opts_.rulesPath, &err)) {
            *error = L"rules: " + err;
            return false;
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
    WriteConsoleLine(L"[winbox] " + text, kBold);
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

    WriteConsoleLine(L"[winbox] sensor attached: pid " + std::to_wstring(pid) + L" (parent " +
                         std::to_wstring(hello.ppid) + L") " + PrettyPath(p.image), kBold);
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

void Session::OnDisconnect(uint32_t pid)
{
    std::lock_guard<std::mutex> lock(mu_);
    procs_[pid].disconnected = true;
    WriteJson("{\"type\":\"detach\",\"time\":\"" + IsoTime(Now()) + "\",\"pid\":" + std::to_string(pid) + "}");
}

void Session::OnEvidence(const std::vector<EvidenceItem>& items)
{
    for (const EvidenceItem& it : items) {
        if (it.kind == L"file")
            continue;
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
        d += L" size=" + std::to_wstring(it.size) + L" sha256=" + it.sha256 + L" -> " + it.path;
        if (it.pe) {
            d += L" [PE image in memory]";
            e.flags |= WB_F_SUSPICIOUS;
            strcpy_s(e.attack, "T1620");
        }
        if (!it.note.empty()) {
            d += L" [" + it.note + L"]";
            e.flags |= WB_F_SUSPICIOUS;
            if (it.note.find(L"no file on disk") != std::wstring::npos)
                strcpy_s(e.attack, "T1055.013");
            else if (it.note.find(L"differ from the file") != std::wstring::npos)
                strcpy_s(e.attack, "T1055");
        }
        wcsncpy_s(e.detail, d.c_str(), _TRUNCATE);
        e.detailLen = (uint16_t)wcslen(e.detail);
        OnEvent(e);
    }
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

void Session::OnEvent(const WbEvent& e)
{
    const std::wstring detail = e.detail;
    const std::wstring origin = e.origin;
    const std::wstring attack = Widen(e.attack);
    const bool ok = e.status >= 0;
    std::vector<const Rule*> matched;
    rules_.Match(e, &matched);

    std::lock_guard<std::mutex> lock(mu_);
    ++totalEvents_;
    apiCounts_[e.api]++;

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
            if (path.find(L"\\Device\\ConDrv") == std::wstring::npos && path.rfind(L"<", 0) != 0)
                filesWritten_.insert(PrettyPath(path));
        } else if (strcmp(api, "NtDeleteFile") == 0 || strcmp(api, "NtSetInformationFile.Delete") == 0) {
            filesDeleted_.insert(PrettyPath(Before(detail, L" [")));
        } else if (strcmp(api, "NtSetInformationFile.Rename") == 0) {
            filesRenamed_.insert(PrettyPath(Before(detail, L" [")));
        } else if (strcmp(api, "NtSetValueKey") == 0) {
            regSet_.insert(Before(detail, L" ["));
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
        if (!name.empty() && name != L"(null)")
            domains_.insert(name);
    }
    if (StartsWith(api, "FakeNet.")) {
        simulated_.insert(Widen(api + 8) + L"  " + detail);
        if (std::wstring url = ExtractUrl(detail); !url.empty())
            urls_.insert(url);
        if (strcmp(api, "FakeNet.TLS") == 0)
            if (size_t p = detail.find(L"SNI="); p != std::wstring::npos)
                domains_.insert(Before(detail.substr(p + 4), L" "));
    }
    if (StartsWith(api, "AFD.Connect") || StartsWith(api, "AFD.Bind") || StartsWith(api, "AFD.SendTo")) {
        network_.insert(Widen(api) + L" " + Before(detail, L" [") + L" -> " + StatusText(e.status));
        std::wstring ep = Before(Before(detail, L" ("), L" [");
        if (StartsWith(api, "AFD.SendTo") && ep.rfind(L"udp ", 0) == 0)
            ep = ep.substr(4);
        if (!ep.empty() && ep[0] != L'<' && ep.rfind(L"127.", 0) != 0)
            ips_.insert(ep);
    }
    if (e.category == WB_CAT_SCRIPT && strcmp(api, "Evidence.Script") != 0)
        scripts_.insert(detail.substr(0, 160));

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

    wchar_t prefix[96];
    swprintf_s(prefix, L"%ls %6u %ls  ", LocalTime(e.time).c_str(), e.pid, CatName(e.category));
    std::wstring line = prefix;
    line += Widen(api);
    line += L"  ";
    line += PrettyPath(detail);
    if (!(e.flags & WB_F_PRECALL) && e.category != WB_CAT_IMAGE && e.category != WB_CAT_SANDBOX && !(e.flags & WB_F_EVIDENCE))
        line += L"  -> " + StatusText(e.status);
    if (e.category != WB_CAT_IMAGE && e.category != WB_CAT_SANDBOX)
        line += L"  @" + origin;
    for (const Rule* r : matched)
        line += L"  {rule: " + r->name + L"}";
    if (!allAttack.empty() && severity > 0)
        line += L"  <" + allAttack + L">";

    const char* color = CatColor(e.category);
    if (e.flags & WB_F_MODIFIED)
        color = kYellow;
    if (severity >= 2 || (e.flags & WB_F_UNBACKED))
        color = kRed;
    else if (severity == 1)
        color = kYellow;
    else if (!ok && e.category != WB_CAT_SANDBOX)
        color = kDim;
    WriteConsoleLine(line, color);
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

void Session::PrintTree(uint32_t pid, int depth, std::set<uint32_t>& printed)
{
    if (!printed.insert(pid).second)
        return;
    const Proc& p = procs_[pid];
    std::wstring line(2 + depth * 2, L' ');
    line += std::to_wstring(pid) + L"  " + (p.image.empty() ? L"?" : PrettyPath(p.image));
    if (!p.instrumented)
        line += L"  (not instrumented)";
    WriteConsoleLine(line, p.instrumented ? "" : kDim);
    for (auto& [cpid, c] : procs_)
        if (c.ppid == pid && cpid != pid)
            PrintTree(cpid, depth + 1, printed);
}

void Session::ExternalIndicator(const std::wstring& api, const std::wstring& text, const char* attack, int severity)
{
    WbEvent e{};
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

void Session::Finish(const std::wstring& samplePath, const std::wstring& sampleSha, DWORD exitCode, bool killed)
{
    if (!droppedCollected_) {
        std::vector<EvidenceItem> files;
        evidence_.CollectDroppedFiles(&files);
    }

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

void Session::PrintSummary(int score, const std::wstring& verdict)
{
    std::lock_guard<std::mutex> lock(mu_);
    auto section = [&](const wchar_t* title, const std::set<std::wstring>& items, size_t max = 40) {
        if (items.empty())
            return;
        WriteConsoleLine(std::wstring(L"\n") + title + L" (" + std::to_wstring(items.size()) + L")", kBold);
        size_t i = 0;
        for (const auto& s : items) {
            if (i++ == max) {
                WriteConsoleLine(L"  ...", kDim);
                break;
            }
            WriteConsoleLine(L"  " + PrettyPath(s), "");
        }
    };

    WriteConsoleLine(L"\n================ WinBox behaviour summary ================", kBold);
    WriteConsoleLine(L"verdict: " + verdict + L"   (score " + std::to_wstring(score) + L"/100, " +
                         std::to_wstring(indicators_.size()) + L" indicators)",
                     score >= 50 ? kRed : score >= 20 ? kYellow : kGreen);
    WriteConsoleLine(L"events:  " + std::to_wstring(totalEvents_) + (rejected_ ? L"   rejected messages: " + std::to_wstring(rejected_) : L""), "");
    WriteConsoleLine(L"session: " + opts_.sessionDir + L"   (report.html, report.json, events.jsonl, evidence\\, fs\\)", "");

    WriteConsoleLine(L"\nProcess tree", kBold);
    std::set<uint32_t> printed;
    for (auto& [pid, p] : procs_)
        if (!procs_.count(p.ppid) || p.ppid == pid)
            PrintTree(pid, 0, printed);

    section(L"Files written", filesWritten_);
    section(L"Files deleted (contents preserved in the session)", filesDeleted_);
    section(L"Files renamed", filesRenamed_);
    section(L"Registry values set", regSet_);
    section(L"Registry deleted", regDeleted_);
    section(L"DNS lookups", dns_);
    section(L"Simulated network (what the sample sent to the fake internet)", simulated_);
    section(L"Network", network_);
    section(L"Named mutexes", mutexes_);
    section(L"Script content (AMSI)", scripts_, 20);

    const std::vector<EvidenceItem> ev = evidence_.All();
    size_t mem = 0, scr = 0, fil = 0;
    for (const auto& it : ev)
        (it.kind == L"memory" ? mem : it.kind == L"script" ? scr : fil)++;
    if (!ev.empty()) {
        WriteConsoleLine(L"\nEvidence (" + std::to_wstring(mem) + L" memory dumps, " + std::to_wstring(scr) +
                             L" script captures, " + std::to_wstring(fil) + L" files)", kBold);
        size_t shown = 0;
        for (const auto& it : ev) {
            if (it.kind == L"file" && !it.pe)
                continue;
            if (shown++ == 30) {
                WriteConsoleLine(L"  ... see report.html", kDim);
                break;
            }
            std::wstring line = L"  " + it.path + L"  " + it.sha256.substr(0, 16) + L"..  " + std::to_wstring(it.size) + L" bytes";
            if (it.pe)
                line += L"  PE";
            if (it.kind == L"file")
                line += L"  (" + it.note + L")";
            WriteConsoleLine(line, it.pe ? kYellow : "");
        }
    }

    if (!indicators_.empty()) {
        std::vector<const Indicator*> sorted;
        for (const auto& ind : indicators_)
            sorted.push_back(&ind);
        std::stable_sort(sorted.begin(), sorted.end(), [](const Indicator* a, const Indicator* b) { return a->severity > b->severity; });
        WriteConsoleLine(L"\nIndicators (" + std::to_wstring(indicators_.size()) + L")", kBold);
        size_t i = 0;
        for (const Indicator* ind : sorted) {
            if (i++ == 60) {
                WriteConsoleLine(L"  ... see report.html", kDim);
                break;
            }
            wchar_t sev[16];
            swprintf_s(sev, L"%-6ls", SeverityName(ind->severity));
            std::wstring line = L"  " + std::wstring(sev) + L" [" + std::to_wstring(ind->pid) + L"] " + PrettyPath(ind->text);
            if (!ind->attack.empty())
                line += L"  <" + ind->attack + L">";
            if (ind->count > 1)
                line += L"  (x" + std::to_wstring(ind->count) + L")";
            WriteConsoleLine(line, ind->severity >= 3 ? kRed : ind->severity == 2 ? kYellow : "");
        }
    }

    std::vector<std::pair<uint64_t, std::string>> top;
    for (auto& [api, n] : apiCounts_)
        top.push_back({n, api});
    std::sort(top.rbegin(), top.rend());
    WriteConsoleLine(L"\nCall counts (top 30)", kBold);
    std::wstring row;
    for (size_t i = 0; i < top.size() && i < 30; ++i) {
        wchar_t cell[80];
        swprintf_s(cell, L"  %-30hs %7llu", top[i].second.c_str(), (unsigned long long)top[i].first);
        row += cell;
        if (i % 2 == 1 || i + 1 == top.size() || i == 29) {
            WriteConsoleLine(row, "");
            row.clear();
        }
    }
}
