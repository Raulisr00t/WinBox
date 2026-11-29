// session.cpp
#include "session.h"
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
const char* kBold    = "\x1b[1m";

std::string Utf8(const std::wstring& w)
{
    if (w.empty())
        return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

std::wstring Wide(const char* s)
{
    std::wstring w;
    while (*s)
        w += (wchar_t)(unsigned char)*s++;
    return w;
}

std::string JsonStr(const std::wstring& w)
{
    std::string in = Utf8(w), out = "\"";
    for (unsigned char c : in) {
        switch (c) {
        case '"':  out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                char b[8];
                snprintf(b, sizeof(b), "\\u%04x", c);
                out += b;
            } else {
                out += (char)c;
            }
        }
    }
    return out + "\"";
}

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
    static const wchar_t* const k[] = {L"BOX ", L"FILE", L"REG ", L"PROC", L"MEM ", L"NET ", L"SYS ", L"IMG "};
    return c < _countof(k) ? k[c] : L"?   ";
}

const char* CatColor(uint16_t c)
{
    switch (c) {
    case WB_CAT_FILE:  return kCyan;
    case WB_CAT_REG:   return kGreen;
    case WB_CAT_PROC:  return kMagenta;
    case WB_CAT_MEM:   return kYellow;
    case WB_CAT_NET:   return kBold;
    case WB_CAT_IMAGE: return kDim;
    default:           return "";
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
    if (e.flags & (WB_F_SUSPICIOUS | WB_F_UNBACKED | WB_F_REMOTE | WB_F_BLOCKED))
        return false;
    if (strcmp(e.api, "NtWriteFile") == 0 && wcsncmp(e.detail, L"<console>", 9) == 0)
        return true;
    static const char* const kNoisy[] = {"ImageLoad", "ImageUnload", "NtOpenKey", "NtOpenKeyEx", "NtQueryValueKey",
                                         "NtQueryAttributesFile", "NtQueryFullAttributesFile", "NtOpenFile",
                                         "NtReadFile", "NtCreateKey"};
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
    return (e.flags & (WB_F_SUSPICIOUS | WB_F_UNBACKED | WB_F_BLOCKED)) != 0;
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

    HANDLE first = CreateNamedPipeW(WB_PIPE_NAME, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                    PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                                    PIPE_UNLIMITED_INSTANCES, 64 * 1024, 64 * 1024, 0, sa_);
    if (first == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        *error = e == ERROR_ACCESS_DENIED ? L"another WinBox session is already running"
                                          : L"CreateNamedPipe failed, error " + std::to_wstring(e);
        return false;
    }
    std::thread(&Session::AcceptLoop, this, first).detach();
    return true;
}

void Session::Close()
{
    std::lock_guard<std::mutex> lock(mu_);
    if (jsonl_) {
        fclose(jsonl_);
        jsonl_ = nullptr;
    }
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
        // Next instance; sensors that connect in the gap get ERROR_PIPE_BUSY and wait for it.
        while ((pipe = CreateNamedPipeW(WB_PIPE_NAME, PIPE_ACCESS_DUPLEX,
                                        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                                        PIPE_UNLIMITED_INSTANCES, 64 * 1024, 64 * 1024, 0, sa_)) == INVALID_HANDLE_VALUE)
            Sleep(200);
    }
}

void Session::ClientLoop(HANDLE pipe)
{
    std::vector<BYTE> buf(16 * 1024);
    uint32_t pid = 0;
    for (;;) {
        DWORD n = 0;
        if (!ReadFile(pipe, buf.data(), (DWORD)buf.size(), &n, nullptr))
            break;
        if (n < sizeof(WbHeader))
            continue;
        const auto* h = (const WbHeader*)buf.data();
        if (h->version != WB_PROTOCOL_VERSION)
            break;
        if (h->kind == WB_MSG_HELLO && n == sizeof(WbHello)) {
            const auto* hello = (const WbHello*)buf.data();
            pid = hello->pid;
            WbConfig cfg{};
            cfg.h = {sizeof(WbConfig), WB_MSG_CONFIG, WB_PROTOCOL_VERSION};
            cfg.flags = opts_.configFlags;
            cfg.sleepCapMs = opts_.sleepCapMs;
            cfg.netPolicy = opts_.netPolicy;
            cfg.dnsPolicy = opts_.dnsPolicy;
            wcsncpy_s(cfg.sessionDir, opts_.sessionDir.c_str(), _TRUNCATE);
            wcsncpy_s(cfg.regRoot, opts_.regRoot.c_str(), _TRUNCATE);
            DWORD w = 0;
            WriteFile(pipe, &cfg, sizeof(cfg), &w, nullptr);
            seen_++;
            OnHello(*hello);
        } else if (h->kind == WB_MSG_EVENT && n == sizeof(WbEvent)) {
            OnEvent(*(const WbEvent*)buf.data());
        } else if (h->kind == WB_MSG_NETREQ && n == sizeof(WbNetRequest)) {
            WbNetReply reply = OnNetRequest(*(const WbNetRequest*)buf.data());
            DWORD w = 0;
            WriteFile(pipe, &reply, sizeof(reply), &w, nullptr);
        } else if (h->kind == WB_MSG_FAKENET_HELLO && n == sizeof(WbFakeNetHello)) {
            const auto* hello = (const WbFakeNetHello*)buf.data();
            {
                std::lock_guard<std::mutex> lock(netMu_);
                memcpy(fnPorts_, hello->ports, sizeof(fnPorts_));
            }
            if (fakenetCtrl_ != INVALID_HANDLE_VALUE)
                fakenetReady_ = true;
            Note(L"fake internet ready (winbox_fakenet pid " + std::to_wstring(hello->pid) + L")");
        } else if (h->kind == WB_MSG_FAKENET_CTRL) {
            // We only ever write MAP messages on this connection. A pending read here would
            // serialise with those writes, so this thread stops reading and parks.
            {
                std::lock_guard<std::mutex> lock(netMu_);
                fakenetCtrl_ = pipe;
            }
            if (fnPorts_[WB_FN_TCP4][0])
                fakenetReady_ = true;
            connected_--;
            Sleep(INFINITE);
        } else if (h->kind == WB_MSG_FAKENET_LOG && n == sizeof(WbFakeNetLog)) {
            OnFakeNetLog(*(const WbFakeNetLog*)buf.data());
        }
    }
    if (pid)
        OnDisconnect(pid);
    DisconnectNamedPipe(pipe);
    CloseHandle(pipe);
    connected_--;
}

// ======================================================================= output

void Session::WriteConsoleLine(const std::wstring& line, const char* color)
{
    std::wstring text;
    if (vt_ && color && *color)
        text = Wide(color) + line + Wide(kReset) + L"\n";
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
        fflush(jsonl_);
    }
}

void Session::Note(const std::wstring& text)
{
    std::lock_guard<std::mutex> lock(mu_);
    WriteConsoleLine(L"[winbox] " + text, kBold);
    WriteJson("{\"type\":\"note\",\"text\":" + JsonStr(text) + "}");
}

// ======================================================================= sensor messages

void Session::OnHello(const WbHello& hello)
{
    std::lock_guard<std::mutex> lock(mu_);
    Proc& p = procs_[hello.pid];
    p.ppid = hello.ppid;
    p.image = hello.image;
    p.cmdline = hello.cmdline;
    p.instrumented = true;

    WriteConsoleLine(L"[winbox] sensor attached: pid " + std::to_wstring(hello.pid) + L" (parent " +
                         std::to_wstring(hello.ppid) + L") " + p.image, kBold);
    WriteJson("{\"type\":\"process\",\"pid\":" + std::to_string(hello.pid) + ",\"ppid\":" + std::to_string(hello.ppid) +
              ",\"image\":" + JsonStr(p.image) + ",\"cmdline\":" + JsonStr(p.cmdline) + "}");
}

WbNetReply Session::OnNetRequest(const WbNetRequest& req)
{
    WbNetReply reply{};
    reply.h = {sizeof(reply), WB_MSG_NETREPLY, WB_PROTOCOL_VERSION};
    if (!fakenetReady_)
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
    map.requesterPid = req.pid;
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

void Session::OnFakeNetLog(const WbFakeNetLog& log)
{
    WbEvent e{};
    e.h = {sizeof(WbEvent), WB_MSG_EVENT, WB_PROTOCOL_VERSION};
    e.pid = log.requesterPid;
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    e.time = ((int64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    e.flags = log.flags;
    e.category = WB_CAT_NET;
    strncpy_s(e.api, log.api, _TRUNCATE);
    wcscpy_s(e.origin, L"fakenet");
    wcsncpy_s(e.detail, log.text, _TRUNCATE);
    OnEvent(e);
}

void Session::OnDisconnect(uint32_t pid)
{
    std::lock_guard<std::mutex> lock(mu_);
    procs_[pid].disconnected = true;
    WriteJson("{\"type\":\"detach\",\"pid\":" + std::to_string(pid) + "}");
}

void Session::OnEvent(const WbEvent& e)
{
    const std::wstring detail = e.detail;
    const std::wstring origin = e.origin;
    const bool ok = e.status >= 0;

    std::lock_guard<std::mutex> lock(mu_);
    ++totalEvents_;
    apiCounts_[e.api]++;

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
    char head[256];
    snprintf(head, sizeof(head), "{\"type\":\"event\",\"seq\":%llu,\"pid\":%u,\"tid\":%u,\"cat\":%u,\"api\":\"%s\","
             "\"status\":\"0x%08X\",\"target_pid\":%u,\"caller\":\"0x%llx\",",
             (unsigned long long)e.seq, e.pid, e.tid, e.category, e.api, (uint32_t)e.status, e.targetPid,
             (unsigned long long)e.caller);
    WriteJson(std::string(head) + "\"time\":\"" + IsoTime(e.time) + "\",\"flags\":[" + flags + "],\"origin\":" +
              JsonStr(origin) + ",\"detail\":" + JsonStr(detail) + "}");

    // ---- summary
    const char* api = e.api;
    if (ok) {
        if (strcmp(api, "NtWriteFile") == 0) {
            std::wstring path = Before(detail, L" len=");
            if (path.find(L"\\Device\\ConDrv") == std::wstring::npos && path.rfind(L"<", 0) != 0)
                filesWritten_.insert(PrettyPath(path));
        } else if (strcmp(api, "NtDeleteFile") == 0 || strcmp(api, "NtSetInformationFile.Delete") == 0) {
            filesDeleted_.insert(PrettyPath(detail));
        } else if (strcmp(api, "NtSetInformationFile.Rename") == 0) {
            filesRenamed_.insert(PrettyPath(detail));
        } else if (strcmp(api, "NtSetValueKey") == 0) {
            regSet_.insert(detail);
        } else if (strcmp(api, "NtDeleteKey") == 0 || strcmp(api, "NtDeleteValueKey") == 0) {
            regDeleted_.insert(detail);
        } else if (strcmp(api, "NtCreateMutant") == 0) {
            mutexes_.insert(detail);
        } else if (strcmp(api, "NtCreateUserProcess") == 0 && e.targetPid) {
            Proc& child = procs_[e.targetPid];
            child.ppid = e.pid;
            if (child.image.empty())
                child.image = Before(detail, L" cmd=");
        }
    }
    if (StartsWith(api, "DNS."))
        dns_.insert(detail);
    if (StartsWith(api, "FakeNet."))
        simulated_.insert(Wide(api + 8) + L"  " + detail);
    if (StartsWith(api, "AFD.Connect") || StartsWith(api, "AFD.Bind") || StartsWith(api, "AFD.SendTo"))
        network_.insert(Wide(api) + L" " + detail + L" -> " + StatusText(e.status));

    if ((e.flags & (WB_F_SUSPICIOUS | WB_F_UNBACKED | WB_F_BLOCKED)) && !(e.flags & WB_F_INTERNAL)) {
        std::wstring key = Wide(api) + L"  " + detail.substr(0, 180);
        if (e.flags & WB_F_UNBACKED)
            key += L"  <- called from " + origin;
        auto it = indicatorIndex_.find(key);
        if (it == indicatorIndex_.end()) {
            indicatorIndex_[key] = indicators_.size();
            indicators_.push_back({key, e.pid, 1});
        } else {
            indicators_[it->second].count++;
        }
    }

    // ---- console
    if (opts_.console == ConsoleMode::Quiet && !IsImportant(e))
        return;
    if (opts_.console == ConsoleMode::Default && IsNoisy(e))
        return;

    wchar_t prefix[96];
    swprintf_s(prefix, L"%ls %6u %ls  ", LocalTime(e.time).c_str(), e.pid, CatName(e.category));
    std::wstring line = prefix;
    line += Wide(api);
    line += L"  ";
    line += PrettyPath(detail);
    if (!(e.flags & WB_F_PRECALL) && e.category != WB_CAT_IMAGE && e.category != WB_CAT_SANDBOX)
        line += L"  -> " + StatusText(e.status);
    if (e.category != WB_CAT_IMAGE && e.category != WB_CAT_SANDBOX)
        line += L"  @" + origin;

    const char* color = CatColor(e.category);
    if (e.flags & WB_F_MODIFIED)
        color = kYellow;
    if (e.flags & (WB_F_SUSPICIOUS | WB_F_UNBACKED))
        color = kRed;
    else if (!ok && e.category != WB_CAT_SANDBOX)
        color = kDim;
    WriteConsoleLine(line, color);
}

// ======================================================================= summary

void Session::PrintTree(uint32_t pid, int depth, std::set<uint32_t>& printed)
{
    if (!printed.insert(pid).second)
        return;
    const Proc& p = procs_[pid];
    std::wstring line(2 + depth * 2, L' ');
    line += std::to_wstring(pid) + L"  " + (p.image.empty() ? L"?" : p.image);
    if (!p.instrumented)
        line += L"  (not instrumented)";
    WriteConsoleLine(line, p.instrumented ? "" : kDim);
    for (auto& [cpid, c] : procs_)
        if (c.ppid == pid && cpid != pid)
            PrintTree(cpid, depth + 1, printed);
}

void Session::PrintSummary()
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
            WriteConsoleLine(L"  " + s, "");
        }
    };

    WriteConsoleLine(L"\n================ WinBox behaviour summary ================", kBold);
    WriteConsoleLine(L"events: " + std::to_wstring(totalEvents_) + L"    log: " + opts_.jsonlPath, "");
    if (opts_.configFlags & WB_CFG_ISOLATE_FS)
        WriteConsoleLine(L"sandboxed files:    " + opts_.sessionDir + L"\\fs   (deletions: " + opts_.sessionDir + L"\\deleted)", "");
    if (opts_.configFlags & WB_CFG_ISOLATE_REG)
        WriteConsoleLine(L"sandboxed registry: " + opts_.regRoot, "");

    WriteConsoleLine(L"\nProcess tree", kBold);
    std::set<uint32_t> printed;
    for (auto& [pid, p] : procs_)
        if (!procs_.count(p.ppid) || p.ppid == pid)
            PrintTree(pid, 0, printed);

    section(L"Files written", filesWritten_);
    section(L"Files deleted", filesDeleted_);
    section(L"Files renamed", filesRenamed_);
    section(L"Registry values set", regSet_);
    section(L"Registry deleted", regDeleted_);
    section(L"DNS lookups", dns_);
    section(L"Simulated network (what the sample sent to the fake internet)", simulated_);
    section(L"Network", network_);
    section(L"Named mutexes", mutexes_);

    if (!indicators_.empty()) {
        WriteConsoleLine(L"\nIndicators (" + std::to_wstring(indicators_.size()) + L")", kBold);
        size_t i = 0;
        for (const auto& ind : indicators_) {
            if (i++ == 60) {
                WriteConsoleLine(L"  ... see log", kDim);
                break;
            }
            std::wstring line = L"  [" + std::to_wstring(ind.pid) + L"] " + PrettyPath(ind.text);
            if (ind.count > 1)
                line += L"  (x" + std::to_wstring(ind.count) + L")";
            WriteConsoleLine(line, kRed);
        }
    }

    std::vector<std::pair<uint64_t, std::string>> top;
    for (auto& [api, n] : apiCounts_)
        top.push_back({n, api});
    std::sort(top.rbegin(), top.rend());
    WriteConsoleLine(L"\nCall counts", kBold);
    std::wstring row;
    for (size_t i = 0; i < top.size(); ++i) {
        wchar_t cell[80];
        swprintf_s(cell, L"  %-30hs %7llu", top[i].second.c_str(), (unsigned long long)top[i].first);
        row += cell;
        if (i % 2 == 1 || i + 1 == top.size()) {
            WriteConsoleLine(row, "");
            row.clear();
        }
    }
}
