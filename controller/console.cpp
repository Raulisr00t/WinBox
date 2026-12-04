// console.cpp - how WinBox looks in the terminal.
//
//   â•­â”€ WinBox sandbox â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â•®   banner: what runs where
//   â€¼ 12:01:31  4321  FILE  write file      ~\AppData\...\stage2.exe  144 KB  PE file written  sandboxed
//     12:01:31  4321  NET   http request    GET http://update.example.com/stage2.exe -> 200
//   â•â•â• summary â•â•â•                                       verdict, score bar, aligned sections
//
// Everything is fitted to the window width; colours need a VT-capable console (Windows 10+),
// otherwise plain text is written. The full detail of every event stays in events.jsonl and
// report.html - the terminal shows the readable short form.
#include "session.h"
#include "util.h"
#include <algorithm>
#include <regex>

namespace {

const char* kReset   = "\x1b[0m";
const char* kDim     = "\x1b[90m";
const char* kRed     = "\x1b[91m";
const char* kYellow  = "\x1b[93m";
const char* kGreen   = "\x1b[92m";
const char* kCyan    = "\x1b[96m";
const char* kBlue    = "\x1b[94m";
const char* kMagenta = "\x1b[95m";
const char* kWhite   = "\x1b[97m";
const char* kBold    = "\x1b[1m";
const char* kRedBg   = "\x1b[41;97m";
const char* kYelBg   = "\x1b[43;30m";
const char* kGrnBg   = "\x1b[42;30m";

int ConsoleWidth(HANDLE out)
{
    CONSOLE_SCREEN_BUFFER_INFO info;
    if (GetConsoleScreenBufferInfo(out, &info)) {
        const int w = info.srWindow.Right - info.srWindow.Left + 1;
        if (w >= 60)
            return w;
    }
    return 140;
}

const wchar_t* CatLabel(uint16_t c)
{
    static const wchar_t* const k[] = {L"BOX ", L"FILE", L"REG ", L"PROC", L"MEM ", L"NET ", L"SYS ", L"DLL ", L"UI  ", L"RPC ", L"SCPT"};
    return c < _countof(k) ? k[c] : L"?   ";
}

const char* CatColor(uint16_t c)
{
    switch (c) {
    case WB_CAT_FILE:   return kCyan;
    case WB_CAT_REG:    return kGreen;
    case WB_CAT_PROC:   return kMagenta;
    case WB_CAT_MEM:    return kYellow;
    case WB_CAT_NET:    return kBlue;
    case WB_CAT_SCRIPT: return kBlue;
    case WB_CAT_UI:     return kMagenta;
    case WB_CAT_RPC:    return kCyan;
    default:            return kDim;
    }
}

const wchar_t* StatusShort(int32_t st)
{
    switch ((uint32_t)st) {
    case 0xC0000022: return L"access denied";
    case 0xC0000034: return L"not found";
    case 0xC000003A: return L"path not found";
    case 0xC0000035: return L"already exists";
    case 0xC0000043: return L"in use";
    case 0xC000000D: return L"invalid parameter";
    case 0xC0000008: return L"invalid handle";
    case 0xC000023C: return L"network unreachable";
    case 0xC0000236: return L"connection refused";
    case 0x80070005: return L"access denied";
    case 0xC0000142: return L"start-up failed";
    default:         return nullptr;
    }
}

std::wstring Hex32(uint32_t v)
{
    wchar_t b[16];
    swprintf_s(b, L"0x%08X", v);
    return b;
}

// What happened, in words.
std::wstring Action(const char* api, const std::wstring& d)
{
    struct M { const char* api; const wchar_t* text; };
    static const M k[] = {
        {"NtOpenFile", L"open file"}, {"NtWriteFile", L"write file"}, {"NtReadFile", L"read file"},
        {"NtDeleteFile", L"delete file"}, {"NtSetInformationFile.Delete", L"delete file"},
        {"NtClose.DeleteOnClose", L"delete file"}, {"NtSetInformationFile.Rename", L"rename file"},
        {"NtSetInformationFile.Basic", L"change file times"}, {"NtQueryAttributesFile", L"check file"},
        {"NtQueryFullAttributesFile", L"check file"}, {"NtCreateKey", L"open/create key"}, {"NtOpenKey", L"open key"},
        {"NtOpenKeyEx", L"open key"}, {"NtSetValueKey", L"set value"}, {"NtQueryValueKey", L"read value"},
        {"NtDeleteKey", L"delete key"}, {"NtDeleteValueKey", L"delete value"}, {"NtCreateUserProcess", L"start process"},
        {"NtCreateProcessEx", L"build process"}, {"NtOpenProcess", L"open process"}, {"NtCreateThreadEx", L"create thread"},
        {"NtQueueApcThread", L"queue APC"}, {"NtSetContextThread", L"set thread context"}, {"NtResumeThread", L"resume thread"},
        {"NtAllocateVirtualMemory", L"allocate memory"}, {"NtProtectVirtualMemory", L"change protection"},
        {"NtWriteVirtualMemory", L"write memory"}, {"NtReadVirtualMemory", L"read memory"},
        {"NtMapViewOfSection", L"map section"}, {"NtUnmapViewOfSection", L"unmap section"},
        {"NtCreateSection", L"create section"}, {"NtOpenSection", L"open section"}, {"NtDelayExecution", L"sleep"},
        {"NtWaitForSingleObject", L"wait"}, {"NtWaitForMultipleObjects", L"wait"}, {"NtSignalAndWaitForSingleObject", L"wait"},
        {"NtSetTimer", L"set timer"}, {"NtSetTimer2", L"set timer"}, {"NtQuerySystemInformation", L"query system"},
        {"NtQueryInformationProcess", L"query process"}, {"NtSetInformationProcess", L"set process option"},
        {"NtSetInformationThread", L"set thread option"}, {"NtLoadDriver", L"load driver"},
        {"NtCreateMutant", L"create mutex"}, {"NtOpenMutant", L"open mutex"}, {"NtCreateTransaction", L"TxF transaction"},
        {"AFD.Connect", L"connect"}, {"AFD.Bind", L"bind socket"}, {"AFD.SendTo", L"send datagram"}, {"AFD.Send", L"send data"},
        {"FakeNet.HTTP", L"http request"}, {"FakeNet.DNS", L"dns query"}, {"FakeNet.TLS", L"tls handshake"},
        {"FakeNet.TCP", L"tcp data"}, {"FakeNet.UDP", L"udp data"}, {"Syscall.Direct", L"direct syscall"},
        {"Syscall.Indirect", L"indirect syscall"}, {"Syscall.FromUnbacked", L"syscall from shellcode"},
        {"Hook.Tampered", L"unhooking"}, {"Monitor.CallbackRemoved", L"monitor removed"},
        {"AMSI.ScanBuffer", L"script (AMSI)"}, {"AMSI.ScanString", L"script (AMSI)"}, {"Evidence.Memory", L"memory saved"},
        {"Evidence.Script", L"script saved"}, {"RPC.Call", L"rpc call"}, {"COM.CoCreateInstance", L"COM object"},
        {"COM.CoCreateInstanceEx", L"COM object"}, {"COM.CoGetClassObject", L"COM object"}, {"COM.CoGetObject", L"COM moniker"},
        {"NtUserSetWindowsHookEx", L"windows hook"}, {"NtUserGetAsyncKeyState", L"key polling"},
        {"NtUserGetClipboardData", L"read clipboard"}, {"NtUserFindWindowEx", L"find window"},
        {"NtGdiBitBlt", L"screen capture"}, {"NtUserBlockInput", L"block input"},
        {"NtUserRegisterRawInputDevices", L"raw input"}, {"ImageLoad", L"load dll"}, {"ImageUnload", L"unload dll"},
        {"Trace.Summary", L"syscall summary"}, {"YARA.Match", L"YARA match"}, {"sensor", L"sensor"},
    };
    if (strcmp(api, "NtCreateFile") == 0) {
        if (d.find(L"disp=CREATE ") != std::wstring::npos || d.find(L"disp=OVERWRITE") != std::wstring::npos ||
            d.find(L"disp=SUPERSEDE") != std::wstring::npos)
            return L"create file";
        return L"open file";
    }
    if (strcmp(api, "NtTerminateProcess") == 0)
        return d.find(L"(self)") != std::wstring::npos ? L"exit" : L"kill process";
    if (strncmp(api, "DNS.", 4) == 0)
        return L"dns lookup";
    for (const M& m : k)
        if (strcmp(api, m.api) == 0)
            return m.text;
    return Widen(api);
}

// The readable part of an event's detail: bracketed tags pulled out, internal fields dropped,
// well-known folders shortened.
struct Shortener {
    std::wstring profile, packages, work;
    std::wstring operator()(std::wstring s) const
    {
        for (size_t p; (p = s.find(L"\\??\\")) != std::wstring::npos;)
            s.erase(p, 4);
        auto replaceAll = [&](const std::wstring& from, const std::wstring& to) {
            if (from.empty())
                return;
            for (size_t p = 0; (p = Lower(s).find(Lower(from), p)) != std::wstring::npos; p += to.size())
                s.replace(p, from.size(), to);
        };
        if (!packages.empty()) {  // the container's own profile: "<sandbox>"
            static const std::wregex ac(LR"(C:\\Users\\[^\\]+\\AppData\\Local\\Packages\\[0-9a-f]{32}\\AC)", std::regex::icase);
            s = std::regex_replace(s, ac, L"<sandbox>");
        }
        static const std::wregex hkcu(LR"(\\REGISTRY\\USER\\S-1-5-21-[0-9-]+(_Classes)?)", std::regex::icase);
        s = std::regex_replace(s, hkcu, L"HKCU$1");
        static const std::wregex hku(LR"(\\REGISTRY\\USER\\)", std::regex::icase);
        s = std::regex_replace(s, hku, L"HKU\\");
        static const std::wregex hklm(LR"(\\REGISTRY\\MACHINE)", std::regex::icase);
        s = std::regex_replace(s, hklm, L"HKLM");
        static const std::wregex objdir(LR"(\\Sessions\\\d+\\AppContainerNamedObjects\\S-1-15-2-[0-9-]+)", std::regex::icase);
        s = std::regex_replace(s, objdir, L"<container>");
        replaceAll(work, L".");
        replaceAll(profile, L"~");
        return s;
    }
    static std::wstring Lower(std::wstring v)
    {
        for (wchar_t& c : v)
            c = (wchar_t)towlower(c);
        return v;
    }
};

void SplitDetail(const std::wstring& detail, std::wstring* text, std::vector<std::wstring>* tags)
{
    std::wstring t;
    for (size_t i = 0; i < detail.size();) {
        if (detail[i] == L'[') {
            const size_t e = detail.find(L']', i);
            if (e != std::wstring::npos) {
                tags->push_back(detail.substr(i + 1, e - i - 1));
                i = e + 1;
                continue;
            }
        }
        t += detail[i++];
    }
    // internal fields an analyst rarely needs in the live view (they stay in the log)
    static const std::wregex noise(LR"((^|\s)(access|opts|flags|caller|a[1-4])=0x[0-9A-Fa-f]+|\sdisp=[A-Z_]+|\sdata=[0-9A-F]{8,}\.*|\salertable=\d|\stype=\d+(?= size=))");
    t = std::regex_replace(t, noise, L"");
    static const std::wregex len(LR"(\slen=(\d+))");
    std::wsmatch m;
    if (std::regex_search(t, m, len)) {
        const unsigned long long n = std::stoull(m[1].str());
        wchar_t b[32];
        if (n >= 1024 * 1024)
            swprintf_s(b, L" %.1f MB", n / 1048576.0);
        else if (n >= 1024)
            swprintf_s(b, L" %llu KB", n / 1024);
        else
            swprintf_s(b, L" %llu bytes", n);
        t = m.prefix().str() + b + m.suffix().str();
    }
    while (!t.empty() && (t.back() == L' ' || t.back() == L'\t'))
        t.pop_back();
    while (!t.empty() && t.front() == L' ')
        t.erase(0, 1);
    *text = t;
}

// Shortens to n characters. Paths keep their start and end (drive and file name); sentences are
// cut at the end.
std::wstring Fit(const std::wstring& s, size_t n)
{
    if (s.size() <= n)
        return s;
    if (n < 8)
        return s.substr(0, n);
    const size_t firstSpace = s.find(L' ');
    const bool path = s.find(L'\\') != std::wstring::npos && (firstSpace == std::wstring::npos || s.find(L'\\') < firstSpace);
    if (!path)
        return s.substr(0, n - 1) + L"\u2026";
    const size_t head = (n - 1) * 2 / 5, tail = n - 1 - head;
    return s.substr(0, head) + L"\u2026" + s.substr(s.size() - tail);
}

std::wstring Pad(std::wstring s, size_t n)
{
    if (s.size() < n)
        s.append(n - s.size(), L' ');
    return s;
}

std::wstring LocalClock(int64_t ft)
{
    FILETIME f{(DWORD)ft, (DWORD)(ft >> 32)}, lf;
    SYSTEMTIME st{};
    FileTimeToLocalFileTime(&f, &lf);
    FileTimeToSystemTime(&lf, &st);
    wchar_t b[16];
    swprintf_s(b, L"%02u:%02u:%02u", st.wHour, st.wMinute, st.wSecond);
    return b;
}

bool TagIsAlarm(const std::wstring& t)
{
    static const wchar_t* const kCalm[] = {L"sandboxed", L"content preserved", L"simulated by fakenet", L"fake answer",
                                           L"code changed by system code", L"JIT / system code", L"trace limit"};
    for (const wchar_t* c : kCalm)
        if (t.find(c) == 0)
            return false;
    return t.find(L"evidence\\") != 0;
}

}  // namespace

// ---------------------------------------------------------------- segments

void Session::WriteSegments(const std::vector<std::pair<std::wstring, const char*>>& segs)
{
    std::wstring text;
    for (const auto& [s, color] : segs) {
        if (vt_ && color && *color)
            text += Widen(color) + s + Widen(kReset);
        else
            text += s;
    }
    text += L"\n";
    if (outIsConsole_) {
        DWORD w;
        WriteConsoleW(out_, text.data(), (DWORD)text.size(), &w, nullptr);
    } else {
        const std::string u = Utf8(text);
        DWORD w;
        WriteFile(out_, u.data(), (DWORD)u.size(), &w, nullptr);
    }
}

std::wstring Session::Short(const std::wstring& s) const
{
    Shortener sh;
    wchar_t prof[MAX_PATH] = L"";
    GetEnvironmentVariableW(L"USERPROFILE", prof, MAX_PATH);
    sh.profile = prof;
    sh.packages = L"x";
    sh.work = opts_.workDir;
    return sh(s);
}

// ---------------------------------------------------------------- banner

void Session::PrintBanner(const std::wstring& sample, const std::wstring& sha, const std::wstring& cmd, bool copy,
                          const std::wstring& container, int bits,
                          const std::wstring& desktopInfo)
{
    std::lock_guard<std::mutex> lock(mu_);
    const int width = std::min(ConsoleWidth(out_), 110);
    const std::wstring h(width - 2, L'\u2500');
    const char* frame = kCyan;
    auto row = [&](const wchar_t* key, const std::wstring& value, const char* color = "") {
        WriteSegments({{L"\u2502 ", frame}, {Pad(key, 10), kDim}, {Fit(value, (size_t)width - 14), color}});
    };
    WriteSegments({{L"\u256D\u2500 ", frame}, {L"WinBox sandbox", kBold}, {L" " + h.substr(0, width - 19), frame}});
    row(L"program", Short(sample) + (bits == 32 ? L"   (32-bit, WoW64)" : L"   (64-bit)"), kWhite);
    row(L"sha256", sha);
    row(L"runs as", Short(cmd) + (copy ? L"   (copy in a neutral folder)" : L"   (in place)"));
    row(L"session", opts_.sessionDir);
    row(L"isolation", L"AppContainer " + container + L" \u00B7 copy-on-write files & registry \u00B7 clean machine view");
    if (!desktopInfo.empty())
        row(L"desktop", desktopInfo);
    row(L"network", L"simulated - nothing leaves this computer");
    std::wstring sensors = L"syscalls";
    if (opts_.configFlags & WB_CFG_TRACE_ALL) sensors += L" (all)";
    if (opts_.configFlags & WB_CFG_AMSI) sensors += L" \u00B7 AMSI";
    if (opts_.configFlags & WB_CFG_UI) sensors += L" \u00B7 keyboard/screen";
    if (opts_.configFlags & WB_CFG_RPC) sensors += L" \u00B7 RPC/COM";
    if (opts_.configFlags & WB_CFG_DUMPS) sensors += L" \u00B7 memory dumps";
    if (opts_.sleepCapMs) sensors += L" \u00B7 sleeps capped at " + std::to_wstring(opts_.sleepCapMs) + L" ms";
    row(L"watching", sensors);
    if (opts_.configFlags & WB_CFG_HW_PROFILE)
        row(L"machine", L"shown with at least " + std::to_wstring(opts_.hwCores) + L" cores, " + std::to_wstring(opts_.hwRamMB / 1024) +
                            L" GB RAM, " + std::to_wstring(opts_.hwDiskGB) + L" GB disk, up " + std::to_wstring(opts_.hwUptimeSec / 3600) +
                            L" h; VM traces hidden");
    WriteSegments({{L"\u2570" + h + L"\u256F", frame}});
}

// ---------------------------------------------------------------- one event

void Session::RenderEvent(const WbEvent& e, int severity, const std::vector<const Rule*>& matched, const std::wstring& attack)
{
    const std::wstring detail = e.detail;
    // sensor start-up chatter: one dim line, the rest only with -v
    if (e.category == WB_CAT_SANDBOX && strcmp(e.api, "sensor") == 0) {
        const bool important = detail.find(L"unavailable") != std::wstring::npos || detail.find(L"failed") != std::wstring::npos ||
                               detail.find(L"not hooked") != std::wstring::npos || detail.find(L"no drive") != std::wstring::npos;
        if (opts_.console != ConsoleMode::Verbose && !important && detail.find(L"sensor active") == std::wstring::npos)
            return;
        WriteSegments({{L"  ", ""}, {LocalClock(e.time), kDim}, {L"  " + Pad(std::to_wstring(e.pid), 6), kDim},
                       {L"  BOX   ", kDim}, {Short(detail), important ? kYellow : kDim}});
        return;
    }

    const int width = ConsoleWidth(out_);
    std::wstring text;
    std::vector<std::wstring> tags;
    SplitDetail(detail, &text, &tags);
    text = Short(text);
    for (const Rule* r : matched)
        tags.push_back(L"rule: " + r->name);

    // left part
    const wchar_t* mark = severity >= 3 ? L"\u203C " : severity == 2 ? L"! " : (e.flags & WB_F_UNBACKED) ? L"! " : L"  ";
    const char* markColor = severity >= 3 ? kRed : (severity == 2 || (e.flags & WB_F_UNBACKED)) ? kYellow : "";
    const std::wstring action = Pad(Fit(Action(e.api, detail), 18), 18);
    const char* actionColor = severity >= 2 ? kRed : severity == 1 ? kYellow : (e.flags & WB_F_MODIFIED) ? kWhite : "";

    // right part: status (failures only), tags, origin when it matters
    std::vector<std::pair<std::wstring, const char*>> right;
    size_t rightLen = 0;
    const bool failed = e.status < 0 && !(e.flags & WB_F_PRECALL) && e.category != WB_CAT_IMAGE;
    if (failed) {
        const wchar_t* s = StatusShort(e.status);
        const std::wstring st = L"  \u2717 " + (s ? std::wstring(s) : Hex32((uint32_t)e.status));
        right.push_back({st, kDim});
        rightLen += st.size();
    }
    for (const auto& t : tags) {
        const std::wstring tt = L"  " + Fit(Short(t), 48);
        right.push_back({tt, TagIsAlarm(t) ? kRed : kDim});
        rightLen += tt.size();
    }
    const std::wstring origin = e.origin;
    if ((e.flags & WB_F_UNBACKED) || origin.rfind(L"jit:", 0) == 0 || opts_.console == ConsoleMode::Verbose) {
        const std::wstring o = L"  \u2190 " + origin;
        right.push_back({o, (e.flags & WB_F_UNBACKED) ? kRed : kDim});
        rightLen += o.size();
    }
    if (severity >= 2 && !attack.empty()) {
        const std::wstring a = L"  " + attack;
        right.push_back({a, kDim});
        rightLen += a.size();
    }

    const size_t fixed = 2 + 8 + 2 + 6 + 2 + 4 + 2 + 18 + 2;
    size_t room = width > (int)(fixed + rightLen + 10) ? (size_t)width - fixed - rightLen - 1 : 30;
    if (room < 30)
        room = 30;

    std::vector<std::pair<std::wstring, const char*>> segs = {
        {mark, markColor},
        {LocalClock(e.time), kDim},
        {L"  " + Pad(std::to_wstring(e.pid), 6), kDim},
        {L"  " + std::wstring(CatLabel(e.category)), CatColor(e.category)},
        {L"  " + action, actionColor},
        {L"  " + Fit(text, room), failed ? kDim : ""},
    };
    segs.insert(segs.end(), right.begin(), right.end());
    WriteSegments(segs);
}

void Session::PrintProcessLine(uint32_t pid, uint32_t ppid, const std::wstring& image)
{
    WriteSegments({{L"\u25B6 ", kMagenta}, {LocalClock(Now64()), kDim}, {L"  " + Pad(std::to_wstring(pid), 6), kMagenta},
                   {L"  PROC", kMagenta}, {L"  " + Pad(L"process started", 18), kBold},
                   {L"  " + Short(image), kWhite}, {L"  (parent " + std::to_wstring(ppid) + L")", kDim}});
}

void Session::PrintNote(const std::wstring& text)
{
    WriteSegments({{L"\u00BB ", kCyan}, {Short(text), kCyan}});
}

int64_t Session::Now64()
{
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    return ((int64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
}

// ---------------------------------------------------------------- summary

void Session::PrintSummary(int score, const std::wstring& verdict)
{
    std::lock_guard<std::mutex> lock(mu_);
    const int width = std::min(ConsoleWidth(out_), 140);
    const auto heading = [&](const std::wstring& title, size_t count = (size_t)-1) {
        std::wstring t = L"\u2500\u2500 " + title + (count != (size_t)-1 ? L"  (" + std::to_wstring(count) + L")" : L"") + L" ";
        if ((int)t.size() < width - 1)
            t.append(width - 1 - t.size(), L'\u2500');
        WriteSegments({{L"", ""}});
        WriteSegments({{t, kCyan}});
    };
    auto list = [&](const wchar_t* title, const std::set<std::wstring>& items, const wchar_t* bullet, const char* color,
                    size_t max = 15) {
        if (items.empty())
            return;
        heading(title, items.size());
        size_t i = 0;
        for (const auto& s : items) {
            if (i++ == max) {
                WriteSegments({{L"   \u2026 " + std::to_wstring(items.size() - max) + L" more in report.html", kDim}});
                break;
            }
            std::wstring text;
            std::vector<std::wstring> tags;
            SplitDetail(s, &text, &tags);
            WriteSegments({{L"   " + std::wstring(bullet) + L" ", color}, {Fit(Short(text), (size_t)width - 8), ""}});
        }
    };

    // ---- verdict
    const std::wstring bar2(width - 1, L'\u2550');
    WriteSegments({{L"", ""}});
    WriteSegments({{bar2, kBold}});
    const char* vcolor = score >= 50 ? kRedBg : score >= 20 ? kYelBg : kGrnBg;
    std::wstring upper = verdict;
    for (wchar_t& c : upper)
        c = (wchar_t)towupper(c);
    const int barLen = 30, filled = score * barLen / 100;
    std::wstring bar(filled, L'\u2588');
    bar.append(barLen - filled, L'\u2591');
    WriteSegments({{L"  verdict   ", kDim}, {L" " + upper + L" ", vcolor}, {L"   ", ""},
                   {bar, score >= 50 ? kRed : score >= 20 ? kYellow : kGreen},
                   {L"  " + std::to_wstring(score) + L"/100", kBold},
                   {L"   " + std::to_wstring(indicators_.size()) + L" indicators \u00B7 " + std::to_wstring(totalEvents_) +
                        L" events" + (rejected_ ? L" \u00B7 " + std::to_wstring(rejected_) + L" hostile messages rejected" : L""),
                    kDim}});
    WriteSegments({{L"  report    ", kDim}, {opts_.sessionDir + L"\\report.html", kWhite}});
    WriteSegments({{bar2, kBold}});

    // ---- indicators, most severe first
    if (!indicators_.empty()) {
        std::vector<const Indicator*> sorted;
        for (const auto& ind : indicators_)
            sorted.push_back(&ind);
        std::stable_sort(sorted.begin(), sorted.end(), [](const Indicator* a, const Indicator* b) { return a->severity > b->severity; });
        heading(L"What it did that matters", sorted.size());
        size_t i = 0;
        for (const Indicator* ind : sorted) {
            if (i++ == 25) {
                WriteSegments({{L"   \u2026 " + std::to_wstring(sorted.size() - 25) + L" more in report.html", kDim}});
                break;
            }
            // "Api  detail" -> "action  detail"
            std::wstring t = ind->text;
            std::wstring rule;
            if (!t.empty() && t[0] == L'{') {
                const size_t e = t.find(L"} ");
                if (e != std::wstring::npos) {
                    rule = t.substr(1, e - 1);
                    t = t.substr(e + 2);
                }
            }
            const size_t sp = t.find(L"  ");
            const std::string api = Utf8(sp == std::wstring::npos ? t : t.substr(0, sp));
            std::wstring rest = sp == std::wstring::npos ? L"" : t.substr(sp + 2);
            std::wstring text;
            std::vector<std::wstring> tags;
            SplitDetail(rest, &text, &tags);
            const std::wstring act = Action(api.c_str(), rest);
            std::wstring why;
            for (const auto& tg : tags)
                if (TagIsAlarm(tg) && tg.find(L"evidence\\") != 0 && tg.find(act) != 0)
                    why += (why.empty() ? L"" : L", ") + tg;
            for (size_t p; (p = text.find(L"<- called from ")) != std::wstring::npos;)
                text.replace(p, 15, L"\u2190 ");
            if (!rule.empty())
                why += (why.empty() ? L"" : L", ") + rule;
            const wchar_t* sev = ind->severity >= 3 ? L" HIGH " : ind->severity == 2 ? L" MED  " : L" LOW  ";
            const char* scol = ind->severity >= 3 ? kRedBg : ind->severity == 2 ? kYelBg : kDim;
            std::wstring line = act + (why.empty() ? L"" : L" \u2014 " + why) + L":  " + Short(text);
            std::wstring firstTech = ind->attack.substr(0, ind->attack.find(L','));
            if (firstTech.size() < ind->attack.size())
                firstTech += L"+";
            const std::wstring tech = Pad(Fit(firstTech, 14), 14);
            const std::wstring count = ind->count > 1 ? L"  \u00D7" + std::to_wstring(ind->count) : L"";
            const size_t room = width > 40 ? (size_t)width - 6 - 16 - count.size() - 4 : 40;
            WriteSegments({{L"  ", ""}, {sev, scol}, {L" " + tech, kDim}, {L" " + Fit(line, room), ind->severity >= 3 ? kWhite : ""},
                           {count, kDim}});
        }
    } else {
        heading(L"What it did that matters");
        WriteSegments({{L"   nothing suspicious was observed", kGreen}});
    }

    // ---- processes
    heading(L"Processes", procs_.size());
    std::set<uint32_t> printed;
    std::function<void(uint32_t, const std::wstring&, bool)> node = [&](uint32_t pid, const std::wstring& prefix, bool last) {
        if (!printed.insert(pid).second)
            return;
        const Proc& p = procs_[pid];
        const std::wstring branch = prefix.empty() ? L"   " : prefix + (last ? L"\u2514\u2500 " : L"\u251C\u2500 ");
        WriteSegments({{branch, kDim}, {Pad(std::to_wstring(pid), 6), kMagenta},
                       {Fit(Short(p.image.empty() ? L"?" : p.image), (size_t)width - branch.size() - 24), p.instrumented ? kWhite : kDim},
                       {p.instrumented ? L"" : L"  (not instrumented)", kDim}});
        std::vector<uint32_t> kids;
        for (auto& [cpid, c] : procs_)
            if (c.ppid == pid && cpid != pid && !printed.count(cpid))
                kids.push_back(cpid);
        for (size_t i = 0; i < kids.size(); ++i)
            node(kids[i], prefix.empty() ? L"   " : prefix + (last ? L"   " : L"\u2502  "), i + 1 == kids.size());
    };
    for (auto& [pid, p] : procs_)
        if (!procs_.count(p.ppid) || p.ppid == pid)
            node(pid, L"", true);

    // ---- changes
    list(L"Files written", filesWritten_, L"+", kGreen);
    list(L"Files deleted (contents kept in the session)", filesDeleted_, L"\u2212", kRed);
    list(L"Files renamed", filesRenamed_, L"\u2192", kYellow);
    list(L"Registry values set", regSet_, L"+", kGreen);
    list(L"Registry keys / values deleted", regDeleted_, L"\u2212", kRed);

    // ---- network (one line per name / endpoint, plumbing words removed)
    std::set<std::wstring> dns, conns, mutexes;
    for (const auto& d : dns_) {
        std::wstring s = d;
        for (const wchar_t* cut : {L" type=1", L" type=28"})
            if (size_t p = s.find(cut); p != std::wstring::npos)
                s.erase(p, wcslen(cut));
        if (s.find(L"->") != std::wstring::npos || !dns_.count(s + L" -> "))
            dns.insert(s);
    }
    for (auto it = dns.begin(); it != dns.end();) {  // "name" when "name -> ip" exists too
        bool covered = false;
        for (const auto& other : dns)
            if (other != *it && other.rfind(*it + L" ->", 0) == 0)
                covered = true;
        it = covered ? dns.erase(it) : std::next(it);
    }
    for (const auto& n : network_) {
        std::wstring s = n;
        for (const wchar_t* cut : {L"AFD.Connect ", L"AFD.Bind ", L"AFD.SendTo ", L" -> PENDING", L" -> SUCCESS"})
            if (size_t p = s.find(cut); p != std::wstring::npos)
                s.erase(p, wcslen(cut));
        conns.insert(s);
    }
    for (const auto& m : mutexes_)
        if (m.find(L"\\SM0:") == std::wstring::npos && m.find(L"DBWinMutex") == std::wstring::npos &&
            m.find(L"Microsoft.Windows.") == std::wstring::npos)
            mutexes.insert(m);
    list(L"DNS lookups", dns, L"?", kBlue);
    list(L"What it sent to the (simulated) internet", simulated_, L"\u21C4", kBlue);
    list(L"Connections", conns, L"\u2192", kBlue);
    list(L"Named mutexes", mutexes, L"\u25C6", kDim);
    list(L"Script content seen by AMSI", scripts_, L"\u00BB", kBlue, 8);

    // ---- evidence
    const std::vector<EvidenceItem> ev = evidence_.All();
    if (!ev.empty()) {
        size_t mem = 0, scr = 0, fil = 0, buf = 0;
        for (const auto& it : ev)
            (it.kind == L"memory" ? mem : it.kind == L"script" ? scr : it.kind == L"buffer" ? buf : fil)++;
        heading(L"Evidence: " + std::to_wstring(mem) + L" memory dumps \u00B7 " + std::to_wstring(buf) + L" decrypted buffers \u00B7 " +
                std::to_wstring(scr) + L" scripts \u00B7 " + std::to_wstring(fil) + L" files");
        size_t shown = 0;
        for (const auto& it : ev) {
            if (it.kind == L"file" && !it.pe)
                continue;
            if (shown++ == 12) {
                WriteSegments({{L"   \u2026 more in report.html", kDim}});
                break;
            }
            WriteSegments({{L"   " + Pad(it.pe ? L"PE" : it.kind, 7), it.pe ? kRed : kDim},
                           {Pad(it.sha256.substr(0, 12), 13), kDim},
                           {Fit(it.kind == L"file" && !it.note.empty() ? Short(it.note) : it.path, (size_t)width - 24), ""}});
        }
    }

    // ---- activity (compact)
    std::vector<std::pair<uint64_t, std::string>> top;
    for (auto& [api, n] : apiCounts_)
        if (api != "sensor")
            top.push_back({n, api});
    std::sort(top.rbegin(), top.rend());
    if (!top.empty()) {
        heading(L"Most frequent calls");
        std::wstring row = L"  ";
        for (size_t i = 0; i < top.size() && i < 12; ++i) {
            std::wstring cell = Widen(top[i].second.c_str()) + L" " + std::to_wstring(top[i].first);
            if (row.size() + cell.size() + 3 > (size_t)width - 2) {
                WriteSegments({{row, kDim}});
                row = L"  ";
            }
            row += L" " + cell + L"  \u00B7";
        }
        if (row.size() > 2)
            WriteSegments({{row.substr(0, row.size() - 1), kDim}});
    }
    WriteSegments({{L"", ""}});
}
