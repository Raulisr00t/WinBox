// main.cpp - winbox.exe: runs a program inside a disposable AppContainer under the WinBox sensor
// and reports its behaviour.
//
// Session layout (%LOCALAPPDATA%\WinBox\sessions\<time>_<id>\, override with --session-dir):
//   report.html / report.json / iocs.txt   results
//   events.jsonl                           full event log
//   evidence\memory, evidence\scripts      collected by the controller (container has no access)
//   fs\, deleted\                          copy-on-write file system (container may write)
//   net\                                   simulated network traffic (traffic.pcap)
//   acprofile\                             files the program left in its AppContainer profile
//   session.ini                            what --clean needs to remove the session again
#include <windows.h>
#include <sddl.h>
#include <userenv.h>
#include <stdio.h>
#include <string>
#include <vector>
#include "../common/wb_inject.h"
#include "session.h"
#include "util.h"

#pragma comment(lib, "userenv.lib")
#pragma comment(lib, "advapi32.lib")

namespace {

struct Options {
    SessionOptions session;
    DWORD          timeoutSec = 0;
    bool           sameConsole = false;
    int            copyMode = 0;  // 0 auto, 1 copy, -1 in place
    bool           clean = false;
    bool           injectThread = false;  // --inject-thread: remote-thread injection only
    bool           plainConsole = false;  // --plain-console: no "sandbox" console title
    std::wstring   yaraRules;
    std::wstring   yaraExe;
    std::wstring   program;
    std::vector<std::wstring> args;
};

HANDLE g_stop = nullptr;

BOOL WINAPI OnCtrl(DWORD type)
{
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT || type == CTRL_CLOSE_EVENT) {
        SetEvent(g_stop);
        return TRUE;
    }
    return FALSE;
}

void Usage()
{
    fwprintf(stderr,
             L"WinBox - user-mode application sandbox and behaviour analyser for Windows x64\n\n"
             L"usage: winbox [options] <program> [args...]\n"
             L"       winbox --clean            remove all stored sessions (folders + registry shadows)\n\n"
             L"run control\n"
             L"  --timeout <sec>         stop after <sec> seconds (memory of running processes is scanned first)\n"
             L"  --sleep-cap <ms>        shorten sleeps / waits longer than <ms>; clocks are advanced to match\n"
             L"  --same-console          run console programs in this console (default: a new console)\n"
             L"  --copy | --in-place     run a copy of the program from a neutral temp folder (default for files\n"
             L"                          outside Windows / Program Files) or from where it is\n\n"
             L"output\n"
             L"  --session-dir <dir>     where the session goes (default %%LOCALAPPDATA%%\\WinBox\\sessions\\<time>)\n"
             L"  -o, --out <file>        event log (default <session>\\events.jsonl)\n"
             L"  -v, --verbose           print every event (default hides noisy reads / lookups)\n"
             L"  -q, --quiet             print only flagged events and the summary\n"
             L"  --rules <file>          detection rules (default rules\\default.rules next to winbox.exe)\n"
             L"  --yara <rules>          scan dropped files and memory dumps with YARA (needs yara64.exe on PATH,\n"
             L"                          or --yara-exe <path>)\n\n"
             L"sensor\n"
             L"  --no-children           do not follow child processes\n"
             L"  --no-stack              no call-stack origin attribution (faster)\n"
             L"  --log-reads             also log NtReadFile\n"
             L"  --no-syscall-monitor    no direct / indirect syscall detection\n"
             L"  --no-trace-all          only decoded syscalls, no log-only hooks on the other Nt* calls\n"
             L"  --trace-limit <n>       log-only traces logged per syscall and process (default 25, 0 = all);\n"
             L"                          every call is still counted in the summary\n"
             L"  --no-dumps              do not dump suspicious executable memory\n"
             L"  --no-amsi               do not capture script content seen by AMSI\n"
             L"  --no-timewarp           do not advance clocks when sleeps are capped\n"
             L"  --no-ui                 no keyboard / clipboard / screen / window hooks\n"
             L"  --no-rpc                no RPC interface / COM class logging\n"
             L"  --resolve-all           answer random-looking (DGA / kill-switch) names too (default: NXDOMAIN)\n"
             L"  --real-listings         let the program see the names of your real files (default: a clean\n"
             L"                          view - the real Windows folders, but an empty-looking user profile)\n"
             L"  --no-real-listings      show only what the program created in folders it may not list\n"
             L"  --plain-console         no \"[WinBox sandbox]\" console title (a sample can read the title)\n"
             L"  --inject-thread         load the sensor from a remote thread after process start-up instead of\n"
             L"                          through the import table (compatibility; misses TLS callbacks)\n\n"
             L"isolation is always on: a fresh AppContainer per run, copy-on-write file system and registry,\n"
             L"a simulated internet (DNS, HTTP, mail/FTP/IRC greetings, TLS SNI capture). Nothing leaves the machine.\n");
}

bool ParseArgs(int argc, wchar_t** argv, Options& o)
{
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        auto next = [&]() -> const wchar_t* { return i + 1 < argc ? argv[++i] : nullptr; };
        auto clear = [&](uint32_t f) { o.session.configFlags &= ~f; };
        if (!o.program.empty()) {
            o.args.push_back(a);
        } else if (a == L"-o" || a == L"--out") {
            const wchar_t* v = next();
            if (!v) return false;
            o.session.jsonlPath = v;
        } else if (a == L"--timeout") {
            const wchar_t* v = next();
            if (!v) return false;
            o.timeoutSec = wcstoul(v, nullptr, 10);
        } else if (a == L"--sleep-cap") {
            const wchar_t* v = next();
            if (!v) return false;
            o.session.sleepCapMs = wcstoul(v, nullptr, 10);
        } else if (a == L"--rules") {
            const wchar_t* v = next();
            if (!v) return false;
            o.session.rulesPath = FullPath(v);
        } else if (a == L"--yara") {
            const wchar_t* v = next();
            if (!v) return false;
            o.yaraRules = FullPath(v);
        } else if (a == L"--yara-exe") {
            const wchar_t* v = next();
            if (!v) return false;
            o.yaraExe = FullPath(v);
        } else if (a == L"--trace-limit") {
            const wchar_t* v = next();
            if (!v) return false;
            o.session.traceLimit = wcstoul(v, nullptr, 10);
        } else if (a == L"--session-dir") {
            const wchar_t* v = next();
            if (!v) return false;
            o.session.sessionDir = v;
        } else if (a == L"--no-children") clear(WB_CFG_FOLLOW_CHILDREN);
        else if (a == L"--no-stack") clear(WB_CFG_STACKWALK);
        else if (a == L"--no-trace-all") clear(WB_CFG_TRACE_ALL);
        else if (a == L"--no-syscall-monitor") clear(WB_CFG_SYSCALL_MONITOR);
        else if (a == L"--no-dumps") clear(WB_CFG_DUMPS);
        else if (a == L"--no-amsi") clear(WB_CFG_AMSI);
        else if (a == L"--no-timewarp") clear(WB_CFG_TIMEWARP);
        else if (a == L"--no-ui") clear(WB_CFG_UI);
        else if (a == L"--no-rpc") clear(WB_CFG_RPC);
        else if (a == L"--no-real-listings") clear(WB_CFG_REAL_LISTINGS);
        else if (a == L"--real-listings") { o.session.realListings = true; clear(WB_CFG_CLEAN_VIEW); }
        else if (a == L"--plain-console") o.plainConsole = true;
        else if (a == L"--resolve-all") clear(WB_CFG_DNS_NX_RANDOM);
        else if (a == L"--log-reads") o.session.configFlags |= WB_CFG_LOG_READS;
        else if (a == L"-v" || a == L"--verbose") o.session.console = ConsoleMode::Verbose;
        else if (a == L"-q" || a == L"--quiet") o.session.console = ConsoleMode::Quiet;
        else if (a == L"--same-console") o.sameConsole = true;
        else if (a == L"--copy") o.copyMode = 1;
        else if (a == L"--in-place") o.copyMode = -1;
        else if (a == L"--clean") o.clean = true;
        else if (a == L"--inject-thread") o.injectThread = true;
        else if (a == L"-h" || a == L"--help" || (a.size() > 1 && a[0] == L'-'))
            return false;
        else
            o.program = a;
    }
    return o.clean || !o.program.empty();
}

std::wstring Quote(const std::wstring& s)
{
    if (!s.empty() && s.find_first_of(L" \t\"") == std::wstring::npos)
        return s;
    std::wstring out = L"\"";
    size_t backslashes = 0;
    for (wchar_t c : s) {
        if (c == L'\\') {
            ++backslashes;
        } else if (c == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            backslashes = 0;
        } else {
            backslashes = 0;
        }
        out += c;
    }
    out.append(backslashes, L'\\');
    return out + L"\"";
}

std::wstring ExeDir()
{
    wchar_t path[MAX_PATH];
    GetModuleFileNameW(nullptr, path, MAX_PATH);
    return DirName(path);
}

std::wstring ResolveProgram(const std::wstring& program)
{
    wchar_t full[MAX_PATH];
    if (SearchPathW(nullptr, program.c_str(), L".exe", MAX_PATH, full, nullptr))
        return full;
    return program;
}

std::wstring Env(const wchar_t* name)
{
    wchar_t b[MAX_PATH] = L"";
    GetEnvironmentVariableW(name, b, MAX_PATH);
    return b;
}

std::wstring Stamp()
{
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t b[32];
    swprintf_s(b, L"%04u%02u%02u_%02u%02u%02u", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return b;
}

std::wstring CurrentUserSid()
{
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return {};
    BYTE buf[256];
    DWORD len = 0;
    BOOL got = GetTokenInformation(token, TokenUser, buf, sizeof(buf), &len);
    CloseHandle(token);
    wchar_t* sid = nullptr;
    if (!got || !ConvertSidToStringSidW(((TOKEN_USER*)buf)->User.Sid, &sid))
        return {};
    std::wstring s = sid;
    LocalFree(sid);
    return s;
}

// Programs installed under Windows / Program Files run where they are (they need their own
// DLLs and data); anything else is copied to a neutral folder first.
bool IsInstalledLocation(const std::wstring& path)
{
    for (const wchar_t* var : {L"SystemRoot", L"ProgramFiles", L"ProgramFiles(x86)", L"ProgramW6432", L"ProgramData"}) {
        const std::wstring dir = Env(var);
        if (!dir.empty() && StartsWithI(path, dir + L"\\"))
            return true;
    }
    return false;
}

// Processes in the job other than `ignore` (the fake internet) and console hosts.
std::vector<DWORD> JobProcesses(HANDLE job, DWORD ignore)
{
    struct {
        JOBOBJECT_BASIC_PROCESS_ID_LIST list;
        ULONG_PTR more[1023];
    } ids{};
    std::vector<DWORD> out;
    if (!QueryInformationJobObject(job, JobObjectBasicProcessIdList, &ids, sizeof(ids), nullptr))
        return out;
    for (DWORD i = 0; i < ids.list.NumberOfProcessIdsInList; ++i) {
        const DWORD pid = (DWORD)ids.list.ProcessIdList[i];
        if (pid != ignore && _wcsicmp(ProcessName(pid).c_str(), L"conhost.exe") != 0)  // console hosts are helpers
            out.push_back(pid);
    }
    return out;
}

// Pipe DACL: current user, SYSTEM, admins, and this run's AppContainer; low integrity may write.
bool BuildPipeSecurity(SECURITY_ATTRIBUTES& sa, PSID container)
{
    const std::wstring user = CurrentUserSid();
    wchar_t* ac = nullptr;
    if (user.empty() || !ConvertSidToStringSidW(container, &ac))
        return false;
    std::wstring sddl = L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;" + user + L")(A;;GRGW;;;" + ac + L")S:(ML;;NW;;;LW)";
    LocalFree(ac);
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = FALSE;
    return ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sa.lpSecurityDescriptor, nullptr) != 0;
}

// RVA of the sensor's WbStartRemote export (fallback injection), without running its DllMain.
DWORD SensorStartRva(const std::wstring& dll)
{
    HMODULE m = LoadLibraryExW(dll.c_str(), nullptr, DONT_RESOLVE_DLL_REFERENCES);
    if (!m)
        return 0;
    const FARPROC f = GetProcAddress(m, "WbStartRemote");
    const DWORD rva = f ? (DWORD)((uintptr_t)f - (uintptr_t)m) : 0;
    FreeLibrary(m);
    return rva;
}

void CopyTree(const std::wstring& from, const std::wstring& to, int depth = 0)
{
    if (depth > 16)
        return;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((from + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE)
        return;
    do {
        const std::wstring n = fd.cFileName;
        if (n == L"." || n == L".." || (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
            continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            CopyTree(from + L"\\" + n, to + L"\\" + n, depth + 1);
        } else {
            CreateDirs(to);
            CopyFileW((from + L"\\" + n).c_str(), (to + L"\\" + n).c_str(), FALSE);
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

// Runs a command line, returns its standard output.
std::string RunAndCapture(const std::wstring& cmdline, DWORD timeoutMs)
{
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0))
        return {};
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{sizeof(si)};
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION pi{};
    std::wstring cmd = cmdline;
    std::string out;
    if (CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        CloseHandle(wr);
        wr = nullptr;
        char buf[4096];
        DWORD n;
        while (ReadFile(rd, buf, sizeof(buf), &n, nullptr) && n)
            out.append(buf, n);
        WaitForSingleObject(pi.hProcess, timeoutMs);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if (wr)
        CloseHandle(wr);
    CloseHandle(rd);
    return out;
}

// YARA over the collected evidence and the dropped files. Each match becomes a high indicator.
void RunYara(Session& session, const Options& o)
{
    std::wstring exe = o.yaraExe;
    if (exe.empty()) {
        wchar_t found[MAX_PATH];
        if (SearchPathW(nullptr, L"yara64.exe", nullptr, MAX_PATH, found, nullptr) ||
            SearchPathW(nullptr, L"yara.exe", nullptr, MAX_PATH, found, nullptr))
            exe = found;
    }
    if (exe.empty()) {
        session.Note(L"YARA: yara64.exe not found (put it on PATH or pass --yara-exe) - scan skipped");
        return;
    }
    const std::wstring& dir = o.session.sessionDir;
    int matches = 0;
    for (const wchar_t* sub : {L"\\evidence", L"\\fs"}) {
        const std::string out = RunAndCapture(Quote(exe) + L" -r -w " + Quote(o.yaraRules) + L" " + Quote(dir + sub), 120000);
        size_t start = 0;
        for (size_t i = 0; i <= out.size(); ++i) {
            if (i < out.size() && out[i] != '\n')
                continue;
            std::string line = out.substr(start, i - start);
            start = i + 1;
            while (!line.empty() && (line.back() == '\r' || line.back() == ' '))
                line.pop_back();
            const size_t sp = line.find(' ');
            if (sp == std::string::npos || line.rfind("error", 0) == 0 || line.rfind("warning", 0) == 0)
                continue;
            std::wstring rule = WideFromUtf8(line.substr(0, sp)), file = WideFromUtf8(line.substr(sp + 1));
            if (StartsWithI(file, dir + L"\\"))
                file = file.substr(dir.size() + 1);
            session.ExternalIndicator(L"YARA.Match", L"rule " + rule + L" matched " + file, nullptr, 3);
            ++matches;
        }
    }
    session.Note(L"YARA: " + std::to_wstring(matches) + L" match(es) with " + o.yaraRules);
}

// ---- --clean ---------------------------------------------------------------------------

std::wstring IniValue(const std::string& ini, const char* key)
{
    const std::string k = std::string(key) + "=";
    size_t p = ini.find(k);
    if (p == std::string::npos)
        return {};
    p += k.size();
    size_t e = ini.find_first_of("\r\n", p);
    return WideFromUtf8(ini.substr(p, e == std::string::npos ? std::string::npos : e - p));
}

int CleanSessions()
{
    const std::wstring root = Env(L"LOCALAPPDATA") + L"\\WinBox\\sessions";
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((root + L"\\*").c_str(), &fd);
    int removed = 0;
    if (h != INVALID_HANDLE_VALUE) {
        do {
            const std::wstring n = fd.cFileName;
            if (n == L"." || n == L".." || !(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
                continue;
            const std::wstring dir = root + L"\\" + n;
            std::string ini;
            if (ReadWholeFile(dir + L"\\session.ini", &ini)) {
                const std::wstring key = IniValue(ini, "registry");
                if (!key.empty() && StartsWithI(key, L"Software\\"))
                    RegDeleteTreeW(HKEY_CURRENT_USER, key.c_str()), RegDeleteKeyW(HKEY_CURRENT_USER, key.c_str());
                const std::wstring work = IniValue(ini, "workdir");
                if (!work.empty())
                    DeleteTree(work);
            }
            DeleteTree(dir);
            ++removed;
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    wprintf(L"winbox: removed %d session(s) from %ls\n", removed, root.c_str());
    return 0;
}

}  // namespace

int wmain(int argc, wchar_t** argv)
{
    Options o;
    if (!ParseArgs(argc, argv, o)) {
        Usage();
        return 2;
    }
    if (o.clean)
        return CleanSessions();

    const std::wstring exeDir = ExeDir();
    const std::wstring dll = exeDir + L"\\winbox_hook.dll";
    const std::wstring fakenet = exeDir + L"\\winbox_fakenet.exe";
    const std::wstring payload = exeDir + L"\\winbox_fakepayload.exe";
    if (GetFileAttributesW(dll.c_str()) == INVALID_FILE_ATTRIBUTES) {
        fwprintf(stderr, L"winbox: sensor not found: %ls\n", dll.c_str());
        return 1;
    }
    if (o.session.rulesPath.empty()) {
        const std::wstring def = exeDir + L"\\rules\\default.rules";
        if (GetFileAttributesW(def.c_str()) != INVALID_FILE_ATTRIBUTES)
            o.session.rulesPath = def;
    }
    const std::wstring original = FullPath(ResolveProgram(o.program));
    if (GetFileAttributesW(original.c_str()) == INVALID_FILE_ATTRIBUTES) {
        fwprintf(stderr, L"winbox: program not found: %ls\n", o.program.c_str());
        return 1;
    }
    const std::wstring sampleSha = Sha256File(original);

    // ---- session directory
    const std::wstring stamp = Stamp() + L"_" + RandomHex(2);
    if (o.session.sessionDir.empty())
        o.session.sessionDir = Env(L"LOCALAPPDATA") + L"\\WinBox\\sessions\\" + stamp;
    o.session.sessionDir = FullPath(o.session.sessionDir);
    const std::wstring& sdir = o.session.sessionDir;
    for (const wchar_t* sub : {L"", L"\\fs", L"\\deleted", L"\\history", L"\\net", L"\\evidence"})
        if (!CreateDirs(sdir + sub)) {
            fwprintf(stderr, L"winbox: cannot create session directory %ls%ls\n", sdir.c_str(), sub);
            return 1;
        }
    if (o.session.jsonlPath.empty())
        o.session.jsonlPath = sdir + L"\\events.jsonl";
    o.session.jsonlPath = FullPath(o.session.jsonlPath);
    o.session.pipeName = L"\\\\.\\pipe\\" + RandomHex(12);

    // ---- registry shadow root: a random key under HKCU\Software (hidden from the program's
    // enumeration of HKCU\Software; the name carries no "sandbox" string to look for)
    const std::wstring userSid = CurrentUserSid();
    if (userSid.empty()) {
        fwprintf(stderr, L"winbox: cannot determine the current user SID\n");
        return 1;
    }
    const std::wstring regRel = L"Software\\" + RandomHex(8);
    o.session.regRoot = L"\\REGISTRY\\USER\\" + userSid + L"\\" + regRel;
    {
        HKEY root;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, regRel.c_str(), 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &root, nullptr) != ERROR_SUCCESS) {
            fwprintf(stderr, L"winbox: cannot create registry shadow root HKCU\\%ls\n", regRel.c_str());
            return 1;
        }
        RegCloseKey(root);
    }

    // ---- AppContainer: fresh random name per run, profile removed afterwards
    const std::wstring containerName = RandomHex(16);
    PSID acSid = nullptr;
    if (FAILED(CreateAppContainerProfile(containerName.c_str(), L"Application", L"Application", nullptr, 0, &acSid)) || !acSid) {
        fwprintf(stderr, L"winbox: cannot create AppContainer profile\n");
        return 1;
    }
    std::wstring acSidText;
    {
        wchar_t* s = nullptr;
        if (ConvertSidToStringSidW(acSid, &s)) {
            acSidText = s;
            LocalFree(s);
        }
    }
    struct ProfileCleanup {
        const std::wstring& name;
        ~ProfileCleanup() { DeleteAppContainerProfile(name.c_str()); }
    } profileCleanup{containerName};

    // Access for this container only; every grant is revoked again at the end.
    AccessGrants grants(acSid);
    grants.Read(dll);
    grants.Read(fakenet);
    grants.Read(payload);
    grants.Write(sdir + L"\\fs");
    grants.Write(sdir + L"\\deleted");
    grants.Write(sdir + L"\\history");
    grants.Write(sdir + L"\\net");
    grants.Key(L"CURRENT_USER\\" + regRel);

    // ---- working directory: %TEMP%\<random>, open to the container. A copy of the sample runs
    // from here, so it sees an ordinary temp path, not the analyst's folder or file name history.
    const std::wstring workDir = FullPath(Env(L"TEMP")) + L"\\" + RandomLetters(8);
    if (!CreateDirs(workDir)) {
        fwprintf(stderr, L"winbox: cannot create working directory %ls\n", workDir.c_str());
        return 1;
    }
    grants.Write(workDir);
    o.session.workDir = workDir;
    struct WorkDirCleanup {
        const std::wstring& dir;
        ~WorkDirCleanup() { DeleteTree(dir); }
    } workDirCleanup{workDir};

    const bool copy = o.copyMode > 0 || (o.copyMode == 0 && !IsInstalledLocation(original));
    std::wstring program = original;
    if (copy) {
        program = workDir + L"\\" + BaseName(original);
        if (!CopyFileW(original.c_str(), program.c_str(), FALSE)) {
            fwprintf(stderr, L"winbox: cannot copy %ls to %ls (%ls)\n", original.c_str(), program.c_str(),
                     Win32Error(GetLastError()).c_str());
            return 1;
        }
    } else {
        grants.Read(program);
    }

    // clean view: the working folder, the program's own folder (in place) and the container's
    // profile folder are shown as they are
    {
        wchar_t* acPath = nullptr;
        std::wstring acFolder;
        if (!acSidText.empty() && SUCCEEDED(GetAppContainerFolderPath(acSidText.c_str(), &acPath)) && acPath) {
            acFolder = DirName(acPath);  // ...\Packages\<name>\AC -> ...\Packages\<name>
            CoTaskMemFree(acPath);
        }
        WbViewInit(&o.session.view, workDir.c_str(), copy ? L"" : DirName(program).c_str(), acFolder.c_str(), exeDir.c_str());
    }
    {
        const std::string ini = "[session]\r\nregistry=" + Utf8(regRel) + "\r\nworkdir=" + Utf8(workDir) + "\r\ncontainer=" +
                                Utf8(containerName) + "\r\nsample=" + Utf8(original) + "\r\nsha256=" + Utf8(sampleSha) + "\r\n";
        WriteWholeFile(sdir + L"\\session.ini", ini.data(), ini.size());
    }

    // ---- pipe server
    SECURITY_ATTRIBUTES sa{};
    if (!BuildPipeSecurity(sa, acSid)) {
        fwprintf(stderr, L"winbox: cannot build pipe security descriptor\n");
        return 1;
    }
    Session session;
    std::wstring err;
    if (!session.Start(o.session, &sa, &err)) {
        fwprintf(stderr, L"winbox: %ls\n", err.c_str());
        return 1;
    }

    // ---- job object: contains the whole tree, kills it when we exit, keeps it off the desktop
    // settings and the user's clipboard, and suppresses crash dialogs.
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        limits.BasicLimitInformation.ActiveProcessLimit = 256;  // fork bombs
        SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits));
        JOBOBJECT_BASIC_UI_RESTRICTIONS ui{};
        ui.UIRestrictionsClass = JOB_OBJECT_UILIMIT_DESKTOP | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS | JOB_OBJECT_UILIMIT_EXITWINDOWS |
                                 JOB_OBJECT_UILIMIT_GLOBALATOMS | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS |
                                 JOB_OBJECT_UILIMIT_READCLIPBOARD;
        SetInformationJobObject(job, JobObjectBasicUIRestrictions, &ui, sizeof(ui));
    }
    session.SetJob(job);

    // ---- process attributes: the AppContainer, no capabilities (so no network of its own:
    // everything it sends goes to winbox_fakenet in the same container)
    std::vector<BYTE> attrBuf;
    SECURITY_CAPABILITIES caps{};
    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof(STARTUPINFOEXW);
    {
        SIZE_T size = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
        attrBuf.resize(size);
        si.lpAttributeList = (LPPROC_THREAD_ATTRIBUTE_LIST)attrBuf.data();
        InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &size);
        caps.AppContainerSid = acSid;
        UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &caps, sizeof(caps), nullptr, nullptr);
    }

    // ---- the fake internet, inside the same container, started before the sample
    PROCESS_INFORMATION fn{};
    {
        std::wstring fnCmd = Quote(fakenet) + L" --pipe " + Quote(o.session.pipeName) + L" --net-dir " + Quote(sdir + L"\\net") +
                            ((o.session.configFlags & WB_CFG_DNS_NX_RANDOM) ? L"" : L" --resolve-all");
        if (CreateProcessW(fakenet.c_str(), fnCmd.data(), nullptr, nullptr, FALSE,
                           CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT, nullptr, workDir.c_str(),
                           &si.StartupInfo, &fn)) {
            AssignProcessToJobObject(job, fn.hProcess);
            session.SetFakeNetPid(fn.dwProcessId);
            ResumeThread(fn.hThread);
            for (int i = 0; i < 100 && !session.FakeNetReady(); ++i)
                Sleep(50);
        }
        if (!session.FakeNetReady())
            session.Note(L"warning: fake internet did not start - outbound connections will be refused");
    }

    // ---- the target, suspended
    std::wstring cmd = Quote(program);
    for (const auto& a : o.args)
        cmd += L" " + Quote(a);
    DWORD flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;
    if (!o.sameConsole)
        flags |= CREATE_NEW_CONSOLE;
    // Make it obvious which window is the sandbox.
    std::wstring title = L"[WinBox sandbox] " + BaseName(original);
    wchar_t oldTitle[512] = L"";
    if (!o.plainConsole) {
        if (o.sameConsole) {
            GetConsoleTitleW(oldTitle, _countof(oldTitle));
            SetConsoleTitleW(title.c_str());
        } else {
            si.StartupInfo.lpTitle = title.data();
        }
    }
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(program.c_str(), cmd.data(), nullptr, nullptr, FALSE, flags, nullptr, workDir.c_str(), &si.StartupInfo, &pi)) {
        fwprintf(stderr, L"winbox: CreateProcess failed (%ls)\n  command: %ls\n", Win32Error(GetLastError()).c_str(), cmd.c_str());
        TerminateJobObject(job, 1);
        return 1;
    }
    AssignProcessToJobObject(job, pi.hProcess);
    if (!WbIsX64Process(pi.hProcess)) {
        fwprintf(stderr, L"winbox: %ls is not an x64 program; this build instruments x64 only\n", program.c_str());
        TerminateJobObject(job, 1);
        return 1;
    }

    session.Note(L"sample " + original + L"  sha256 " + sampleSha);
    session.Note(L"launching " + cmd + (copy ? L"  (copy)" : L"  (in place)"));
    session.Note(L"session " + sdir + L"  container " + acSidText.substr(0, 24) + L"...  network: simulated");
    const wchar_t* method = L"?";
    DWORD injErr = o.injectThread
                       ? (method = L"thread", WbInjectViaThread(pi.hProcess, dll.c_str(), o.session.pipeName.c_str(), SensorStartRva(dll), 15000))
                       : WbInjectSensor(pi.hProcess, dll.c_str(), o.session.pipeName.c_str(), SensorStartRva(dll), 15000, &method);
    if (injErr != ERROR_SUCCESS) {
        fwprintf(stderr, L"winbox: sensor injection failed (%ls)\n", Win32Error(injErr).c_str());
        TerminateJobObject(job, 1);
        return 1;
    }
    ResumeThread(pi.hThread);
    for (int i = 0; i < 200 && !session.SensorSeen(pi.dwProcessId); ++i) {
        if (WaitForSingleObject(pi.hProcess, 50) == WAIT_OBJECT_0)
            break;
    }
    if (!session.SensorSeen(pi.dwProcessId))
        session.Note(L"warning: the sensor did not attach to the root process (injection: " + std::wstring(method) + L")");

    // ---- wait for the tree to finish (or timeout / Ctrl+C)
    g_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    SetConsoleCtrlHandler(OnCtrl, TRUE);
    const ULONGLONG start = GetTickCount64();
    bool killed = false;
    std::vector<DWORD> running;
    for (;;) {
        session.Flush();
        if (WaitForSingleObject(g_stop, 250) == WAIT_OBJECT_0) {
            running = JobProcesses(job, fn.dwProcessId);
            session.Note(L"interrupted - scanning memory, then terminating the process tree");
            killed = true;
            break;
        }
        running = JobProcesses(job, fn.dwProcessId);  // done when only the fake internet is left
        if (running.empty())
            break;
        if (o.timeoutSec && GetTickCount64() - start > o.timeoutSec * 1000ull) {
            std::wstring names;
            for (DWORD pid : running)
                names += L" " + std::to_wstring(pid) + L"(" + ProcessName(pid) + L")";
            session.Note(L"timeout reached - scanning memory, then terminating the process tree; still running:" + names);
            killed = true;
            break;
        }
    }
    if (killed && (o.session.configFlags & WB_CFG_DUMPS))
        session.ScanLive(running);
    TerminateJobObject(job, killed ? 0xDEAD : 0);  // also stops the fake internet

    // let the sensors' last messages drain
    for (int i = 0; i < 40 && session.ConnectedSensors() > 0; ++i)
        Sleep(50);

    DWORD exitCode = 0;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    session.Note(L"root process exited with code " + std::to_wstring(exitCode));
    if (o.sameConsole && !o.plainConsole && oldTitle[0])
        SetConsoleTitleW(oldTitle);

    // files the program left in its AppContainer profile (deleted together with the profile)
    {
        wchar_t* acPath = nullptr;
        if (!acSidText.empty() && SUCCEEDED(GetAppContainerFolderPath(acSidText.c_str(), &acPath)) && acPath) {
            CopyTree(acPath, sdir + L"\\acprofile");
            CoTaskMemFree(acPath);
        }
    }

    session.CollectDroppedFiles();
    if (!o.yaraRules.empty())
        RunYara(session, o);
    session.Finish(original, sampleSha, exitCode, killed);
    session.Close();

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(job);
    if (fn.hProcess) {
        CloseHandle(fn.hThread);
        CloseHandle(fn.hProcess);
    }
    grants.RevokeAll();
    DeleteTree(workDir);
    DeleteAppContainerProfile(containerName.c_str());
    wprintf(L"\nreport: %ls\\report.html\n", sdir.c_str());
    fflush(nullptr);
    // The session's pipe threads are detached and may still be inside a read: leave without
    // running destructors underneath them.
    ExitProcess(exitCode);
}
