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
#include "desktop.h"
#include "livedin.h"
#include "batch.h"
#include "hosts.h"
#include "diff.h"
#include <thread>
#include "yara.h"
#include "server.h"
#include <bcrypt.h>
#include "session.h"
#include "util.h"
#include "microvm.h"
#include "db.h"
#include "etw.h"
#include "screens.h"
#include "sigma.h"
#include "diag.h"

#pragma comment(lib, "userenv.lib")
#pragma comment(lib, "advapi32.lib")

namespace {

struct Options {
    SessionOptions session;
    DWORD          timeoutSec = 0;        // --timeout (0: until the program ends or Ctrl+C)
    bool           sameConsole = false;   // internal: batch / API / tests run without a window
    bool           plainConsole = false;  // internal: no console title
    bool           clean = false;
    bool           noVm = false;          // internal: inside the micro-VM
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
             L"WinBox - user-mode malware analysis sandbox for Windows (x64 and 32-bit programs)\n\n"
             L"  winbox <file> [args...]           analyse a program, script, document or shortcut\n"
             L"                                    (.exe .dll .ps1 .js .vbs .hta .bat .msi .chm .lnk .docx .pdf ...)\n"
             L"  winbox --batch <folder|list.txt>  analyse many samples in parallel (cached by SHA-256)\n"
             L"  winbox --serve [port]             local HTTP/JSON API on 127.0.0.1 (default 8770)\n"
             L"  winbox --diff <session> <session> what changed between two analyses\n"
             L"  winbox --clean                    remove all stored sessions\n"
             L"  winbox <md5|sha1|sha256|indicator> look it up in the analysis database\n\n"
             L"  --timeout <sec>   stop after <sec> seconds (default: when the program ends, or Ctrl+C)\n"
             L"  -v | -q           every event | only what matters\n\n"
             L"Every analysis has everything on: own AppContainer, copy-on-write files and registry, private\n"
             L"desktop, simulated internet with TLS, believable hardware and identity, a used-looking profile\n"
             L"with honeytokens, simulated user, all syscalls traced, memory / buffer / script evidence,\n"
             L"YARA (rules\\*.yar), detection rules, report.html / .json / STIX / MISP. Only file downloads reach the real internet (fetched by WinBox, outside the sandbox).\n");
}

bool ParseArgs(int argc, wchar_t** argv, Options& o)
{
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        auto next = [&]() -> const wchar_t* { return i + 1 < argc ? argv[++i] : nullptr; };
        if (!o.program.empty()) {
            o.args.push_back(a);
        } else if (a == L"--timeout") {
            const wchar_t* v = next();
            if (!v) return false;
            o.timeoutSec = wcstoul(v, nullptr, 10);
        } else if (a == L"-v" || a == L"--verbose") {
            o.session.console = ConsoleMode::Verbose;
        } else if (a == L"-q" || a == L"--quiet") {
            o.session.console = ConsoleMode::Quiet;
        } else if (a == L"--clean") {
            o.clean = true;
        // ---- internal (batch mode, the API and the test suite; not shown in the help)
        } else if (a == L"--session-dir") {
            const wchar_t* v = next();
            if (!v) return false;
            o.session.sessionDir = v;
        } else if (a == L"--no-vm") {  // inside the micro-VM: analyse here, never in a VM again
            o.noVm = true;
        } else if (a == L"--same-console") {
            o.sameConsole = true;
        } else if (a == L"--plain-console") {
            o.plainConsole = true;
        } else if (a == L"--sleep-cap") {
            const wchar_t* v = next();
            if (!v) return false;
            o.session.sleepCapMs = wcstoul(v, nullptr, 10);
        } else if (a == L"--hw-profile") {
            const wchar_t* v = next();
            if (!v) return false;
            unsigned c = 0, ram = 0, disk = 0, up = 0;
            if (swscanf_s(v, L"%u,%u,%u,%u", &c, &ram, &disk, &up) != 4) return false;
            o.session.hwCores = c, o.session.hwRamMB = ram * 1024, o.session.hwDiskGB = disk, o.session.hwUptimeSec = up * 3600;
        } else if (a == L"-h" || a == L"--help" || (a.size() > 1 && a[0] == L'-')) {
            return false;
        } else {
            o.program = a;
        }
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
// Windows-subsystem (GUI) program? Console programs get a console (or a relay window).
bool IsGuiProgram(const std::wstring& path)
{
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE)
        return false;
    BYTE h[0x400];
    DWORD n = 0;
    const BOOL ok = ReadFile(f, h, sizeof(h), &n, nullptr);
    CloseHandle(f);
    if (!ok || n < 0x40 || h[0] != 'M' || h[1] != 'Z')
        return false;
    const DWORD lfanew = *(DWORD*)(h + 0x3C);
    // Subsystem: OptionalHeader + 68 in both PE32 and PE32+ (NT signature 4 + file header 20)
    if (lfanew + 24 + 70 > n)
        return false;
    return *(WORD*)(h + lfanew + 24 + 68) == IMAGE_SUBSYSTEM_WINDOWS_GUI;
}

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
    int removed = 0, failed = 0;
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
            if (GetFileAttributesW(dir.c_str()) == INVALID_FILE_ATTRIBUTES)
                ++removed;
            else
                fwprintf(stderr, L"winbox: could not remove all of %ls (a file still in use?)\n", dir.c_str()), ++failed;
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    wprintf(L"winbox: removed %d session(s) from %ls\n", removed, root.c_str());
    return failed ? 1 : 0;
}

}  // namespace

// winbox.exe --vm-session <pipe> <timeout> <flags> <token|-> <session dir> <sample> [args...]: internal.
// The unprivileged half of a micro-VM analysis (microvm.h, RunAgentSessionIsolated): everything the
// guest sends is handled here, without administrator rights; then the analysis database.
static int RunVmSessionProcess(int argc, wchar_t** argv)
{
    const HANDLE pipe = (HANDLE)(uintptr_t)wcstoull(argv[2], nullptr, 16);
    const unsigned timeout = (unsigned)_wtoi(argv[3]), flags = (unsigned)_wtoi(argv[4]);
    const std::string token = wcscmp(argv[5], L"-") == 0 ? std::string() : Utf8(argv[5]);
    const std::wstring dir = argv[6], sample = argv[7];
    std::vector<std::wstring> args(argv + 8, argv + argc);
    const uintptr_t s = AdoptSessionSocket(pipe);
    if (s == (uintptr_t)~(uintptr_t)0) {
        fwprintf(stderr, L"winbox: the session socket was not handed over\n");
        return kVmSessionFailed;
    }
    wprintf(L"[winbox-microvm] guest data handled by an unprivileged process: %ls\n", DescribeOwnToken().c_str());
    fflush(stdout);
    std::wstring error;
    const int code = RunAgentSession(s, token, ExeDir(), sample, args, timeout, dir, flags == 1, flags == 2, &error);
    CloseSessionSocket(s);
    if (!error.empty()) {
        fwprintf(stderr, L"winbox: %ls\n", error.c_str());
        return kVmSessionFailed;
    }
    std::wstring dberr;
    if (DbRecord(sample, dir, DbEngineId(ExeDir()), &dberr))
        DbPrintShared(Sha256File(sample));
    else
        { fwprintf(stderr, L"[winbox] analysis database: %ls\n", dberr.c_str()); DiagLog(DiagLevel::Warning, "db.record", dberr); }
    fflush(stdout);
    return code;
}

static LivedIn g_livedIn;  // planted profile (decoys, honeytokens)
static YaraLite g_yara;    // built-in YARA rules (every rules\*.yar)

int wmain(int argc, wchar_t** argv)
{
    DiagInit(L"winbox");  // crash dumps, WinBox's own log (diag.h)
    if (argc > 1 && wcscmp(argv[1], L"--console-relay") == 0)
        return RunConsoleRelay(argc, argv);
    if (argc == 4 && wcscmp(argv[1], L"--diff") == 0)
        return RunDiff(FullPath(argv[2]), FullPath(argv[3]));
    // --serve [port] [--out dir]: local HTTP/JSON API; every other option goes to each analysis
    for (int i = 1; i < argc; ++i)
        if (wcscmp(argv[i], L"--serve") == 0) {
            int port = 8770;
            std::wstring out;
            std::vector<std::wstring> pass;
            for (int k = 1; k < argc; ++k) {
                const std::wstring a = argv[k];
                if (k == i)
                    continue;
                if (k == i + 1 && iswdigit(a[0])) {
                    port = _wtoi(a.c_str());
                    continue;
                }
                if (a == L"--out" && k + 1 < argc) {
                    out = FullPath(argv[++k]);
                    continue;
                }
                pass.push_back(a);
            }
            if (out.empty()) {
                wchar_t local[MAX_PATH] = L"";
                GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH);
                out = std::wstring(local) + L"\\WinBox\\api";
            }
            return RunServer(port, out, pass, ExeDir() + L"\\winbox.exe");
        }
    // --batch <folder | list.txt> [--jobs N] [--out dir]: every other option goes to each sample's run
    for (int i = 1; i < argc; ++i)
        if (wcscmp(argv[i], L"--batch") == 0 && i + 1 < argc) {
            std::wstring input = FullPath(argv[i + 1]), out;
            SYSTEM_INFO si;
            GetSystemInfo(&si);
            int jobs = (int)std::max<DWORD>(1, std::min<DWORD>(4, si.dwNumberOfProcessors / 2));
            std::vector<std::wstring> pass;
            for (int k = 1; k < argc; ++k) {
                const std::wstring a = argv[k];
                if (k == i || k == i + 1)
                    continue;
                if ((a == L"--jobs" || a == L"--out") && k + 1 < argc) {
                    if (a == L"--jobs")
                        jobs = _wtoi(argv[k + 1]);
                    else
                        out = FullPath(argv[k + 1]);
                    ++k;
                    continue;
                }
                pass.push_back(a);
            }
            if (out.empty()) {
                wchar_t local[MAX_PATH] = L"";
                GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH);
                out = std::wstring(local) + L"\\WinBox\\batch";
            }
            return RunBatch(input, jobs, out, pass, ExeDir() + L"\\winbox.exe");
        }
    if (argc >= 8 && wcscmp(argv[1], L"--vm-session") == 0)
        return RunVmSessionProcess(argc, argv);
    Options o;
    if (!ParseArgs(argc, argv, o)) {
        Usage();
        return 2;
    }
    if (o.clean)
        return CleanSessions();

    // ---- micro-VM backend: WinBox's own Hyper-V micro-VM, when this machine can (controller/microvm.h).
    // Inside the micro-VM (--no-vm) and for the test suite (WINBOX_NO_VM) the analysis runs here.
    wchar_t isolationEnv[32] = L"";
    GetEnvironmentVariableW(L"WINBOX_ISOLATION", isolationEnv, _countof(isolationEnv));
    const bool inGuest = _wcsicmp(isolationEnv, L"microvm") == 0;  // set by the micro-VM's agent

    // ---- not a file: a hash (MD5 / SHA-1 / SHA-256) or an indicator to look up in the database
    const std::wstring target = FullPath(ResolveProgram(o.program));
    if (GetFileAttributesW(target.c_str()) == INVALID_FILE_ATTRIBUTES && o.args.empty() && !inGuest) {
        if (DbQuery(o.program))
            return 0;
        fwprintf(stderr, L"winbox: no such file, and nothing in the analysis database matches: %ls\n", o.program.c_str());
        return 1;
    }
    // ---- a sample this build of WinBox has analysed before: the result at once. A run with an
    // explicit --timeout (or after winbox --clean, a rebuilt engine or edited rules) analyses again.
    const std::wstring engine = inGuest ? std::wstring() : DbEngineId(ExeDir());
    if (!inGuest && o.session.sessionDir.empty() && !o.timeoutSec && o.args.empty()) {
        DbAnalysis known;
        if (DbCachedAnalysis(Sha256File(target), engine, &known)) {
            wprintf(L"[winbox] known sample %ls - analysed %ls by this build [%ls]\n"
                    L"         %ls, score %d\n         report %ls\\report.html\n"
                    L"         (analyse again: winbox --timeout <sec> %ls)\n",
                    known.sha256.c_str(), known.at.c_str(), known.isolation.c_str(), known.verdict.c_str(), known.score,
                    known.session.c_str(), BaseName(target).c_str());
            DbPrintShared(known.sha256);
            return 0;
        }
    }
    if (inGuest) {
        o.session.isolation = L"micro-VM + container";
        o.session.isolationNote = L"a disposable WinBox micro-VM (Hyper-V, no network adapter, no shared folders), destroyed after the run";
    } else if (o.noVm || GetEnvironmentVariableW(L"WINBOX_NO_VM", nullptr, 0)) {
        o.session.isolationNote = L"micro-VM not used for this run (local analysis requested)";
    }
    if (!o.noVm && !GetEnvironmentVariableW(L"WINBOX_NO_VM", nullptr, 0)) {
        const MicroVm vm = DetectMicroVm();
        if (!vm.notice.empty())
            fwprintf(stderr, L"[winbox] %ls\n", vm.notice.c_str());
        if (!vm.Available()) {
            o.session.isolationNote = L"container only: " + vm.why;
            wprintf(L"[winbox] isolation: container only - %ls\n", vm.why.c_str());
        }
        if (vm.Available()) {
            const std::wstring sample = FullPath(ResolveProgram(o.program));
            if (GetFileAttributesW(sample.c_str()) == INVALID_FILE_ATTRIBUTES) {
                fwprintf(stderr, L"winbox: program not found: %ls\n", o.program.c_str());
                return 1;
            }
            std::wstring dir = o.session.sessionDir.empty()
                                   ? Env(L"LOCALAPPDATA") + L"\\WinBox\\sessions\\" + Stamp() + L"_" + RandomHex(2)
                                   : o.session.sessionDir;
            dir = FullPath(dir);
            if (!CreateDirs(dir)) {
                fwprintf(stderr, L"winbox: cannot create session directory %ls\n", dir.c_str());
                return 1;
            }
            bool recorded = false;
            const int rc = RunInMicroVm(vm, ExeDir(), sample, o.args, o.timeoutSec, dir,
                                        o.session.console == ConsoleMode::Quiet, o.session.console == ConsoleMode::Verbose, &recorded);
            std::wstring dberr;
            if (recorded)
                ;  // the unprivileged session process did it
            else if (DbRecord(sample, dir, engine, &dberr))
                DbPrintShared(Sha256File(sample));
            else
                { fwprintf(stderr, L"[winbox] analysis database: %ls\n", dberr.c_str()); DiagLog(DiagLevel::Warning, "db.record", dberr); }
            return rc;
        }
    }

    const std::wstring exeDir = ExeDir();
    const std::wstring dll = exeDir + L"\\winbox_hook.dll";
    const std::wstring fakenet = exeDir + L"\\winbox_fakenet.exe";
    const std::wstring payload = exeDir + L"\\winbox_fakepayload.exe";
    if (GetFileAttributesW(dll.c_str()) == INVALID_FILE_ATTRIBUTES) {
        fwprintf(stderr, L"winbox: sensor not found: %ls\n", dll.c_str());
        return 1;
    }
    const std::wstring dll32 = exeDir + L"\\winbox_hook32.dll";
    o.session.sensorPath = dll;
    BCryptGenRandom(nullptr, (PUCHAR)&o.session.idSeed, sizeof(o.session.idSeed), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    o.session.idSeed |= 1;
    if (!o.session.hwUptimeSec) {  // a machine booted 2-9 hours ago (one value for the whole session)
        BYTE rnd[2];
        BCryptGenRandom(nullptr, rnd, sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        o.session.hwUptimeSec = 2 * 3600 + (*(USHORT*)rnd % (7 * 3600));
    }
    o.session.sensorStartRva = SensorStartRva(dll);
    if (o.session.rulesPath.empty()) {
        const std::wstring dir = exeDir + L"\\rules";  // every *.rules file in it
        if (GetFileAttributesW(dir.c_str()) != INVALID_FILE_ATTRIBUTES)
            o.session.rulesPath = dir;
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
    if (GetFileAttributesW(dll32.c_str()) != INVALID_FILE_ATTRIBUTES)
        grants.Read(dll32);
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

    const bool copy = !IsInstalledLocation(original);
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

    // documents, scripts and shortcuts run in the program that opens them (wscript, mshta, Word ...)
    {
        HostPlan plan;
        std::wstring herr;
        if (!HostFor(program, L"", &plan, &herr)) {
            fwprintf(stderr, L"winbox: %ls\n", herr.c_str());
            return 1;
        }
        if (!plan.host.empty()) {
            std::vector<std::wstring> args = plan.args;
            args.insert(args.end(), o.args.begin(), o.args.end());
            o.args = args;
            program = plan.host;
        }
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
        // a used-looking profile with honeytokens (clean view only: otherwise the real profile shows)
        if (o.session.configFlags & WB_CFG_CLEAN_VIEW) {
            wchar_t profile[MAX_PATH] = L"";
            GetEnvironmentVariableW(L"USERPROFILE", profile, MAX_PATH);
            wchar_t* acLocal = nullptr;
            std::wstring acLocalDir;
            if (!acSidText.empty() && SUCCEEDED(GetAppContainerFolderPath(acSidText.c_str(), &acLocal)) && acLocal) {
                acLocalDir = acLocal;
                CoTaskMemFree(acLocal);
            }
            g_livedIn.Plant(sdir + L"\\fs", profile, acLocalDir);
        }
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
    session.SetLivedIn(&g_livedIn);
    {
        std::wstring log;
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW((exeDir + L"\\rules\\*.yar").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do
                g_yara.Load(exeDir + L"\\rules\\" + fd.cFileName, &log);
            while (FindNextFileW(h, &fd));
            FindClose(h);
        }
        if (g_yara.Rules())
            session.SetYara(&g_yara);
        if (g_yara.Skipped())
            session.Note(L"YARA: " + std::to_wstring(g_yara.Skipped()) + L" rule(s) use syntax the built-in engine does not support:\n" + log);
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
                                 JOB_OBJECT_UILIMIT_READCLIPBOARD | JOB_OBJECT_UILIMIT_WRITECLIPBOARD;
        SetInformationJobObject(job, JobObjectBasicUIRestrictions, &ui, sizeof(ui));
    }
    session.SetJob(job);
    // crashes inside the job: JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS through a completion port
    {
        HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1);
        JOBOBJECT_ASSOCIATE_COMPLETION_PORT acp{(PVOID)1, port};
        if (port && SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &acp, sizeof(acp)))
            std::thread([port, &session] {
                DWORD msg = 0;
                ULONG_PTR key = 0;
                LPOVERLAPPED ov = nullptr;
                while (GetQueuedCompletionStatus(port, &msg, &key, &ov, INFINITE)) {
                    if (msg != JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS)
                        continue;
                    const DWORD pid = (DWORD)(ULONG_PTR)ov;
                    DWORD code = 0;
                    if (HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)) {
                        GetExitCodeProcess(h, &code);
                        CloseHandle(h);
                    }
                    session.OnCrash(pid, code);
                }
            }).detach();
    }

    // ---- process attributes: the AppContainer, no capabilities (so no network of its own:
    // everything it sends goes to winbox_fakenet in the same container)
    std::vector<BYTE> attrBuf;
    SECURITY_CAPABILITIES caps{};
    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof(STARTUPINFOEXW);
    {
        SIZE_T size = 0;
        // AppContainer, mitigations, LPAC policy (+ pseudoconsole, added later)
        InitializeProcThreadAttributeList(nullptr, 4, 0, &size);
        attrBuf.resize(size);
        si.lpAttributeList = (LPPROC_THREAD_ATTRIBUTE_LIST)attrBuf.data();
        InitializeProcThreadAttributeList(si.lpAttributeList, 4, 0, &size);
        caps.AppContainerSid = acSid;
        UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &caps, sizeof(caps), nullptr, nullptr);
        // mitigations: no images from network shares, no legacy extension points (AppInit DLLs,
        // global window-hook DLLs, legacy IMEs) loaded into the sandboxed processes
        static DWORD64 mitigations = PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON |
                                     PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_ON;
        UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &mitigations, sizeof(mitigations),
                                  nullptr, nullptr);
    }

    // ---- the sandbox desktop (the fake internet and the whole tree live there)
    PrivateDesktop desktop;
    std::wstring desktopInfo = L"shared with you (no private desktop)";
    {
        std::wstring derr;
        if (desktop.Create(acSid, &derr)) {
            si.StartupInfo.lpDesktop = const_cast<wchar_t*>(desktop.Path().c_str());
            desktopInfo = L"private - it cannot see or type into yours; Ctrl+Alt+B switches between them";
        } else {
            session.Note(L"warning: no private desktop (" + derr + L") - the program shares your desktop");
        }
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
    // Headless by default: a console program gets a pseudoconsole that no window shows; its output
    // goes to <session>\console.txt. (GUI programs are on the private desktop - Ctrl+Alt+B.)
    const bool guiProgram = IsGuiProgram(program);
    ConsoleRelay relay;
    bool relayed = false;
    if (!o.sameConsole && !guiProgram) {
        std::wstring rerr;
        if (relay.StartHeadless(sdir + L"\\console.txt", &rerr) &&
            UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, relay.Handle(),
                                      sizeof(HPCON), nullptr, nullptr)) {
            relayed = true;
            // without this, a controller whose own output is redirected hands those handles to the
            // program instead of the pseudoconsole
            si.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
            si.StartupInfo.hStdInput = si.StartupInfo.hStdOutput = si.StartupInfo.hStdError = nullptr;
        } else {
            session.Note(L"warning: no pseudoconsole (" + rerr + L") - the program's console opens on the sandbox desktop");
            flags |= CREATE_NEW_CONSOLE;
        }
    } else if (!o.sameConsole) {
        flags |= CREATE_NEW_CONSOLE;  // GUI program: no console is created anyway
    }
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
    const int bits = WbProcessBits(pi.hProcess);
    wchar_t sensor[MAX_PATH];
    if (!bits || !WbSensorFor(pi.hProcess, dll.c_str(), sensor, _countof(sensor)) ||
        GetFileAttributesW(sensor) == INVALID_FILE_ATTRIBUTES) {
        fwprintf(stderr, bits ? L"winbox: %ls is a 32-bit program and winbox_hook32.dll is missing (build.cmd builds it)\n"
                              : L"winbox: %ls is neither an x64 nor an x86 program\n",
                 program.c_str());
        TerminateJobObject(job, 1);
        return 1;
    }

    session.PrintBanner(original, sampleSha, cmd, copy, containerName.substr(0, 8) + L"\u2026", bits, desktopInfo);
    const wchar_t* method = L"?";
    const DWORD startRva = bits == 64 ? o.session.sensorStartRva : 0;
    DWORD injErr = WbInjectSensor(pi.hProcess, sensor, o.session.pipeName.c_str(), startRva, 15000, &method);
    if (injErr != ERROR_SUCCESS) {
        fwprintf(stderr, L"winbox: sensor injection failed (%ls)\n", Win32Error(injErr).c_str());
        TerminateJobObject(job, 1);
        return 1;
    }
    // the kernel's own view (etw.h): started before the sample's first instruction; needs
    // administrator rights - always there inside the micro-VM
    KernelView kernel;
    {
        std::wstring why;
        if (kernel.Start(pi.dwProcessId, &why))
            session.Note(L"kernel view: ETW (process, image, file, registry, network) for the sample's process tree");
        else if (o.session.console == ConsoleMode::Verbose)
            session.Note(L"kernel view: not available - " + why);
    }
    const ULONGLONG analysisStart = GetTickCount64();
    DiagLog(DiagLevel::Info, "analysis.start", L"analysing " + original,
            {{"sample", original}, {"sha256", sampleSha}, {"session", sdir}, {"isolation", o.session.isolation}, {"pid", std::to_wstring(pi.dwProcessId)}});
    // what the sample shows on its (never displayed) desktop (screens.h)
    ScreenRecorder screens;
    screens.Start(desktop.Handle(), sdir);
    ResumeThread(pi.hThread);
    if (si.StartupInfo.lpDesktop) {
        for (int i = 0; i < 20 && !desktop.HotkeyReady(); ++i)
            Sleep(10);
        if (!desktop.HotkeyReady())
            session.Note(L"Ctrl+Alt+B is taken by another program: the sandbox desktop is not shown (it closes when the program ends)");
        else if (guiProgram)
            desktop.Show(true);  // a GUI program: show it (Ctrl+Alt+B returns to your desktop)
    }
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

    screens.Stop();
    session.SetScreenshots(screens.Shots());
    desktop.Close();  // back to the user's desktop
    if (relayed)
        relay.Finish();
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
    if (kernel.Running()) {
        kernel.Stop();
        kernel.WriteJsonl(sdir + L"\\kernel.jsonl");
        // what the kernel saw run that the sensor never did: the sensor was bypassed or evaded
        for (const auto& p : RanWithoutSensor(kernel.Processes(), [&](DWORD pid) { return session.SensorSeen(pid); }))
            session.ExternalIndicator(L"Kernel.Process", L"process ran without WinBox's sensor (seen only by the kernel): " + BaseName(p.image) +
                                                             L" pid " + std::to_wstring(p.pid),
                                      "T1562.001", 3, p.pid);
        session.Note(L"kernel view: " + std::to_wstring(kernel.Events().size()) + L" events in kernel.jsonl");
    }
    // Sigma rules (sigma.h): rules\sigma\*.yml on what this run did; matches count in the verdict
    {
        SigmaEngine sigma;
        sigma.LoadDirectory(exeDir + L"\\rules\\sigma");
        if (sigma.Loaded() || !sigma.Skipped().empty()) {
            session.Flush();
            // the sample as the user has it: WinBox's neutral copy (%TEMP%\<random>\) is not where it
            // came from, and rules about programs running from %TEMP% must not fire on every analysis
            std::wstring rootImage = program, rootCmd = cmd;
            const bool copied = StartsWithI(program, workDir + L"\\");
            if (copied) {
                rootImage = original;
                for (size_t p; (p = rootCmd.find(program)) != std::wstring::npos;)
                    rootCmd.replace(p, program.size(), original);
            }
            // the sample's own start is judged only when an application opened it (a document)
            const bool openedByApp = !copied && _wcsicmp(program.c_str(), original.c_str()) != 0;
            const auto matches = sigma.Run(SigmaEventsFromSession(sdir, pi.dwProcessId, rootImage, rootCmd, openedByApp));
            for (const auto& m : matches)
                session.ExternalIndicator(L"Sigma", WideFromUtf8(m.title) + L" [" + WideFromUtf8(m.level) + L", " +
                                                        std::to_wstring(m.count) + L" event(s)] - " + WideFromUtf8(m.example),
                                          m.attack.c_str(), m.severity, m.pid);
            std::wstring note = L"Sigma: " + std::to_wstring(sigma.Loaded()) + L" rule(s) run, " + std::to_wstring(matches.size()) + L" matched";
            if (!sigma.Skipped().empty())
                note += L", " + std::to_wstring(sigma.Skipped().size()) + L" not usable (first: " + WideFromUtf8(sigma.Skipped()[0].first) +
                        L" - " + WideFromUtf8(sigma.Skipped()[0].second) + L")";
            session.Note(note);
        }
    }
    session.Finish(original, sampleSha, exitCode, killed);
    {
        std::string rep;
        ReadWholeFile(sdir + L"\\report.json", &rep);
        const size_t v = rep.find("\"label\":\"");
        const std::string verdict = v == std::string::npos ? "" : rep.substr(v + 9, rep.find('"', v + 9) - v - 9);
        DiagLog(DiagLevel::Info, "analysis.end", L"finished " + original + L": " + WideFromUtf8(verdict),
                {{"session", sdir}, {"verdict", WideFromUtf8(verdict)}, {"exit_code", std::to_wstring(exitCode)},
                 {"killed", killed ? L"true" : L"false"}, {"seconds", std::to_wstring((GetTickCount64() - analysisStart) / 1000)}});
    }
    session.Close();
    if (!inGuest) {  // inside the micro-VM the host records it (the guest's database is thrown away)
        std::wstring dberr;
        if (DbRecord(original, sdir, engine, &dberr))
            DbPrintShared(sampleSha);
        else
            { fwprintf(stderr, L"[winbox] analysis database: %ls\n", dberr.c_str()); DiagLog(DiagLevel::Warning, "db.record", dberr); }
    }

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
    fflush(nullptr);
    // The session's pipe threads are detached and may still be inside a read: leave without
    // running destructors underneath them.
    ExitProcess(exitCode);
}
