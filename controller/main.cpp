// main.cpp - winbox.exe: launches a program under the WinBox sensor and reports its behaviour.
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <userenv.h>
#include <stdio.h>
#include <string>
#include <vector>
#include "../common/wb_inject.h"
#include "session.h"

#pragma comment(lib, "userenv.lib")
#pragma comment(lib, "advapi32.lib")

namespace {

struct Options {
    SessionOptions session;
    std::wstring   appContainer;   // empty = no AppContainer
    DWORD          timeoutSec = 0;
    bool           sameConsole = false;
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
             L"WinBox - Windows application behaviour sandbox\n\n"
             L"usage: winbox [options] <program> [args...]\n\n"
             L"  -o, --out <file>        JSONL event log (default: winbox_<timestamp>.jsonl)\n"
             L"  --timeout <sec>         kill the whole process tree after <sec> seconds\n"
             L"  --sleep-cap <ms>        shorten sleeps longer than <ms> (defeats sleep-based evasion)\n"
             L"  --appcontainer <name>   run inside a low-privilege AppContainer\n"
             L"  --no-children           do not follow child processes\n"
             L"  --no-stack              disable call-stack origin attribution (faster)\n"
             L"  --log-reads             also log NtReadFile\n"
             L"  -v, --verbose           print every event (default hides noisy reads/lookups)\n"
             L"  -q, --quiet             print only flagged events and the summary\n"
             L"  --same-console          run console programs in this console\n\n"
             L"isolation:\n"
             L"  --isolate               copy-on-write file system + registry (real system untouched)\n"
             L"  --isolate-fs            file system only\n"
             L"  --isolate-reg           registry only\n"
             L"  --net <policy>          allow (default) | loopback (only 127.0.0.1 / ::1) | none\n"
             L"  --session-dir <dir>     where sandboxed files go (default %%LOCALAPPDATA%%\\WinBox\\sessions\\<time>)\n");
}

bool ParseArgs(int argc, wchar_t** argv, Options& o)
{
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        auto next = [&]() -> const wchar_t* { return i + 1 < argc ? argv[++i] : nullptr; };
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
        } else if (a == L"--appcontainer") {
            const wchar_t* v = next();
            if (!v) return false;
            o.appContainer = v;
        } else if (a == L"--no-children") {
            o.session.configFlags &= ~WB_CFG_FOLLOW_CHILDREN;
        } else if (a == L"--no-stack") {
            o.session.configFlags &= ~WB_CFG_STACKWALK;
        } else if (a == L"--log-reads") {
            o.session.configFlags |= WB_CFG_LOG_READS;
        } else if (a == L"-v" || a == L"--verbose") {
            o.session.console = ConsoleMode::Verbose;
        } else if (a == L"-q" || a == L"--quiet") {
            o.session.console = ConsoleMode::Quiet;
        } else if (a == L"--isolate") {
            o.session.configFlags |= WB_CFG_ISOLATE_FS | WB_CFG_ISOLATE_REG;
        } else if (a == L"--isolate-fs") {
            o.session.configFlags |= WB_CFG_ISOLATE_FS;
        } else if (a == L"--isolate-reg") {
            o.session.configFlags |= WB_CFG_ISOLATE_REG;
        } else if (a == L"--net") {
            const wchar_t* v = next();
            if (!v) return false;
            std::wstring p = v;
            if (p == L"allow") o.session.netPolicy = WB_NET_ALLOW;
            else if (p == L"loopback") o.session.netPolicy = WB_NET_LOOPBACK;
            else if (p == L"none") o.session.netPolicy = WB_NET_NONE;
            else return false;
        } else if (a == L"--session-dir") {
            const wchar_t* v = next();
            if (!v) return false;
            o.session.sessionDir = v;
        } else if (a == L"--same-console") {
            o.sameConsole = true;
        } else if (a == L"-h" || a == L"--help" || (a.size() > 1 && a[0] == L'-')) {
            return false;
        } else {
            o.program = a;
        }
    }
    return !o.program.empty();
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
    std::wstring p = path;
    return p.substr(0, p.find_last_of(L'\\'));
}

std::wstring ResolveProgram(const std::wstring& program)
{
    wchar_t full[MAX_PATH];
    if (SearchPathW(nullptr, program.c_str(), L".exe", MAX_PATH, full, nullptr))
        return full;
    return program;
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

std::wstring FullPath(const std::wstring& p)
{
    wchar_t buf[MAX_PATH];
    DWORD n = GetFullPathNameW(p.c_str(), MAX_PATH, buf, nullptr);
    std::wstring s = (n && n < MAX_PATH) ? buf : p;
    while (s.size() > 3 && (s.back() == L'\\' || s.back() == L'/'))
        s.pop_back();
    return s;
}

// Creates <dir>\fs and <dir>\deleted (and parents).
bool CreateSessionDirs(const std::wstring& dir)
{
    for (const std::wstring& d : {dir, dir + L"\\fs", dir + L"\\deleted"}) {
        for (size_t pos = 3; (pos = d.find(L'\\', pos + 1)) != std::wstring::npos;)
            CreateDirectoryW(d.substr(0, pos).c_str(), nullptr);
        if (!CreateDirectoryW(d.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS)
            return false;
    }
    return true;
}

bool GrantAppContainerWrite(const std::wstring& path);

std::wstring DefaultLogName()
{
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t b[64];
    swprintf_s(b, L"winbox_%04u%02u%02u_%02u%02u%02u.jsonl", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return b;
}

std::wstring Win32Error(DWORD e)
{
    wchar_t* msg = nullptr;
    FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                   nullptr, e, 0, (LPWSTR)&msg, 0, nullptr);
    std::wstring s = std::to_wstring(e) + L": " + (msg ? msg : L"unknown error");
    if (msg)
        LocalFree(msg);
    while (!s.empty() && (s.back() == L'\n' || s.back() == L'\r'))
        s.pop_back();
    return s;
}

// ---- AppContainer ----------------------------------------------------------------------

PSID GetAppContainerSid(const std::wstring& name)
{
    PSID sid = nullptr;
    HRESULT hr = CreateAppContainerProfile(name.c_str(), name.c_str(), L"WinBox analysis container", nullptr, 0, &sid);
    if (hr == HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS))
        hr = DeriveAppContainerSidFromAppContainerName(name.c_str(), &sid);
    return SUCCEEDED(hr) ? sid : nullptr;
}

bool GrantAppContainer(const std::wstring& path, DWORD rights, DWORD inheritance);

// AppContainer processes can only read files that grant ALL APPLICATION PACKAGES access.
bool GrantAppContainerRead(const std::wstring& path)
{
    return GrantAppContainer(path, GENERIC_READ | GENERIC_EXECUTE, NO_INHERITANCE);
}

bool GrantAppContainerWrite(const std::wstring& path)
{
    return GrantAppContainer(path, GENERIC_ALL, SUB_CONTAINERS_AND_OBJECTS_INHERIT);
}

bool GrantAppContainer(const std::wstring& path, DWORD rights, DWORD inheritance)
{
    PSID allPackages = nullptr;
    if (!ConvertStringSidToSidW(L"S-1-15-2-1", &allPackages))
        return false;
    PACL oldDacl = nullptr, newDacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    bool ok = false;
    if (GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &oldDacl,
                              nullptr, &sd) == ERROR_SUCCESS) {
        EXPLICIT_ACCESSW ea{};
        ea.grfAccessPermissions = rights;
        ea.grfAccessMode = GRANT_ACCESS;
        ea.grfInheritance = inheritance;
        ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
        ea.Trustee.ptstrName = (LPWSTR)allPackages;
        if (SetEntriesInAclW(1, &ea, oldDacl, &newDacl) == ERROR_SUCCESS)
            ok = SetNamedSecurityInfoW((LPWSTR)path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr,
                                       nullptr, newDacl, nullptr) == ERROR_SUCCESS;
    }
    if (newDacl) LocalFree(newDacl);
    if (sd) LocalFree(sd);
    LocalFree(allPackages);
    return ok;
}

// Pipe DACL: current user, SYSTEM, admins, and AppContainers; low integrity may write.
bool BuildPipeSecurity(SECURITY_ATTRIBUTES& sa)
{
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return false;
    BYTE buf[256];
    DWORD len = 0;
    BOOL got = GetTokenInformation(token, TokenUser, buf, sizeof(buf), &len);
    CloseHandle(token);
    if (!got)
        return false;
    wchar_t* userSid = nullptr;
    if (!ConvertSidToStringSidW(((TOKEN_USER*)buf)->User.Sid, &userSid))
        return false;
    std::wstring sddl = std::wstring(L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;") + userSid + L")(A;;GRGW;;;AC)S:(ML;;NW;;;LW)";
    LocalFree(userSid);
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = FALSE;
    return ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sa.lpSecurityDescriptor, nullptr) != 0;
}

}  // namespace

int wmain(int argc, wchar_t** argv)
{
    Options o;
    if (!ParseArgs(argc, argv, o)) {
        Usage();
        return 2;
    }
    if (o.session.jsonlPath.empty())
        o.session.jsonlPath = DefaultLogName();
    o.session.jsonlPath = FullPath(o.session.jsonlPath);

    const std::wstring dll = ExeDir() + L"\\winbox_hook.dll";
    if (GetFileAttributesW(dll.c_str()) == INVALID_FILE_ATTRIBUTES) {
        fwprintf(stderr, L"winbox: sensor not found: %ls\n", dll.c_str());
        return 1;
    }
    const std::wstring program = ResolveProgram(o.program);

    // ---- isolation session
    const std::wstring stamp = Stamp();
    if (o.session.configFlags & (WB_CFG_ISOLATE_FS | WB_CFG_ISOLATE_REG)) {
        if (o.session.sessionDir.empty()) {
            wchar_t local[MAX_PATH] = L"";
            GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH);
            o.session.sessionDir = std::wstring(local) + L"\\WinBox\\sessions\\" + stamp;
        }
        o.session.sessionDir = FullPath(o.session.sessionDir);
        if (!CreateSessionDirs(o.session.sessionDir)) {
            fwprintf(stderr, L"winbox: cannot create session directory %ls\n", o.session.sessionDir.c_str());
            return 1;
        }
        const std::wstring sid = CurrentUserSid();
        if (sid.empty()) {
            fwprintf(stderr, L"winbox: cannot determine the current user SID\n");
            return 1;
        }
        o.session.regRoot = L"\\REGISTRY\\USER\\" + sid + L"\\Software\\WinBox\\Sessions\\" + stamp;
    }

    // ---- optional AppContainer
    PSID acSid = nullptr;
    if (!o.appContainer.empty()) {
        acSid = GetAppContainerSid(o.appContainer);
        if (!acSid) {
            fwprintf(stderr, L"winbox: cannot create AppContainer profile '%ls'\n", o.appContainer.c_str());
            return 1;
        }
        if (!GrantAppContainerRead(dll))
            fwprintf(stderr, L"winbox: warning: could not grant AppContainer access to %ls\n", dll.c_str());
        GrantAppContainerRead(program);  // best effort; system binaries are already readable
        if (!o.session.sessionDir.empty())
            GrantAppContainerWrite(o.session.sessionDir);
    }

    // ---- start the session (pipe server)
    SECURITY_ATTRIBUTES sa{};
    if (!BuildPipeSecurity(sa)) {
        fwprintf(stderr, L"winbox: cannot build pipe security descriptor\n");
        return 1;
    }
    Session session;
    std::wstring err;
    if (!session.Start(o.session, &sa, &err)) {
        fwprintf(stderr, L"winbox: %ls\n", err.c_str());
        return 1;
    }

    // ---- job object: contains the whole process tree, kills it if we exit
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits));

    // ---- create the target suspended
    std::wstring cmd = Quote(program);
    for (const auto& a : o.args)
        cmd += L" " + Quote(a);

    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof(si);
    DWORD flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT;
    if (!o.sameConsole)
        flags |= CREATE_NEW_CONSOLE;

    std::vector<BYTE> attrBuf;
    SECURITY_CAPABILITIES caps{};
    if (acSid) {
        SIZE_T size = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
        attrBuf.resize(size);
        si.lpAttributeList = (LPPROC_THREAD_ATTRIBUTE_LIST)attrBuf.data();
        InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &size);
        caps.AppContainerSid = acSid;
        UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &caps, sizeof(caps), nullptr, nullptr);
        si.StartupInfo.cb = sizeof(STARTUPINFOEXW);
        flags |= EXTENDED_STARTUPINFO_PRESENT;
    }

    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, flags, nullptr, nullptr, &si.StartupInfo, &pi)) {
        fwprintf(stderr, L"winbox: CreateProcess failed (%ls)\n  command: %ls\n", Win32Error(GetLastError()).c_str(), cmd.c_str());
        return 1;
    }
    AssignProcessToJobObject(job, pi.hProcess);

    if (!WbIsX64Process(pi.hProcess)) {
        fwprintf(stderr, L"winbox: %ls is not an x64 program; this build instruments x64 only\n", program.c_str());
        TerminateProcess(pi.hProcess, 1);
        return 1;
    }

    session.Note(L"launching " + cmd + (acSid ? L"  [AppContainer: " + o.appContainer + L"]" : L""));
    DWORD injErr = WbInjectDll(pi.hProcess, dll.c_str(), 15000);
    if (injErr != ERROR_SUCCESS) {
        fwprintf(stderr, L"winbox: sensor injection failed (%ls)\n", Win32Error(injErr).c_str());
        TerminateProcess(pi.hProcess, 1);
        return 1;
    }
    ResumeThread(pi.hThread);

    // ---- wait for the tree to finish (or timeout / Ctrl+C)
    g_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    SetConsoleCtrlHandler(OnCtrl, TRUE);
    const ULONGLONG start = GetTickCount64();
    bool killed = false;
    for (;;) {
        if (WaitForSingleObject(g_stop, 250) == WAIT_OBJECT_0) {
            session.Note(L"interrupted - terminating process tree");
            killed = true;
            break;
        }
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION acct{};
        QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &acct, sizeof(acct), nullptr);
        if (acct.ActiveProcesses == 0)
            break;
        if (o.timeoutSec && GetTickCount64() - start > o.timeoutSec * 1000ull) {
            session.Note(L"timeout reached - terminating process tree");
            killed = true;
            break;
        }
    }
    if (killed)
        TerminateJobObject(job, 0xDEAD);

    // let the sensors' last messages drain
    for (int i = 0; i < 40 && session.ConnectedSensors() > 0; ++i)
        Sleep(50);

    DWORD exitCode = 0;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    session.Note(L"root process exited with code " + std::to_wstring(exitCode));
    session.PrintSummary();
    session.Close();

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(job);
    if (acSid)
        FreeSid(acSid);
    return (int)exitCode;
}
