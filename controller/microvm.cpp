// microvm.cpp - see microvm.h.
#include "microvm.h"
#include "util.h"
#include <stdio.h>
#include <string>

namespace {

std::wstring System32(const wchar_t* file)
{
    wchar_t sys[MAX_PATH];
    GetSystemDirectoryW(sys, MAX_PATH);
    return std::wstring(sys) + L"\\" + file;
}

bool Exists(const std::wstring& p) { return !p.empty() && GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES; }

std::wstring Xml(const std::wstring& s)
{
    std::wstring o;
    for (wchar_t c : s)
        o += c == L'&' ? L"&amp;" : c == L'<' ? L"&lt;" : c == L'>' ? L"&gt;" : std::wstring(1, c);
    return o;
}

// one cmd.exe argument: quoted, % doubled (a batch file expands it), quotes dropped
std::string CmdArg(const std::wstring& a)
{
    std::string s = "\"";
    for (char c : Utf8(a)) {
        if (c == '"')
            continue;
        if (c == '%')
            s += '%';
        s += c;
    }
    return s + "\"";
}

// Runs a program and returns its output (wsb.exe).
bool Run(const std::wstring& cmdline, std::string* output, DWORD timeoutMs)
{
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE r, w;
    if (!CreatePipe(&r, &w, &sa, 0))
        return false;
    SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{sizeof(si)};
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = si.hStdError = w;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION pi{};
    std::wstring cmd = cmdline;
    const BOOL ok = CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(w);
    if (!ok) {
        CloseHandle(r);
        return false;
    }
    char buf[4096];
    DWORD n = 0;
    while (ReadFile(r, buf, sizeof(buf), &n, nullptr) && n)
        output->append(buf, n);
    const bool done = WaitForSingleObject(pi.hProcess, timeoutMs) == WAIT_OBJECT_0;
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(r);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return done && code == 0;
}

// the sandbox id in "wsb start" output (a GUID)
std::wstring FindGuid(const std::string& s)
{
    for (size_t i = 0; i + 36 <= s.size(); ++i) {
        bool ok = true;
        for (size_t k = 0; k < 36 && ok; ++k) {
            const char c = s[i + k];
            ok = (k == 8 || k == 13 || k == 18 || k == 23) ? c == '-' : isxdigit((unsigned char)c) != 0;
        }
        if (ok)
            return Widen(s.substr(i, 36).c_str());
    }
    return L"";
}

void CopyTail(const std::wstring& file, uint64_t* offset)
{
    HANDLE h = CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0,
                           nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return;
    LARGE_INTEGER pos;
    pos.QuadPart = (LONGLONG)*offset;
    SetFilePointerEx(h, pos, nullptr, FILE_BEGIN);
    char buf[8192];
    DWORD n = 0;
    while (ReadFile(h, buf, sizeof(buf), &n, nullptr) && n) {
        fwrite(buf, 1, n, stdout);
        *offset += n;
    }
    fflush(stdout);
    CloseHandle(h);
}

}  // namespace

MicroVm DetectMicroVm()
{
    MicroVm vm;
    wchar_t found[MAX_PATH];
    if (SearchPathW(nullptr, L"wsb.exe", nullptr, MAX_PATH, found, nullptr))  // Windows 11 24H2+ CLI (also an app alias)
        vm.wsb = found;
    else if (Exists(System32(L"wsb.exe")))
        vm.wsb = System32(L"wsb.exe");
    if (Exists(System32(L"WindowsSandbox.exe")))
        vm.client = System32(L"WindowsSandbox.exe");
    return vm;
}

std::wstring MicroVmConfig(const std::wstring& binDir, const std::wstring& inDir, const std::wstring& outDir, unsigned memoryMb)
{
    auto map = [](const std::wstring& host, const wchar_t* guest, bool readOnly) {
        return L"<MappedFolder><HostFolder>" + Xml(host) + L"</HostFolder><SandboxFolder>" + guest + L"</SandboxFolder><ReadOnly>" +
               (readOnly ? L"true" : L"false") + L"</ReadOnly></MappedFolder>";
    };
    return L"<Configuration>"
           L"<vGPU>Disable</vGPU>"
           L"<Networking>Enable</Networking>"  // WinBox's real downloads; the sample has no network in the guest either
           L"<ClipboardRedirection>Disable</ClipboardRedirection>"
           L"<PrinterRedirection>Disable</PrinterRedirection>"
           L"<AudioInput>Disable</AudioInput>"
           L"<VideoInput>Disable</VideoInput>"
           L"<ProtectedClient>Enable</ProtectedClient>"
           L"<MemoryInMB>" + std::to_wstring(memoryMb) + L"</MemoryInMB>"
           L"<MappedFolders>" +
           map(binDir, L"C:\\WinBox\\src\\bin", true) + map(inDir, L"C:\\WinBox\\in", true) + map(outDir, L"C:\\WinBox\\out", false) +
           L"</MappedFolders>"
           L"<LogonCommand><Command>C:\\WinBox\\in\\run.cmd</Command></LogonCommand>"
           L"</Configuration>";
}

std::string MicroVmScript(const std::wstring& sampleName, const std::vector<std::wstring>& args, unsigned timeoutSec, bool quiet,
                          bool verbose)
{
    std::string argLine;
    for (const auto& a : args)
        argLine += " " + CmdArg(a);
    std::string s =
        "@echo off\r\n"
        "rem WinBox micro-VM: runs in the disposable guest at logon (controller/microvm.h)\r\n"
        "set OUT=C:\\WinBox\\out\r\n"
        "echo [winbox-microvm] guest up: preparing> %OUT%\\console.txt\r\n"
        "mkdir C:\\WinBox\\bin C:\\WinBox\\work 2>nul\r\n"
        "robocopy C:\\WinBox\\src\\bin C:\\WinBox\\bin /E /R:1 /W:1 /NFL /NDL /NJH /NJS /NP >nul\r\n"
        "rem the guest is thrown away afterwards: Defender must not quarantine the sample before it runs\r\n"
        "powershell -NoProfile -ExecutionPolicy Bypass -Command \"Add-MpPreference -ExclusionPath 'C:\\WinBox',$env:TEMP; "
        "Set-MpPreference -DisableRealtimeMonitoring $true -DisableBehaviorMonitoring $true -DisableIOAVProtection $true "
        "-DisableScriptScanning $true\" >nul 2>&1\r\n"
        "echo [winbox-microvm] analysing>> %OUT%\\console.txt\r\n"
        "C:\\WinBox\\bin\\winbox.exe --no-vm --same-console --plain-console" +
        std::string(quiet ? " -q" : verbose ? " -v" : "") + " --timeout " + std::to_string(timeoutSec) +
        " --session-dir C:\\WinBox\\work\\session " + CmdArg(L"C:\\WinBox\\in\\" + sampleName) + argLine + " >> %OUT%\\console.txt 2>&1\r\n"
        "set CODE=%ERRORLEVEL%\r\n"
        "tar -cf %OUT%\\session.tar -C C:\\WinBox\\work\\session . >> %OUT%\\console.txt 2>&1\r\n"
        "echo %CODE%> %OUT%\\done.txt\r\n";
    return s;
}

int RunInMicroVm(const MicroVm& vm, const std::wstring& binDir, const std::wstring& sample, const std::vector<std::wstring>& args,
                 unsigned timeoutSec, const std::wstring& sessionDir, bool quiet, bool verbose)
{
    // one micro-VM at a time
    HANDLE mutex = CreateMutexW(nullptr, FALSE, L"Local\\WinBox-MicroVM");
    if (mutex && WaitForSingleObject(mutex, 0) == WAIT_TIMEOUT) {
        wprintf(L"[winbox-microvm] another analysis is using the micro-VM - waiting\n");
        WaitForSingleObject(mutex, INFINITE);
    }
    struct Release {
        HANDLE m;
        ~Release()
        {
            if (m) {
                ReleaseMutex(m);
                CloseHandle(m);
            }
        }
    } release{mutex};

    const unsigned runTimeout = timeoutSec ? timeoutSec : 300;  // a VM run always ends
    const std::wstring stage = sessionDir + L"\\microvm", inDir = stage + L"\\in", outDir = stage + L"\\out";
    const size_t slash = sample.find_last_of(L"\\/");
    const std::wstring name = slash == std::wstring::npos ? sample : sample.substr(slash + 1);
    if (!CreateDirs(inDir) || !CreateDirs(outDir) || !CopyFileW(sample.c_str(), (inDir + L"\\" + name).c_str(), FALSE)) {
        fwprintf(stderr, L"winbox: cannot stage the sample in %ls\n", stage.c_str());
        return 1;
    }
    const std::string script = MicroVmScript(name, args, runTimeout, quiet, verbose);
    WriteWholeFile(inDir + L"\\run.cmd", script.data(), script.size());
    const std::wstring config = MicroVmConfig(binDir, inDir, outDir, 4096);

    wprintf(L"[winbox-microvm] starting a disposable Windows Sandbox for %ls\n", name.c_str());
    fflush(stdout);
    std::wstring id;
    PROCESS_INFORMATION client{};
    const ULONGLONG started = GetTickCount64();
    if (!vm.wsb.empty()) {
        std::string out;
        Run(L"\"" + vm.wsb + L"\" start --config \"" + config + L"\"", &out, 120000);
        id = FindGuid(out);
        if (id.empty()) {
            fprintf(stderr, "winbox: Windows Sandbox did not start: %s\n", out.c_str());
            return 1;
        }
    } else {
        const std::wstring wsbFile = stage + L"\\winbox.wsb";
        const std::string xml = Utf8(config);
        WriteWholeFile(wsbFile, xml.data(), xml.size());
        STARTUPINFOW si{sizeof(si)};
        std::wstring cmd = L"\"" + vm.client + L"\" \"" + wsbFile + L"\"";
        if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &client)) {
            fwprintf(stderr, L"winbox: Windows Sandbox did not start (%lu)\n", GetLastError());
            return 1;
        }
    }

    // follow the guest until it reports done (or the budget runs out)
    const ULONGLONG budget = (ULONGLONG)(240 + runTimeout + 180) * 1000;  // boot + analysis + packing
    uint64_t offset = 0;
    bool done = false;
    while (!done && GetTickCount64() - started < budget) {
        Sleep(500);
        CopyTail(outDir + L"\\console.txt", &offset);
        done = Exists(outDir + L"\\done.txt");
    }
    CopyTail(outDir + L"\\console.txt", &offset);

    // the VM is discarded: nothing of it survives
    if (!id.empty()) {
        std::string ignored;
        Run(L"\"" + vm.wsb + L"\" stop --id " + id, &ignored, 120000);
    } else {
        std::string ignored;  // the window and its session host
        Run(L"\"" + System32(L"taskkill.exe") + L"\" /f /im WindowsSandboxRemoteSession.exe /im WindowsSandboxClient.exe /im WindowsSandbox.exe",
            &ignored, 30000);
        if (client.hProcess) {
            CloseHandle(client.hProcess);
            CloseHandle(client.hThread);
        }
    }

    std::string code = "1", failure;
    if (!done) {
        failure = "the micro-VM did not finish within its time budget (did Windows Sandbox start? is the feature enabled?)";
    } else {
        std::string d;
        ReadWholeFile(outDir + L"\\done.txt", &d);
        code = d.substr(0, d.find_first_of("\r\n "));
        std::string ignored;
        if (!Run(L"\"" + System32(L"tar.exe") + L"\" -xf \"" + outDir + L"\\session.tar\" -C \"" + sessionDir + L"\"", &ignored, 300000))
            failure = "the session could not be unpacked from the micro-VM";
    }
    MoveFileExW((outDir + L"\\console.txt").c_str(), (sessionDir + L"\\console.txt").c_str(), MOVEFILE_REPLACE_EXISTING);
    // the staged copy of the sample is live malware under its real name: not left in the session
    for (const std::wstring& f : {inDir + L"\\" + name, inDir + L"\\run.cmd", outDir + L"\\session.tar", outDir + L"\\done.txt",
                                  stage + L"\\winbox.wsb"})
        DeleteFileW(f.c_str());
    RemoveDirectoryW(inDir.c_str());
    RemoveDirectoryW(outDir.c_str());
    RemoveDirectoryW(stage.c_str());
    const std::string meta = "{\"backend\":\"windows-sandbox\",\"cli\":" + std::string(id.empty() ? "false" : "true") + ",\"id\":" +
                             JsonStr(id) + ",\"seconds\":" + std::to_string((GetTickCount64() - started) / 1000) + ",\"guest_exit\":" + std::to_string(atoi(code.c_str())) +
                             ",\"error\":" + JsonStr(Widen(failure.c_str())) + "}\n";
    WriteWholeFile(sessionDir + L"\\microvm.json", meta.data(), meta.size());
    if (!failure.empty()) {
        fprintf(stderr, "winbox: %s\n", failure.c_str());
        return 1;
    }
    wprintf(L"[winbox-microvm] done in %llu s - the micro-VM is gone; session %ls\n", (GetTickCount64() - started) / 1000, sessionDir.c_str());
    return atoi(code.c_str());
}
