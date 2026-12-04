// vm.cpp - see vm.h.
#include "vm.h"
#include "util.h"
#include <wincred.h>
#include <wincrypt.h>
#include <stdio.h>
#include <algorithm>
#include <functional>
#include <memory>
#include <thread>

#pragma comment(lib, "crypt32.lib")

#pragma comment(lib, "advapi32.lib")

namespace {

std::wstring ModuleDir()
{
    wchar_t p[MAX_PATH];
    GetModuleFileNameW(nullptr, p, MAX_PATH);
    std::wstring s = p;
    return s.substr(0, s.find_last_of(L'\\'));
}

std::wstring EnvVar(const wchar_t* name)
{
    wchar_t b[MAX_PATH] = L"";
    GetEnvironmentVariableW(name, b, MAX_PATH);
    return b;
}

std::wstring Trim(const std::wstring& s)
{
    size_t a = 0, b = s.size();
    while (a < b && iswspace(s[a]))
        ++a;
    while (b > a && iswspace(s[b - 1]))
        --b;
    return s.substr(a, b - a);
}

std::vector<std::wstring> List(const std::wstring& s)
{
    std::vector<std::wstring> out;
    size_t start = 0;
    for (size_t i = 0; i <= s.size(); ++i)
        if (i == s.size() || s[i] == L',') {
            const std::wstring v = Trim(s.substr(start, i - start));
            if (!v.empty())
                out.push_back(v);
            start = i + 1;
        }
    return out;
}

std::wstring Ini(const std::wstring& file, const wchar_t* section, const wchar_t* key, const wchar_t* def = L"")
{
    wchar_t buf[2048];
    GetPrivateProfileStringW(section, key, def, buf, _countof(buf), file.c_str());
    std::wstring v = buf;
    if (const size_t semi = v.find(L';'); semi != std::wstring::npos)  // trailing comments
        v.erase(semi);
    return Trim(v);
}

// a PowerShell single-quoted string literal
std::wstring Q(const std::wstring& s)
{
    std::wstring o = L"'";
    for (wchar_t c : s) {
        o += c;
        if (c == L'\'' || c == L'\x2018' || c == L'\x2019')
            o += c;
    }
    return o + L"'";
}

std::wstring Base64Utf16(const std::wstring& s)
{
    DWORD n = 0;
    const BYTE* d = (const BYTE*)s.data();
    const DWORD len = (DWORD)(s.size() * sizeof(wchar_t));
    CryptBinaryToStringW(d, len, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &n);
    std::wstring out(n, L'\0');
    CryptBinaryToStringW(d, len, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, out.data(), &n);
    out.resize(n);
    return out;
}

// Runs a PowerShell script (Windows PowerShell 5.1: the Hyper-V module and PowerShell Direct),
// feeding stdin and passing every output line to onLine. Returns false on timeout.
bool RunPowerShell(const std::wstring& script, const std::string& stdinText, DWORD timeoutMs,
                   const std::function<void(const std::string&)>& onLine)
{
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE inR, inW, outR, outW;
    if (!CreatePipe(&inR, &inW, &sa, 0) || !CreatePipe(&outR, &outW, &sa, 0))
        return false;
    SetHandleInformation(inW, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(outR, HANDLE_FLAG_INHERIT, 0);
    wchar_t sys[MAX_PATH];
    GetSystemDirectoryW(sys, MAX_PATH);
    std::wstring cmd = L"\"" + std::wstring(sys) + L"\\WindowsPowerShell\\v1.0\\powershell.exe\" -NoProfile -NonInteractive "
                       L"-ExecutionPolicy Bypass -EncodedCommand " + Base64Utf16(script);
    STARTUPINFOW si{sizeof(si)};
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = inR;
    si.hStdOutput = si.hStdError = outW;
    PROCESS_INFORMATION pi{};
    const BOOL ok = CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(inR);
    CloseHandle(outW);
    if (!ok) {
        CloseHandle(inW);
        CloseHandle(outR);
        return false;
    }
    DWORD w = 0;
    WriteFile(inW, stdinText.data(), (DWORD)stdinText.size(), &w, nullptr);
    CloseHandle(inW);
    // reader thread: lines out as they come
    std::thread reader([&] {
        std::string line;
        char buf[4096];
        DWORD n = 0;
        while (ReadFile(outR, buf, sizeof(buf), &n, nullptr) && n)
            for (DWORD i = 0; i < n; ++i) {
                if (buf[i] == '\n') {
                    if (!line.empty() && line.back() == '\r')
                        line.pop_back();
                    onLine(line);
                    line.clear();
                } else {
                    line += buf[i];
                }
            }
        if (!line.empty())
            onLine(line);
    });
    const bool finished = WaitForSingleObject(pi.hProcess, timeoutMs) == WAIT_OBJECT_0;
    if (!finished)
        TerminateProcess(pi.hProcess, 1);
    reader.join();
    CloseHandle(outR);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return finished;
}

// One VM of the pool, held through a named mutex until the analysis ends.
struct VmLease {
    HANDLE       mutex = nullptr;
    size_t       index = 0;
    ~VmLease()
    {
        if (mutex) {
            ReleaseMutex(mutex);
            CloseHandle(mutex);
        }
    }
};

bool Lease(const VmConfig& c, VmLease* out)
{
    std::vector<HANDLE> ms;
    for (const auto& vm : c.vms)
        ms.push_back(CreateMutexW(nullptr, FALSE, (L"Local\\WinBox-VM-" + vm).c_str()));
    DWORD r = WaitForMultipleObjects((DWORD)ms.size(), ms.data(), FALSE, 0);
    if (r == WAIT_TIMEOUT) {
        wprintf(L"[winbox-vm] all %zu VM(s) busy - waiting\n", ms.size());
        r = WaitForMultipleObjects((DWORD)ms.size(), ms.data(), FALSE, 6 * 3600 * 1000);
    }
    const bool ok = r < WAIT_OBJECT_0 + ms.size() || (r >= WAIT_ABANDONED_0 && r < WAIT_ABANDONED_0 + ms.size());
    const size_t got = ok ? (r >= WAIT_ABANDONED_0 ? r - WAIT_ABANDONED_0 : r - WAIT_OBJECT_0) : 0;
    for (size_t i = 0; i < ms.size(); ++i)
        if (!ok || i != got)
            CloseHandle(ms[i]);
    if (ok) {
        out->mutex = ms[got];
        out->index = got;
    }
    return ok;
}

}  // namespace

bool ReadCredential(const std::wstring& target, std::wstring* user, std::wstring* password)
{
    PCREDENTIALW cred = nullptr;
    if (!CredReadW(target.c_str(), CRED_TYPE_GENERIC, 0, &cred))
        return false;
    *user = cred->UserName ? cred->UserName : L"";
    password->assign((const wchar_t*)cred->CredentialBlob, cred->CredentialBlobSize / sizeof(wchar_t));
    SecureZeroMemory(cred->CredentialBlob, cred->CredentialBlobSize);
    CredFree(cred);
    return true;
}

bool LoadVmConfig(VmConfig* c, std::wstring* error)
{
    error->clear();
    std::wstring file;
    for (const std::wstring& f : {ModuleDir() + L"\\vm.ini", EnvVar(L"LOCALAPPDATA") + L"\\WinBox\\vm.ini"})
        if (GetFileAttributesW(f.c_str()) != INVALID_FILE_ATTRIBUTES) {
            file = f;
            break;
        }
    if (file.empty())
        return false;
    c->file = file;
    c->vms = List(Ini(file, L"hyperv", L"vms"));
    c->checkpoint = Ini(file, L"hyperv", L"checkpoint", L"clean");
    c->credential = Ini(file, L"hyperv", L"credential");
    c->guestDir = Ini(file, L"hyperv", L"guest_dir", L"C:\\WinBox");
    c->bootTimeoutSec = wcstoul(Ini(file, L"hyperv", L"boot_timeout", L"300").c_str(), nullptr, 10);
    if (c->vms.empty() || c->credential.empty()) {
        *error = file + L": [hyperv] needs vms and credential";
        return false;
    }
    if (c->bootTimeoutSec < 30)
        c->bootTimeoutSec = 30;
    const std::wstring url = Ini(file, L"gateway", L"url");
    if (!url.empty()) {
        c->gateway = true;
        c->gw.url = url;
        c->gwCredential = Ini(file, L"gateway", L"credential");
        c->gw.fingerprint = Ini(file, L"gateway", L"fingerprint");
        c->guestIps = List(Ini(file, L"gateway", L"guest_ip"));
        c->gw.hostIp = Ini(file, L"gateway", L"host_ip");
        c->gw.policy = Ini(file, L"gateway", L"policy", L"downloads");
        c->gw.capture = _wcsicmp(Ini(file, L"gateway", L"capture", L"yes").c_str(), L"no") != 0;
        if (c->gwCredential.empty() || c->guestIps.size() != c->vms.size()) {
            *error = file + L": [gateway] needs credential and one guest_ip per VM";
            return false;
        }
    }
    return true;
}

std::wstring VmScript(const VmConfig& c, const std::wstring& vm, const std::wstring& binDir, const std::wstring& sample,
                      const std::vector<std::wstring>& args, unsigned timeoutSec, const std::wstring& sessionDir, bool quiet, bool verbose)
{
    std::wstring argList = L"@(";
    for (size_t i = 0; i < args.size(); ++i)
        argList += (i ? L"," : L"") + Q(args[i]);
    argList += L")";
    const std::wstring flags = quiet ? L"@('-q')" : verbose ? L"@('-v')" : L"@()";
    const size_t slash = sample.find_last_of(L"\\/");
    const std::wstring name = slash == std::wstring::npos ? sample : sample.substr(slash + 1);
    std::wstring s;
    s += L"$ErrorActionPreference = 'Stop'\n$ProgressPreference = 'SilentlyContinue'\n";
    s += L"function Say($k, $t) { [Console]::Out.WriteLine(\"WBVM $k $t\"); [Console]::Out.Flush() }\n";
    s += L"$user = [Console]::In.ReadLine(); $pw = [Console]::In.ReadLine()\n";
    s += L"$cred = New-Object System.Management.Automation.PSCredential($user, (ConvertTo-SecureString $pw -AsPlainText -Force)); $pw = $null\n";
    s += L"$vm = " + Q(vm) + L"; $cp = " + Q(c.checkpoint) + L"; $g = " + Q(c.guestDir) + L"; $bin = " + Q(binDir) + L"\n";
    s += L"$sample = " + Q(sample) + L"; $name = " + Q(name) + L"; $session = " + Q(sessionDir) + L"\n";
    s += L"$a = " + argList + L"; $flags = " + flags + L"; $timeout = " + std::to_wstring(timeoutSec) + L"\n";
    s += L"$s = $null\n";
    s += LR"PS(
try {
    Import-Module Hyper-V
    if (-not (Get-VMCheckpoint -VMName $vm -Name $cp -ErrorAction SilentlyContinue)) { throw "VM $vm has no checkpoint '$cp'" }
    Say step "restoring checkpoint '$cp' of $vm"
    Stop-VM -Name $vm -TurnOff -Force -ErrorAction SilentlyContinue -WarningAction SilentlyContinue
    Restore-VMCheckpoint -VMName $vm -Name $cp -Confirm:$false
    Start-VM -Name $vm
    Say step "waiting for the guest (PowerShell Direct)"
    $deadline = (Get-Date).AddSeconds(BOOT_TIMEOUT)
    while (-not $s) {
        if ((Get-Date) -gt $deadline) { throw "the guest did not answer within BOOT_TIMEOUT s over PowerShell Direct (credentials, or Guest Services?)" }
        try { $s = New-PSSession -VMName $vm -Credential $cred -ErrorAction Stop } catch { Start-Sleep -Seconds 3 }
    }
    Say step "copying WinBox and the sample into the guest"
    Invoke-Command -Session $s -ScriptBlock { param($g)
        Remove-Item -Recurse -Force $g -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force "$g\bin", "$g\sample" | Out-Null } -ArgumentList $g
    Get-ChildItem $bin -File | Where-Object { $_.Name -ne 'vm.ini' -and $_.Extension -in '.exe', '.dll' } |
        ForEach-Object { Copy-Item $_.FullName -Destination "$g\bin\" -ToSession $s }
    if (Test-Path "$bin\rules") { Copy-Item "$bin\rules" -Destination "$g\bin\" -ToSession $s -Recurse }
    Copy-Item -LiteralPath $sample -Destination "$g\sample\" -ToSession $s
    Say step "analysing $name inside $vm"
    Invoke-Command -Session $s -ScriptBlock { param($g, $name, $a, $t, $flags)
        & "$g\bin\winbox.exe" --no-vm --plain-console @flags --timeout $t --session-dir "$g\session" "$g\sample\$name" @a 2>&1 |
            ForEach-Object { "$_" }
        "WBVM exit $LASTEXITCODE"
        & tar.exe -cf "$g\session.tar" -C "$g\session" . 2>&1 | Out-Null
    } -ArgumentList $g, $name, $a, $timeout, $flags | ForEach-Object { [Console]::Out.WriteLine("$_"); [Console]::Out.Flush() }
    Say step "copying the session out of the guest"
    New-Item -ItemType Directory -Force $session | Out-Null
    Copy-Item "$g\session.tar" -Destination "$session\guest-session.tar" -FromSession $s
    & tar.exe -xf "$session\guest-session.tar" -C $session 2>&1 | Out-Null
    Remove-Item "$session\guest-session.tar" -Force
    Say done "ok"
} catch {
    Say error $_.Exception.Message
} finally {
    if ($s) { Remove-PSSession $s -ErrorAction SilentlyContinue }
    Stop-VM -Name $vm -TurnOff -Force -ErrorAction SilentlyContinue -WarningAction SilentlyContinue
    Restore-VMCheckpoint -VMName $vm -Name $cp -Confirm:$false -ErrorAction SilentlyContinue
    Say step "$vm powered off and restored to '$cp'"
}
)PS";
    for (size_t p; (p = s.find(L"BOOT_TIMEOUT")) != std::wstring::npos;)
        s.replace(p, 12, std::to_wstring(c.bootTimeoutSec));
    return s;
}

int RunInVm(const VmConfig& c, const std::wstring& binDir, const std::wstring& sample, const std::vector<std::wstring>& args,
            unsigned timeoutSec, const std::wstring& sessionDir, bool quiet, bool verbose)
{
    std::wstring user, password;
    if (!ReadCredential(c.credential, &user, &password)) {
        fwprintf(stderr, L"winbox: no credential '%ls' in Credential Manager (cmdkey /generic:%ls /user:<guest user> /pass)\n",
                 c.credential.c_str(), c.credential.c_str());
        return 1;
    }
    VmLease lease;
    if (!Lease(c, &lease)) {
        fwprintf(stderr, L"winbox: no VM of the pool became free\n");
        return 1;
    }
    const std::wstring vm = c.vms[lease.index];
    CreateDirs(sessionDir + L"\\net");
    wprintf(L"[winbox-vm] %ls (%ls) - session %ls\n", vm.c_str(), c.file.c_str(), sessionDir.c_str());

    std::unique_ptr<Gateway> gw;
    if (c.gateway) {
        GatewayConfig g = c.gw;
        g.guestIp = c.guestIps[lease.index];
        if (!ReadCredential(c.gwCredential, &g.user, &g.password)) {
            fwprintf(stderr, L"winbox: no credential '%ls' for the gateway in Credential Manager\n", c.gwCredential.c_str());
            return 1;
        }
        gw = std::make_unique<Gateway>(g);
        std::wstring err;
        if (!gw->Prepare(sessionDir + L"\\net\\gateway.pcap", &err)) {
            fwprintf(stderr, L"winbox: %ls - not analysing without the network policy in place\n", err.c_str());
            return 1;
        }
        wprintf(L"[winbox-vm] gateway policy '%ls' for %ls%ls\n", g.policy.c_str(), g.guestIp.c_str(),
                g.capture ? L", capture -> net\\gateway.pcap" : L"");
    }

    const unsigned runTimeout = timeoutSec ? timeoutSec : 300;  // a VM run always ends
    const std::wstring script = VmScript(c, vm, binDir, sample, args, runTimeout, sessionDir, quiet, verbose);
    std::string secret = Utf8(user) + "\n" + Utf8(password) + "\n";
    SecureZeroMemory(password.data(), password.size() * sizeof(wchar_t));
    int exitCode = 1;
    std::string failure;
    const DWORD budgetMs = (c.bootTimeoutSec + runTimeout + 600) * 1000;
    const bool finished = RunPowerShell(script, secret, budgetMs, [&](const std::string& line) {
        if (line.rfind("WBVM exit ", 0) == 0)
            exitCode = atoi(line.c_str() + 10);
        else if (line.rfind("WBVM step ", 0) == 0)
            printf("[winbox-vm] %s\n", line.c_str() + 10);
        else if (line.rfind("WBVM error ", 0) == 0)
            failure = line.substr(11);
        else if (line.rfind("WBVM done", 0) != 0)
            printf("%s\n", line.c_str());
        fflush(stdout);
    });
    SecureZeroMemory(secret.data(), secret.size());
    if (!finished) {  // the script hung: make sure the VM is off and clean
        failure = "the VM run exceeded its time budget";
        RunPowerShell(L"Stop-VM -Name " + Q(vm) + L" -TurnOff -Force; Restore-VMCheckpoint -VMName " + Q(vm) + L" -Name " + Q(c.checkpoint) +
                          L" -Confirm:$false",
                      "", 120000, [](const std::string&) {});
    }
    uint64_t packets = 0;
    if (gw) {
        gw->Finish();
        packets = gw->CapturedPackets();
    }
    const std::string meta = "{\"backend\":\"hyper-v\",\"vm\":" + JsonStr(vm) + ",\"checkpoint\":" + JsonStr(c.checkpoint) +
                             ",\"gateway\":" + (c.gateway ? JsonStr(c.gw.policy) : std::string("null")) +
                             ",\"captured_packets\":" + std::to_string(packets) + ",\"error\":" + JsonStr(Widen(failure.c_str())) + "}\n";
    WriteWholeFile(sessionDir + L"\\vm.json", meta.data(), meta.size());
    if (!failure.empty()) {
        fprintf(stderr, "winbox: VM analysis failed: %s\n", failure.c_str());
        return 1;
    }
    if (c.gateway)
        wprintf(L"[winbox-vm] gateway captured %llu packet(s)\n", (unsigned long long)packets);
    return exitCode;
}
