// microvm.cpp - see microvm.h.
#include <winsock2.h>
#include <ws2tcpip.h>
#include "microvm.h"
#include "fetch.h"
#include "vmrecv.h"
#include "diag.h"
#include "util.h"
#include "../common/wb_vmchan.h"
#include <objbase.h>
#include <hvsocket.h>
#include <computecore.h>
#include <initguid.h>
#include <virtdisk.h>
#include <stdio.h>
#include <sddl.h>
#include <intrin.h>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "ole32.lib")

namespace {

// ---- HCS (computecore.dll) and virtdisk.dll, loaded on demand: winbox.exe must start everywhere
struct Hcs {
    decltype(&::HcsCreateOperation)            CreateOperation = nullptr;
    decltype(&::HcsCloseOperation)             CloseOperation = nullptr;
    decltype(&::HcsWaitForOperationResult)     Wait = nullptr;
    decltype(&::HcsCreateComputeSystem)        Create = nullptr;
    decltype(&::HcsStartComputeSystem)         Start = nullptr;
    decltype(&::HcsTerminateComputeSystem)     Terminate = nullptr;
    decltype(&::HcsCloseComputeSystem)         Close = nullptr;
    decltype(&::HcsGetComputeSystemProperties) Properties = nullptr;
    decltype(&::HcsGrantVmAccess)              Grant = nullptr;
    decltype(&::HcsPauseComputeSystem)         Pause = nullptr;  // warm state (image preparation)
    decltype(&::HcsSaveComputeSystem)          Save = nullptr;
    decltype(&::CreateVirtualDisk)             CreateDisk = nullptr;
    bool Load()
    {
        HMODULE c = LoadLibraryExW(L"computecore.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        HMODULE v = LoadLibraryExW(L"virtdisk.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!c || !v)
            return false;
#define WB_GET(field, mod, name) *(FARPROC*)&field = GetProcAddress(mod, name)
        WB_GET(CreateOperation, c, "HcsCreateOperation");
        WB_GET(CloseOperation, c, "HcsCloseOperation");
        WB_GET(Wait, c, "HcsWaitForOperationResult");
        WB_GET(Create, c, "HcsCreateComputeSystem");
        WB_GET(Start, c, "HcsStartComputeSystem");
        WB_GET(Terminate, c, "HcsTerminateComputeSystem");
        WB_GET(Close, c, "HcsCloseComputeSystem");
        WB_GET(Properties, c, "HcsGetComputeSystemProperties");
        WB_GET(Grant, c, "HcsGrantVmAccess");
        WB_GET(Pause, c, "HcsPauseComputeSystem");
        WB_GET(Save, c, "HcsSaveComputeSystem");
        WB_GET(CreateDisk, v, "CreateVirtualDisk");
#undef WB_GET
        return CreateOperation && CloseOperation && Wait && Create && Start && Terminate && Close && Properties && Grant && CreateDisk;
    }
    // runs one asynchronous HCS call to completion; the result document in *result
    template <class F>
    HRESULT Run(F call, DWORD timeoutMs, std::wstring* result = nullptr)
    {
        HCS_OPERATION op = CreateOperation(nullptr, nullptr);
        if (!op)
            return E_OUTOFMEMORY;
        HRESULT hr = call(op);
        PWSTR doc = nullptr;
        if (SUCCEEDED(hr))
            hr = Wait(op, timeoutMs, &doc);
        if (doc) {
            if (result)
                *result = doc;
            LocalFree(doc);
        }
        CloseOperation(op);
        return hr;
    }
};

std::wstring JsonEsc(const std::wstring& s)
{
    std::wstring o;
    for (wchar_t c : s)
        o += c == L'\\' ? L"\\\\" : c == L'"' ? L"\\\"" : std::wstring(1, c);
    return o;
}

bool Elevated()
{
    HANDLE t = nullptr;
    TOKEN_ELEVATION e{};
    DWORD n = 0;
    const bool ok = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t) && GetTokenInformation(t, TokenElevation, &e, sizeof(e), &n) &&
                    e.TokenIsElevated;
    if (t)
        CloseHandle(t);
    return ok;
}

std::wstring Hex(HRESULT hr)
{
    wchar_t b[16];
    swprintf_s(b, L"0x%08lX", (unsigned long)hr);
    return b;
}

// every file the guest needs: WinBox's binaries and rules
void CollectBin(const std::wstring& dir, const std::wstring& rel, std::vector<std::pair<std::wstring, std::wstring>>* out)
{
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE)
        return;
    do {
        const std::wstring n = fd.cFileName;
        if (n == L"." || n == L"..")
            continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (_wcsicmp(n.c_str(), L"rules") == 0)
                CollectBin(dir + L"\\" + n, rel + n + L"\\", out);
            continue;
        }
        const size_t dot = n.find_last_of(L'.');
        const std::wstring ext = dot == std::wstring::npos ? L"" : n.substr(dot);
        if (_wcsicmp(ext.c_str(), L".exe") == 0 || _wcsicmp(ext.c_str(), L".dll") == 0 || _wcsicmp(ext.c_str(), L".rules") == 0 ||
            _wcsicmp(ext.c_str(), L".yar") == 0)
            out->push_back({dir + L"\\" + n, rel + n});
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

}  // namespace

// The hypervisor this machine runs under, from CPUID ("" without one). Hyper-V's root partition
// reports "Microsoft Hv" too; a Hyper-V *guest* is told apart by its firmware model.
std::wstring HypervisorBelow()
{
    int r[4];
    __cpuid(r, 1);
    if (!(r[2] & (1 << 31)))
        return L"";
    __cpuid(r, 0x40000000);
    char v[13] = {};
    memcpy(v, &r[1], 4), memcpy(v + 4, &r[2], 4), memcpy(v + 8, &r[3], 4);
    const std::string s = v;
    if (s == "VMwareVMware") return L"VMware";
    if (s == "VBoxVBoxVBox") return L"VirtualBox";
    if (s == "KVMKVMKVM") return L"KVM / QEMU";
    if (s.rfind("prl hyperv", 0) == 0 || s == " lrpepyh  vr") return L"Parallels";
    if (s == "XenVMMXenVMM") return L"Xen";
    if (s == "Microsoft Hv") {
        wchar_t model[128] = L"";
        DWORD n = sizeof(model);
        RegGetValueW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SystemInformation", L"SystemProductName", RRF_RT_REG_SZ,
                     nullptr, model, &n);
        return wcsstr(model, L"Virtual Machine") ? L"Hyper-V (this machine is a Hyper-V guest)" : L"Hyper-V";
    }
    return L"an unknown hypervisor (" + std::wstring(s.begin(), s.end()) + L")";
}

namespace {

std::string ManifestText(const std::string& j, const char* key, size_t from = 0)
{
    const std::string k = std::string("\"") + key + "\":";
    size_t p = j.find(k, from);
    if (p == std::string::npos)
        return {};
    p += k.size();
    while (p < j.size() && (j[p] == ' ' || j[p] == '\t'))
        ++p;
    if (p < j.size() && j[p] == '"') {
        const size_t e = j.find('"', p + 1);
        return e == std::string::npos ? std::string() : j.substr(p + 1, e - p - 1);
    }
    size_t e = p;
    while (e < j.size() && (isalnum((unsigned char)j[e]) || j[e] == '.' || j[e] == '-'))
        ++e;
    return j.substr(p, e - p);
}

// "2027-03-06T10:00:00Z" -> FILETIME (0 if malformed)
unsigned long long ParseUtc(const std::string& s)
{
    SYSTEMTIME st{};
    if (sscanf_s(s.c_str(), "%hu-%hu-%huT%hu:%hu:%hu", &st.wYear, &st.wMonth, &st.wDay, &st.wHour, &st.wMinute, &st.wSecond) != 6)
        return 0;
    FILETIME ft;
    return SystemTimeToFileTime(&st, &ft) ? ((unsigned long long)ft.dwHighDateTime << 32) | ft.dwLowDateTime : 0;
}

// size / modified of a file against the manifest's {"size":..,"modified":..} block after `key`
bool MatchesManifest(const std::string& j, const char* key, const std::wstring& path)
{
    const size_t at = j.find(std::string("\"") + key + "\":");
    if (at == std::string::npos)
        return true;  // not fingerprinted (an older image): nothing to compare
    WIN32_FILE_ATTRIBUTE_DATA a;
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &a))
        return false;
    const unsigned long long size = ((unsigned long long)a.nFileSizeHigh << 32) | a.nFileSizeLow;
    const unsigned long long mod = ((unsigned long long)a.ftLastWriteTime.dwHighDateTime << 32) | a.ftLastWriteTime.dwLowDateTime;
    return _strtoui64(ManifestText(j, "size", at).c_str(), nullptr, 10) == size &&
           _strtoui64(ManifestText(j, "modified", at).c_str(), nullptr, 10) == mod;
}

}  // namespace

void ReadImageManifest(MicroVm* vm, unsigned long long nowUtc)
{
    const std::wstring stem = vm->baseImage.substr(0, vm->baseImage.find_last_of(L'.'));
    const std::wstring state = stem + L".vmrs";
    vm->savedState = GetFileAttributesW(state.c_str()) != INVALID_FILE_ATTRIBUTES ? state : L"";
    std::string j;
    if (!ReadWholeFile(stem + L".json", &j))
        return;  // an image without a manifest (built by an older tool): usable as it is
    vm->edition = WideFromUtf8(ManifestText(j, "edition"));
    vm->build = WideFromUtf8(ManifestText(j, "build"));
    vm->serial = WideFromUtf8(ManifestText(j, "serial"));
    vm->expires = WideFromUtf8(ManifestText(j, "expires"));
    if (!MatchesManifest(j, "image", vm->baseImage)) {
        // the base changed after the warm state was saved: resuming it would corrupt the guest
        vm->notice = L"the micro-VM image changed after it was built - its warm state is not used (rebuild: winbox_image.exe)";
        vm->savedState.clear();
    } else if (!vm->savedState.empty() && !MatchesManifest(j, "state", vm->savedState)) {
        vm->notice = L"the micro-VM's warm state does not match its image - booting instead (rebuild: winbox_image.exe)";
        vm->savedState.clear();
    }
    if (const unsigned long long exp = ParseUtc(ManifestText(j, "expires"))) {
        if (!nowUtc) {
            FILETIME n;
            GetSystemTimeAsFileTime(&n);
            nowUtc = ((unsigned long long)n.dwHighDateTime << 32) | n.dwLowDateTime;
        }
        const long long days = ((long long)exp - (long long)nowUtc) / (24LL * 3600 * 10000000);
        std::wstring when = vm->expires.substr(0, 10);
        if ((long long)exp <= (long long)nowUtc)
            vm->notice = L"the micro-VM's evaluation Windows expired on " + when +
                         L" (it shuts down hourly) - rebuild the image: winbox_image.exe";
        else if (days < 14)
            vm->notice = L"the micro-VM's evaluation Windows expires in " + std::to_wstring(days) + L" day" + (days == 1 ? L"" : L"s") +
                         L" (" + when + L") - rebuild the image soon: winbox_image.exe";
    }
}

MicroVm DetectMicroVm()
{
    MicroVm vm;
    Hcs h;
    vm.hcs = h.Load();
    vm.elevated = Elevated();
    vm.hypervisor = HypervisorBelow();
    wchar_t local[MAX_PATH] = L"", exe[MAX_PATH] = L"";
    GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH);
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring exeDir = exe;
    exeDir = exeDir.substr(0, exeDir.find_last_of(L'\\'));
    for (const std::wstring& p : {std::wstring(local) + L"\\WinBox\\microvm\\base.vhdx", exeDir + L"\\microvm\\base.vhdx"})
        if (GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES) {
            vm.baseImage = p;
            break;
        }
    if (!vm.baseImage.empty())
        ReadImageManifest(&vm);
    // the first obstacle, with what fixes it
    const bool foreignVm = !vm.hypervisor.empty() && vm.hypervisor != L"Hyper-V";
    if (foreignVm && !vm.hcs)
        vm.why = L"this machine is itself a VM (" + vm.hypervisor + L") - enable nested virtualization for it (VMware: \"Virtualize Intel "
                 L"VT-x/EPT\"; VirtualBox: \"Nested VT-x/AMD-V\"; Hyper-V: Set-VMProcessor -ExposeVirtualizationExtensions $true), "
                 L"then turn on Virtual Machine Platform";
    else if (vm.hypervisor.empty() && !IsProcessorFeaturePresent(PF_VIRT_FIRMWARE_ENABLED))
        vm.why = L"hardware virtualization is off - enable Intel VT-x / AMD-V (SVM) in the BIOS / UEFI settings";
    else if (!vm.hcs)
        vm.why = L"turn on \"Virtual Machine Platform\" (or Hyper-V) in Windows Features and restart";
    else if (vm.baseImage.empty())
        vm.why = L"no micro-VM image - build it once: winbox_image.exe";
    else if (!vm.elevated)
        vm.why = L"creating a VM needs administrator rights - run WinBox as administrator";
    return vm;
}

std::string MicroVmDocument(const std::wstring& diskPath, unsigned memoryMb, unsigned processors, const std::wstring& restoreState,
                            const std::wstring& serial)
{
    const std::wstring doc =
        L"{\"SchemaVersion\":{\"Major\":2,\"Minor\":1},"
        L"\"Owner\":\"WinBox\","
        L"\"ShouldTerminateOnLastHandleClosed\":true,"
        L"\"VirtualMachine\":{"
        L"\"StopOnReset\":true," +
        // resume the image's saved running state instead of booting (same devices, a new disk on top)
        (restoreState.empty() ? std::wstring() : L"\"RestoreState\":{\"SaveStateFilePath\":\"" + JsonEsc(restoreState) + L"\"},") +
        L"\"Chipset\":{\"Uefi\":{\"BootThis\":{\"DeviceType\":\"ScsiDrive\",\"DevicePath\":\"Primary\",\"DiskNumber\":0}}" +
        // the image's own firmware serial numbers (a Dell service tag) instead of Hyper-V's
        (serial.empty() ? std::wstring() : L",\"BaseBoardSerialNumber\":\"" + JsonEsc(serial) + L"\",\"ChassisSerialNumber\":\"" + JsonEsc(serial) + L"\"") +
        L"},"
        L"\"ComputeTopology\":{\"Memory\":{\"SizeInMB\":" + std::to_wstring(memoryMb) + L",\"AllowOvercommit\":true},"
        L"\"Processor\":{\"Count\":" + std::to_wstring(processors) + L"}},"
        L"\"Devices\":{"
        L"\"Scsi\":{\"Primary\":{\"Attachments\":{\"0\":{\"Type\":\"VirtualDisk\",\"Path\":\"" + JsonEsc(diskPath) + L"\"}}}},"
        // the agent's service: only the host (SYSTEM / administrators) may connect to it
        L"\"HvSocket\":{\"HvSocketConfig\":{\"DefaultBindSecurityDescriptor\":\"D:P(D;;FA;;;WD)\","
        L"\"ServiceTable\":{\"" WB_VM_SERVICE_ID_STR L"\":{\"BindSecurityDescriptor\":\"D:P(A;;FA;;;WD)\","
        L"\"ConnectSecurityDescriptor\":\"D:P(A;;FA;;;SY)(A;;FA;;;BA)\",\"AllowWildcardBinds\":true}}}}"
        L"}}}";
    return Utf8(doc);
}

int RunAgentSession(uintptr_t sock, const std::string& token, const std::wstring& binDir, const std::wstring& sample,
                    const std::vector<std::wstring>& args, unsigned timeoutSec, const std::wstring& sessionDir, bool quiet, bool verbose,
                    std::wstring* error)
{
    WbVmChannel ch((SOCKET)sock);
    if (!ch.Send(WB_VM_HELLO, token)) {
        *error = L"the agent did not accept the connection";
        return -1;
    }
    {  // a VM resumed from the saved state wakes up at the snapshot's time
        FILETIME now;
        GetSystemTimeAsFileTime(&now);
        std::string clock;
        WbVmPut64(clock, ((uint64_t)now.dwHighDateTime << 32) | now.dwLowDateTime);
        ch.Send(WB_VM_CLOCK, clock);
    }
    // WinBox and the sample
    std::vector<std::pair<std::wstring, std::wstring>> files;
    CollectBin(binDir, L"bin\\", &files);
    const std::wstring sampleName = sample.substr(sample.find_last_of(L"\\/") + 1);
    files.push_back({sample, sampleName});
    for (const auto& [path, rel] : files) {
        std::string data;
        if (!ReadWholeFile(path, &data)) {
            *error = L"cannot read " + path;
            return -1;
        }
        const std::string name = Utf8(rel);
        std::string msg;
        msg += (char)(name.size() & 0xFF), msg += (char)(name.size() >> 8);
        msg += name + data;
        if (!ch.Send(WB_VM_PUT, msg)) {
            *error = L"the connection to the agent broke while sending " + rel;
            return -1;
        }
    }
    std::string run;
    WbVmPut32(run, timeoutSec);
    WbVmPut32(run, quiet ? 1u : verbose ? 2u : 0u);
    run += Utf8(sampleName);
    for (const auto& a : args)
        run += '\0' + Utf8(a);
    ch.Send(WB_VM_RUN, run);

    // console, download requests, the session
    constexpr unsigned kRelayMaxRequests = 200;
    constexpr size_t kRelayMaxBytes = 512u << 20;
    unsigned relayRequests = 0;
    size_t relayBytes = 0;
    HANDLE relayLog = CreateFileW((sessionDir + L"\\relay.jsonl").c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, 0, nullptr);
    struct CloseLog { HANDLE h; ~CloseLog() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); } } closeLog{relayLog};
    SessionReceiver receiver(sessionDir);  // everything from the guest is untrusted (vmrecv.h)
    int code = -1;
    bool done = false;
    uint32_t type = 0;
    std::string msg;
    while (!done && ch.Receive(&type, &msg)) {
        switch (type) {
        case WB_VM_OUT:
            fwrite(msg.data(), 1, msg.size(), stdout);
            fflush(stdout);
            break;
        case WB_VM_FETCH: {  // "METHOD\nURL\nUA\nAccept" after the id
            const uint32_t id = WbVmGet32(msg, 0);
            std::vector<std::wstring> part;
            size_t start = 4;
            for (size_t i = 4; i <= msg.size(); ++i)
                if (i == msg.size() || msg[i] == '\n') {
                    part.push_back(WideFromUtf8(msg.substr(start, i - start)));
                    start = i + 1;
                }
            part.resize(4);
            // the guest asks the host to reach the internet: a budget per analysis, every request logged
            FetchResult r;
            if (++relayRequests > kRelayMaxRequests)
                r.error = L"refused: more than " + std::to_wstring(kRelayMaxRequests) + L" downloads in one analysis";
            else if (relayBytes > kRelayMaxBytes)
                r.error = L"refused: more than " + std::to_wstring(kRelayMaxBytes >> 20) + L" MB downloaded in one analysis";
            else
                r = FetchUrl(part[1], part[0], part[2], part[3], 100u << 20, 30000);
            relayBytes += r.body.size();
            {
                char stamp[32];
                SYSTEMTIME st;
                GetSystemTime(&st);
                sprintf_s(stamp, "%02u:%02u:%02u", st.wHour, st.wMinute, st.wSecond);
                const std::string line = std::string("{\"time\":\"") + stamp + "\",\"method\":" + JsonStr(part[0]) + ",\"url\":" + JsonStr(part[1]) +
                                         ",\"status\":" + std::to_string(r.status) + ",\"bytes\":" + std::to_string(r.body.size()) +
                                         ",\"result\":" + JsonStr(r.status ? L"fetched" : r.error) + "}\n";
                DWORD w = 0;
                WriteFile(relayLog, line.data(), (DWORD)line.size(), &w, nullptr);
            }
            std::string reply;
            WbVmPut32(reply, id);
            WbVmPut32(reply, (uint32_t)r.status);
            const std::string ct = r.status ? r.contentType : std::string();
            WbVmPut32(reply, (uint32_t)ct.size());
            reply += ct;
            if (r.status)
                reply.append((const char*)r.body.data(), r.body.size());
            else
                reply += Utf8(r.error);
            ch.Send(WB_VM_FETCHED, reply);
            break;
        }
        case WB_VM_EXIT:
            code = (int)WbVmGet32(msg, 0);
            break;
        case WB_VM_FILE_BEGIN:
            if (!receiver.Begin(msg, error))
                return -1;
            break;
        case WB_VM_FILE:
            if (!receiver.Data(msg.data(), msg.size(), error))
                return -1;
            break;
        case WB_VM_DONE:
            if (!receiver.Finish(error))
                return -1;
            done = true;
            break;
        case WB_VM_ERROR:
            *error = L"in the micro-VM: " + WideFromUtf8(msg.substr(0, 1024));
            return -1;
        default:
            *error = L"the micro-VM sent an unknown message (" + std::to_wstring(type) + L")";
            return -1;
        }
    }
    if (!done) {
        *error = L"the connection to the micro-VM ended before the session was complete";
        return -1;
    }
    if (GetFileAttributesW((sessionDir + L"\\report.json").c_str()) == INVALID_FILE_ATTRIBUTES) {
        *error = L"the session from the micro-VM has no report";
        return -1;
    }
    return code;
}

namespace {

// What every analysis VM gets (and the warm state is saved with - keep them equal). Memory is
// overcommitted: the host backs only what the guest touches.
const unsigned kVmMemoryMb = 4096, kVmProcessors = 4;

GUID RuntimeIdOf(Hcs& hcs, HCS_SYSTEM system)
{
    std::wstring props;
    GUID runtime{};
    if (SUCCEEDED(hcs.Run([&](HCS_OPERATION op) { return hcs.Properties(system, op, nullptr); }, 30000, &props)))
        if (const size_t at = props.find(L"\"RuntimeId\":\""); at != std::wstring::npos)
            CLSIDFromString((L"{" + props.substr(at + 13, 36) + L"}").c_str(), &runtime);
    return runtime;
}

// One connection to the agent's Hyper-V socket (INVALID_SOCKET if nothing listens yet).
SOCKET ConnectAgent(const GUID& runtime)
{
    SOCKET s = socket(AF_HYPERV, SOCK_STREAM, HV_PROTOCOL_RAW);
    SOCKADDR_HV a{};
    a.Family = AF_HYPERV;
    a.VmId = runtime;
    CLSIDFromString(L"{" WB_VM_SERVICE_ID_STR L"}", &a.ServiceId);
    if (s != INVALID_SOCKET && connect(s, (sockaddr*)&a, sizeof(a)) == 0)
        return s;
    if (s != INVALID_SOCKET)
        closesocket(s);
    return INVALID_SOCKET;
}

// HELLO <word>, expecting DONE: "__ping__" (agent up, keeps listening) / "__shutdown__" (powers off)
bool AgentSays(const GUID& runtime, const char* word)
{
    SOCKET s = ConnectAgent(runtime);
    if (s == INVALID_SOCKET)
        return false;
    WbVmChannel ch(s);
    uint32_t type = 0;
    std::string msg;
    const bool ok = ch.Send(WB_VM_HELLO, std::string(word)) && ch.Receive(&type, &msg) && type == WB_VM_DONE;
    closesocket(s);
    return ok;
}

bool WaitAgent(const GUID& runtime, const char* word, ULONGLONG timeoutMs)
{
    for (const ULONGLONG t0 = GetTickCount64(); GetTickCount64() - t0 < timeoutMs; Sleep(3000))
        if (AgentSays(runtime, word))
            return true;
    return false;
}

void Discard(Hcs& hcs, HCS_SYSTEM& system)
{
    if (!system)
        return;
    hcs.Run([&](HCS_OPERATION op) { return hcs.Terminate(system, op, nullptr); }, 60000);
    hcs.Close(system);
    system = nullptr;
}

}  // namespace

// ---------------------------------------------------------------- the privilege split
namespace {

// The caller's token without its power: Administrators deny-only, every privilege but traverse
// removed, medium integrity, owned by the user. A restricted copy of the caller's own token, so
// creating a process with it needs no special privilege.
HANDLE UnprivilegedToken()
{
    HANDLE self = nullptr, t = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT, &self))
        return nullptr;
    BYTE admins[SECURITY_MAX_SID_SIZE];
    DWORD n = sizeof(admins);
    CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admins, &n);
    SID_AND_ATTRIBUTES deny{admins, 0};
    const BOOL ok = CreateRestrictedToken(self, DISABLE_MAX_PRIVILEGE, 1, &deny, 0, nullptr, 0, nullptr, &t);
    BYTE userBuf[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    const bool haveUser = GetTokenInformation(self, TokenUser, userBuf, sizeof(userBuf), &n);
    CloseHandle(self);
    if (!ok)
        return nullptr;
    BYTE medium[SECURITY_MAX_SID_SIZE];
    n = sizeof(medium);
    CreateWellKnownSid(WinMediumLabelSid, nullptr, medium, &n);
    TOKEN_MANDATORY_LABEL tml{{medium, SE_GROUP_INTEGRITY}};
    SetTokenInformation(t, TokenIntegrityLevel, &tml, sizeof(tml) + GetLengthSid(medium));
    if (haveUser) {
        // what it creates belongs to the user and is open to the user and SYSTEM (not to the
        // administrators it no longer acts as)
        PSID user = ((TOKEN_USER*)userBuf)->User.Sid;
        TOKEN_OWNER owner{user};
        SetTokenInformation(t, TokenOwner, &owner, sizeof(owner));
        LPWSTR userText = nullptr;
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (ConvertSidToStringSidW(user, &userText) &&
            ConvertStringSecurityDescriptorToSecurityDescriptorW((L"D:(A;;GA;;;SY)(A;;GA;;;" + std::wstring(userText) + L")").c_str(),
                                                                 SDDL_REVISION_1, &sd, nullptr)) {
            BOOL present = FALSE, defaulted = FALSE;
            PACL dacl = nullptr;
            GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted);
            TOKEN_DEFAULT_DACL dd{dacl};
            SetTokenInformation(t, TokenDefaultDacl, &dd, sizeof(dd));
        }
        if (sd) LocalFree(sd);
        if (userText) LocalFree(userText);
    }
    return t;
}

std::wstring QuoteArg(const std::wstring& a)  // CommandLineToArgvW's rules
{
    if (!a.empty() && a.find_first_of(L" \t\"") == std::wstring::npos)
        return a;
    std::wstring o = L"\"";
    size_t slashes = 0;
    for (wchar_t c : a) {
        if (c == L'\\') { ++slashes; continue; }
        o.append(c == L'"' ? slashes * 2 + 1 : slashes, L'\\');
        slashes = 0;
        o += c;
    }
    o.append(slashes * 2, L'\\');
    return o + L"\"";
}

}  // namespace

std::wstring DescribeOwnToken()
{
    HANDLE t = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t))
        return L"?";
    std::wstring d;
    BYTE admins[SECURITY_MAX_SID_SIZE];
    DWORD n = sizeof(admins);
    CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admins, &n);
    std::vector<BYTE> buf(64 * 1024);
    if (GetTokenInformation(t, TokenGroups, buf.data(), (DWORD)buf.size(), &n)) {
        const TOKEN_GROUPS* g = (const TOKEN_GROUPS*)buf.data();
        std::wstring admin = L"not a member of Administrators";
        for (DWORD i = 0; i < g->GroupCount; ++i)
            if (EqualSid(g->Groups[i].Sid, admins))
                admin = (g->Groups[i].Attributes & SE_GROUP_USE_FOR_DENY_ONLY) ? L"Administrators deny-only" : L"Administrators ENABLED";
        d += admin;
    }
    if (GetTokenInformation(t, TokenPrivileges, buf.data(), (DWORD)buf.size(), &n))
        d += L", " + std::to_wstring(((const TOKEN_PRIVILEGES*)buf.data())->PrivilegeCount) + L" privilege(s)";
    if (GetTokenInformation(t, TokenIntegrityLevel, buf.data(), (DWORD)buf.size(), &n)) {
        const PSID il = ((const TOKEN_MANDATORY_LABEL*)buf.data())->Label.Sid;
        const DWORD rid = *GetSidSubAuthority(il, *GetSidSubAuthorityCount(il) - 1);
        d += rid >= SECURITY_MANDATORY_SYSTEM_RID ? L", system integrity" : rid >= SECURITY_MANDATORY_HIGH_RID ? L", high integrity"
           : rid >= SECURITY_MANDATORY_MEDIUM_RID ? L", medium integrity" : L", low integrity";
    }
    CloseHandle(t);
    return d;
}

uintptr_t AdoptSessionSocket(void* pipe)
{
    WSAPROTOCOL_INFOW info{};
    DWORD n = 0;
    const bool got = ReadFile((HANDLE)pipe, &info, sizeof(info), &n, nullptr) && n == sizeof(info);
    CloseHandle((HANDLE)pipe);
    if (!got)
        return (uintptr_t)INVALID_SOCKET;
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    return (uintptr_t)WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &info, 0, 0);
}

void CloseSessionSocket(uintptr_t socket)
{
    closesocket((SOCKET)socket);
}

int RunAgentSessionIsolated(uintptr_t sock, const std::string& token, const std::wstring& binDir, const std::wstring& sample,
                            const std::vector<std::wstring>& args, unsigned timeoutSec, const std::wstring& sessionDir, bool quiet,
                            bool verbose, std::wstring* error, bool* isolated, void* output)
{
    *isolated = false;
    std::wstring why;
    HANDLE tok = UnprivilegedToken();
    HANDLE rd = nullptr, wr = nullptr, out = nullptr, err = nullptr, job = nullptr;
    PROCESS_INFORMATION pi{};
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    if (!tok)
        why = L"no restricted token";
    else if (!CreatePipe(&rd, &wr, &sa, 0))
        why = L"no pipe";
    if (why.empty()) {
        SetHandleInformation(wr, HANDLE_FLAG_INHERIT, 0);
        DuplicateHandle(GetCurrentProcess(), output ? (HANDLE)output : GetStdHandle(STD_OUTPUT_HANDLE), GetCurrentProcess(), &out, 0, TRUE,
                        DUPLICATE_SAME_ACCESS);
        DuplicateHandle(GetCurrentProcess(), output ? (HANDLE)output : GetStdHandle(STD_ERROR_HANDLE), GetCurrentProcess(), &err, 0, TRUE,
                        DUPLICATE_SAME_ACCESS);
        HANDLE list[3];
        DWORD count = 0;
        for (HANDLE h : {rd, out, err})
            if (h)
                list[count++] = h;
        SIZE_T size = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
        std::vector<BYTE> attrs(size);
        auto* al = (LPPROC_THREAD_ATTRIBUTE_LIST)attrs.data();
        InitializeProcThreadAttributeList(al, 1, 0, &size);
        UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, list, count * sizeof(HANDLE), nullptr, nullptr);
        STARTUPINFOEXW si{};
        si.StartupInfo.cb = sizeof(si);
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdOutput = out;
        si.StartupInfo.hStdError = err;
        si.lpAttributeList = al;
        wchar_t hex[32];
        swprintf_s(hex, L"%llx", (unsigned long long)(uintptr_t)rd);
        const std::wstring exe = binDir + L"\\winbox.exe";
        std::wstring cmd = QuoteArg(exe) + L" --vm-session " + hex + L" " + std::to_wstring(timeoutSec) + L" " +
                           std::to_wstring(quiet ? 1 : verbose ? 2 : 0) + L" " + QuoteArg(token.empty() ? L"-" : WideFromUtf8(token)) + L" " +
                           QuoteArg(sessionDir) + L" " + QuoteArg(sample);
        for (const auto& a : args)
            cmd += L" " + QuoteArg(a);
        if (!CreateProcessAsUserW(tok, exe.c_str(), cmd.data(), nullptr, nullptr, TRUE, EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED,
                                  nullptr, nullptr, &si.StartupInfo, &pi))
            why = L"cannot start the unprivileged process (" + std::to_wstring(GetLastError()) + L")";
        DeleteProcThreadAttributeList(al);
    }
    WSAPROTOCOL_INFOW info{};
    if (why.empty() && WSADuplicateSocketW((SOCKET)sock, pi.dwProcessId, &info) != 0)
        why = L"this socket cannot be handed to another process (" + std::to_wstring(WSAGetLastError()) + L")";
    if (why.empty()) {
        // one process, no children, bounded memory; it dies with this one
        job = CreateJobObjectW(nullptr, nullptr);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim{};
        lim.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_PROCESS_MEMORY;
        lim.BasicLimitInformation.ActiveProcessLimit = 1;
        lim.ProcessMemoryLimit = 4ull << 30;
        DWORD w = 0;
        if (!job || !SetInformationJobObject(job, JobObjectExtendedLimitInformation, &lim, sizeof(lim)) ||
            !AssignProcessToJobObject(job, pi.hProcess) || !WriteFile(wr, &info, sizeof(info), &w, nullptr))
            why = L"cannot confine the unprivileged process";
    }
    for (HANDLE h : {rd, wr, out, err, tok})
        if (h)
            CloseHandle(h);
    if (!why.empty()) {
        if (pi.hProcess) {
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
        if (job)
            CloseHandle(job);
        // still safe to analyse, but the guest's data is handled with this process's rights
        fwprintf(stderr, L"[winbox-microvm] privilege split unavailable (%ls) - handling the session here\n", why.c_str());
        return RunAgentSession(sock, token, binDir, sample, args, timeoutSec, sessionDir, quiet, verbose, error);
    }
    *isolated = true;
    ResumeThread(pi.hThread);
    const DWORD limit = (timeoutSec + 900) * 1000;
    if (WaitForSingleObject(pi.hProcess, limit) != WAIT_OBJECT_0) {
        TerminateJobObject(job, 1);
        *error = L"the session process did not finish";
    }
    DWORD code = (DWORD)-1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    CloseHandle(job);
    if (code == kVmSessionFailed && error->empty())
        *error = L"the session failed (see above)";
    return error->empty() ? (int)code : -1;
}

// Image preparation (winbox_image.exe), two boots of the still-writable base image:
//   1. Windows setup and the first logon, until the agent answers; then a clean shutdown
//   2. warm-up: boot, let the logon settle, then pause the running VM and save it next to the
//      image (base.vmrs). Analyses resume that state on a differencing disk - seconds, no boot.
int PrepareMicroVmImage(const std::wstring& image)
{
    Hcs hcs;
    if (!hcs.Load()) {
        fwprintf(stderr, L"winbox: the Host Compute Service is not available (Hyper-V / Virtual Machine Platform)\n");
        return 1;
    }
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    MicroVm manifest;  // the firmware serial the image was built with (base.json)
    manifest.baseImage = image;
    ReadImageManifest(&manifest);
    auto boot = [&](const std::wstring& id, unsigned mb, HCS_SYSTEM* system) {
        std::wstring result;
        HRESULT hr = hcs.Grant(id.c_str(), image.c_str());
        const std::wstring doc = WideFromUtf8(MicroVmDocument(image, mb, kVmProcessors, L"", manifest.serial));
        if (SUCCEEDED(hr))
            hr = hcs.Run([&](HCS_OPERATION op) { return hcs.Create(id.c_str(), doc.c_str(), op, nullptr, system); }, 60000, &result);
        if (SUCCEEDED(hr))
            hr = hcs.Run([&](HCS_OPERATION op) { return hcs.Start(*system, op, nullptr); }, 60000, &result);
        if (FAILED(hr))
            fwprintf(stderr, L"winbox: the image did not boot (%ls) %ls\n", Hex(hr).c_str(), result.c_str());
        return SUCCEEDED(hr);
    };

    // ---- 1. setup + first logon, then a clean shutdown
    HCS_SYSTEM system = nullptr;
    if (!boot(L"winbox-prepare-" + RandomHex(4), kVmMemoryMb, &system))
        return 1;
    wprintf(L"[winbox-microvm] preparing %ls: Windows setup and the first logon (this takes a few minutes)\n", image.c_str());
    const GUID first = RuntimeIdOf(hcs, system);
    const bool ready = WaitAgent(first, "__shutdown__", 40 * 60 * 1000);
    for (int i = 0; ready && i < 120; ++i) {  // let the guest power off on its own
        std::wstring p;
        if (FAILED(hcs.Run([&](HCS_OPERATION op) { return hcs.Properties(system, op, nullptr); }, 10000, &p)) ||
            p.find(L"\"State\":\"Stopped\"") != std::wstring::npos)
            break;
        Sleep(1000);
    }
    Discard(hcs, system);
    if (!ready) {
        fwprintf(stderr, L"winbox: the image's agent never answered (check the unattend / auto-logon settings)\n");
        return 1;
    }

    // ---- 2. warm state
    const std::wstring state = image.substr(0, image.find_last_of(L'.')) + L".vmrs";
    DeleteFileW(state.c_str());
    if (!hcs.Pause || !hcs.Save) {
        wprintf(L"[winbox-microvm] image ready (this Windows cannot save VM state: every analysis boots it): %ls\n", image.c_str());
        return 0;
    }
    const std::wstring warmId = L"winbox-warm-" + RandomHex(4);
    if (!boot(warmId, kVmMemoryMb, &system))
        return 1;
    wprintf(L"[winbox-microvm] warming up: booting once more and saving the running VM\n");
    const GUID runtime = RuntimeIdOf(hcs, system);
    bool saved = WaitAgent(runtime, "__ping__", 10 * 60 * 1000);
    if (saved) {
        Sleep(90 * 1000);  // the logon's background work (services, scheduled tasks) settles first
        hcs.Grant(warmId.c_str(), state.c_str());
        const std::wstring options = L"{\"SaveType\":\"ToFile\",\"SaveStateFilePath\":\"" + JsonEsc(state) + L"\"}";
        std::wstring result;
        HRESULT hr = hcs.Run([&](HCS_OPERATION op) { return hcs.Pause(system, op, nullptr); }, 60000, &result);
        if (SUCCEEDED(hr))
            hr = hcs.Run([&](HCS_OPERATION op) { return hcs.Save(system, op, options.c_str()); }, 10 * 60 * 1000, &result);
        saved = SUCCEEDED(hr);
        if (!saved)
            fwprintf(stderr, L"winbox: saving the warm state failed (%ls) %ls - analyses will boot the image\n", Hex(hr).c_str(),
                     result.c_str());
    }
    Discard(hcs, system);  // paused, nothing written since: the base image matches the saved state
    if (!saved)
        DeleteFileW(state.c_str());
    wprintf(L"[winbox-microvm] image ready: %ls%ls\n", image.c_str(), saved ? (L"\n                 warm state: " + state).c_str() : L"");
    return 0;
}

bool StartMicroVm(const MicroVm& vm, const std::wstring& diskDir, LiveVm* out, std::wstring* failure)
{
    static Hcs hcs;
    static const bool loaded = hcs.Load();
    if (!loaded) {
        *failure = L"the Host Compute Service is not available";
        return false;
    }
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    LiveVm& v = *out;
    v = LiveVm{};
    v.started = GetTickCount64();
    v.id = L"winbox-" + RandomHex(8);
    v.disk = diskDir + L"\\" + v.id + L".vhdx";
    HCS_SYSTEM system = nullptr;

    // a new differencing disk on the base image (the base is never written), the VM on it:
    // resumed from the saved warm state, or booted
    auto start = [&](bool warm) -> std::wstring {
        DeleteFileW(v.disk.c_str());
        VIRTUAL_STORAGE_TYPE type{VIRTUAL_STORAGE_TYPE_DEVICE_VHDX, VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT};
        CREATE_VIRTUAL_DISK_PARAMETERS p{};
        p.Version = CREATE_VIRTUAL_DISK_VERSION_2;
        p.Version2.ParentPath = vm.baseImage.c_str();
        HANDLE h = nullptr;
        const DWORD e = hcs.CreateDisk(&type, v.disk.c_str(), VIRTUAL_DISK_ACCESS_NONE, nullptr, CREATE_VIRTUAL_DISK_FLAG_NONE, 0, &p, nullptr, &h);
        if (h)
            CloseHandle(h);
        if (e != ERROR_SUCCESS)
            return L"cannot create the analysis disk (" + std::to_wstring(e) + L")";
        HRESULT hr = hcs.Grant(v.id.c_str(), v.disk.c_str());
        if (SUCCEEDED(hr) && warm)
            hr = hcs.Grant(v.id.c_str(), vm.savedState.c_str());
        const std::wstring doc = WideFromUtf8(MicroVmDocument(v.disk, kVmMemoryMb, kVmProcessors, warm ? vm.savedState : L"", vm.serial));
        std::wstring result;
        if (SUCCEEDED(hr))
            hr = hcs.Run([&](HCS_OPERATION op) { return hcs.Create(v.id.c_str(), doc.c_str(), op, nullptr, &system); }, 60000, &result);
        if (SUCCEEDED(hr))
            hr = hcs.Run([&](HCS_OPERATION op) { return hcs.Start(system, op, nullptr); }, 120000, &result);
        if (FAILED(hr)) {
            Discard(hcs, system);
            return (warm ? L"resuming the warm state failed (" : L"the micro-VM did not start (") + Hex(hr) + L") " + result;
        }
        return L"";
    };
    v.warm = !vm.savedState.empty();
    if (v.warm && !(v.warmError = start(true)).empty()) {
        fwprintf(stderr, L"[winbox-microvm] %ls - booting instead\n", v.warmError.c_str());
        v.warm = false;
    }
    std::wstring err;
    if (!v.warm)
        err = start(false);
    DiagLog(err.empty() ? DiagLevel::Info : DiagLevel::Error, "microvm.start",
            err.empty() ? (v.warm ? L"resumed from the warm state" : L"booting the image") : err,
            {{"vm", v.id}, {"image", vm.baseImage}, {"start", v.warm ? L"warm" : L"cold"}, {"warm_error", v.warmError}});
    // the agent: connect over the Hyper-V socket until it answers
    if (err.empty()) {
        const GUID runtime = RuntimeIdOf(hcs, system);
        SOCKET s = INVALID_SOCKET;
        while (GetTickCount64() - v.started < 300000 && (s = ConnectAgent(runtime)) == INVALID_SOCKET)
            Sleep(v.warm ? 100 : 1000);
        if (s == INVALID_SOCKET)
            err = L"the micro-VM's agent did not answer within 5 minutes (is the image built by winbox_image.exe?)";
        else
            v.socket = (uintptr_t)s, v.agentMs = GetTickCount64() - v.started;
    }
    v.system = system;
    if (!err.empty()) {
        StopMicroVm(v);
        *failure = err;
        return false;
    }
    return true;
}

void StopMicroVm(LiveVm& v)
{
    static Hcs hcs;
    static const bool loaded = hcs.Load();
    if (v.socket != (uintptr_t)~(uintptr_t)0) {
        closesocket((SOCKET)v.socket);
        v.socket = (uintptr_t)~(uintptr_t)0;
    }
    if (loaded && v.system) {
        HCS_SYSTEM system = (HCS_SYSTEM)v.system;
        Discard(hcs, system);
    }
    v.system = nullptr;
    if (!v.disk.empty())
        DeleteFileW(v.disk.c_str());  // nothing of the VM survives
}

void WriteMicroVmJson(const MicroVm& vm, const LiveVm& v, const std::wstring& sessionDir, int guestExit, const std::wstring& error)
{
    const std::string meta = "{\"backend\":\"winbox-microvm\",\"id\":" + JsonStr(v.id) + ",\"base_image\":" + JsonStr(vm.baseImage) +
                             ",\"edition\":" + JsonStr(vm.edition) + ",\"build\":" + JsonStr(vm.build) +
                             ",\"start\":\"" + (v.warm ? "warm" : "cold") + "\",\"pooled\":" + (v.pooled ? "true" : "false") +
                             ",\"agent_ms\":" + std::to_string(v.agentMs) + ",\"warm_error\":" + JsonStr(v.warmError) +
                             ",\"seconds\":" + std::to_string((GetTickCount64() - v.started) / 1000) + ",\"guest_exit\":" + std::to_string(guestExit) +
                             ",\"error\":" + JsonStr(error) + "}\n";
    WriteWholeFile(sessionDir + L"\\microvm.json", meta.data(), meta.size());
}

int RunInMicroVm(const MicroVm& vm, const std::wstring& binDir, const std::wstring& sample, const std::vector<std::wstring>& args,
                 unsigned timeoutSec, const std::wstring& sessionDir, bool quiet, bool verbose, bool* recorded)
{
    if (recorded)
        *recorded = false;
    LiveVm v;
    std::wstring failure;
    int code = -1;
    if (StartMicroVm(vm, sessionDir, &v, &failure)) {
        wprintf(L"[winbox-microvm] %ls %ls - agent connected after %.1f s\n", v.id.c_str(), v.warm ? L"resumed from the warm state" : L"booted",
                v.agentMs / 1000.0);
        fflush(stdout);
        // the guest's data - its console, download requests, session, report - is handled by an
        // unprivileged copy of WinBox; this process only creates and destroys the VM
        bool isolated = false;
        code = RunAgentSessionIsolated(v.socket, "", binDir, sample, args, timeoutSec ? timeoutSec : 300, sessionDir, quiet, verbose, &failure,
                                       &isolated);
        if (recorded)
            *recorded = isolated;  // the unprivileged process recorded it in the database
    }
    StopMicroVm(v);
    WriteMicroVmJson(vm, v, sessionDir, code, failure);
    if (!failure.empty()) {
        fwprintf(stderr, L"winbox: %ls\n", failure.c_str());
        DiagLog(DiagLevel::Error, "microvm.failed", failure, {{"vm", v.id}, {"image", vm.baseImage}});
        return 1;
    }
    wprintf(L"[winbox-microvm] done in %llu s - the VM and its disk are gone\n", (GetTickCount64() - v.started) / 1000);
    DiagLog(DiagLevel::Info, "microvm.end", L"the VM and its disk are gone",
            {{"vm", v.id}, {"seconds", std::to_wstring((GetTickCount64() - v.started) / 1000)}, {"agent_ms", std::to_wstring(v.agentMs)},
             {"guest_exit", std::to_wstring(code)}});
    return code;
}
