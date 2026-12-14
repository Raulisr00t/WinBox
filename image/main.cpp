// winbox_image.exe - builds the base image of WinBox's micro-VM (controller/microvm.h): a curated
// guest - trimmed, lived-in, scrubbed, pre-warmed and versioned. No scripts: Windows' own APIs
// (virtual disks, WIMGAPI, the registry) and its own tools (diskpart for the new disk, bcdboot,
// dism for the provisioned apps) driven from here.
//
//   winbox_image <windows.iso | install.wim | install.esd> [--index N] [--out base.vhdx] [--size-gb N] [--apps DIR] [--force]
//
//   1. Disk     a new dynamic VHDX (GPT: EFI, MSR, Windows) - the only disk this tool partitions
//   2. Windows  the best edition on the media (Enterprise LTSC > IoT Enterprise LTSC > Enterprise >
//               Pro), applied with WIMGAPI, made bootable (bcdboot, UEFI)
//   3. Offline  before it ever runs: quiet (indexing, telemetry, updates, background apps off),
//               safe (Defender's cloud and sample submission off by policy), scrubbed (Hyper-V
//               integration services that leave traces off; VMBus, disk, Hyper-V socket stay)
//   4. Guest    the agent and an unattend file: random user / computer, auto-logon, and the agent's
//               own first logon (winbox_guest --first-logon: the lived-in profile and the rest)
//   5. Prepare  first boot (setup, first logon), then a second boot saved as the warm state
//   6. Manifest base.json: edition, build, expiry, identity, firmware serial, fingerprints
#include <winsock2.h>
#include <windows.h>
#include <winioctl.h>
#include <sddl.h>
#include <initguid.h>
#include <virtdisk.h>
#include <stdio.h>

#include <functional>
#include <string>
#include <vector>

#include "imagebuild.h"
#include "../controller/microvm.h"
#include "../controller/util.h"
#include "../controller/diag.h"

#pragma comment(lib, "virtdisk.lib")
#pragma comment(lib, "advapi32.lib")

namespace {

// ---------------------------------------------------------------- WIMGAPI (wimgapi.dll ships with Windows; no SDK header)
struct Wim {
    HANDLE(WINAPI* CreateFile)(PCWSTR, DWORD, DWORD, DWORD, DWORD, PDWORD) = nullptr;
    BOOL(WINAPI* SetTemporaryPath)(HANDLE, PCWSTR) = nullptr;
    BOOL(WINAPI* GetImageInformation)(HANDLE, PVOID*, PDWORD) = nullptr;
    HANDLE(WINAPI* LoadImage)(HANDLE, DWORD) = nullptr;
    BOOL(WINAPI* ApplyImage)(HANDLE, PCWSTR, DWORD) = nullptr;
    DWORD(WINAPI* RegisterMessageCallback)(HANDLE, FARPROC, PVOID) = nullptr;
    BOOL(WINAPI* CloseHandle)(HANDLE) = nullptr;
    bool Load()
    {
        HMODULE m = LoadLibraryExW(L"wimgapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!m)
            return false;
        *(FARPROC*)&CreateFile = GetProcAddress(m, "WIMCreateFile");
        *(FARPROC*)&SetTemporaryPath = GetProcAddress(m, "WIMSetTemporaryPath");
        *(FARPROC*)&GetImageInformation = GetProcAddress(m, "WIMGetImageInformation");
        *(FARPROC*)&LoadImage = GetProcAddress(m, "WIMLoadImage");
        *(FARPROC*)&ApplyImage = GetProcAddress(m, "WIMApplyImage");
        *(FARPROC*)&RegisterMessageCallback = GetProcAddress(m, "WIMRegisterMessageCallback");
        *(FARPROC*)&CloseHandle = GetProcAddress(m, "WIMCloseHandle");
        return CreateFile && SetTemporaryPath && GetImageInformation && LoadImage && ApplyImage && CloseHandle;
    }
};
constexpr DWORD kWimMsgProgress = WM_APP + 0x1476 + 2;  // WIM_MSG_PROGRESS: wParam = percent

DWORD CALLBACK WimProgress(DWORD msg, WPARAM wParam, LPARAM, PVOID)
{
    static WPARAM last = (WPARAM)-1;
    if (msg == kWimMsgProgress && wParam <= 100 && wParam != last && wParam % 10 == 0) {
        last = wParam;
        wprintf(L"  %u%%\n", (unsigned)wParam);
    }
    return 0;  // WIM_MSG_SUCCESS
}

// ---------------------------------------------------------------- small helpers
int Fail(const std::wstring& what)
{
    DiagLog(DiagLevel::Error, "image.failed", what);
    fwprintf(stderr, L"winbox_image: %ls\n", what.c_str());
    return 1;
}

std::wstring ExeDirectory()
{
    wchar_t p[MAX_PATH];
    GetModuleFileNameW(nullptr, p, MAX_PATH);
    std::wstring s = p;
    return s.substr(0, s.find_last_of(L'\\'));
}

std::wstring EnvVar(const wchar_t* n)
{
    wchar_t b[MAX_PATH];
    const DWORD k = GetEnvironmentVariableW(n, b, MAX_PATH);
    return k && k < MAX_PATH ? std::wstring(b, k) : std::wstring();
}

std::wstring SystemTool(const wchar_t* exe)
{
    wchar_t sys[MAX_PATH];
    GetSystemDirectoryW(sys, MAX_PATH);
    return std::wstring(sys) + L"\\" + exe;
}

// Runs a Windows tool, its output in *out; the exit code (-1: could not start).
int RunTool(const std::wstring& exe, const std::wstring& args, std::string* out = nullptr, DWORD timeoutMs = 4 * 3600 * 1000)
{
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0))
        return -1;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{sizeof(si)};
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION pi{};
    std::wstring cmd = L"\"" + exe + L"\" " + args;
    const BOOL ok = CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(wr);
    if (!ok) {
        CloseHandle(rd);
        return -1;
    }
    std::string text;
    char buf[4096];
    DWORD n = 0;
    while (ReadFile(rd, buf, sizeof(buf), &n, nullptr) && n)
        text.append(buf, n);
    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, timeoutMs);
    DWORD code = (DWORD)-1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    if (out)
        *out = text;
    return (int)code;
}

void EnablePrivilege(const wchar_t* name)
{
    HANDLE t = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t))
        return;
    TOKEN_PRIVILEGES tp{1};
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (LookupPrivilegeValueW(nullptr, name, &tp.Privileges[0].Luid))
        AdjustTokenPrivileges(t, FALSE, &tp, 0, nullptr, nullptr);
    CloseHandle(t);
}

bool Elevated()
{
    HANDLE t = nullptr;
    TOKEN_ELEVATION e{};
    DWORD n = 0;
    const bool ok = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t) && GetTokenInformation(t, TokenElevation, &e, sizeof(e), &n) && e.TokenIsElevated;
    if (t)
        CloseHandle(t);
    return ok;
}

// A working folder only SYSTEM and administrators can read (diskpart's instructions, WIMGAPI's scratch).
std::wstring PrivateFolder()
{
    const std::wstring dir = EnvVar(L"TEMP") + L"\\winbox-image-" + RandomHex(4);
    SECURITY_ATTRIBUTES sa{sizeof(sa)};
    ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", SDDL_REVISION_1,
                                                         &sa.lpSecurityDescriptor, nullptr);
    CreateDirectoryW(dir.c_str(), &sa);
    LocalFree(sa.lpSecurityDescriptor);
    return dir;
}

std::vector<wchar_t> FreeLetters()
{
    std::vector<wchar_t> v;
    const DWORD used = GetLogicalDrives();
    for (wchar_t c = L'R'; c <= L'Z'; ++c)
        if (!(used & (1u << (c - L'A'))))
            v.push_back(c);
    return v;
}

bool Exists(const std::wstring& p) { return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES; }

void RemoveReadOnly(const std::wstring& p)
{
    const DWORD a = GetFileAttributesW(p.c_str());
    if (a != INVALID_FILE_ATTRIBUTES)
        SetFileAttributesW(p.c_str(), a & ~FILE_ATTRIBUTE_READONLY);
}

// ---------------------------------------------------------------- the installation media
// A virtual disk attached read-only, without a drive letter; its files through the volume's GUID
// path. The installation ISO, and the finished image (to read what its first logon installed).
struct Iso {
    HANDLE disk = nullptr;
    std::wstring root;  // the volume GUID path with a trailing backslash (Volume{...})
    ~Iso()
    {
        if (disk) {
            DetachVirtualDisk(disk, DETACH_VIRTUAL_DISK_FLAG_NONE, 0);
            CloseHandle(disk);
        }
    }
    // probe: a file the wanted volume has (a disk image has several volumes)
    bool Attach(const std::wstring& path, std::wstring* error, bool vhdx = false, const wchar_t* probe = nullptr)
    {
        VIRTUAL_STORAGE_TYPE type{(ULONG)(vhdx ? VIRTUAL_STORAGE_TYPE_DEVICE_VHDX : VIRTUAL_STORAGE_TYPE_DEVICE_ISO), VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT};
        DWORD e = OpenVirtualDisk(&type, path.c_str(), VIRTUAL_DISK_ACCESS_READ, OPEN_VIRTUAL_DISK_FLAG_NONE, nullptr, &disk);
        if (e == ERROR_SUCCESS)
            e = AttachVirtualDisk(disk, nullptr, ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY | ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER, 0, nullptr, nullptr);
        if (e != ERROR_SUCCESS) {
            *error = L"cannot attach " + path + L" (" + std::to_wstring(e) + L")";
            return false;
        }
        wchar_t phys[MAX_PATH];
        ULONG size = sizeof(phys);
        if (GetVirtualDiskPhysicalPath(disk, &size, phys) != ERROR_SUCCESS) {
            *error = L"the attached ISO has no device";
            return false;
        }
        STORAGE_DEVICE_NUMBER want{};
        DWORD n = 0;
        HANDLE d = CreateFileW(phys, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        const bool got = d != INVALID_HANDLE_VALUE &&
                         DeviceIoControl(d, IOCTL_STORAGE_GET_DEVICE_NUMBER, nullptr, 0, &want, sizeof(want), &n, nullptr);
        if (d != INVALID_HANDLE_VALUE)
            CloseHandle(d);
        if (!got) {
            *error = L"cannot identify the attached ISO";
            return false;
        }
        for (int attempt = 0; attempt < 40 && root.empty(); ++attempt, Sleep(250)) {  // the volume appears shortly after
            wchar_t vol[MAX_PATH];
            HANDLE f = FindFirstVolumeW(vol, MAX_PATH);
            if (f == INVALID_HANDLE_VALUE)
                continue;
            do {
                std::wstring v = vol;
                HANDLE h = CreateFileW(v.substr(0, v.size() - 1).c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
                STORAGE_DEVICE_NUMBER num{};
                if (h != INVALID_HANDLE_VALUE) {
                    if (DeviceIoControl(h, IOCTL_STORAGE_GET_DEVICE_NUMBER, nullptr, 0, &num, sizeof(num), &n, nullptr) &&
                        num.DeviceType == want.DeviceType && num.DeviceNumber == want.DeviceNumber &&
                        (!probe || GetFileAttributesW((v + probe).c_str()) != INVALID_FILE_ATTRIBUTES))
                        root = v;
                    CloseHandle(h);
                }
            } while (root.empty() && FindNextVolumeW(f, vol, MAX_PATH));
            FindVolumeClose(f);
        }
        if (root.empty())
            *error = L"the attached ISO's volume did not appear";
        return !root.empty();
    }
};

// ---------------------------------------------------------------- offline registry
struct Hive {
    std::wstring name;
    bool loaded = false;
    Hive(const wchar_t* n, const std::wstring& file) : name(n)
    {
        loaded = RegLoadKeyW(HKEY_LOCAL_MACHINE, n, file.c_str()) == ERROR_SUCCESS;
    }
    ~Hive()
    {
        if (loaded)
            RegUnLoadKeyW(HKEY_LOCAL_MACHINE, name.c_str());
    }
    void SetDword(const std::wstring& key, const wchar_t* value, DWORD data, bool create = true)
    {
        HKEY k = nullptr;
        const std::wstring path = name + L"\\" + key;
        const LSTATUS s = create ? RegCreateKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr, &k, nullptr)
                                 : RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, KEY_SET_VALUE, &k);
        if (s != ERROR_SUCCESS)
            return;  // a service this edition does not have: nothing to turn off
        RegSetValueExW(k, value, 0, REG_DWORD, (const BYTE*)&data, sizeof(data));
        RegCloseKey(k);
    }
};

int Usage()
{
    fwprintf(stderr,
             L"winbox_image - builds the base image of WinBox's micro-VM (run as administrator)\n\n"
             L"  winbox_image <windows.iso | install.wim | install.esd> [--index N] [--out base.vhdx] [--size-gb N] [--apps DIR] [--force]\n\n"
             L"  --index N     edition in the media (default: Enterprise LTSC > IoT Enterprise LTSC > Enterprise > Pro)\n"
             L"  --out FILE    default %%LOCALAPPDATA%%\\WinBox\\microvm\\base.vhdx\n"
             L"  --size-gb N   dynamic disk size (default 128; the file grows only as used)\n"
             L"  --force       replace an existing image\n"
             L"  --apps DIR    real applications to install (default: an apps folder next to the image):\n"
             L"                offline .msi / .exe installers (known silent switches, or <installer>.args),\n"
             L"                .msix / .appx, office\\ = an Office Deployment Tool offline layout + its .xml\n\n"
             L"Windows 11 Enterprise (LTSC) evaluation media are free from Microsoft's Evaluation Center and\n"
             L"need no product key (90 days; WinBox warns before the image expires).\n");
    return 2;
}

}  // namespace

int wmain(int argc, wchar_t** argv)
{
    DiagInit(L"winbox_image");
    std::wstring source, out = EnvVar(L"LOCALAPPDATA") + L"\\WinBox\\microvm\\base.vhdx", appsDir;
    unsigned index = 0, sizeGb = 128;
    bool force = false;
    for (int i = 1; i < argc; ++i) {
        const std::wstring a = argv[i];
        if (a == L"--index" && i + 1 < argc) index = (unsigned)_wtoi(argv[++i]);
        else if (a == L"--out" && i + 1 < argc) out = argv[++i];
        else if (a == L"--size-gb" && i + 1 < argc) sizeGb = (unsigned)_wtoi(argv[++i]);
        else if (a == L"--force") force = true;
        else if (a == L"--apps" && i + 1 < argc) appsDir = argv[++i];
        else if (a[0] != L'-' && source.empty()) source = a;
        else return Usage();
    }
    if (source.empty() || sizeGb < 40)
        return Usage();
    if (!Elevated())
        return Fail(L"run as administrator (building a bootable disk needs it)");
    for (const wchar_t* p : {SE_BACKUP_NAME, SE_RESTORE_NAME, SE_SECURITY_NAME, SE_TAKE_OWNERSHIP_NAME, SE_MANAGE_VOLUME_NAME})
        EnablePrivilege(p);
    source = FullPath(source);
    out = FullPath(out);
    const std::wstring bin = ExeDirectory();
    const std::wstring agent = bin + L"\\winbox_guest.exe";
    if (!Exists(agent))
        return Fail(agent + L" not found (run build.cmd)");
    if (!Exists(source))
        return Fail(source + L" not found");
    if (appsDir.empty())  // by default: an apps folder next to the image, when there is one
        appsDir = out.substr(0, out.find_last_of(L'\\')) + L"\\apps";
    appsDir = FullPath(appsDir);
    const bool haveApps = GetFileAttributesW(appsDir.c_str()) != INVALID_FILE_ATTRIBUTES;
    const std::wstring stem = out.substr(0, out.find_last_of(L'.'));
    const std::wstring state = stem + L".vmrs", manifestPath = stem + L".json";
    if (Exists(out) && !force)
        return Fail(out + L" exists (use --force to replace it)");
    CreateDirs(out.substr(0, out.find_last_of(L'\\')));
    for (const std::wstring& f : {out, state, manifestPath}) {
        RemoveReadOnly(f);
        DeleteFileW(f.c_str());
    }
    if (Exists(out))
        return Fail(L"cannot replace " + out + L" (in use by a running VM?)");

    // ================================================================ the installation image
    Iso iso;
    std::wstring wimPath = source, error;
    if (_wcsicmp(source.c_str() + (source.size() > 4 ? source.size() - 4 : 0), L".iso") == 0) {
        if (!iso.Attach(source, &error))
            return Fail(error);
        wimPath.clear();
        for (const wchar_t* w : {L"sources\\install.wim", L"sources\\install.esd"})
            if (wimPath.empty() && Exists(iso.root + w))
                wimPath = iso.root + w;
        if (wimPath.empty())
            return Fail(L"no sources\\install.wim / install.esd on " + source);
    }
    Wim wim;
    if (!wim.Load())
        return Fail(L"WIMGAPI (wimgapi.dll) is not available");
    const std::wstring work = PrivateFolder();
    DWORD created = 0;
    HANDLE hWim = wim.CreateFile(wimPath.c_str(), GENERIC_READ, OPEN_EXISTING, 0, 0, &created);
    if (!hWim || hWim == INVALID_HANDLE_VALUE)
        return Fail(L"cannot open " + wimPath + L" (" + std::to_wstring(GetLastError()) + L")");
    wim.SetTemporaryPath(hWim, work.c_str());
    std::vector<WimEdition> editions;
    {
        PVOID info = nullptr;
        DWORD cb = 0;
        if (wim.GetImageInformation(hWim, &info, &cb) && info) {
            std::wstring xml((const wchar_t*)info, cb / sizeof(wchar_t));
            if (!xml.empty() && xml[0] == 0xFEFF)
                xml.erase(0, 1);
            editions = ParseWimEditions(xml);
            LocalFree(info);
        }
    }
    const WimEdition* edition = nullptr;
    for (const auto& e : editions)
        if (e.index == index)
            edition = &e;
    if (!index)
        edition = PickEdition(editions);
    if (!edition) {
        wim.CloseHandle(hWim);
        return Fail(index ? L"no edition " + std::to_wstring(index) + L" in " + wimPath : L"no Windows edition in " + wimPath);
    }
    DiagLog(DiagLevel::Info, "image.start", L"building " + out, {{"source", source}, {"edition", edition->name}, {"build", edition->version}});
    wprintf(L"edition: %ls (%ls, index %u)%ls\n", edition->name.c_str(), edition->version.c_str(), edition->index,
            edition->Evaluation() ? L" - evaluation, 90 days" : L"");

    const GuestIdentity id = RandomIdentity();
    const std::vector<wchar_t> letters = FreeLetters();
    if (letters.size() < 2) {
        wim.CloseHandle(hWim);
        return Fail(L"two free drive letters (R-Z) are needed while the image is built");
    }
    const std::wstring sys = std::wstring(1, letters[0]) + L":", win = std::wstring(1, letters[1]) + L":";
    const std::wstring dpScript = work + L"\\disk.txt";
    auto diskpart = [&](const std::string& script) {
        WriteWholeFile(dpScript, script.data(), script.size());
        std::string o;
        const int rc = RunTool(SystemTool(L"diskpart.exe"), L"/s \"" + dpScript + L"\"", &o);
        DeleteFileW(dpScript.c_str());
        return rc;
    };
    const std::string outA = Utf8(out);
    int rc = 0;
    {
        // ================================================================ 1-2. disk and Windows
        wprintf(L"creating %ls (%u GB, dynamic)\n", out.c_str(), sizeGb);
        diskpart("create vdisk file=\"" + outA + "\" maximum=" + std::to_string(sizeGb * 1024ull) + " type=expandable\r\n"
                 "select vdisk file=\"" + outA + "\"\r\nattach vdisk\r\nconvert gpt\r\n"
                 "create partition efi size=260\r\nformat quick fs=fat32 label=\"System\"\r\nassign letter=" + Utf8(sys.substr(0, 1)) + "\r\n"
                 "create partition msr size=16\r\n"
                 "create partition primary\r\nformat quick fs=ntfs label=\"Windows\"\r\nassign letter=" + Utf8(win.substr(0, 1)) + "\r\n");
        auto detach = [&] { diskpart("select vdisk file=\"" + outA + "\"\r\ndetach vdisk\r\n"); };
        if (!Exists(win + L"\\")) {
            detach();
            wim.CloseHandle(hWim);
            return Fail(L"the new disk was not prepared (diskpart)");
        }

        wprintf(L"applying Windows - this takes a while\n");
        bool applied = false;
        if (HANDLE img = wim.LoadImage(hWim, edition->index)) {
            if (wim.RegisterMessageCallback)
                wim.RegisterMessageCallback(hWim, (FARPROC)WimProgress, nullptr);
            applied = wim.ApplyImage(img, (win + L"\\").c_str(), 0) != FALSE;
            wim.CloseHandle(img);
        }
        wim.CloseHandle(hWim);
        if (!applied) {  // DISM handles what this WIMGAPI cannot (newer compression)
            wprintf(L"  WIMGAPI could not apply it (%lu) - using DISM\n", GetLastError());
            applied = RunTool(SystemTool(L"dism.exe"), L"/Apply-Image /ImageFile:\"" + wimPath + L"\" /Index:" +
                                                          std::to_wstring(edition->index) + L" /ApplyDir:" + win + L"\\") == 0;
        }
        if (applied)
            applied = RunTool(SystemTool(L"bcdboot.exe"), win + L"\\Windows /s " + sys + L" /f UEFI") == 0;
        if (!applied) {
            detach();
            return Fail(L"Windows could not be applied / made bootable");
        }

        // ================================================================ 3. offline: quiet, safe, scrubbed
        wprintf(L"curating the image offline\n");
        std::string apps;
        RunTool(SystemTool(L"dism.exe"), L"/English /Image:" + win + L"\\ /Get-ProvisionedAppxPackages", &apps);
        const char* drop[] = {"Xbox", "GamingApp", "Clipchamp", "MicrosoftTeams", "MSTeams", "Copilot", "BingNews", "GetHelp",
                              "Getstarted", "PowerAutomateDesktop", "MicrosoftSolitaireCollection", "YourPhone", "OutlookForWindows",
                              "MicrosoftOfficeHub", "WindowsFeedbackHub"};
        for (size_t p = apps.find("PackageName : "); p != std::string::npos; p = apps.find("PackageName : ", p + 1)) {
            const size_t e = apps.find_first_of("\r\n", p);
            const std::string pkg = apps.substr(p + 14, e - p - 14);
            for (const char* d : drop)
                if (pkg.find(d) != std::string::npos) {
                    RunTool(SystemTool(L"dism.exe"), L"/English /Image:" + win + L"\\ /Remove-ProvisionedAppxPackage /PackageName:" + Widen(pkg.c_str()));
                    break;
                }
        }
        {
            Hive system(L"WB_SYSTEM", win + L"\\Windows\\System32\\config\\SYSTEM");
            Hive software(L"WB_SOFTWARE", win + L"\\Windows\\System32\\config\\SOFTWARE");
            if (!system.loaded || !software.loaded) {
                rc = Fail(L"cannot load the image's registry");
            } else {
                // quiet: no indexing, prefetch training, telemetry, updates or downloads during an analysis;
                // scrubbed: Hyper-V integration services that leave traces (VMBus, storvsc, hvsocket stay)
                for (const wchar_t* s : {L"WSearch", L"SysMain", L"DiagTrack", L"dmwappushservice", L"wuauserv", L"UsoSvc", L"DoSvc",
                                         L"MapsBroker", L"XblAuthManager", L"XblGameSave", L"XboxNetApiSvc", L"XboxGipSvc", L"WerSvc",
                                         L"PcaSvc", L"RetailDemo", L"vmickvpexchange", L"vmicheartbeat", L"vmicguestinterface",
                                         L"vmicvmsession", L"vmictimesync", L"vmicvss", L"vmicshutdown", L"vmicrdv"})
                    system.SetDword(std::wstring(L"ControlSet001\\Services\\") + s, L"Start", 4, false);
                const std::wstring pol = L"Policies\\Microsoft\\";
                // safe from the first boot: Defender never reports to the cloud or submits samples
                software.SetDword(pol + L"Windows Defender\\Spynet", L"SpynetReporting", 0);
                software.SetDword(pol + L"Windows Defender\\Spynet", L"SubmitSamplesConsent", 2);
                software.SetDword(pol + L"Windows\\DataCollection", L"AllowTelemetry", 0);
                software.SetDword(pol + L"Windows\\CloudContent", L"DisableWindowsConsumerFeatures", 1);
                software.SetDword(pol + L"Windows\\Windows Error Reporting", L"Disabled", 1);
                software.SetDword(pol + L"Windows\\OneDrive", L"DisableFileSyncNGSC", 1);
                software.SetDword(pol + L"Windows\\WindowsUpdate\\AU", L"NoAutoUpdate", 1);
                software.SetDword(pol + L"Windows\\Windows Search", L"AllowCortana", 0);
                software.SetDword(pol + L"Windows\\OOBE", L"DisablePrivacyExperience", 1);
            }
        }

        // ================================================================ 4. the agent and its first logon
        if (!rc) {
            CreateDirs(win + L"\\WinBoxGuest\\agent");
            if (!CopyFileW(agent.c_str(), (win + L"\\WinBoxGuest\\agent\\winbox_guest.exe").c_str(), FALSE))
                rc = Fail(L"cannot copy the agent into the image");
            // real applications: the installers go in, the first logon runs them (Store packages are
            // provisioned now - they need no first logon)
            if (haveApps && !rc) {
                const std::wstring dst = win + L"\\WinBoxGuest\\setup\\apps";
                CreateDirs(dst);
                int copied = 0;
                std::function<void(const std::wstring&, const std::wstring&)> copyTree = [&](const std::wstring& from, const std::wstring& to) {
                    WIN32_FIND_DATAW fd;
                    HANDLE h = FindFirstFileW((from + L"\\*").c_str(), &fd);
                    if (h == INVALID_HANDLE_VALUE)
                        return;
                    do {
                        const std::wstring n = fd.cFileName;
                        if (n == L"." || n == L".." || (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
                            continue;
                        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                            CreateDirs(to + L"\\" + n);
                            copyTree(from + L"\\" + n, to + L"\\" + n);
                            continue;
                        }
                        std::wstring low = n;
                        for (auto& c : low) c = (wchar_t)towlower(c);
                        const bool store = low.size() > 5 && (low.find(L".msix") != std::wstring::npos || low.find(L".appx") != std::wstring::npos);
                        if (store && from == appsDir) {
                            const int r = RunTool(SystemTool(L"dism.exe"), L"/English /Image:" + win + L"\\ /Add-ProvisionedAppxPackage /PackagePath:\"" +
                                                                               from + L"\\" + n + L"\" /SkipLicense");
                            wprintf(L"  %ls: %ls\n", n.c_str(), r == 0 ? L"provisioned" : L"could not be provisioned");
                            continue;
                        }
                        if (CopyFileW((from + L"\\" + n).c_str(), (to + L"\\" + n).c_str(), FALSE))
                            ++copied;
                    } while (FindNextFileW(h, &fd));
                    FindClose(h);
                };
                copyTree(appsDir, dst);
                wprintf(L"  %d installer file(s) from %ls (installed at the first logon)\n", copied, appsDir.c_str());
            }
            const std::string unattend = UnattendXml(id, L"C:\\WinBoxGuest\\agent\\winbox_guest.exe --first-logon");
            CreateDirs(win + L"\\Windows\\Panther");
            if (!WriteWholeFile(win + L"\\Windows\\Panther\\unattend.xml", unattend.data(), unattend.size()))
                rc = Fail(L"cannot write the unattend file");
        }
        detach();
    }
    if (rc)
        return rc;

    // ================================================================ 5-6. first boot, warm state, manifest
    ImageManifest m;
    m.edition = *edition;
    m.identity = id;
    FILETIME now;
    GetSystemTimeAsFileTime(&now);
    m.createdUtc = ((uint64_t)now.dwHighDateTime << 32) | now.dwLowDateTime;
    std::string j = ManifestJson(m);  // --> the firmware serial for the first boot
    WriteWholeFile(manifestPath, j.data(), j.size());
    wprintf(L"first boot (Windows setup, first logon, lived-in profile, agent), then the warm state\n");
    if (PrepareMicroVmImage(out) != 0)
        return Fail(L"the image did not finish its first boot");
    if (haveApps) {
        Iso image;
        std::wstring e;
        if (image.Attach(out, &e, true, L"Windows\\System32")) {
            // C:\WinBoxGuest is for administrators only: read it with the backup privilege
            HANDLE f = CreateFileW((image.root + L"WinBoxGuest\\setup\\apps.json").c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                   OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
            if (f != INVALID_HANDLE_VALUE) {
                std::string text(256 * 1024, '\0');
                DWORD n = 0;
                ReadFile(f, text.data(), (DWORD)text.size(), &n, nullptr);
                text.resize(n);
                CloseHandle(f);
                if (!text.empty() && text[0] == '{')
                    m.appsJson = text;
            }
        }
        wprintf(L"applications: %ls\n", m.appsJson.empty() ? L"no record of the installs in the image" : L"recorded in the manifest");
    }
    wprintf(L"fingerprinting the image (SHA-256)\n");
    WIN32_FILE_ATTRIBUTE_DATA a{};
    if (GetFileAttributesExW(out.c_str(), GetFileExInfoStandard, &a)) {
        m.imageSize = ((uint64_t)a.nFileSizeHigh << 32) | a.nFileSizeLow;
        m.imageModified = ((uint64_t)a.ftLastWriteTime.dwHighDateTime << 32) | a.ftLastWriteTime.dwLowDateTime;
    }
    m.imageSha256 = Sha256File(out);
    if (GetFileAttributesExW(state.c_str(), GetFileExInfoStandard, &a)) {
        m.stateSize = ((uint64_t)a.nFileSizeHigh << 32) | a.nFileSizeLow;
        m.stateModified = ((uint64_t)a.ftLastWriteTime.dwHighDateTime << 32) | a.ftLastWriteTime.dwLowDateTime;
    }
    j = ManifestJson(m);
    WriteWholeFile(manifestPath, j.data(), j.size());
    for (const std::wstring& f : {out, state, manifestPath})
        if (Exists(f))
            SetFileAttributesW(f.c_str(), GetFileAttributesW(f.c_str()) | FILE_ATTRIBUTE_READONLY);
    RemoveDirectoryW(work.c_str());

    DiagLog(DiagLevel::Info, "image.ready", L"micro-VM image ready: " + out, {{"warm_state", Exists(state) ? state : L""}, {"sha256", m.imageSha256}});
    wprintf(L"\nmicro-VM image ready: %ls\n  %ls %ls - %ls, user %ls (%ls)\n", out.c_str(), edition->name.c_str(), edition->version.c_str(),
            id.computer.c_str(), id.user.c_str(), id.fullName.c_str());
    if (Exists(state))
        wprintf(L"  warm state: %ls (analyses resume it instead of booting)\n", state.c_str());
    if (edition->Evaluation())
        wprintf(L"  evaluation edition: rebuild before %ls\n", Iso8601(m.createdUtc + 90ull * 24 * 3600 * 10000000).substr(0, 10).c_str());
    wprintf(L"Analyses now run in the micro-VM when WinBox runs as administrator.\n");
    return 0;
}
