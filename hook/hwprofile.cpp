// hwprofile.cpp - a believable machine for anti-VM / anti-sandbox checks (WB_CFG_HW_PROFILE).
//
// Malware stays dormant on machines that look like analysis VMs: few cores, little memory, a
// small disk, a fresh boot, VM vendor strings, VM guest tools. WinBox runs on the analyst's own
// machine - often itself a VM - so the program is shown at least the controller's minimums
// (WbConfig::hw*) and nothing of a hypervisor:
//   * NtQuerySystemInformation  processors / physical memory (basic information), boot time,
//                               firmware (SMBIOS) tables scrubbed, VM guest-tool processes hidden
//   * NtQueryVolumeInformationFile  volume size at least hwDiskGB
//   * registry values           VM vendor strings replaced (BIOS / SCSI identifiers, ...)
//   * files and keys            VM guest artefacts (drivers, tools, keys) do not exist
//   * GetAdaptersInfo / GetAdaptersAddresses  VM vendor MAC prefixes replaced
//   * uptime                    tick clocks start at least hwUptimeSec after boot (timewarp.cpp)
// The instruction-level checks (CPUID hypervisor bit, timing of VM exits) cannot be changed
// from user mode; they are only reported.
#include "sensor.h"
#include <winsock2.h>
#include <ws2ipdef.h>
#include <iphlpapi.h>
#include <wchar.h>

namespace {

// VM vendor strings and same-length replacements (data is patched in place).
struct Swap {
    const char* from;
    const char* to;
};
const Swap kSwaps[] = {
    {"VirtualBox", "Latitude 5"}, {"innotek GmbH", "Dell Inc.   "}, {"VMware, Inc.", "Dell Inc.   "},
    {"Virtual Machine", "OptiPlex 7090  "}, {"VMware", "DELL  "}, {"VBOX", "DELL"}, {"QEMU", "DELL"},
    {"BOCHS", "DELL "}, {"SeaBIOS", "DELL   "}, {"Parallels", "Dell Inc."}, {"KVMKVMKVM", "GenuineIn"},
    // Hyper-V - the micro-VM's own hypervisor: firmware / ACPI ids, SMBIOS, the virtual disk
    {"Hyper-V", "Dell PC"}, {"VRTUAL", "DELL  "}, {"MSFTVM", "DELLPC"}, {"Msft Virtual Disk", "SAMSUNG MZVL2512 "},
};

// VM guest artefacts that do not exist on the fake machine (files, keys, processes).
const wchar_t* const kGuestArtifacts[] = {
    L"vbox",    L"virtualbox", L"vmware", L"vmtools", L"vmmouse", L"vmhgfs", L"vm3dmp", L"vmrawdsk", L"vmusbmouse",
    L"vmci",    L"vmsrvc",     L"vmusrvc", L"qemu",   L"xenservice", L"xenvbd", L"prl_",  L"parallels",
    // Hyper-V guest integration (the micro-VM): VMBus, synthetic devices, integration services
    L"vmbus",   L"\\vmic",     L"storvsc", L"netvsc", L"hyperkbd",   L"hypervideo", L"hvservice", L"vmgencounter",
    L"\\virtual machine\\guest",
};
const wchar_t* const kGuestProcesses[] = {
    L"vboxservice.exe", L"vboxtray.exe", L"vmtoolsd.exe", L"vmwaretray.exe", L"vmwareuser.exe", L"vmacthlp.exe",
    L"vmsrvc.exe",      L"vmusrvc.exe",  L"prl_cc.exe",   L"prl_tools.exe",  L"xenservice.exe", L"qemu-ga.exe",
};

bool Active() { return (g_cfg.flags & WB_CFG_HW_PROFILE) != 0; }
bool AdaptersWatched() { return (g_cfg.flags & (WB_CFG_HW_PROFILE | WB_CFG_IDENTITY)) != 0; }

template <class Ch>
void ScrubT(Ch* s, size_t n)
{
    for (const Swap& w : kSwaps) {
        const size_t len = strlen(w.from);
        for (size_t i = 0; i + len <= n; ++i) {
            size_t k = 0;
            while (k < len && (s[i + k] < 128) && tolower((int)s[i + k]) == tolower((unsigned char)w.from[k]))
                ++k;
            if (k == len)
                for (k = 0; k < len; ++k)
                    s[i + k] = (Ch)w.to[k];
        }
    }
}

typedef ULONG(WINAPI* GetAdaptersInfo_t)(PIP_ADAPTER_INFO, PULONG);
typedef ULONG(WINAPI* GetAdaptersAddresses_t)(ULONG, ULONG, PVOID, PIP_ADAPTER_ADDRESSES, PULONG);
GetAdaptersInfo_t      O_GetAdaptersInfo = nullptr;
GetAdaptersAddresses_t O_GetAdaptersAddresses = nullptr;

// VM vendor MAC prefixes -> a Dell prefix (the device part is kept).
void FixMac(BYTE* mac, ULONG len)
{
    WbIdFixMac(mac, len);  // the session's own device part (identity)
    if (!Active())
        return;
    static const BYTE kVm[][3] = {{0x08, 0x00, 0x27}, {0x0A, 0x00, 0x27}, {0x00, 0x0C, 0x29}, {0x00, 0x50, 0x56}, {0x00, 0x05, 0x69},
                                  {0x00, 0x1C, 0x14}, {0x00, 0x15, 0x5D}, {0x52, 0x54, 0x00}, {0x00, 0x1C, 0x42}, {0x00, 0x16, 0x3E}};
    if (len < 6)
        return;
    for (const auto& p : kVm)
        if (mac[0] == p[0] && mac[1] == p[1] && mac[2] == p[2]) {
            mac[0] = 0xD4, mac[1] = 0xBE, mac[2] = 0xD9;
            return;
        }
}

ULONG WINAPI H_GetAdaptersInfo(PIP_ADAPTER_INFO info, PULONG size)
{
    const ULONG r = O_GetAdaptersInfo(info, size);
    if (r == ERROR_SUCCESS && AdaptersWatched())
        __try {
            for (PIP_ADAPTER_INFO a = info; a; a = a->Next) {
                FixMac(a->Address, a->AddressLength);
                ScrubT(a->Description, strnlen(a->Description, sizeof(a->Description)));
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
    return r;
}

ULONG WINAPI H_GetAdaptersAddresses(ULONG family, ULONG flags, PVOID reserved, PIP_ADAPTER_ADDRESSES a0, PULONG size)
{
    const ULONG r = O_GetAdaptersAddresses(family, flags, reserved, a0, size);
    if (r == ERROR_SUCCESS && AdaptersWatched())
        __try {
            for (PIP_ADAPTER_ADDRESSES a = a0; a; a = a->Next) {
                FixMac(a->PhysicalAddress, a->PhysicalAddressLength);
                if (a->Description)
                    ScrubT(a->Description, wcslen(a->Description));
                if (a->FriendlyName)
                    ScrubT(a->FriendlyName, wcslen(a->FriendlyName));
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
    return r;
}

// Memory size: GlobalMemoryStatusEx reads it from KUSER_SHARED_DATA (no syscall to adjust), and
// GetPhysicallyInstalledSystemMemory from the SMBIOS tables - both answered at their exports.
typedef BOOL(WINAPI* GlobalMemoryStatusEx_t)(LPMEMORYSTATUSEX);
typedef BOOL(WINAPI* GetInstalledMemory_t)(PULONGLONG);
GlobalMemoryStatusEx_t O_GmsKb = nullptr, O_GmsK32 = nullptr;
GetInstalledMemory_t   O_GimKb = nullptr, O_GimK32 = nullptr;

void FixMemoryStatus(LPMEMORYSTATUSEX m)
{
    const ULONGLONG want = (ULONGLONG)g_cfg.hwRamMB << 20;
    __try {
        if (m && m->ullTotalPhys < want) {
            const ULONGLONG extra = want - m->ullTotalPhys;
            m->ullTotalPhys = want;
            m->ullAvailPhys += extra / 2;  // a machine of that size with plenty free
            m->ullTotalPageFile += extra;
            m->ullAvailPageFile += extra / 2;
            m->dwMemoryLoad = (DWORD)(100 - (m->ullAvailPhys * 100 / m->ullTotalPhys));
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

BOOL WINAPI H_GmsKb(LPMEMORYSTATUSEX m)
{
    const BOOL r = O_GmsKb(m);
    if (r)
        FixMemoryStatus(m);
    return r;
}
BOOL WINAPI H_GmsK32(LPMEMORYSTATUSEX m)
{
    const BOOL r = O_GmsK32(m);
    if (r)
        FixMemoryStatus(m);
    return r;
}
void FixInstalled(PULONGLONG kb)
{
    const ULONGLONG want = (ULONGLONG)g_cfg.hwRamMB * 1024;
    __try {
        if (kb && *kb < want)
            *kb = want;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}
BOOL WINAPI H_GimKb(PULONGLONG kb)
{
    const BOOL r = O_GimKb(kb);
    if (r)
        FixInstalled(kb);
    return r;
}
BOOL WINAPI H_GimK32(PULONGLONG kb)
{
    const BOOL r = O_GimK32(kb);
    if (r)
        FixInstalled(kb);
    return r;
}

// Unlinks every process whose image name is a VM guest tool.
void HideGuestTools(PVOID info, ULONG length)
{
    __try {
        BYTE* prev = nullptr;
        BYTE* cur = (BYTE*)info;
        for (int guard = 0; guard < 100000; ++guard) {
            const ULONG next = *(ULONG*)cur;
            auto* spi = (SYSTEM_PROCESS_INFORMATION*)cur;
            bool hide = false;
            if (prev && spi->ImageName.Buffer && spi->ImageName.Length) {
                wchar_t name[64];
                const size_t n = spi->ImageName.Length / sizeof(wchar_t) < 63 ? spi->ImageName.Length / sizeof(wchar_t) : 63;
                memcpy(name, spi->ImageName.Buffer, n * sizeof(wchar_t));
                name[n] = 0;
                for (const wchar_t* t : kGuestProcesses)
                    hide |= _wcsicmp(name, t) == 0;
                // WinBox itself: the controller, the micro-VM's agent, the console relay's copies
                hide |= _wcsicmp(name, L"winbox.exe") == 0 || _wcsicmp(name, L"winbox_guest.exe") == 0 ||
                        _wcsnicmp(name, L"winbox-relay-", 13) == 0;
            }
            if (hide) {
                *(ULONG*)prev = next ? *(ULONG*)prev + next : 0;
                if (!next)
                    return;
                cur += next;  // prev stays: it now skips the hidden entry
                continue;
            }
            if (!next || (size_t)(cur - (BYTE*)info) + next >= length)
                return;
            prev = cur;
            cur += next;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

}  // namespace

bool WbHwActive() { return Active(); }

void WbHwScrub(char* s, size_t n) { ScrubT(s, n); }
void WbHwScrubW(wchar_t* s, size_t n) { ScrubT(s, n); }

bool WbHwHiddenPath(const wchar_t* path)
{
    if (!Active() || !path)
        return false;
    for (const wchar_t* a : kGuestArtifacts)
        if (WbContainsI(path, a))
            return true;
    return false;
}

// 100 ns units the tick clocks are moved forward so the machine looks booted long enough.
LONGLONG WbHwUptimeBoost()
{
    static LONGLONG boost = -1;
    if (boost >= 0)
        return boost;
    if (!Active() || !g_cfg.hwUptimeSec) {
        boost = 0;
        return 0;
    }
    // Real uptime from KUSER_SHARED_DATA.InterruptTime (0x7FFE0008), never through the hooked clocks.
    volatile LONG* t = (volatile LONG*)0x7FFE0008;
    LONGLONG real = 0;
    for (;;) {
        const LONG high = t[1];
        const ULONG low = (ULONG)t[0];
        if (high == t[2]) {
            real = ((LONGLONG)high << 32) | low;
            break;
        }
    }
    const LONGLONG want = ((LONGLONG)g_cfg.hwUptimeSec + 60) * 10000000LL;  // + a minute: never just under
    boost = want > real ? want - real : 0;
    return boost;
}

void WbHwFixSystemInformation(ULONG cls, PVOID info, ULONG length)
{
    if (!Active() || !info)
        return;
    __try {
        switch (cls) {
        case 0:    // SystemBasicInformation
        case 62: { // SystemEmulationBasicInformation (WoW64)
            struct Basic {
                ULONG Reserved, TimerResolution, PageSize, NumberOfPhysicalPages, LowestPhysicalPageNumber, HighestPhysicalPageNumber,
                    AllocationGranularity;
                ULONG_PTR MinimumUserModeAddress, MaximumUserModeAddress, ActiveProcessorsAffinityMask;
                CCHAR NumberOfProcessors;
            };
            if (length < sizeof(Basic))
                return;
            auto* b = (Basic*)info;
            if (b->PageSize && g_cfg.hwRamMB) {
                const ULONGLONG pages = (ULONGLONG)g_cfg.hwRamMB * 1024 * 1024 / b->PageSize;
                if (b->NumberOfPhysicalPages < pages && pages < 0xFFFFFFFF) {
                    b->HighestPhysicalPageNumber += (ULONG)(pages - b->NumberOfPhysicalPages);
                    b->NumberOfPhysicalPages = (ULONG)pages;
                }
            }
            const int maxCpu = (int)(sizeof(ULONG_PTR) * 8);
            if (g_cfg.hwCores && b->NumberOfProcessors < (CCHAR)g_cfg.hwCores) {
                const int n = (int)g_cfg.hwCores < maxCpu ? (int)g_cfg.hwCores : maxCpu;
                b->NumberOfProcessors = (CCHAR)n;
                b->ActiveProcessorsAffinityMask = n >= maxCpu ? ~(ULONG_PTR)0 : (((ULONG_PTR)1 << n) - 1);
            }
            break;
        }
        case 3: {  // SystemTimeOfDayInformation: BootTime first
            if (length >= sizeof(LARGE_INTEGER))
                ((LARGE_INTEGER*)info)->QuadPart -= WbHwUptimeBoost();
            break;
        }
        case 76:  // SystemFirmwareTableInformation: { ProviderSignature, Action, TableID, TableBufferLength, TableBuffer[] }
            if (length > 16)
                ScrubT((char*)info + 16, length - 16 < ((ULONG*)info)[3] ? length - 16 : ((ULONG*)info)[3]);
            break;
        case 5:    // SystemProcessInformation
        case 57:   // SystemExtendedProcessInformation
        case 148:  // SystemFullProcessInformation
            HideGuestTools(info, length);
            break;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

void WbHwFixVolumeSize(ULONG cls, PVOID info, ULONG length)
{
    if (!Active() || !info || !g_cfg.hwDiskGB)
        return;
    __try {
        // FileFsSizeInformation (3): Total, Available, SectorsPerUnit, BytesPerSector
        // FileFsFullSizeInformation (7): Total, CallerAvailable, ActualAvailable, SectorsPerUnit, BytesPerSector
        if ((cls == 3 && length >= 24) || (cls == 7 && length >= 32)) {
            auto* total = (LARGE_INTEGER*)info;
            const ULONG* tail = (const ULONG*)((BYTE*)info + (cls == 3 ? 16 : 24));
            const ULONGLONG unit = (ULONGLONG)tail[0] * tail[1];
            const ULONGLONG want = (ULONGLONG)g_cfg.hwDiskGB * 1024 * 1024 * 1024;
            if (unit && (ULONGLONG)total->QuadPart * unit < want)
                total->QuadPart = (LONGLONG)(want / unit);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

// Registry value data: VM vendor strings replaced in strings and binary blobs.
void WbHwFixValue(ULONG cls, PVOID info, ULONG length)
{
    if (!Active() || !info)
        return;
    __try {
        ULONG type = 0, dataLen = 0;
        BYTE* data = nullptr;
        if (cls == 2 && length >= 12) {  // KeyValuePartialInformation { TitleIndex, Type, DataLength, Data[] }
            type = ((ULONG*)info)[1];
            dataLen = ((ULONG*)info)[2];
            data = (BYTE*)info + 12;
            if (12 + (ULONGLONG)dataLen > length)
                dataLen = length - 12;
        } else if (cls == 1 && length >= 20) {  // KeyValueFullInformation { TitleIndex, Type, DataOffset, DataLength, NameLength, Name[] }
            type = ((ULONG*)info)[1];
            const ULONG off = ((ULONG*)info)[2];
            dataLen = ((ULONG*)info)[3];
            if (off >= length)
                return;
            data = (BYTE*)info + off;
            if ((ULONGLONG)off + dataLen > length)
                dataLen = length - off;
        } else {
            return;
        }
        if (type == REG_SZ || type == REG_EXPAND_SZ || type == REG_MULTI_SZ)
            ScrubT((wchar_t*)data, dataLen / sizeof(wchar_t));
        else if (type == REG_BINARY)
            ScrubT((char*)data, dataLen);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

void WbHwOnModule(HMODULE module, const wchar_t* baseName)
{
    if (!AdaptersWatched() || _wcsicmp(baseName, L"iphlpapi.dll") != 0)
        return;
    WbHookExport(module, "GetAdaptersInfo", (void*)H_GetAdaptersInfo, (void**)&O_GetAdaptersInfo);
    WbHookExport(module, "GetAdaptersAddresses", (void*)H_GetAdaptersAddresses, (void**)&O_GetAdaptersAddresses);
}

void WbHwInit()
{
    if (HMODULE m = GetModuleHandleW(L"iphlpapi.dll"))
        WbHwOnModule(m, L"iphlpapi.dll");
    if (!Active())
        return;
    if (g_cfg.hwRamMB) {
        HMODULE kb = GetModuleHandleW(L"kernelbase.dll"), k32 = GetModuleHandleW(L"kernel32.dll");
        WbHookExport(kb, "GlobalMemoryStatusEx", (void*)H_GmsKb, (void**)&O_GmsKb);
        WbHookExport(k32, "GlobalMemoryStatusEx", (void*)H_GmsK32, (void**)&O_GmsK32);
        WbHookExport(kb, "GetPhysicallyInstalledSystemMemory", (void*)H_GimKb, (void**)&O_GimKb);
        WbHookExport(k32, "GetPhysicallyInstalledSystemMemory", (void*)H_GimK32, (void**)&O_GimK32);
    }
    WbInfo(L"hardware profile: at least %lu cores, %lu MB RAM, %lu GB disk, %lu h uptime; VM traces hidden", g_cfg.hwCores,
           g_cfg.hwRamMB, g_cfg.hwDiskGB, g_cfg.hwUptimeSec / 3600);
}
