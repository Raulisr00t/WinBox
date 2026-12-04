// detours_common.cpp - helpers shared by the detour modules, child-process injection, and the
// installation of every module's detours. See detours.h.
#include "detours.h"

// ======================================================================= helpers

namespace wbd {


bool IsExec(ULONG prot) { return (prot & 0xF0) != 0; }
bool IsWritable(ULONG prot) { return (prot & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0; }

const wchar_t* ProtStr(ULONG p)
{
    switch (p & 0xFF) {
    case PAGE_NOACCESS:          return L"---";
    case PAGE_READONLY:          return L"R--";
    case PAGE_READWRITE:         return L"RW-";
    case PAGE_WRITECOPY:         return L"RC-";
    case PAGE_EXECUTE:           return L"--X";
    case PAGE_EXECUTE_READ:      return L"R-X";
    case PAGE_EXECUTE_READWRITE: return L"RWX";
    case PAGE_EXECUTE_WRITECOPY: return L"RCX";
    default:                     return L"?";
    }
}

const wchar_t* DispStr(ULONG d)
{
    static const wchar_t* const k[] = {L"SUPERSEDE", L"OPEN", L"CREATE", L"OPEN_IF", L"OVERWRITE", L"OVERWRITE_IF"};
    return d < _countof(k) ? k[d] : L"?";
}

NtCompareObjects_t g_compareObjects = nullptr;  // Windows 10+, resolved at install time

// Returns true if h refers to a process other than ours; *pid receives its id (0 if unknown).
// A handle without query rights has no readable pid: NtCompareObjects still tells whether it
// is our own process, so such handles are not misreported as cross-process.
bool IsRemoteProcess(HANDLE h, DWORD* pid)
{
    if (h == kCurrentProcess || h == nullptr || (g_compareObjects && g_compareObjects(h, kCurrentProcess) == 0)) {
        *pid = GetCurrentProcessId();
        return false;
    }
    *pid = GetProcessId(h);
    return *pid != GetCurrentProcessId();  // unknown (0) and not ourselves: remote
}

bool IsRemoteThread(HANDLE h, DWORD* pid)
{
    if (h == kCurrentThread) {
        *pid = GetCurrentProcessId();
        return false;
    }
    *pid = GetProcessIdOfThread(h);
    return *pid != GetCurrentProcessId();
}

const wchar_t* const kVmArtifacts[] = {
    L"vbox", L"virtualbox", L"vmware", L"vmtools", L"vmmouse", L"vmhgfs", L"qemu",
    L"xenservice", L"sandboxie", L"sbiedll", L"wine_get", L"hyper-v", L"prl_",
};

bool LooksLikeVmCheck(const wchar_t* s)
{
    for (const wchar_t* a : kVmArtifacts)
        if (WbContainsI(s, a))
            return true;
    return false;
}

const wchar_t* const kPersistenceKeys[] = {
    L"\\CurrentVersion\\Run", L"\\Policies\\Explorer\\Run", L"\\CurrentVersion\\Winlogon",
    L"\\Image File Execution Options", L"\\CurrentControlSet\\Services\\", L"\\ControlSet001\\Services\\",
    L"\\Environment\\UserInitMprLogonScript", L"\\Shell Folders\\Startup", L"\\AppInit_DLLs",
};

bool LooksLikePersistence(const wchar_t* keyPath)
{
    for (const wchar_t* k : kPersistenceKeys)
        if (WbContainsI(keyPath, k))
            return true;
    return false;
}

void AddRegion(WbEv& ev, const void* addr)
{
    WbModInfo mi;
    if (WbLookupAddress(addr, &mi))
        ev.Add(L" in=%ls", mi.name);
    else
        ev.Add(L" in=private");
}

// Cross-process work done by CreateProcess itself on the new child (writing its process
// parameters, resuming it) is expected; record it as internal rather than as an indicator.
// Returns true if the event was marked internal.
bool MarkRemote(WbEv& ev, DWORD pid, const wchar_t* tag)
{
    ev.AddProcess(pid);
    if (WbInCreateProcess()) {
        ev.e.flags |= WB_F_REMOTE | WB_F_INTERNAL;
        ev.Add(L" (CreateProcess internals)");
        return true;
    }
    ev.Flag(WB_F_REMOTE | WB_F_SUSPICIOUS, tag, "T1055");
    return false;
}

// What was being patched in an image: names the well-known defence bypasses.
void ClassifyCodePatch(WbEv& ev, const void* addr, const WbModInfo& mi)
{
    const uintptr_t a = (uintptr_t)addr;
    auto inFn = [&](HMODULE m, const char* fn) {
        const uintptr_t f = m ? (uintptr_t)GetProcAddress(m, fn) : 0;
        return f && a + 0x1000 > f && a < f + 0x1000;  // the page holding the function
    };
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (_wcsicmp(mi.name, L"amsi.dll") == 0)
        ev.Flag(WB_F_SUSPICIOUS, L"AMSI bypass: amsi.dll code patched", "T1562.001");
    // NtTraceEvent is a syscall stub among hundreds of others: only its own bytes count
    else if (inFn(ntdll, "EtwEventWrite") || inFn(ntdll, "EtwEventWriteFull") || inFn(ntdll, "EtwEventWriteTransfer") ||
             (GetProcAddress(ntdll, "NtTraceEvent") && a - (uintptr_t)GetProcAddress(ntdll, "NtTraceEvent") < 32))
        ev.Flag(WB_F_SUSPICIOUS, L"ETW patching: event tracing disabled", "T1562.006");
    else if (_wcsicmp(mi.name, L"ntdll.dll") == 0 || _wcsicmp(mi.name, L"win32u.dll") == 0)
        ev.Flag(WB_F_SUSPICIOUS, L"system call stubs made writable (unhooking?)", "T1562.001");
    else if (_wcsicmp(mi.name, L"wldp.dll") == 0)
        ev.Flag(WB_F_SUSPICIOUS, L"WLDP patching (code-integrity / script policy bypass)", "T1562.001");
    else if (_wcsicmp(mi.name, L"clr.dll") == 0 || _wcsicmp(mi.name, L"coreclr.dll") == 0)
        ev.Flag(WB_F_SUSPICIOUS, L".NET runtime patched (AMSI / ETW bypass for managed code?)", "T1562.001");
    else
        ev.Flag(WB_F_SUSPICIOUS, L"code patch", "T1574");
}

// Unlinks one process from a SYSTEM_PROCESS_INFORMATION list (UniqueProcessId at kSpiPidOffset).
void HideProcess(PVOID info, ULONG length, DWORD pid)
{
    __try {
        BYTE* prev = nullptr;
        BYTE* cur = (BYTE*)info;
        for (int guard = 0; guard < 100000; ++guard) {
            const ULONG next = *(ULONG*)cur;
            if ((DWORD)*(ULONG_PTR*)(cur + kSpiPidOffset) == pid && prev) {
                *(ULONG*)prev = next ? *(ULONG*)prev + next : 0;
                return;
            }
            if (!next || (size_t)(cur - (BYTE*)info) + next >= length)
                return;
            prev = cur;
            cur += next;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

void AddFileName(WbEv& ev, HANDLE h)
{
    wchar_t name[400];
    if (WbHandleGet(h, name, _countof(name)) || WbResolveHandle(h, name, _countof(name)))
        ev.AddStr(name);
    else
        ev.Add(L"<h:0x%p>", h);
}

// ---- pending children: created suspended, injected when their first thread is resumed ----
PendingChild  g_children[64];
volatile LONG g_childCount = 0;
SRWLOCK       g_childLock = SRWLOCK_INIT;

void AddPendingChild(DWORD tid, DWORD pid, HANDLE process)
{
    HANDLE dup = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), process, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS))
        return;
    AcquireSRWLockExclusive(&g_childLock);
    if (g_childCount < (LONG)_countof(g_children))
        g_children[g_childCount++] = {tid, pid, dup};
    else
        CloseHandle(dup), dup = nullptr;
    ReleaseSRWLockExclusive(&g_childLock);
}

bool TakePendingChild(DWORD tid, PendingChild* out)
{
    bool found = false;
    AcquireSRWLockExclusive(&g_childLock);
    for (LONG i = 0; i < g_childCount; ++i) {
        if (g_children[i].tid == tid) {
            *out = g_children[i];
            g_children[i] = g_children[--g_childCount];
            found = true;
            break;
        }
    }
    ReleaseSRWLockExclusive(&g_childLock);
    return found;
}

// ---- processes created with NtCreateProcessEx: injected when their first thread is created ----
PendingChild  g_legacy[16];
volatile LONG g_legacyCount = 0;

void AddLegacyChild(DWORD pid, HANDLE process)
{
    HANDLE dup = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), process, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS))
        return;
    AcquireSRWLockExclusive(&g_childLock);
    if (g_legacyCount < (LONG)_countof(g_legacy))
        g_legacy[g_legacyCount++] = {0, pid, dup};
    else
        CloseHandle(dup), dup = nullptr;
    ReleaseSRWLockExclusive(&g_childLock);
}

bool TakeLegacyChild(DWORD pid, PendingChild* out)
{
    bool found = false;
    AcquireSRWLockExclusive(&g_childLock);
    for (LONG i = 0; i < g_legacyCount; ++i)
        if (g_legacy[i].pid == pid) {
            *out = g_legacy[i];
            g_legacy[i] = g_legacy[--g_legacyCount];
            found = true;
            break;
        }
    ReleaseSRWLockExclusive(&g_childLock);
    return found;
}

void InjectChild(HANDLE process, DWORD pid)
{
    const int bits = WbProcessBits(process);
    if (!bits) {
        WbInfo(L"child pid=%lu is neither x64 nor x86 - not followed", pid);
        return;
    }
    if (bits != (int)(sizeof(void*) * 8)) {
        // Other bitness (x64 parent -> 32-bit child, or the reverse): the controller, which is
        // x64 and has both sensors, instruments it while it is still suspended.
        WbInjectRequest req{};
        req.h = {sizeof(req), WB_MSG_INJECT, WB_PROTOCOL_VERSION};
        req.pid = pid;
        WbInjectReply rep{};
        if (!WbIpcRequest(&req, sizeof(req), &rep, sizeof(rep)) || rep.h.kind != WB_MSG_INJECT_REPLY || !rep.ok)
            WbInfo(L"injection into %d-bit child pid=%lu failed (controller), error=%lu", bits, pid, (unsigned long)rep.error);
        return;
    }
    static DWORD startRva = 0;
    if (!startRva)
        startRva = (DWORD)((uintptr_t)GetProcAddress(g_self, "WbStartRemote") - (uintptr_t)g_self);
    const wchar_t* method = L"?";
    DWORD err = WbInjectSensor(process, g_selfPath, g_pipeName, startRva, 15000, &method);
    if (err != ERROR_SUCCESS)
        WbInfo(L"injection into child pid=%lu failed (%ls), error=%lu", pid, method, err);
}

const wchar_t* RedirectTag(const WbRedirect& r, ACCESS_MASK requested)
{
    if (r.vmHidden) return L"VM trace hidden";
    if (r.notFound) return L"deleted in sandbox";
    if (r.toReal) return nullptr;
    if (r.redirect) return L"sandboxed";
    if (r.access != requested) return L"write access removed";
    return nullptr;
}

void LogOpen(const char* api, uint16_t cat, NTSTATUS st, void* ret, PHANDLE ph, ACCESS_MASK access,
                    POBJECT_ATTRIBUTES oa, ULONG disp, ULONG opts, PULONG keyDisposition, const WbRedirect& r,
                    uint32_t extraFlags)
{
    wchar_t path[600];
    if (r.redirect || r.notFound)
        wcsncpy_s(path, r.virt, _TRUNCATE);
    else
        WbFormatObjectPath(oa, path, _countof(path));
    HANDLE h = nullptr;
    if (NT_SUCCESS(st) && WbSafeRead(ph, h) && h)
        WbHandleSet(h, path, ((r.redirect && !r.toReal) ? WB_H_REDIRECTED : 0) | extraFlags);

    WbEv ev;
    ev.Begin(api, cat, st, ret);
    ev.AddStr(path);
    ev.Add(L" access=0x%X", access);
    if (disp != ~0u)
        ev.Add(L" disp=%ls", DispStr(disp));
    if (opts != ~0u)
        ev.Add(L" opts=0x%X", opts);
    ULONG kd = 0;
    if (NT_SUCCESS(st) && keyDisposition && WbSafeRead(keyDisposition, kd))
        ev.Add(kd == REG_CREATED_NEW_KEY ? L" (created)" : L" (existing)");
    if (LooksLikeVmCheck(path))
        ev.Flag(WB_F_SUSPICIOUS, L"vm-artifact", "T1497.001");
    if (const wchar_t* tag = RedirectTag(r, access))
        ev.Flag(WB_F_MODIFIED, tag);
    ev.Send();
}

}  // namespace wbd

// ======================================================================= installation

int WbInstallDetours(wchar_t* failed, size_t cch)
{
    using namespace wbd;
    const struct {
        const WbDetourDef* defs;
        size_t             count;
    } modules[] = {{g_fsDetours, g_fsDetourCount},   {g_regDetours, g_regDetourCount}, {g_procDetours, g_procDetourCount},
                   {g_memDetours, g_memDetourCount}, {g_sysDetours, g_sysDetourCount}, {g_netDetours, g_netDetourCount}};
    g_compareObjects = (NtCompareObjects_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCompareObjects");
    failed[0] = 0;
    // Troubleshooting aid: WINBOX_SKIP_HOOKS=NtFoo,NtBar leaves those syscalls unhooked (for
    // finding which hook an incompatible program trips over).
    wchar_t skip[512] = L"";
    GetEnvironmentVariableW(L"WINBOX_SKIP_HOOKS", skip, _countof(skip));
    auto skipped = [&](const char* name) {
        if (!skip[0])
            return false;
        wchar_t w[64];
        size_t conv = 0;
        mbstowcs_s(&conv, w, name, _TRUNCATE);
        const size_t n = wcslen(w);
        for (const wchar_t* p = skip; (p = wcsstr(p, w)) != nullptr; p += n)
            if ((p == skip || p[-1] == L',') && (p[n] == 0 || p[n] == L','))
                return true;
        return false;
    };
    auto prepare = [&](const WbDetourDef& d) {
        if (skipped(d.name))
            return;
        if (!WbHookPrepare(d.name, d.detour, d.original)) {
            wcsncat_s(failed, cch, L" ", _TRUNCATE);
            wchar_t wide[64];
            size_t conv = 0;
            mbstowcs_s(&conv, wide, d.name, _TRUNCATE);
            wcsncat_s(failed, cch, wide, _TRUNCATE);
        }
    };
    // Waits and timers are hot paths: hooked only when sleeps are being capped.
    for (const auto& m : modules)
        for (size_t i = 0; i < m.count; ++i)
            if (!m.defs[i].timing || g_cfg.sleepCapMs)
                prepare(m.defs[i]);
    // Dedicated detours first, so the generic pass skips their stubs.
    if (g_cfg.flags & WB_CFG_TRACE_ALL)
        WbPrepareGenericHooks();
    return WbHookCommit();
}
