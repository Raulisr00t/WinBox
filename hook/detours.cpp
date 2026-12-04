// detours.cpp - one detour per hooked syscall.
//
// Pattern: call the original first (with no guard held, so APCs delivered during the call are
// still observed), then take the guard and log. Calls whose arguments we change, or that may
// not return (NtTerminateProcess), log before calling.
#include "sensor.h"
#include <math.h>
#include "../common/wb_inject.h"
#include <intrin.h>
#include <wchar.h>

#pragma intrinsic(_ReturnAddress)

#define WB_HOOK(ret, name, params)          \
    typedef ret(NTAPI* name##_t) params;    \
    static name##_t O_##name = nullptr;     \
    static ret NTAPI D_##name params

#define RET_ADDR _ReturnAddress()

// ======================================================================= helpers

namespace {

const HANDLE kCurrentProcess = (HANDLE)(LONG_PTR)-1;
const HANDLE kCurrentThread = (HANDLE)(LONG_PTR)-2;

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

typedef NTSTATUS(NTAPI* NtCompareObjects_t)(HANDLE, HANDLE);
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
struct PendingChild {
    DWORD  tid;
    DWORD  pid;
    HANDLE process;  // our own duplicate
};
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

}  // namespace

// ======================================================================= file system

static const wchar_t* RedirectTag(const WbRedirect& r, ACCESS_MASK requested)
{
    if (r.vmHidden) return L"VM trace hidden";
    if (r.notFound) return L"deleted in sandbox";
    if (r.toReal) return nullptr;
    if (r.redirect) return L"sandboxed";
    if (r.access != requested) return L"write access removed";
    return nullptr;
}

// A read-only directory open the AppContainer was refused (typically the drive root, which
// cmd's `dir` opens for the volume label): retry against the sandbox mirror directory.
static bool NeedsDeniedFallback(NTSTATUS st, const WbRedirect& r, ACCESS_MASK access, ULONG options, ULONG disp)
{
    const ACCESS_MASK writes = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES |
                               FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;
    return st == (NTSTATUS)0xC0000022 /*ACCESS_DENIED*/ && WbFsActive() && !r.redirect &&
           (options & FILE_DIRECTORY_FILE) && !(access & writes) && disp == FILE_OPEN;
}

// Soft delete: files inside the sandbox are never really deleted by the program - they are
// hidden behind a deletion marker and their content stays in the session as evidence (droppers
// that delete their payloads after use, ransomware deleting originals, ...). Directories hold
// no content and are deleted for real.
static bool SoftDeleteApplies(bool redirected, HANDLE h)
{
    if (!redirected || !WbFsActive())
        return false;
    BY_HANDLE_FILE_INFORMATION fi;
    return !h || !GetFileInformationByHandle(h, &fi) || !(fi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY);
}

// Logs an open of a file or key and records the handle under the name the program used.
static void LogOpen(const char* api, uint16_t cat, NTSTATUS st, void* ret, PHANDLE ph, ACCESS_MASK access,
                    POBJECT_ATTRIBUTES oa, ULONG disp, ULONG opts, PULONG keyDisposition, const WbRedirect& r,
                    uint32_t extraFlags = 0)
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

WB_HOOK(NTSTATUS, NtCreateFile, (PHANDLE FileHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
                                 PIO_STATUS_BLOCK IoStatusBlock, PLARGE_INTEGER AllocationSize, ULONG FileAttributes,
                                 ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength))
{
    WbGuard g;  // held across the call: NtCreateFile does not run APCs
    WbRedirect r;
    r.access = DesiredAccess;
    if (g && WbFsActive())
        WbFsPrepare(ObjectAttributes, DesiredAccess, CreateDisposition, CreateOptions, &r);
    // delete-on-close of a sandbox file becomes a soft delete when the handle is closed
    const bool softDoc = r.redirect && !r.toReal && (CreateOptions & FILE_DELETE_ON_CLOSE) && !(CreateOptions & FILE_DIRECTORY_FILE);
    const ULONG options = softDoc ? (CreateOptions & ~FILE_DELETE_ON_CLOSE) : CreateOptions;
    NTSTATUS st = r.notFound ? STATUS_OBJECT_NAME_NOT_FOUND
                             : O_NtCreateFile(FileHandle, r.access, r.redirect ? &r.oa : ObjectAttributes, IoStatusBlock,
                                              AllocationSize, FileAttributes, ShareAccess, CreateDisposition,
                                              options, EaBuffer, EaLength);
    WbRedirect fallback;
    const WbRedirect* used = &r;
    if (g && NeedsDeniedFallback(st, r, DesiredAccess, CreateOptions, CreateDisposition) &&
        WbFsDeniedDirectoryFallback(ObjectAttributes, &fallback)) {
        NTSTATUS st2 = O_NtCreateFile(FileHandle, DesiredAccess, &fallback.oa, IoStatusBlock, AllocationSize,
                                      FileAttributes, ShareAccess, CreateDisposition, CreateOptions, EaBuffer, EaLength);
        if (NT_SUCCESS(st2))
            st = st2, used = &fallback;
    }
    if (g) {
        if (used->redirect && !used->toReal && NT_SUCCESS(st) && (CreateOptions & FILE_DELETE_ON_CLOSE) && !softDoc)
            WbFsMarkDeleted(used->virt);
        LogOpen("NtCreateFile", WB_CAT_FILE, st, RET_ADDR, FileHandle, DesiredAccess, ObjectAttributes,
                CreateDisposition, CreateOptions, nullptr, *used,
                (softDoc ? WB_H_DELETE_ON_CLOSE : 0) | (used == &fallback ? WB_H_DENIED_REAL : 0));
    }
    return st;
}

WB_HOOK(NTSTATUS, NtOpenFile, (PHANDLE FileHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
                               PIO_STATUS_BLOCK IoStatusBlock, ULONG ShareAccess, ULONG OpenOptions))
{
    WbGuard g;
    WbRedirect r;
    r.access = DesiredAccess;
    if (g && WbFsActive())
        WbFsPrepare(ObjectAttributes, DesiredAccess, FILE_OPEN, OpenOptions, &r);
    const bool softDoc = r.redirect && !r.toReal && (OpenOptions & FILE_DELETE_ON_CLOSE) && !(OpenOptions & FILE_DIRECTORY_FILE);
    const ULONG options = softDoc ? (OpenOptions & ~FILE_DELETE_ON_CLOSE) : OpenOptions;
    NTSTATUS st = r.notFound ? STATUS_OBJECT_NAME_NOT_FOUND
                             : O_NtOpenFile(FileHandle, r.access, r.redirect ? &r.oa : ObjectAttributes, IoStatusBlock,
                                            ShareAccess, options);
    WbRedirect fallback;
    const WbRedirect* used = &r;
    if (g && NeedsDeniedFallback(st, r, DesiredAccess, OpenOptions, FILE_OPEN) &&
        WbFsDeniedDirectoryFallback(ObjectAttributes, &fallback)) {
        NTSTATUS st2 = O_NtOpenFile(FileHandle, DesiredAccess, &fallback.oa, IoStatusBlock, ShareAccess, OpenOptions);
        if (NT_SUCCESS(st2))
            st = st2, used = &fallback;
    }
    if (g) {
        if (used->redirect && !used->toReal && NT_SUCCESS(st) && (OpenOptions & FILE_DELETE_ON_CLOSE) && !softDoc)
            WbFsMarkDeleted(used->virt);
        LogOpen("NtOpenFile", WB_CAT_FILE, st, RET_ADDR, FileHandle, DesiredAccess, ObjectAttributes, ~0u,
                OpenOptions, nullptr, *used,
                (softDoc ? WB_H_DELETE_ON_CLOSE : 0) | (used == &fallback ? WB_H_DENIED_REAL : 0));
    }
    return st;
}

static NTSTATUS QueryAttributes(const char* api, NTSTATUS(NTAPI* original)(POBJECT_ATTRIBUTES, PVOID),
                                POBJECT_ATTRIBUTES oa, PVOID info, void* ret, bool full)
{
    WbGuard g;
    WbRedirect r;
    if (g && WbFsActive())
        WbFsPrepare(oa, 0, FILE_OPEN, 0, &r);
    NTSTATUS st = r.notFound ? STATUS_OBJECT_NAME_NOT_FOUND : original(r.redirect ? &r.oa : oa, info);
    if (g) {
        wchar_t path[600];
        if (r.redirect || r.notFound)
            wcsncpy_s(path, r.virt, _TRUNCATE);
        else
            WbFormatObjectPath(oa, path, _countof(path));
        // Inside a folder the container may not read (C:\, other profiles, ...): answer with the
        // real entry's metadata from the controller, as a normal account would see it.
        WbDirEntry real{};
        if (st == (NTSTATUS)0xC0000022 && WbFsActive() && !r.redirect && wcsncmp(path, L"\\??\\", 4) == 0 && path[5] == L':' &&
            WbFsRealEntry(path, &real)) {
            BYTE out[56] = {};
            *(int64_t*)(out + 0) = real.creation;
            *(int64_t*)(out + 8) = real.access;
            *(int64_t*)(out + 16) = real.write;
            *(int64_t*)(out + 24) = real.change;
            if (full) {  // FILE_NETWORK_OPEN_INFORMATION
                *(int64_t*)(out + 32) = real.allocation;
                *(int64_t*)(out + 40) = real.size;
                *(ULONG*)(out + 48) = real.attributes;
            } else {     // FILE_BASIC_INFORMATION
                *(ULONG*)(out + 32) = real.attributes;
            }
            if (WbSafeCopy(info, out, full ? 56 : 40))
                st = WB_STATUS_SUCCESS;
        }
        WbEv ev;
        ev.Begin(api, WB_CAT_FILE, st, ret);
        ev.AddStr(path);
        if (LooksLikeVmCheck(path))
            ev.Flag(WB_F_SUSPICIOUS, L"vm-artifact", "T1497.001");
        if (const wchar_t* tag = RedirectTag(r, 0))
            ev.Flag(WB_F_MODIFIED, tag);
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtQueryAttributesFile, (POBJECT_ATTRIBUTES ObjectAttributes, PVOID FileInformation))
{
    return QueryAttributes("NtQueryAttributesFile", O_NtQueryAttributesFile, ObjectAttributes, FileInformation, RET_ADDR, false);
}

WB_HOOK(NTSTATUS, NtQueryFullAttributesFile, (POBJECT_ATTRIBUTES ObjectAttributes, PVOID FileInformation))
{
    return QueryAttributes("NtQueryFullAttributesFile", O_NtQueryFullAttributesFile, ObjectAttributes, FileInformation, RET_ADDR, true);
}

WB_HOOK(NTSTATUS, NtReadFile, (HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext,
                               PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length, PLARGE_INTEGER ByteOffset, PULONG Key))
{
    NTSTATUS st = O_NtReadFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer, Length, ByteOffset, Key);
    if (!(g_cfg.flags & WB_CFG_LOG_READS))
        return st;
    WbGuard g;
    if (g) {
        WbEv ev;
        ev.Begin("NtReadFile", WB_CAT_FILE, st, RET_ADDR);
        AddFileName(ev, FileHandle);
        ev.Add(L" len=%lu", Length);
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtWriteFile, (HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext,
                                PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length, PLARGE_INTEGER ByteOffset, PULONG Key))
{
    NTSTATUS st = O_NtWriteFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer, Length, ByteOffset, Key);
    WbGuard g;
    if (g) {
        WbEv ev;
        ev.Begin("NtWriteFile", WB_CAT_FILE, st, RET_ADDR);
        uint32_t hflags = 0;
        wchar_t name[400];
        if (WbHandleGet(FileHandle, name, _countof(name), &hflags))
            ev.AddStr(name);
        else
            AddFileName(ev, FileHandle);
        ev.Add(L" len=%lu data=", Length);
        ev.AddHex(Buffer, Length, 16);
        // Shannon entropy of what is written: encrypted / compressed data is close to 8 bits per
        // byte - the controller counts such writes per process (ransomware)
        if (Length >= 512) {
            BYTE sample[4096];
            const ULONG n = Length < sizeof(sample) ? Length : (ULONG)sizeof(sample);
            if (WbSafeCopy(sample, Buffer, n)) {
                ULONG hist[256] = {};
                for (ULONG i = 0; i < n; ++i)
                    ++hist[sample[i]];
                double h = 0;
                for (ULONG c : hist)
                    if (c) {
                        const double p = (double)c / n;
                        h -= p * log2(p);
                    }
                ev.Add(L" entropy=%.2f", h);
            }
        }
        USHORT magic = 0;
        if (Length >= 2 && WbSafeRead((const USHORT*)Buffer, magic) && magic == IMAGE_DOS_SIGNATURE)
            ev.Flag(WB_F_SUSPICIOUS, L"PE file written", "T1105");
        if (hflags & WB_H_REDIRECTED)
            ev.Flag(WB_F_MODIFIED, L"sandboxed");
        if (hflags & WB_H_IMAGE_SECTION)
            ev.Flag(WB_F_SUSPICIOUS, L"file changed after an image section was created from it (process herpaderping?)", "T1055");
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtDeleteFile, (POBJECT_ATTRIBUTES ObjectAttributes))
{
    WbGuard g;
    WbRedirect r;
    if (g && WbFsActive())
        WbFsPrepare(ObjectAttributes, DELETE, FILE_OPEN, 0, &r);
    const bool soft = g && r.redirect && !r.toReal && SoftDeleteApplies(true, nullptr) &&
                      !(GetFileAttributesW(r.target) != INVALID_FILE_ATTRIBUTES &&
                        (GetFileAttributesW(r.target) & FILE_ATTRIBUTE_DIRECTORY));
    NTSTATUS st = r.notFound ? STATUS_OBJECT_NAME_NOT_FOUND
                  : soft     ? WB_STATUS_SUCCESS
                             : O_NtDeleteFile(r.redirect ? &r.oa : ObjectAttributes);
    if (g) {
        if (r.redirect && !r.toReal && NT_SUCCESS(st))
            WbFsMarkDeleted(r.virt);
        wchar_t path[600];
        if (r.redirect || r.notFound)
            wcsncpy_s(path, r.virt, _TRUNCATE);
        else
            WbFormatObjectPath(ObjectAttributes, path, _countof(path));
        WbEv ev;
        ev.Begin("NtDeleteFile", WB_CAT_FILE, st, RET_ADDR);
        ev.AddStr(path);
        if (const wchar_t* tag = RedirectTag(r, 0))
            ev.Flag(WB_F_MODIFIED, tag);
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtSetInformationFile, (HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation,
                                         ULONG Length, ULONG FileInformationClass))
{
    const ULONG c = FileInformationClass;
    const bool rename = c == WB_FileRenameInformation || c == WB_FileRenameInformationEx;
    const bool dispo = c == WB_FileDispositionInformation || c == WB_FileDispositionInformationEx;
    if (!rename && !dispo && c != WB_FileBasicInformation)
        return O_NtSetInformationFile(FileHandle, IoStatusBlock, FileInformation, Length, c);

    WbGuard g;
    if (!g)
        return O_NtSetInformationFile(FileHandle, IoStatusBlock, FileInformation, Length, c);

    wchar_t source[600] = L"";
    uint32_t hflags = 0;
    if (!WbHandleGet(FileHandle, source, _countof(source), &hflags))
        WbResolveHandle(FileHandle, source, _countof(source));
    const bool redirected = (hflags & WB_H_REDIRECTED) != 0;
    const BYTE* info = (const BYTE*)FileInformation;

    // ---- rename: rewrite the destination into the sandbox
    wchar_t targetVirt[600] = L"";
    PVOID useInfo = FileInformation;
    ULONG useLen = Length;
    alignas(8) BYTE rewritten[2048];
    if (rename && Length >= offsetof(WB_FILE_RENAME_INFORMATION, FileName)) {
        WB_FILE_RENAME_INFORMATION hdr{};
        WbSafeCopy(&hdr, info, offsetof(WB_FILE_RENAME_INFORMATION, FileName));
        wchar_t name[500];
        WbSafeCopyWide((const wchar_t*)(info + offsetof(WB_FILE_RENAME_INFORMATION, FileName)),
                       hdr.FileNameLength / sizeof(wchar_t), name, _countof(name));
        if (hdr.RootDirectory) {
            wchar_t root[400];
            if (!WbHandleGet(hdr.RootDirectory, root, _countof(root)))
                WbResolveHandle(hdr.RootDirectory, root, _countof(root));
            _snwprintf_s(targetVirt, _TRUNCATE, L"%ls\\%ls", root, name);
        } else {
            wcsncpy_s(targetVirt, name, _TRUNCATE);
        }
        wchar_t sb[700];
        if (redirected && WbFsTranslate(targetVirt, sb, _countof(sb))) {
            const size_t bytes = wcslen(sb) * sizeof(wchar_t);
            const size_t total = offsetof(WB_FILE_RENAME_INFORMATION, FileName) + bytes;
            if (total <= sizeof(rewritten)) {
                auto* ri = (WB_FILE_RENAME_INFORMATION*)rewritten;
                ri->Flags = hdr.Flags;
                ri->RootDirectory = nullptr;
                ri->FileNameLength = (ULONG)bytes;
                memcpy(ri->FileName, sb, bytes);
                useInfo = rewritten;
                useLen = (ULONG)total;
                // make sure the destination directory exists in the sandbox
                wchar_t dir[700];
                wcsncpy_s(dir, sb, _TRUNCATE);
                if (wchar_t* slash = wcsrchr(dir, L'\\')) {
                    *slash = 0;
                    wchar_t w[720];
                    _snwprintf_s(w, _TRUNCATE, L"\\\\?\\%ls", dir + 4);
                    for (wchar_t* p = w + 7; *p; ++p)
                        if (*p == L'\\') { *p = 0; CreateDirectoryW(w, nullptr); *p = L'\\'; }
                    CreateDirectoryW(w, nullptr);
                }
            }
        }
    }

    // soft delete of a sandbox file: report success, keep the content, hide it with a marker
    bool softDelete = false;
    if (dispo) {
        BOOLEAN del = FALSE;
        ULONG dflags = 0;
        if (c == WB_FileDispositionInformation)
            WbSafeRead((const BOOLEAN*)info, del);
        else if (WbSafeRead((const ULONG*)info, dflags))
            del = (dflags & 1) != 0;
        softDelete = del && SoftDeleteApplies(redirected, FileHandle);
    }
    NTSTATUS st;
    if (softDelete) {
        st = WB_STATUS_SUCCESS;
        IO_STATUS_BLOCK iosb{};
        WbSafeCopy(IoStatusBlock, &iosb, sizeof(iosb));
    } else {
        st = O_NtSetInformationFile(FileHandle, IoStatusBlock, useInfo, useLen, c);
    }

    WbEv ev;
    if (rename) {
        if (NT_SUCCESS(st) && redirected) {
            WbFsMarkDeleted(source);
            WbFsUnmarkDeleted(targetVirt);
            WbHandleSet(FileHandle, targetVirt, WB_H_REDIRECTED);
        }
        ev.Begin("NtSetInformationFile.Rename", WB_CAT_FILE, st, RET_ADDR);
        ev.Add(L"%ls -> %ls", source, targetVirt);
    } else if (c == WB_FileBasicInformation) {
        LARGE_INTEGER created{}, written{};
        WbSafeRead((const LARGE_INTEGER*)(info + 0), created);
        WbSafeRead((const LARGE_INTEGER*)(info + 16), written);
        auto set = [](LONGLONG v) { return v != 0 && v != -1; };
        if (!set(created.QuadPart) && !set(written.QuadPart))
            return st;  // attribute-only changes are noise
        ev.Begin("NtSetInformationFile.Basic", WB_CAT_FILE, st, RET_ADDR);
        ev.AddStr(source);
        ev.Flag(WB_F_SUSPICIOUS, L"timestamps changed", "T1070.006");
    } else {
        BOOLEAN del = FALSE;
        ULONG flags = 0;
        if (c == WB_FileDispositionInformation)
            WbSafeRead((const BOOLEAN*)info, del);
        else if (WbSafeRead((const ULONG*)info, flags))
            del = (flags & 1) != 0;
        if (!del)
            return st;
        if (NT_SUCCESS(st) && redirected)
            WbFsMarkDeleted(source);
        if (softDelete)  // remembered for the ghosting check in NtCreateSection
            WbHandleSet(FileHandle, source, hflags | WB_H_SOFT_DELETED);
        ev.Begin("NtSetInformationFile.Delete", WB_CAT_FILE, st, RET_ADDR);
        ev.AddStr(source);
        if (softDelete)
            ev.Add(L" [content preserved]");
        if (WbContainsI(source, g_selfImage))
            ev.Flag(WB_F_SUSPICIOUS, L"deletes its own executable", "T1070.004");
    }
    if (redirected)
        ev.Flag(WB_F_MODIFIED, L"sandboxed");
    ev.Send();
    return st;
}

// ======================================================================= registry

static NTSTATUS KeyOpen(const char* api, bool create, PHANDLE KeyHandle, ACCESS_MASK access, POBJECT_ATTRIBUTES oa,
                        PULONG disposition, void* ret, NTSTATUS (*call)(POBJECT_ATTRIBUTES, ACCESS_MASK, void*), void* ctx)
{
    WbGuard g;
    WbRedirect r;
    r.access = access;
    if (g && WbRegActive())
        WbRegPrepare(oa, access, create, &r);
    if (g && !create && !r.notFound && WbHwActive()) {  // VM guest keys do not exist on the fake machine
        wchar_t path[600];
        WbFormatObjectPath(oa, path, _countof(path));
        if (WbHwHiddenPath(path)) {
            r.notFound = r.vmHidden = true;
            wcsncpy_s(r.virt, path, _TRUNCATE);
        }
    }
    NTSTATUS st = r.notFound ? STATUS_OBJECT_NAME_NOT_FOUND : call(r.redirect ? &r.oa : oa, r.access, ctx);
    if (g)
        LogOpen(api, WB_CAT_REG, st, ret, KeyHandle, access, oa, ~0u, ~0u, disposition, r);
    return st;
}

WB_HOOK(NTSTATUS, NtCreateKey, (PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
                                ULONG TitleIndex, PUNICODE_STRING Class, ULONG CreateOptions, PULONG Disposition))
{
    struct Ctx { PHANDLE h; ULONG ti; PUNICODE_STRING cls; ULONG opts; PULONG disp; } ctx{KeyHandle, TitleIndex, Class, CreateOptions, Disposition};
    return KeyOpen("NtCreateKey", true, KeyHandle, DesiredAccess, ObjectAttributes, Disposition, RET_ADDR,
                   [](POBJECT_ATTRIBUTES oa, ACCESS_MASK a, void* p) {
                       auto* c = (Ctx*)p;
                       return O_NtCreateKey(c->h, a, oa, c->ti, c->cls, c->opts, c->disp);
                   }, &ctx);
}

WB_HOOK(NTSTATUS, NtOpenKey, (PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes))
{
    return KeyOpen("NtOpenKey", false, KeyHandle, DesiredAccess, ObjectAttributes, nullptr, RET_ADDR,
                   [](POBJECT_ATTRIBUTES oa, ACCESS_MASK a, void* p) { return O_NtOpenKey((PHANDLE)p, a, oa); }, KeyHandle);
}

WB_HOOK(NTSTATUS, NtOpenKeyEx, (PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, ULONG OpenOptions))
{
    struct Ctx { PHANDLE h; ULONG opts; } ctx{KeyHandle, OpenOptions};
    return KeyOpen("NtOpenKeyEx", false, KeyHandle, DesiredAccess, ObjectAttributes, nullptr, RET_ADDR,
                   [](POBJECT_ATTRIBUTES oa, ACCESS_MASK a, void* p) {
                       auto* c = (Ctx*)p;
                       return O_NtOpenKeyEx(c->h, a, oa, c->opts);
                   }, &ctx);
}

static void AddKeyValue(WbEv& ev, HANDLE key, PUNICODE_STRING valueName)
{
    wchar_t path[512];
    if (!WbHandleGet(key, path, _countof(path)) && !WbResolveHandle(key, path, _countof(path)))
        _snwprintf_s(path, _TRUNCATE, L"<h:0x%p>", key);
    ev.AddStr(path);
    ev.Add(L" value=\"");
    ev.AddUS(valueName);
    ev.Add(L"\"");
    if (LooksLikePersistence(path))
        ev.Flag(WB_F_SUSPICIOUS, L"persistence key", "T1547");
}

WB_HOOK(NTSTATUS, NtSetValueKey, (HANDLE KeyHandle, PUNICODE_STRING ValueName, ULONG TitleIndex, ULONG Type, PVOID Data, ULONG DataSize))
{
    WbGuard g;
    bool close = false;
    HANDLE target = (g && WbRegActive()) ? WbRegShadowForHandle(KeyHandle, &close) : KeyHandle;
    NTSTATUS st = O_NtSetValueKey(target, ValueName, TitleIndex, Type, Data, DataSize);
    if (close)
        NtClose(target);
    if (g) {
        uint32_t hflags = 0;
        wchar_t tmp[8];
        WbHandleGet(KeyHandle, tmp, _countof(tmp), &hflags);
        WbEv ev;
        ev.Begin("NtSetValueKey", WB_CAT_REG, st, RET_ADDR);
        AddKeyValue(ev, KeyHandle, ValueName);
        ev.Add(L" type=%lu size=%lu data=", Type, DataSize);
        if (Type == REG_SZ || Type == REG_EXPAND_SZ) {
            wchar_t text[200];
            WbSafeCopyWide((const wchar_t*)Data, DataSize / sizeof(wchar_t), text, _countof(text));
            ev.Add(L"\"%ls\"", text);
        } else if (Type == REG_DWORD && DataSize >= 4) {
            DWORD v = 0;
            WbSafeRead((const DWORD*)Data, v);
            ev.Add(L"0x%X", v);
        } else {
            ev.AddHex(Data, DataSize, 16);
        }
        if (close || (hflags & WB_H_REDIRECTED))
            ev.Flag(WB_F_MODIFIED, L"sandboxed");
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtQueryValueKey, (HANDLE KeyHandle, PUNICODE_STRING ValueName, ULONG KeyValueInformationClass,
                                    PVOID KeyValueInformation, ULONG Length, PULONG ResultLength))
{
    WbGuard g;
    bool close = false;
    NTSTATUS st = 0;
    HANDLE target = (g && WbRegActive()) ? WbRegReadTarget(KeyHandle, &close, &st) : KeyHandle;
    if (!st)
        st = O_NtQueryValueKey(target, ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength);
    if (close)
        NtClose(target);
    if (NT_SUCCESS(st))
        WbHwFixValue(KeyValueInformationClass, KeyValueInformation, Length);
    if (g) {
        WbEv ev;
        ev.Begin("NtQueryValueKey", WB_CAT_REG, st, RET_ADDR);
        wchar_t path[512];
        if (!WbHandleGet(KeyHandle, path, _countof(path)))
            _snwprintf_s(path, _TRUNCATE, L"<h:0x%p>", KeyHandle);
        ev.AddStr(path);
        ev.Add(L" value=\"");
        ev.AddUS(ValueName);
        ev.Add(L"\"");
        if (LooksLikeVmCheck(path))
            ev.Flag(WB_F_SUSPICIOUS, L"vm-artifact", "T1497.001");
        if (NT_SUCCESS(st))
            WbIdFixValue(path, ValueName, KeyValueInformationClass, KeyValueInformation, Length);
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtEnumerateKey, (HANDLE KeyHandle, ULONG Index, ULONG KeyInformationClass, PVOID KeyInformation,
                                   ULONG Length, PULONG ResultLength))
{
    WbGuard g;
    NTSTATUS st;
    if (g && WbRegActive() &&
        WbRegEnumerateMerged(KeyHandle, Index, KeyInformationClass, KeyInformation, Length, ResultLength, &st))
        return st;
    return O_NtEnumerateKey(KeyHandle, Index, KeyInformationClass, KeyInformation, Length, ResultLength);
}

WB_HOOK(NTSTATUS, NtEnumerateValueKey, (HANDLE KeyHandle, ULONG Index, ULONG KeyValueInformationClass,
                                        PVOID KeyValueInformation, ULONG Length, PULONG ResultLength))
{
    WbGuard g;
    bool close = false;
    NTSTATUS st = 0;
    HANDLE target = (g && WbRegActive()) ? WbRegReadTarget(KeyHandle, &close, &st) : KeyHandle;
    if (!st)
        st = O_NtEnumerateValueKey(target, Index, KeyValueInformationClass, KeyValueInformation, Length, ResultLength);
    if (close)
        NtClose(target);
    if (NT_SUCCESS(st))
        WbHwFixValue(KeyValueInformationClass, KeyValueInformation, Length);
    return st;
}

WB_HOOK(NTSTATUS, NtDeleteKey, (HANDLE KeyHandle))
{
    WbGuard g;
    bool close = false;
    HANDLE target = (g && WbRegActive()) ? WbRegShadowForHandle(KeyHandle, &close) : KeyHandle;
    NTSTATUS st = O_NtDeleteKey(target);
    if (close)
        NtClose(target);
    if (g) {
        wchar_t path[600] = L"";
        uint32_t hflags = 0;
        if (!WbHandleGet(KeyHandle, path, _countof(path), &hflags))
            WbResolveHandle(KeyHandle, path, _countof(path));
        const bool sandboxed = close || (hflags & WB_H_REDIRECTED);
        if (NT_SUCCESS(st) && sandboxed)
            WbRegMarkDeleted(path);
        WbEv ev;
        ev.Begin("NtDeleteKey", WB_CAT_REG, st, RET_ADDR);
        ev.AddStr(path);
        if (sandboxed)
            ev.Flag(WB_F_MODIFIED, L"sandboxed");
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtDeleteValueKey, (HANDLE KeyHandle, PUNICODE_STRING ValueName))
{
    WbGuard g;
    bool close = false;
    HANDLE target = (g && WbRegActive()) ? WbRegShadowForHandle(KeyHandle, &close) : KeyHandle;
    NTSTATUS st = O_NtDeleteValueKey(target, ValueName);
    if (close)
        NtClose(target);
    if (g) {
        WbEv ev;
        ev.Begin("NtDeleteValueKey", WB_CAT_REG, st, RET_ADDR);
        AddKeyValue(ev, KeyHandle, ValueName);
        if (close)
            ev.Flag(WB_F_MODIFIED, L"sandboxed");
        ev.Send();
    }
    return st;
}

// ======================================================================= processes & threads

WB_HOOK(NTSTATUS, NtCreateUserProcess, (PHANDLE ProcessHandle, PHANDLE ThreadHandle, ACCESS_MASK ProcessDesiredAccess,
                                        ACCESS_MASK ThreadDesiredAccess, POBJECT_ATTRIBUTES ProcessObjectAttributes,
                                        POBJECT_ATTRIBUTES ThreadObjectAttributes, ULONG ProcessFlags, ULONG ThreadFlags,
                                        PVOID ProcessParameters, PVOID CreateInfo, PVOID AttributeList))
{
    // The guard is held across the call: it is a single syscall, nothing re-enters.
    WbGuard g;
    const bool follow = g && (g_cfg.flags & WB_CFG_FOLLOW_CHILDREN);
    const bool callerSuspended = (ThreadFlags & WB_THREAD_CREATE_FLAGS_CREATE_SUSPENDED) != 0;
    const ULONG flags = follow ? (ThreadFlags | WB_THREAD_CREATE_FLAGS_CREATE_SUSPENDED) : ThreadFlags;

    // The kernel opens the image itself from PS_ATTRIBUTE_IMAGE_NAME, bypassing our file
    // redirection: point it at the sandbox copy (e.g. a dropped second stage) when one exists.
    struct PsAttribute { ULONG_PTR Attribute; SIZE_T Size; PVOID ValuePtr; PSIZE_T ReturnLength; };
    PsAttribute* imageAttr = nullptr;
    PsAttribute savedAttr{};
    WbRedirect imageRedirect;
    bool imageSandboxed = false;
    if (g && WbFsActive() && AttributeList) {
        SIZE_T total = 0;
        WbSafeRead((const SIZE_T*)AttributeList, total);
        auto* attrs = (PsAttribute*)((BYTE*)AttributeList + sizeof(SIZE_T));
        for (SIZE_T i = 0; total >= sizeof(SIZE_T) && i < (total - sizeof(SIZE_T)) / sizeof(PsAttribute) && i < 32; ++i) {
            PsAttribute a{};
            if (!WbSafeRead(attrs + i, a) || a.Attribute != 0x20005 /*PS_ATTRIBUTE_IMAGE_NAME*/)
                continue;
            UNICODE_STRING name{(USHORT)a.Size, (USHORT)a.Size, (PWSTR)a.ValuePtr};
            OBJECT_ATTRIBUTES oa;
            InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
            WbFsPrepare(&oa, 0, FILE_OPEN, 0, &imageRedirect);
            if (imageRedirect.redirect && !imageRedirect.toReal) {
                imageAttr = attrs + i;
                savedAttr = a;
                PsAttribute patched = a;
                patched.ValuePtr = imageRedirect.target;
                patched.Size = wcslen(imageRedirect.target) * sizeof(wchar_t);
                imageSandboxed = WbSafeCopy(imageAttr, &patched, sizeof(patched));
            }
            break;
        }
    }

    NTSTATUS st = O_NtCreateUserProcess(ProcessHandle, ThreadHandle, ProcessDesiredAccess, ThreadDesiredAccess,
                                        ProcessObjectAttributes, ThreadObjectAttributes, ProcessFlags, flags,
                                        ProcessParameters, CreateInfo, AttributeList);
    if (imageSandboxed)
        WbSafeCopy(imageAttr, &savedAttr, sizeof(savedAttr));  // the caller's list is theirs again
    if (!g)
        return st;

    HANDLE hp = nullptr, ht = nullptr;
    DWORD pid = 0, tid = 0;
    if (NT_SUCCESS(st) && WbSafeRead(ProcessHandle, hp) && WbSafeRead(ThreadHandle, ht)) {
        pid = GetProcessId(hp);
        tid = GetThreadId(ht);
    }

    WbEv ev;
    ev.Begin("NtCreateUserProcess", WB_CAT_PROC, st, RET_ADDR);
    ev.e.targetPid = pid;
    auto* params = (RTL_USER_PROCESS_PARAMETERS*)ProcessParameters;
    if (params) {
        ev.AddUS(&params->ImagePathName);
        ev.Add(L" cmd=\"");
        ev.AddUS(&params->CommandLine);
        ev.Add(L"\"");
    }
    ev.Add(L" child=%lu", pid);
    if (imageSandboxed)
        ev.Flag(WB_F_MODIFIED | WB_F_SUSPICIOUS, L"runs a file dropped in the sandbox", "T1204.002");
    if (callerSuspended)
        ev.Add(L" suspended");
    ev.Send();

    if (follow && pid) {
        if (callerSuspended) {
            // The creator resumes the thread itself later (kernelbase always does this, and so
            // does process hollowing). Inject at that point, after any tampering.
            AddPendingChild(tid, pid, hp);
        } else {
            InjectChild(hp, pid);
            ResumeThread(ht);
        }
    }
    return st;
}

WB_HOOK(NTSTATUS, NtResumeThread, (HANDLE ThreadHandle, PULONG PreviousSuspendCount))
{
    WbGuard g;
    if (g) {
        DWORD pid = 0;
        bool remote = IsRemoteThread(ThreadHandle, &pid);
        PendingChild child;
        if (remote && g_childCount && TakePendingChild(GetThreadId(ThreadHandle), &child)) {
            InjectChild(child.process, child.pid);
            CloseHandle(child.process);
        }
        if (remote) {
            WbEv ev;
            ev.Begin("NtResumeThread", WB_CAT_PROC, 0, RET_ADDR);
            ev.e.targetPid = pid;
            ev.e.flags |= WB_F_REMOTE | WB_F_PRECALL;
            ev.Add(L"tid=%lu", GetThreadId(ThreadHandle));
            ev.AddProcess(pid);
            if (WbInCreateProcess())
                ev.e.flags |= WB_F_INTERNAL;
            ev.Send();
        }
    }
    return O_NtResumeThread(ThreadHandle, PreviousSuspendCount);
}

WB_HOOK(NTSTATUS, NtOpenProcess, (PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, CLIENT_ID* ClientId))
{
    NTSTATUS st = O_NtOpenProcess(ProcessHandle, DesiredAccess, ObjectAttributes, ClientId);
    WbGuard g;
    if (g) {
        CLIENT_ID cid{};
        WbSafeRead(ClientId, cid);
        const DWORD pid = (DWORD)(ULONG_PTR)cid.UniqueProcess;
        if (pid == GetCurrentProcessId())
            return st;
        WbEv ev;
        ev.Begin("NtOpenProcess", WB_CAT_PROC, st, RET_ADDR);
        ev.e.targetPid = pid;
        ev.e.flags |= WB_F_REMOTE;
        ev.Add(L"access=0x%X", DesiredAccess);
        ev.AddProcess(pid);
        const ACCESS_MASK injectRights = PROCESS_VM_WRITE | PROCESS_CREATE_THREAD;
        if ((DesiredAccess & injectRights) == injectRights || (DesiredAccess & (PROCESS_ALL_ACCESS | MAXIMUM_ALLOWED)) == PROCESS_ALL_ACCESS)
            ev.Add(L" [inject-capable]");
        if (WbContainsI(ev.e.detail, L"(lsass.exe)") && (DesiredAccess & PROCESS_VM_READ))
            ev.Flag(WB_F_SUSPICIOUS, L"credential access: lsass", "T1003.001");
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtTerminateProcess, (HANDLE ProcessHandle, NTSTATUS ExitStatus))
{
    WbGuard g;
    if (g) {
        DWORD pid = 0;
        const bool remote = ProcessHandle && IsRemoteProcess(ProcessHandle, &pid);
        if (!remote) {
            // Our own process is ending. NtTerminateProcess(NULL) (the first step of ExitProcess)
            // kills every other thread, the event sender included: scan memory and flush now.
            static volatile LONG summarized = 0;
            if (!InterlockedExchange(&summarized, 1))
                WbGenericSummary();
            WbExitScan();
            WbIpcDrain(ProcessHandle == nullptr || ProcessHandle == kCurrentProcess);
        }
        if (ProcessHandle) {  // NULL handle = "terminate all other threads" step; not logged
            WbEv ev;
            ev.Begin("NtTerminateProcess", WB_CAT_PROC, 0, RET_ADDR);
            ev.e.flags |= WB_F_PRECALL;
            ev.e.targetPid = pid;
            ev.Add(L"exit=0x%X", (unsigned)ExitStatus);
            if (remote) {
                ev.e.flags |= WB_F_REMOTE;
                ev.AddProcess(pid);
            } else {
                ev.Add(L" (self)");
            }
            ev.Send();
            if (!remote)
                WbIpcDrain(true);
        }
    }
    return O_NtTerminateProcess(ProcessHandle, ExitStatus);
}

WB_HOOK(NTSTATUS, NtCreateThreadEx, (PHANDLE ThreadHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
                                     HANDLE ProcessHandle, PVOID StartRoutine, PVOID Argument, ULONG CreateFlags,
                                     SIZE_T ZeroBits, SIZE_T StackSize, SIZE_T MaximumStackSize, PVOID AttributeList))
{
    // First thread of a process made with NtCreateProcessEx (ghosting / doppelganging /
    // herpaderping): create it suspended, inject the sensor, then let it go.
    WbGuard g;
    PendingChild legacy{};
    DWORD legacyPid = 0;
    bool isLegacy = false;
    if (g && g_legacyCount && ProcessHandle && ProcessHandle != kCurrentProcess) {
        legacyPid = GetProcessId(ProcessHandle);
        isLegacy = legacyPid && TakeLegacyChild(legacyPid, &legacy);
    }
    const ULONG flags = isLegacy ? (CreateFlags | WB_THREAD_CREATE_FLAGS_CREATE_SUSPENDED) : CreateFlags;
    NTSTATUS st = O_NtCreateThreadEx(ThreadHandle, DesiredAccess, ObjectAttributes, ProcessHandle, StartRoutine,
                                     Argument, flags, ZeroBits, StackSize, MaximumStackSize, AttributeList);
    if (isLegacy) {
        HANDLE th = nullptr;
        if (NT_SUCCESS(st) && WbSafeRead(ThreadHandle, th) && th) {
            InjectChild(legacy.process, legacyPid);
            if (!(CreateFlags & WB_THREAD_CREATE_FLAGS_CREATE_SUSPENDED))
                ResumeThread(th);
        }
        CloseHandle(legacy.process);
    }
    if (g) {
        DWORD pid = 0;
        bool remote = IsRemoteProcess(ProcessHandle, &pid);
        WbEv ev;
        ev.Begin("NtCreateThreadEx", WB_CAT_PROC, st, RET_ADDR);
        ev.e.targetPid = pid;
        ev.Add(L"start=0x%p arg=0x%p flags=0x%X", StartRoutine, Argument, CreateFlags);
        if (remote) {
            ev.AddProcess(pid);
            if (isLegacy)
                ev.Flag(WB_F_REMOTE | WB_F_SUSPICIOUS, L"first thread of a process built from a section", "T1055.013");
            else
                ev.Flag(WB_F_REMOTE | WB_F_SUSPICIOUS, L"remote thread", "T1055");
        } else {
            WbModInfo mi;
            if (WbLookupAddress(StartRoutine, &mi)) {
                ev.Add(L" (%ls+0x%llx)", mi.name, (unsigned long long)((uintptr_t)StartRoutine - mi.base));
                // start address spoofing: the "start" is a register-jump gadget inside a DLL
                // (jmp rax/rcx/..., jmp [reg], call reg) - the real code is wherever the register points
                BYTE b[3] = {};
                if (WbSafeCopy(b, StartRoutine, sizeof(b))) {
                    const BYTE* o = (b[0] >= 0x40 && b[0] <= 0x4F) ? b + 1 : b;  // REX prefix
                    if (o[0] == 0xFF && ((o[1] & 0xF8) == 0xE0 || (o[1] & 0xF8) == 0xD0 || (o[1] & 0xF8) == 0x20))
                        ev.Flag(WB_F_SUSPICIOUS, L"thread starts at a jump gadget (start address spoofing)", "T1055,T1036");
                }
            } else {
                ev.Flag(WB_F_EXEC | WB_F_SUSPICIOUS, L"thread starts in private memory", "T1620");
                wchar_t file[260];
                if (NT_SUCCESS(st) && WbDumpRegion(StartRoutine, "thread start in private memory", file, _countof(file)))
                    ev.Flag(WB_F_EVIDENCE, file);
            }
        }
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtQueueApcThread, (HANDLE ThreadHandle, PVOID ApcRoutine, PVOID Arg1, PVOID Arg2, PVOID Arg3))
{
    NTSTATUS st = O_NtQueueApcThread(ThreadHandle, ApcRoutine, Arg1, Arg2, Arg3);
    WbGuard g;
    if (g) {
        DWORD pid = 0;
        bool remote = IsRemoteThread(ThreadHandle, &pid);
        WbEv ev;
        ev.Begin("NtQueueApcThread", WB_CAT_PROC, st, RET_ADDR);
        ev.e.targetPid = pid;
        ev.Add(L"routine=0x%p arg=0x%p", ApcRoutine, Arg1);
        if (remote) {
            ev.AddProcess(pid);
            ev.Flag(WB_F_REMOTE | WB_F_SUSPICIOUS, L"APC injection", "T1055.004");
        } else {
            WbModInfo mi;
            if (!WbLookupAddress(ApcRoutine, &mi)) {
                ev.Flag(WB_F_EXEC | WB_F_SUSPICIOUS, L"APC to private memory", "T1055.004");
                wchar_t file[260];
                if (NT_SUCCESS(st) && WbDumpRegion(ApcRoutine, "APC routine in private memory", file, _countof(file)))
                    ev.Flag(WB_F_EVIDENCE, file);
            }
        }
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtSetContextThread, (HANDLE ThreadHandle, PCONTEXT Context))
{
    NTSTATUS st = O_NtSetContextThread(ThreadHandle, Context);
    WbGuard g;
    if (g) {
        DWORD pid = 0;
        bool remote = IsRemoteThread(ThreadHandle, &pid);
        DWORD flags = 0;
        DWORD64 rip = 0, rcx = 0;
        WbSafeRead(&Context->ContextFlags, flags);
#ifdef _WIN64
        WbSafeRead(&Context->Rip, rip);
        WbSafeRead(&Context->Rcx, rcx);
#else
        DWORD eip = 0, eax = 0;  // x86: Eip, and Eax (the entry point for a new thread)
        WbSafeRead(&Context->Eip, eip);
        WbSafeRead(&Context->Eax, eax);
        rip = eip;
        rcx = eax;
#endif
        WbEv ev;
        ev.Begin("NtSetContextThread", WB_CAT_PROC, st, RET_ADDR);
        ev.e.targetPid = pid;
        ev.Add(L"flags=0x%X rip=0x%llx rcx=0x%llx", flags, rip, rcx);
        if (remote) {
            ev.AddProcess(pid);
            ev.Flag(WB_F_REMOTE | WB_F_SUSPICIOUS, L"thread hijack", "T1055.003");
        } else if ((flags & CONTEXT_CONTROL) == CONTEXT_CONTROL && rip) {
            // a thread of this process sent elsewhere: created at a harmless-looking start
            // address, then redirected into private memory (start address spoofing)
            WbModInfo mi;
            const void* target = (const void*)(uintptr_t)rip;
            if (!WbLookupAddress(target, &mi) && !WbInTrustedRegion(target))
                ev.Flag(WB_F_SUSPICIOUS, L"thread redirected into private memory (start address spoofing)", "T1055,T1036");
        }
        if ((flags & CONTEXT_DEBUG_REGISTERS) == CONTEXT_DEBUG_REGISTERS) {
            // Hardware breakpoints on a function = a hook without patching a byte ("patchless"
            // AMSI / ETW bypass, syscall hooking through a vectored exception handler).
            DWORD_PTR dr[4] = {}, dr7 = 0;
            WbSafeRead(&Context->Dr0, dr[0]);
            WbSafeRead(&Context->Dr1, dr[1]);
            WbSafeRead(&Context->Dr2, dr[2]);
            WbSafeRead(&Context->Dr3, dr[3]);
            WbSafeRead(&Context->Dr7, dr7);
            bool onFunction = false;
            for (int i = 0; i < 4; ++i) {
                if (!dr[i] || !(dr7 & ((DWORD_PTR)3 << (i * 2))))  // L/G enable bits
                    continue;
                wchar_t fn[160];
                if (WbExportName((const void*)dr[i], fn, _countof(fn))) {
                    ev.Add(L" dr%d=%ls", i, fn);
                    onFunction = true;
                } else {
                    ev.Add(L" dr%d=0x%p", i, (void*)dr[i]);
                }
            }
            if (onFunction)
                ev.Flag(WB_F_SUSPICIOUS, L"hardware breakpoint on an API (patchless hook / AMSI-ETW bypass)", "T1562.001");
            else
                ev.Flag(WB_F_SUSPICIOUS, L"debug registers modified", "T1622");
        }
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtSetInformationThread, (HANDLE ThreadHandle, ULONG ThreadInformationClass, PVOID ThreadInformation, ULONG Length))
{
    NTSTATUS st = O_NtSetInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, Length);
    if (ThreadInformationClass == WB_ThreadHideFromDebugger) {
        WbGuard g;
        if (g) {
            WbEv ev;
            ev.Begin("NtSetInformationThread", WB_CAT_SYS, st, RET_ADDR);
            ev.Add(L"ThreadHideFromDebugger");
            ev.Flag(WB_F_SUSPICIOUS, L"anti-debug", "T1622");
            ev.Send();
        }
    }
    return st;
}

// ======================================================================= memory

WB_HOOK(NTSTATUS, NtAllocateVirtualMemory, (HANDLE ProcessHandle, PVOID* BaseAddress, ULONG_PTR ZeroBits,
                                            PSIZE_T RegionSize, ULONG AllocationType, ULONG Protect))
{
    NTSTATUS st = O_NtAllocateVirtualMemory(ProcessHandle, BaseAddress, ZeroBits, RegionSize, AllocationType, Protect);
    if (ProcessHandle == kCurrentProcess && !IsExec(Protect))
        return st;  // the common case - plain heap / stack growth
    WbGuard g;
    if (g) {
        DWORD pid = 0;
        bool remote = IsRemoteProcess(ProcessHandle, &pid);
        if (!remote && !IsExec(Protect))
            return st;
        PVOID base = nullptr;
        SIZE_T size = 0;
        WbSafeRead(BaseAddress, base);
        WbSafeRead(RegionSize, size);
        WbEv ev;
        ev.Begin("NtAllocateVirtualMemory", WB_CAT_MEM, st, RET_ADDR);
        ev.e.targetPid = pid;
        ev.Add(L"base=0x%p size=0x%zx type=0x%X prot=%ls", base, size, AllocationType, ProtStr(Protect));
        if (IsExec(Protect))
            ev.e.flags |= WB_F_EXEC;
        if (!remote && ev.systemOrigin) {
            // JIT compilers (.NET, script engines) inside Windows DLLs: normal. Remember the
            // region so memory scans do not dump JIT heaps as unpacked code.
            ev.e.flags |= WB_F_TRACE;
            if (NT_SUCCESS(st) && base)
                WbOwnRegion(base);
        } else if ((Protect & 0xFF) == PAGE_EXECUTE_READWRITE) {
            ev.Flag(WB_F_SUSPICIOUS, L"RWX", "T1620");
        }
        if (remote)
            MarkRemote(ev, pid, L"cross-process allocation");
        ev.Send();
    }
    return st;
}

// ---- executable memory that is hidden and restored again (sleep obfuscation)
//
// Ekko / Foliage / Zilean-style implants encrypt themselves while they sleep: their code is made
// non-executable (RX -> RW), encrypted, and decrypted and made executable again on wake-up -
// driven from thread-pool timer callbacks, so the protection changes come from Windows' own
// code. Tracked per allocation for private memory and non-system images, whatever the origin
// (JIT regions are excluded: the .NET W^X mode toggles its own code pages legitimately).
namespace {
struct ExecToggle {
    uintptr_t base;
    bool      hidden;   // currently non-executable after having been executable
    LONG      cycles;   // hidden -> executable again
};
ExecToggle g_toggles[128];
LONG       g_toggleCount = 0;
SRWLOCK    g_toggleLock = SRWLOCK_INIT;

// Returns the completed cycle count when an allocation becomes executable again after having
// been hidden, 0 otherwise.
LONG TrackExecToggle(uintptr_t base, ULONG oldProt, ULONG newProt)
{
    const bool hide = IsExec(oldProt) && !IsExec(newProt), show = !IsExec(oldProt) && IsExec(newProt);
    if (!hide && !show)
        return 0;
    LONG done = 0;
    AcquireSRWLockExclusive(&g_toggleLock);
    ExecToggle* t = nullptr;
    for (LONG i = 0; i < g_toggleCount && !t; ++i)
        if (g_toggles[i].base == base)
            t = &g_toggles[i];
    if (!t && hide && g_toggleCount < (LONG)_countof(g_toggles))
        t = &g_toggles[g_toggleCount++], *t = {base, false, 0};
    if (t) {
        if (hide)
            t->hidden = true;
        else if (t->hidden) {
            t->hidden = false;
            done = ++t->cycles;
        }
    }
    ReleaseSRWLockExclusive(&g_toggleLock);
    return done;
}
}  // namespace

WB_HOOK(NTSTATUS, NtProtectVirtualMemory, (HANDLE ProcessHandle, PVOID* BaseAddress, PSIZE_T RegionSize,
                                           ULONG NewProtect, PULONG OldProtect))
{
    PVOID requested = nullptr;
    WbSafeRead(BaseAddress, requested);
    NTSTATUS st = O_NtProtectVirtualMemory(ProcessHandle, BaseAddress, RegionSize, NewProtect, OldProtect);
    WbGuard g;
    if (!g)
        return st;

    DWORD pid = 0;
    bool remote = IsRemoteProcess(ProcessHandle, &pid);
    ULONG oldProt = 0;
    WbSafeRead(OldProtect, oldProt);
    WbModInfo mi{};
    const bool backed = !remote && WbLookupAddress(requested, &mi);
    // Code being made writable inside an image = in-memory patching (AMSI/ETW bypass, unhooking).
    const bool codePatch = backed && NT_SUCCESS(st) && IsExec(oldProt) && IsWritable(NewProtect);
    // GetProcAddress returns our export stub for hooked exports: making it writable is the
    // program patching (what it believes is) the original function
    const char* stubName = nullptr;
    const wchar_t* stubModule = nullptr;
    const bool onStub = !remote && !backed && WbExportStubAt(requested, &stubName, &stubModule);
    const bool stubPatch = onStub && IsWritable(NewProtect);
    const bool privExec = !remote && !backed && !onStub && IsExec(NewProtect);  // (restoring a stub page is not)

    // PAGE_GUARD on code: every execution raises an exception a vectored handler catches -
    // hooking without changing a byte (and a debugger trick)
    if (!remote && NT_SUCCESS(st) && (NewProtect & PAGE_GUARD) && (backed || onStub) && IsExec(NewProtect & ~PAGE_GUARD)) {
        WbEv gev;
        gev.Begin("NtProtectVirtualMemory", WB_CAT_MEM, st, RET_ADDR);
        wchar_t fn[160] = L"";
        gev.Add(L"base=0x%p %ls+PAGE_GUARD in=%ls", requested, ProtStr(NewProtect & ~PAGE_GUARD), backed ? mi.name : stubModule);
        if (WbExportName(requested, fn, _countof(fn)))
            gev.Add(L" (%ls)", fn);
        if (!gev.systemOrigin)
            gev.Flag(WB_F_SUSPICIOUS, L"guard page on code (exception-based hook)", "T1562.001");
        gev.Send();
    }

    // sleep obfuscation: hidden -> executable again, twice or more (not for JIT / system images)
    LONG cycles = 0;
    if (!remote && NT_SUCCESS(st) && !onStub && !(backed && mi.system) && !WbInTrustedRegion(requested)) {
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery(requested, &mbi, sizeof(mbi)))
            cycles = TrackExecToggle((uintptr_t)mbi.AllocationBase, oldProt, NewProtect);
    }
    if (cycles >= 2) {
        SIZE_T sz = 0;
        WbSafeRead(RegionSize, sz);
        WbEv ev;
        ev.Begin("Memory.SleepObfuscation", WB_CAT_MEM, st, RET_ADDR);
        ev.Add(L"base=0x%p size=0x%zx %ls->%ls: executable memory hidden and restored %ld times", requested, sz,
               ProtStr(oldProt), ProtStr(NewProtect), cycles);
        if (cycles == 2) {  // decrypted right now: the moment to dump it
            ev.Flag(WB_F_SUSPICIOUS, L"sleep obfuscation (Ekko / Foliage?): code encrypted while idle", "T1027,T1497.003");
            wchar_t file[260];
            if (WbDumpRegion(requested, "sleep-obfuscated code, decrypted", file, _countof(file)))
                ev.Flag(WB_F_EVIDENCE, file);
        } else {
            ev.e.flags |= WB_F_TRACE;
        }
        ev.Send();
        if (!codePatch && !stubPatch)
            return st;
    }
    if (!remote && !codePatch && !privExec && !stubPatch)
        return st;

    SIZE_T size = 0;
    WbSafeRead(RegionSize, size);
    WbEv ev;
    ev.Begin("NtProtectVirtualMemory", WB_CAT_MEM, st, RET_ADDR);
    ev.e.targetPid = pid;
    ev.Add(L"base=0x%p size=0x%zx %ls->%ls", requested, size, ProtStr(oldProt), ProtStr(NewProtect));
    if (IsExec(NewProtect))
        ev.e.flags |= WB_F_EXEC;
    if (remote) {
        MarkRemote(ev, pid, L"cross-process protect");
    } else if (codePatch) {
        ev.Add(L" in=%ls", mi.name);
        // Runtimes and system DLLs patch their own code all the time (the .NET JIT rewrites
        // its stubs, the loader applies fixups): only the program doing it is an attack. A
        // bypass made from a script goes through JIT-compiled (unbacked) code, so it still counts.
        if (ev.systemOrigin) {
            ev.Add(L" [code changed by system code]"), ev.e.flags |= WB_F_TRACE;
            WbOwnRegion((const void*)mi.base);  // exit scan: this image patches itself
        } else
            ClassifyCodePatch(ev, requested, mi);
    } else if (stubPatch) {
        ev.Add(L" in=%ls!%hs", stubModule, stubName);
        if (_wcsicmp(stubModule, L"amsi.dll") == 0)
            ev.Flag(WB_F_SUSPICIOUS, L"AMSI bypass: AmsiScanBuffer/AmsiScanString patched", "T1562.001");
        else
            ev.Flag(WB_F_SUSPICIOUS, L"patches a monitored API (unhooking / defence bypass)", "T1562.001");
    } else if (ev.systemOrigin) {
        ev.Add(L" in=private [JIT / system code]");
        ev.e.flags |= WB_F_TRACE;
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery(requested, &mbi, sizeof(mbi)))
            WbOwnRegion(mbi.AllocationBase);
    } else {
        ev.Add(L" in=private");
        // written, then made executable: the classic moment an unpacker hands over to its payload
        ev.Flag(WB_F_SUSPICIOUS, IsWritable(oldProt) ? L"code written, then made executable (unpacking)" : L"private memory made executable",
                IsWritable(oldProt) ? "T1027.002,T1620" : "T1620");
    }
    if (!remote && privExec && NT_SUCCESS(st) && !ev.systemOrigin) {
        wchar_t file[260];
        if (WbDumpRegion(requested, "private memory made executable", file, _countof(file)))
            ev.Flag(WB_F_EVIDENCE, file);
    }
    ev.Send();
    return st;
}

WB_HOOK(NTSTATUS, NtWriteVirtualMemory, (HANDLE ProcessHandle, PVOID BaseAddress, PVOID Buffer, SIZE_T Size, PSIZE_T Written))
{
    NTSTATUS st = O_NtWriteVirtualMemory(ProcessHandle, BaseAddress, Buffer, Size, Written);
    
    WbGuard g;
    
    if (g) {
        DWORD pid = 0;
        bool remote = IsRemoteProcess(ProcessHandle, &pid);
        WbEv ev;
        ev.Begin("NtWriteVirtualMemory", WB_CAT_MEM, st, RET_ADDR);
        ev.e.targetPid = pid;
        ev.Add(L"addr=0x%p size=0x%zx data=", BaseAddress, Size);
        ev.AddHex(Buffer, Size, 16);
        USHORT magic = 0;
        if (Size >= 2 && WbSafeRead((const USHORT*)Buffer, magic) && magic == IMAGE_DOS_SIGNATURE)
            ev.Flag(WB_F_SUSPICIOUS, L"PE image written", "T1055");
        if (remote) {
            MarkRemote(ev, pid, L"cross-process write");
        } else {
            AddRegion(ev, BaseAddress);
            // WriteProcessMemory(GetCurrentProcess(), ...) into image code: patching without
            // VirtualProtect (the kernel makes the page writable for the call)
            MEMORY_BASIC_INFORMATION mbi;
            WbModInfo mi;
            if (NT_SUCCESS(st) && VirtualQuery(BaseAddress, &mbi, sizeof(mbi)) && mbi.Type == MEM_IMAGE &&
                IsExec(mbi.Protect) && WbLookupAddress(BaseAddress, &mi) && !ev.systemOrigin)
                ClassifyCodePatch(ev, BaseAddress, mi);
        }
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtReadVirtualMemory, (HANDLE ProcessHandle, PVOID BaseAddress, PVOID Buffer, SIZE_T Size, PSIZE_T Read))
{
    NTSTATUS st = O_NtReadVirtualMemory(ProcessHandle, BaseAddress, Buffer, Size, Read);
    if (ProcessHandle == kCurrentProcess)
        return st;
    WbGuard g;
    if (g) {
        DWORD pid = 0;
        if (IsRemoteProcess(ProcessHandle, &pid)) {
            WbEv ev;
            ev.Begin("NtReadVirtualMemory", WB_CAT_MEM, st, RET_ADDR);
            ev.e.targetPid = pid;
            ev.e.flags |= WB_F_REMOTE;
            ev.Add(L"addr=0x%p size=0x%zx", BaseAddress, Size);
            ev.AddProcess(pid);
            if (WbContainsI(ev.e.detail, L"(lsass.exe)"))
                ev.Flag(WB_F_SUSPICIOUS, L"credential access: lsass memory", "T1003.001");
            // ntdll is mapped at the same address in every process: reading it from another
            // (typically freshly created, suspended) process yields an unhooked copy
            WbModInfo mi;
            if (WbLookupAddress(BaseAddress, &mi) && _wcsicmp(mi.name, L"ntdll.dll") == 0 && Size >= 0x1000)
                ev.Flag(WB_F_SUSPICIOUS, L"copies ntdll from another process (unhooking)", "T1562.001");
            ev.Send();
        }
    }
    return st;
}

WB_HOOK(NTSTATUS, NtMapViewOfSection, (HANDLE SectionHandle, HANDLE ProcessHandle, PVOID* BaseAddress, ULONG_PTR ZeroBits,
                                       SIZE_T CommitSize, PLARGE_INTEGER SectionOffset, PSIZE_T ViewSize,
                                       ULONG InheritDisposition, ULONG AllocationType, ULONG Win32Protect))
{
    NTSTATUS st = O_NtMapViewOfSection(SectionHandle, ProcessHandle, BaseAddress, ZeroBits, CommitSize, SectionOffset,
                                       ViewSize, InheritDisposition, AllocationType, Win32Protect);
    const ULONG p = Win32Protect & 0xFF;
    const bool localExec = p == PAGE_EXECUTE || p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE;
    if (ProcessHandle == kCurrentProcess && !localExec)
        return st;  // image loads (EXECUTE_WRITECOPY) are reported as ImageLoad events instead
    WbGuard g;
    if (g) {
        DWORD pid = 0;
        bool remote = IsRemoteProcess(ProcessHandle, &pid);
        if (!remote && !localExec)
            return st;
        PVOID base = nullptr;
        WbSafeRead(BaseAddress, base);
        WbEv ev;
        ev.Begin("NtMapViewOfSection", WB_CAT_MEM, st, RET_ADDR);
        ev.e.targetPid = pid;
        ev.Add(L"base=0x%p prot=%ls", base, ProtStr(Win32Protect));
        if (IsExec(Win32Protect))
            ev.e.flags |= WB_F_EXEC;
        if (remote)
            MarkRemote(ev, pid, L"cross-process section map");
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtUnmapViewOfSection, (HANDLE ProcessHandle, PVOID BaseAddress))
{
    NTSTATUS st = O_NtUnmapViewOfSection(ProcessHandle, BaseAddress);
    if (ProcessHandle == kCurrentProcess)
        return st;
    WbGuard g;
    if (g) {
        DWORD pid = 0;
        if (IsRemoteProcess(ProcessHandle, &pid)) {
            WbEv ev;
            ev.Begin("NtUnmapViewOfSection", WB_CAT_MEM, st, RET_ADDR);
            ev.e.targetPid = pid;
            ev.Add(L"base=0x%p", BaseAddress);
            ev.AddProcess(pid);
            ev.Flag(WB_F_REMOTE | WB_F_SUSPICIOUS, L"process hollowing", "T1055.012");
            ev.Send();
        }
    }
    return st;
}

// ======================================================================= system / evasion

WB_HOOK(NTSTATUS, NtDelayExecution, (BOOLEAN Alertable, PLARGE_INTEGER DelayInterval))
{
    LARGE_INTEGER iv{};
    const bool relative = WbSafeRead(DelayInterval, iv) && iv.QuadPart < 0;
    const LONGLONG ms = relative ? -iv.QuadPart / 10000 : -1;

    LARGE_INTEGER capped{};
    LONGLONG requested = 0;
    bool cap = false;
    {
        WbGuard g;  // released before the wait so APCs run with logging enabled; the sensor's
                    // own threads (guard already held) are never capped
        if (g) {
            cap = WbTimeCap(DelayInterval, &capped, &requested, 0);
            if (ms >= 500 || cap) {
                WbEv ev;
                ev.Begin("NtDelayExecution", WB_CAT_SYS, 0, RET_ADDR);
                ev.e.flags |= WB_F_PRECALL;
                ev.Add(L"%lld ms alertable=%d", ms, (int)Alertable);
                if (cap)
                    ev.Add(L" -> capped to %lu ms (clocks advanced)", g_cfg.sleepCapMs), ev.e.flags |= WB_F_MODIFIED;
                if (ms >= 60000 && !ev.systemOrigin && !ev.viaLibrary)  // system code (thread pools, ...) waits long legitimately
                    ev.Flag(WB_F_SUSPICIOUS, L"long sleep (sandbox evasion?)", "T1497.003");
                ev.Send();
            }
        }
    }
    const LONGLONG start = cap ? WbTimeVirtualNow() : 0;
    const NTSTATUS st = O_NtDelayExecution(Alertable, cap ? &capped : DelayInterval);
    if (cap && st == WB_STATUS_SUCCESS)  // not when an APC / alert cut the sleep short
        WbTimeAdvance(start, requested);
    return st;
}

// Long timeouts on waits and timers are the other way to "sleep" past a sandbox.
static NTSTATUS CappedWait(const char* api, PLARGE_INTEGER timeout, void* ret,
                           NTSTATUS (*call)(PLARGE_INTEGER, void*), void* ctx)
{
    LARGE_INTEGER capped{};
    LONGLONG requested = 0;
    bool cap = false;
    {
        WbGuard g;
        if (g) {
            cap = WbTimeCap(timeout, &capped, &requested, 5000);
            if (cap) {
                WbEv ev;
                ev.Begin(api, WB_CAT_SYS, 0, ret);
                ev.e.flags |= WB_F_PRECALL | WB_F_MODIFIED;
                ev.Add(L"timeout %lld ms -> capped to %lu ms (clocks advanced)", requested / 10000, g_cfg.sleepCapMs);
                if (requested / 10000 >= 60000 && !ev.systemOrigin && !ev.viaLibrary)
                    ev.Flag(WB_F_SUSPICIOUS, L"long wait (sandbox evasion?)", "T1497.003");
                ev.Send();
            }
        }
    }
    const LONGLONG start = cap ? WbTimeVirtualNow() : 0;
    const NTSTATUS st = call(cap ? &capped : timeout, ctx);
    if (cap && st == (NTSTATUS)0x102 /*STATUS_TIMEOUT*/)
        WbTimeAdvance(start, requested);
    return st;
}

WB_HOOK(NTSTATUS, NtWaitForSingleObject, (HANDLE Handle, BOOLEAN Alertable, PLARGE_INTEGER Timeout))
{
    if (!Timeout || !g_cfg.sleepCapMs)
        return O_NtWaitForSingleObject(Handle, Alertable, Timeout);
    struct Ctx { HANDLE h; BOOLEAN a; } ctx{Handle, Alertable};
    return CappedWait("NtWaitForSingleObject", Timeout, RET_ADDR,
                      [](PLARGE_INTEGER t, void* p) { auto* c = (Ctx*)p; return O_NtWaitForSingleObject(c->h, c->a, t); }, &ctx);
}

WB_HOOK(NTSTATUS, NtWaitForMultipleObjects, (ULONG Count, PHANDLE Handles, ULONG WaitType, BOOLEAN Alertable, PLARGE_INTEGER Timeout))
{
    if (!Timeout || !g_cfg.sleepCapMs)
        return O_NtWaitForMultipleObjects(Count, Handles, WaitType, Alertable, Timeout);
    struct Ctx { ULONG n; PHANDLE h; ULONG type; BOOLEAN a; } ctx{Count, Handles, WaitType, Alertable};
    return CappedWait("NtWaitForMultipleObjects", Timeout, RET_ADDR,
                      [](PLARGE_INTEGER t, void* p) {
                          auto* c = (Ctx*)p;
                          return O_NtWaitForMultipleObjects(c->n, c->h, c->type, c->a, t);
                      }, &ctx);
}

WB_HOOK(NTSTATUS, NtSignalAndWaitForSingleObject, (HANDLE Signal, HANDLE Wait, BOOLEAN Alertable, PLARGE_INTEGER Timeout))
{
    if (!Timeout || !g_cfg.sleepCapMs)
        return O_NtSignalAndWaitForSingleObject(Signal, Wait, Alertable, Timeout);
    struct Ctx { HANDLE s, w; BOOLEAN a; } ctx{Signal, Wait, Alertable};
    return CappedWait("NtSignalAndWaitForSingleObject", Timeout, RET_ADDR,
                      [](PLARGE_INTEGER t, void* p) {
                          auto* c = (Ctx*)p;
                          return O_NtSignalAndWaitForSingleObject(c->s, c->w, c->a, t);
                      }, &ctx);
}

// Waitable / thread-pool timers: shorten long relative due times. The clock is advanced right
// away to where it will be when the timer fires (minus the cap).
static bool CapDueTime(const char* api, PLARGE_INTEGER due, LARGE_INTEGER* out, void* ret)
{
    if (!g_cfg.sleepCapMs)
        return false;
    WbGuard g;
    LONGLONG requested = 0;
    if (!g || !WbTimeCap(due, out, &requested, 5000))
        return false;
    WbTimeAdvance(WbTimeVirtualNow(), requested - (LONGLONG)g_cfg.sleepCapMs * 10000);
    WbEv ev;
    ev.Begin(api, WB_CAT_SYS, 0, ret);
    ev.e.flags |= WB_F_PRECALL | WB_F_MODIFIED;
    ev.Add(L"due in %lld ms -> capped to %lu ms (clocks advanced)", requested / 10000, g_cfg.sleepCapMs);
    if (requested / 10000 >= 60000 && !ev.systemOrigin && !ev.viaLibrary)
        ev.Flag(WB_F_SUSPICIOUS, L"long timer (sandbox evasion?)", "T1497.003");
    ev.Send();
    return true;
}

WB_HOOK(NTSTATUS, NtSetTimer, (HANDLE Timer, PLARGE_INTEGER DueTime, PVOID Apc, PVOID Ctx, BOOLEAN Resume, LONG Period, PBOOLEAN Previous))
{
    LARGE_INTEGER capped;
    const bool cap = CapDueTime("NtSetTimer", DueTime, &capped, RET_ADDR);
    return O_NtSetTimer(Timer, cap ? &capped : DueTime, Apc, Ctx, Resume, Period, Previous);
}

WB_HOOK(NTSTATUS, NtSetTimer2, (HANDLE Timer, PLARGE_INTEGER DueTime, PLARGE_INTEGER Period, PVOID Parameters))
{
    LARGE_INTEGER capped;
    const bool cap = CapDueTime("NtSetTimer2", DueTime, &capped, RET_ADDR);
    return O_NtSetTimer2(Timer, cap ? &capped : DueTime, Period, Parameters);
}

WB_HOOK(NTSTATUS, NtQuerySystemInformation, (ULONG SystemInformationClass, PVOID SystemInformation, ULONG Length, PULONG ReturnLength))
{
    NTSTATUS st = O_NtQuerySystemInformation(SystemInformationClass, SystemInformation, Length, ReturnLength);
    const ULONG c = SystemInformationClass;
    // Process lists: the fake internet runs in the same container, hide it (a process called
    // winbox_fakenet.exe next to the sample would give the sandbox away).
    if (NT_SUCCESS(st) && g_cfg.fakenetPid && (c == WB_SystemProcessInformation || c == 57 /*Extended*/ || c == 148 /*Full*/))
        HideProcess(SystemInformation, Length, g_cfg.fakenetPid);
    if (NT_SUCCESS(st))
        WbHwFixSystemInformation(c, SystemInformation, Length);  // believable hardware, no VM traces
    const wchar_t* what = nullptr;
    const wchar_t* tag = nullptr;
    const char* attack = nullptr;
    switch (c) {
    case WB_SystemProcessInformation:        what = L"SystemProcessInformation"; attack = "T1057"; break;
    case WB_SystemModuleInformation:         what = L"SystemModuleInformation"; tag = L"driver enumeration"; attack = "T1082"; break;
    case WB_SystemKernelDebuggerInformation: what = L"SystemKernelDebuggerInformation"; tag = L"anti-debug"; attack = "T1622"; break;
    case WB_SystemFirmwareTableInformation:  what = L"SystemFirmwareTableInformation"; tag = L"vm-check (firmware tables)"; attack = "T1497.001"; break;
    case WB_SystemCodeIntegrityInformation:  what = L"SystemCodeIntegrityInformation"; break;  // queried by Wldp in every process
    default: return st;
    }
    WbGuard g;
    if (g) {
        WbEv ev;
        ev.Begin("NtQuerySystemInformation", WB_CAT_SYS, st, RET_ADDR);
        ev.AddStr(what);
        if (tag)
            ev.Flag(WB_F_SUSPICIOUS, tag, attack);
        else if (attack)
            ev.Attack(attack);
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtQueryInformationProcess, (HANDLE ProcessHandle, ULONG ProcessInformationClass, PVOID ProcessInformation,
                                              ULONG Length, PULONG ReturnLength))
{
    NTSTATUS st = O_NtQueryInformationProcess(ProcessHandle, ProcessInformationClass, ProcessInformation, Length, ReturnLength);
    const ULONG c = ProcessInformationClass;
    const bool antiDebug = c == WB_ProcessDebugPort || c == WB_ProcessDebugObjectHandle || c == WB_ProcessDebugFlags;
    const bool remoteBasic = c == WB_ProcessBasicInformation && ProcessHandle != kCurrentProcess;
    if (!antiDebug && !remoteBasic)
        return st;
    WbGuard g;
    if (g) {
        DWORD pid = 0;
        bool remote = IsRemoteProcess(ProcessHandle, &pid);
        if (!antiDebug && !remote)
            return st;
        WbEv ev;
        ev.Begin("NtQueryInformationProcess", WB_CAT_SYS, st, RET_ADDR);
        ev.e.targetPid = pid;
        ev.Add(L"class=%lu", c);
        if (antiDebug)
            ev.Flag(WB_F_SUSPICIOUS, L"anti-debug", "T1622");
        if (remote) {
            ev.AddProcess(pid);
            ev.Flag(WB_F_REMOTE, L"remote PEB lookup");
            if (WbInCreateProcess())
                ev.e.flags |= WB_F_INTERNAL;
        }
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtSetInformationProcess, (HANDLE ProcessHandle, ULONG ProcessInformationClass,
                                            PVOID ProcessInformation, ULONG Length))
{
    WbGuard g;
    const ULONG c = ProcessInformationClass;
    if (g && c == 40 /*ProcessInstrumentationCallback*/) {
        // The program tries to install or clear an instrumentation callback - the usual way to
        // blind syscall monitoring. Report it and keep ours (the call "succeeds").
        DWORD pid = 0;
        const bool remote = IsRemoteProcess(ProcessHandle, &pid);
        WbEv ev;
        ev.Begin("NtSetInformationProcess", WB_CAT_SYS, 0, RET_ADDR);
        ev.e.targetPid = pid;
        ev.Add(L"ProcessInstrumentationCallback");
        if (remote)
            ev.AddProcess(pid);
        ev.Flag(WB_F_SUSPICIOUS | WB_F_MODIFIED, L"anti-monitoring: instrumentation callback replaced (ignored)", "T1562.001");
        ev.Send();
        return WB_STATUS_SUCCESS;
    }
    NTSTATUS st = O_NtSetInformationProcess(ProcessHandle, c, ProcessInformation, Length);
    if (g && (c == 29 /*BreakOnTermination*/ || c == 52 /*MitigationPolicy*/ || c == 12 /*DefaultHardErrorMode*/)) {
        DWORD pid = 0;
        const bool remote = IsRemoteProcess(ProcessHandle, &pid);
        WbEv ev;
        ev.Begin("NtSetInformationProcess", WB_CAT_SYS, st, RET_ADDR);
        ev.e.targetPid = pid;
        ev.Add(L"%ls", c == 29 ? L"ProcessBreakOnTermination" : c == 52 ? L"ProcessMitigationPolicy" : L"ProcessDefaultHardErrorMode");
        if (c == 52 && Length >= 8) {
            ULONG policy[2] = {};
            WbSafeCopy(policy, ProcessInformation, sizeof(policy));
            ev.Add(L" policy=%lu flags=0x%X", policy[0], policy[1]);
        }
        if (remote)
            ev.AddProcess(pid);
        if (c == 29)
            ev.Flag(WB_F_SUSPICIOUS, L"marks process critical (BSOD on kill)");
        else if (c == 52)
            ev.Flag(WB_F_SUSPICIOUS, L"mitigation policy change (e.g. blocking non-Microsoft DLLs)", "T1562.001");
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtLoadDriver, (PUNICODE_STRING DriverServiceName))
{
    NTSTATUS st = O_NtLoadDriver(DriverServiceName);
    WbGuard g;
    if (g) {
        WbEv ev;
        ev.Begin("NtLoadDriver", WB_CAT_SYS, st, RET_ADDR);
        ev.AddUS(DriverServiceName);
        ev.Flag(WB_F_SUSPICIOUS, L"driver load", "T1014");
        ev.Send();
    }
    return st;
}

static void LogMutant(const char* api, NTSTATUS st, void* ret, POBJECT_ATTRIBUTES oa)
{
    wchar_t name[300];
    if (!WbFormatObjectPath(oa, name, _countof(name)))
        return;  // anonymous mutex
    WbEv ev;
    ev.Begin(api, WB_CAT_SYS, st, ret);
    ev.AddStr(name);
    ev.Send();
}

WB_HOOK(NTSTATUS, NtCreateMutant, (PHANDLE MutantHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, BOOLEAN InitialOwner))
{
    NTSTATUS st = O_NtCreateMutant(MutantHandle, DesiredAccess, ObjectAttributes, InitialOwner);
    WbGuard g;
    if (g)
        LogMutant("NtCreateMutant", st, RET_ADDR, ObjectAttributes);
    return st;
}

WB_HOOK(NTSTATUS, NtOpenMutant, (PHANDLE MutantHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes))
{
    NTSTATUS st = O_NtOpenMutant(MutantHandle, DesiredAccess, ObjectAttributes);
    WbGuard g;
    if (g)
        LogMutant("NtOpenMutant", st, RET_ADDR, ObjectAttributes);
    return st;
}

// ======================================================================= network (AFD)

// A destination found inside an AFD request, with pointers to where it lives in the caller's
// buffer so it can be rewritten.
struct NetDest {
    bool    parsed = false;
    bool    loopback = false;
    USHORT  family = 0;   // 2 / 23
    USHORT  port = 0;     // host order
    BYTE    addr[16] = {};
    BYTE*   portPtr = nullptr;  // big-endian port in caller memory
    BYTE*   addrPtr = nullptr;  // address bytes in caller memory
    wchar_t text[64] = L"";
};

static void FillDest(NetDest& d, USHORT family, const BYTE* addr, USHORT port, BYTE* portPtr, BYTE* addrPtr)
{
    d.parsed = true;
    d.family = family;
    d.port = port;
    memcpy(d.addr, addr, family == 2 ? 4 : 16);
    d.portPtr = portPtr;
    d.addrPtr = addrPtr;
    const BYTE* a = d.addr;
    if (family == 2) {
        d.loopback = a[0] == 127;
        _snwprintf_s(d.text, _TRUNCATE, L"%u.%u.%u.%u:%u", a[0], a[1], a[2], a[3], port);
    } else {
        static const BYTE kLoop6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        const bool mapped = memcmp(a, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12) == 0;
        d.loopback = memcmp(a, kLoop6, 16) == 0 || (mapped && a[12] == 127);
        if (mapped)
            _snwprintf_s(d.text, _TRUNCATE, L"[::ffff:%u.%u.%u.%u]:%u", a[12], a[13], a[14], a[15], port);
        else
            _snwprintf_s(d.text, _TRUNCATE, L"[%x:%x:%x:%x:%x:%x:%x:%x]:%u", (a[0] << 8) | a[1], (a[2] << 8) | a[3],
                         (a[4] << 8) | a[5], (a[6] << 8) | a[7], (a[8] << 8) | a[9], (a[10] << 8) | a[11],
                         (a[12] << 8) | a[13], (a[14] << 8) | a[15], port);
    }
}

// Inline sockaddr inside an AFD connect/bind request. The AFD structures are undocumented and
// differ between IOCTLs, so we scan for a plausible AF_INET / AF_INET6 address.
static void FindSockaddr(BYTE* buf, ULONG len, NetDest& d)
{
    BYTE local[128];
    ULONG take = len < sizeof(local) ? len : sizeof(local);
    if (take < 16 || !WbSafeCopy(local, buf, take))
        return;
    // 2-byte steps: ConnectEx (IOCTL_AFD_SUPER_CONNECT) carries a TDI TRANSPORT_ADDRESS whose
    // AddressType field (2 / 23) sits at offset 10 - same family/port/address order as a sockaddr.
    for (ULONG off = 0; off + 8 <= take; off += 2) {
        USHORT family = *(USHORT*)(local + off);
        USHORT port = (USHORT)((local[off + 2] << 8) | local[off + 3]);
        if (!port)
            continue;
        if (family == 2) {
            const BYTE* a = local + off + 4;
            if (!(a[0] | a[1] | a[2] | a[3]))
                continue;
            FillDest(d, 2, a, port, buf + off + 2, buf + off + 4);
            return;
        }
        if (family == 23 && off + 24 <= take) {
            FillDest(d, 23, local + off + 8, port, buf + off + 2, buf + off + 8);
            return;
        }
    }
}

// UDP sendto: AFD_SEND_INFO_UDP ends with an inline TDI_CONNECTION_INFORMATION whose
// RemoteAddress points at the destination - a plain SOCKADDR (RemoteAddressLength 16 / 28) on
// current Windows, a TDI TRANSPORT_ADDRESS on older stacks. Accept both.
static void FindDatagramTarget(const BYTE* buf, ULONG len, NetDest& d)
{
    BYTE local[0x80];
    ULONG take = len < sizeof(local) ? len : sizeof(local);
    if (take < 16 || !WbSafeCopy(local, buf, take))
        return;
    constexpr ULONG kPtr = sizeof(void*);  // RemoteAddressLength, then RemoteAddress (pointer-aligned)
    for (ULONG off = kPtr; off + kPtr <= take; off += kPtr) {
        BYTE* p = *(BYTE* const*)(local + off);
        const LONG declaredLen = *(const LONG*)(local + off - kPtr);
        if ((uintptr_t)p < 0x10000)
            continue;
        if (declaredLen == 16 || declaredLen == 28) {
            BYTE sa[28];
            if (WbSafeCopy(sa, p, (size_t)declaredLen)) {
                const USHORT family = *(USHORT*)sa;
                const USHORT port = (USHORT)((sa[2] << 8) | sa[3]);
                if (family == 2 && declaredLen == 16) {
                    FillDest(d, 2, sa + 4, port, p + 2, p + 4);
                    return;
                }
                if (family == 23 && declaredLen == 28) {
                    FillDest(d, 23, sa + 8, port, p + 2, p + 8);
                    return;
                }
            }
        }
        // TRANSPORT_ADDRESS { LONG count; TA_ADDRESS { USHORT len; USHORT type; TDI_ADDRESS_IP(6) } }
        BYTE ta[8 + 26];
        if (!WbSafeCopy(ta, p, sizeof(ta)))
            continue;
        const LONG count = *(LONG*)ta;
        const USHORT alen = *(USHORT*)(ta + 4), type = *(USHORT*)(ta + 6);
        const BYTE* a = ta + 8;
        const USHORT port = (USHORT)((a[0] << 8) | a[1]);
        if (count != 1 || !port)
            continue;
        if (type == 2 && alen == 14) {
            FillDest(d, 2, a + 2, port, p + 8, p + 10);
            return;
        }
        if (type == 23 && alen == 24) {
            FillDest(d, 23, a + 6, port, p + 8, p + 14);
            return;
        }
    }
}

// Asks the controller for a fakenet listener standing in for the destination and rewrites the
// caller's request to point at it. Must be called with the guard held.
static bool RedirectToFakeNet(NetDest& d, USHORT proto, wchar_t* host, size_t hostCch)
{
    host[0] = 0;
    const BYTE* v4 = d.family == 2 ? d.addr : d.addr + 12;  // v4-mapped IPv6 carries the IPv4 at the end
    if (d.family == 2 || memcmp(d.addr, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12) == 0)
        WbFakeNameForIp(v4, host, hostCch);

    WbNetRequest req{};
    req.h = {sizeof(req), WB_MSG_NETREQ, WB_PROTOCOL_VERSION};
    req.pid = GetCurrentProcessId();
    req.family = d.family;
    req.proto = proto;
    req.port = d.port;
    memcpy(req.addr, d.addr, sizeof(req.addr));
    wcsncpy_s(req.host, host, _TRUNCATE);
    WbNetReply reply{};
    if (!WbIpcRequest(&req, sizeof(req), &reply, sizeof(reply)) || !reply.ok || !reply.port)
        return false;

    const BYTE port[2] = {(BYTE)(reply.port >> 8), (BYTE)reply.port};
    static const BYTE kLoop4[4] = {127, 0, 0, 1};
    static const BYTE kLoop6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    return WbSafeCopy(d.addrPtr, d.family == 2 ? kLoop4 : kLoop6, d.family == 2 ? 4 : 16) &&
           WbSafeCopy(d.portPtr, port, 2);
}

WbGetSockOpt_t g_getsockopt = nullptr;

static USHORT SocketProtocol(HANDLE socket)
{
    if (!g_getsockopt)
        return 6;
    int type = 0, len = sizeof(type);
    if (g_getsockopt((uintptr_t)socket, 0xFFFF /*SOL_SOCKET*/, 0x1008 /*SO_TYPE*/, (char*)&type, &len) == 0 && type == 2 /*SOCK_DGRAM*/)
        return 17;
    return 6;
}

WB_HOOK(NTSTATUS, NtDeviceIoControlFile, (HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext,
                                          PIO_STATUS_BLOCK IoStatusBlock, ULONG IoControlCode, PVOID InputBuffer,
                                          ULONG InputBufferLength, PVOID OutputBuffer, ULONG OutputBufferLength))
{
    const ULONG code = IoControlCode;
    const bool connect = code == WB_IOCTL_AFD_CONNECT || code == WB_IOCTL_AFD_SUPER_CONNECT;
    const bool sendTo = code == WB_IOCTL_AFD_SEND_DATAGRAM;
    if (!connect && !sendTo && code != WB_IOCTL_AFD_SEND && code != WB_IOCTL_AFD_BIND)
        return O_NtDeviceIoControlFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, IoControlCode,
                                       InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength);

    NetDest d;
    if (connect || code == WB_IOCTL_AFD_BIND)
        FindSockaddr((BYTE*)InputBuffer, InputBufferLength, d);
    else if (sendTo)
        FindDatagramTarget((const BYTE*)InputBuffer, InputBufferLength, d);

    WbGuard g;  // held across the call: the request to the controller must not be logged
    bool blocked = false, simulated = false;
    wchar_t host[128] = L"";
    if ((connect || sendTo) && g_active && !(d.parsed && d.loopback)) {
        if (g_cfg.netPolicy == WB_NET_SIMULATE) {
            // Every outbound connection goes to the fake internet; anything we cannot rewrite
            // (unparsed, or no guard to talk to the controller) is refused, never let through.
            const USHORT proto = sendTo ? 17 : (g ? SocketProtocol(FileHandle) : 6);
            simulated = d.parsed && g && RedirectToFakeNet(d, proto, host, _countof(host));
            blocked = !simulated;
            if (simulated && connect)  // d.addr / d.port still hold the original destination
                WbNetRememberPeer((uintptr_t)FileHandle, d.family, d.addr, d.port);
        } else if (g_cfg.netPolicy != WB_NET_ALLOW) {
            blocked = g_cfg.netPolicy == WB_NET_NONE || !d.parsed || !d.loopback;
        }
    }

    NTSTATUS st;
    if (blocked) {
        st = WB_STATUS_NETWORK_UNREACHABLE;  // synchronous failure: no completion is queued
        IO_STATUS_BLOCK iosb{};
        iosb.Status = st;
        WbSafeCopy(IoStatusBlock, &iosb, sizeof(iosb));
    } else {
        st = O_NtDeviceIoControlFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, IoControlCode,
                                     InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength);
    }
    if (!g)
        return st;

    WbEv ev;
    const wchar_t* where = d.parsed ? d.text : L"<unparsed>";
    if (connect) {
        ev.Begin("AFD.Connect", WB_CAT_NET, st, RET_ADDR);
        ev.AddStr(where);
        if (!d.parsed) {  // keep the raw request so the layout can be decoded offline
            ev.Add(L" ioctl=0x%X len=%lu in=", code, InputBufferLength);
            ev.AddHex(InputBuffer, InputBufferLength, 48);
        }
    } else if (code == WB_IOCTL_AFD_BIND) {
        if (!d.parsed)
            return st;  // bind to port 0 (before ConnectEx) is noise
        ev.Begin("AFD.Bind", WB_CAT_NET, st, RET_ADDR);
        ev.AddStr(where);
    } else if (sendTo) {
        ev.Begin("AFD.SendTo", WB_CAT_NET, st, RET_ADDR);
        ev.Add(L"udp %ls", where);
    } else {
        // AFD_SEND_INFO { AFD_WSABUF* BufferArray; ULONG BufferCount; ... }, AFD_WSABUF { ULONG len; PCHAR buf; }
        struct WsaBuf { ULONG len; const BYTE* buf; };  // natural alignment: pad on x64 only
        const WsaBuf* bufs = nullptr;
        ULONG count = 0;
        if (InputBufferLength < 2 * sizeof(void*) || !WbSafeRead((const WsaBuf* const*)InputBuffer, bufs) ||
            !WbSafeRead((const ULONG*)((const BYTE*)InputBuffer + sizeof(void*)), count))
            return st;
        ev.Begin("AFD.Send", WB_CAT_NET, st, RET_ADDR);
        ULONG total = 0;
        WsaBuf first{};
        for (ULONG i = 0; i < count && i < 16; ++i) {
            WsaBuf b{};
            if (!WbSafeRead(bufs + i, b))
                break;
            if (i == 0)
                first = b;
            total += b.len;
        }
        ev.Add(L"%lu bytes ", total);
        ev.AddAscii(first.buf, first.len, 64);
    }
    if (host[0])
        ev.Add(L" (%ls)", host);
    if (simulated)
        ev.Flag(WB_F_MODIFIED, L"simulated by fakenet");
    if (blocked)
        ev.Flag(WB_F_BLOCKED | WB_F_MODIFIED, L"blocked by network policy");
    ev.Send();
    return st;
}

// ======================================================================= sections & legacy process creation

static volatile LONG g_transactions = 0;  // TxF transactions created by this process

WB_HOOK(NTSTATUS, NtCreateTransaction, (PHANDLE Handle, ACCESS_MASK Access, POBJECT_ATTRIBUTES Oa, LPGUID Uow, HANDLE Tm,
                                        ULONG Options, ULONG Isolation, ULONG IsolationFlags, PLARGE_INTEGER Timeout,
                                        PUNICODE_STRING Description))
{
    NTSTATUS st = O_NtCreateTransaction(Handle, Access, Oa, Uow, Tm, Options, Isolation, IsolationFlags, Timeout, Description);
    WbGuard g;
    if (g) {
        if (NT_SUCCESS(st))
            InterlockedIncrement(&g_transactions);
        WbEv ev;
        ev.Begin("NtCreateTransaction", WB_CAT_FILE, st, RET_ADDR);
        ev.Add(L"TxF transaction");
        ev.Flag(WB_F_SUSPICIOUS, L"transacted file system use (process doppelganging?)", "T1055.013");
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtCreateSection, (PHANDLE SectionHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
                                    PLARGE_INTEGER MaximumSize, ULONG SectionPageProtection, ULONG AllocationAttributes,
                                    HANDLE FileHandle))
{
    NTSTATUS st = O_NtCreateSection(SectionHandle, DesiredAccess, ObjectAttributes, MaximumSize, SectionPageProtection,
                                    AllocationAttributes, FileHandle);
    if (!FileHandle)
        return st;  // pagefile-backed sections: shared memory, not interesting here
    WbGuard g;
    if (!g)
        return st;
    const bool image = (AllocationAttributes & 0x1000000 /*SEC_IMAGE*/) != 0;
    wchar_t file[600] = L"";
    uint32_t hflags = 0;
    if (!WbHandleGet(FileHandle, file, _countof(file), &hflags))
        WbResolveHandle(FileHandle, file, _countof(file));
    const wchar_t* base = WbBaseName(file);
    const bool ntdll = _wcsicmp(base, L"ntdll.dll") == 0;

    // file state: delete pending (ghosting); the soft-delete flag stands in for the real state
    bool deletePending = (hflags & WB_H_SOFT_DELETED) != 0;
    if (!deletePending) {
        typedef NTSTATUS(NTAPI * Nqif_t)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG);
        static Nqif_t nqif = (Nqif_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationFile");
        IO_STATUS_BLOCK io{};
        BYTE std[24] = {};  // FILE_STANDARD_INFORMATION: ... DeletePending at +20
        if (nqif && NT_SUCCESS(nqif(FileHandle, &io, std, sizeof(std), 5)))
            deletePending = std[20] != 0;
    }
    if (image && NT_SUCCESS(st))
        WbHandleSet(FileHandle, file, hflags | WB_H_IMAGE_SECTION);

    WbEv ev;
    ev.Begin("NtCreateSection", WB_CAT_MEM, st, RET_ADDR);
    ev.AddStr(file);
    ev.Add(L" %ls prot=%ls", image ? L"SEC_IMAGE" : L"data", ProtStr(SectionPageProtection));
    if (ntdll)
        ev.Flag(WB_F_SUSPICIOUS, L"maps a fresh copy of ntdll from disk (unhooking)", "T1562.001");
    if (image && deletePending)
        ev.Flag(WB_F_SUSPICIOUS, L"image section from a file pending deletion (process ghosting)", "T1055.013");
    else if (image && g_transactions)
        ev.Flag(WB_F_SUSPICIOUS, L"image section while a TxF transaction exists (process doppelganging)", "T1055.013");
    else if (image && (hflags & WB_H_REDIRECTED) && WbInCreateProcess() == false && !(ev.e.flags & WB_F_SUSPICIOUS))
        ev.Add(L" [image from a file written in the sandbox]");
    if (!(ev.e.flags & WB_F_SUSPICIOUS))
        ev.e.flags |= WB_F_TRACE;  // the loader does this for every DLL: keep it out of the default view
    ev.Send();
    return st;
}

WB_HOOK(NTSTATUS, NtOpenSection, (PHANDLE SectionHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes))
{
    NTSTATUS st = O_NtOpenSection(SectionHandle, DesiredAccess, ObjectAttributes);
    WbGuard g;
    if (g) {
        wchar_t name[300];
        WbFormatObjectPath(ObjectAttributes, name, _countof(name));
        WbEv ev;
        ev.Begin("NtOpenSection", WB_CAT_MEM, st, RET_ADDR);
        ev.AddStr(name);
        // the loader never opens KnownDlls\ntdll.dll (ntdll is mapped by the kernel)
        if (WbContainsI(name, L"\\KnownDlls\\ntdll.dll") || WbContainsI(name, L"\\KnownDlls\\win32u.dll"))
            ev.Flag(WB_F_SUSPICIOUS, L"opens a clean system DLL from KnownDlls (unhooking)", "T1562.001");
        else
            ev.e.flags |= WB_F_TRACE;
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtCreateProcessEx, (PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
                                      HANDLE ParentProcess, ULONG Flags, HANDLE SectionHandle, HANDLE DebugPort,
                                      HANDLE TokenHandle, ULONG Reserved))
{
    NTSTATUS st = O_NtCreateProcessEx(ProcessHandle, DesiredAccess, ObjectAttributes, ParentProcess, Flags, SectionHandle,
                                      DebugPort, TokenHandle, Reserved);
    WbGuard g;
    if (g) {
        HANDLE hp = nullptr;
        DWORD pid = 0;
        if (NT_SUCCESS(st) && WbSafeRead(ProcessHandle, hp) && hp)
            pid = GetProcessId(hp);
        wchar_t section[300] = L"";
        if (SectionHandle)
            WbResolveHandle(SectionHandle, section, _countof(section));
        WbEv ev;
        ev.Begin("NtCreateProcessEx", WB_CAT_PROC, st, RET_ADDR);
        ev.e.targetPid = pid;
        ev.Add(L"child=%lu section=%ls flags=0x%X", pid, section[0] ? section : L"?", Flags);
        // Normal programs use CreateProcess (NtCreateUserProcess). Building a process from a
        // section by hand is how ghosting, doppelganging and herpaderping start their payload.
        ev.Flag(WB_F_SUSPICIOUS, L"process created from a section (ghosting / doppelganging / herpaderping)", "T1055.013");
        ev.Send();
        if (pid && (g_cfg.flags & WB_CFG_FOLLOW_CHILDREN))
            AddLegacyChild(pid, hp);
    }
    return st;
}

// ======================================================================= names of sandboxed handles
//
// A handle opened through the copy-on-write file system refers to a file in the session
// folder. Programs that ask a handle for its name (GetFinalPathNameByHandle, GetModuleFileName
// of a mapped image, ...) are told the path they opened, not the sandbox path.

// Volume size (GetDiskFreeSpaceEx): at least the hardware profile's disk size.
WB_HOOK(NTSTATUS, NtQueryVolumeInformationFile, (HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock, PVOID FsInformation,
                                                 ULONG Length, ULONG FsInformationClass))
{
    NTSTATUS st = O_NtQueryVolumeInformationFile(FileHandle, IoStatusBlock, FsInformation, Length, FsInformationClass);
    if (NT_SUCCESS(st))
        WbHwFixVolumeSize(FsInformationClass, FsInformation, Length), WbIdFixVolume(FsInformationClass, FsInformation, Length);
    return st;
}

WB_HOOK(NTSTATUS, NtQueryInformationFile, (HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation,
                                           ULONG Length, ULONG FileInformationClass))
{
    NTSTATUS st = O_NtQueryInformationFile(FileHandle, IoStatusBlock, FileInformation, Length, FileInformationClass);
    const ULONG c = FileInformationClass;
    if (!NT_SUCCESS(st) || (c != 9 /*Name*/ && c != 48 /*NormalizedName*/ && c != 18 /*All*/))
        return st;
    WbGuard g;
    wchar_t virt[600];
    uint32_t hflags = 0;
    if (!g || !WbHandleGet(FileHandle, virt, _countof(virt), &hflags) || !(hflags & WB_H_REDIRECTED))
        return st;
    // FILE_NAME_INFORMATION { ULONG FileNameLength; WCHAR FileName[]; } - path without the volume
    const wchar_t* rel = virt;
    if (wcsncmp(rel, L"\\??\\", 4) == 0 && rel[5] == L':')
        rel += 6;
    const ULONG offset = c == 18 ? 96 : 0;  // FILE_ALL_INFORMATION: NameInformation is the last member
    const ULONG bytes = (ULONG)(wcslen(rel) * sizeof(wchar_t));
    if (Length < offset + 4 + bytes)
        return st;
    BYTE* p = (BYTE*)FileInformation + offset;
    const ULONG_PTR info = offset + 4 + bytes;
    if (WbSafeCopy(p, &bytes, 4) && WbSafeCopy(p + 4, rel, bytes))
        WbSafeCopy(&IoStatusBlock->Information, &info, sizeof(info));
    return st;
}

WB_HOOK(NTSTATUS, NtQueryObject, (HANDLE Handle, ULONG ObjectInformationClass, PVOID ObjectInformation, ULONG Length,
                                  PULONG ReturnLength))
{
    NTSTATUS st = O_NtQueryObject(Handle, ObjectInformationClass, ObjectInformation, Length, ReturnLength);
    if (!NT_SUCCESS(st) || ObjectInformationClass != 1 /*ObjectNameInformation*/ || !ObjectInformation)
        return st;
    WbGuard g;
    wchar_t virt[600], device[700], sandbox[700];
    uint32_t hflags = 0;
    if (!g || !WbHandleGet(Handle, virt, _countof(virt), &hflags) || !(hflags & WB_H_REDIRECTED) ||
        !WbFsTranslate(virt, sandbox, _countof(sandbox)) || wcsncmp(virt, L"\\??\\", 4) != 0 || virt[5] != L':')
        return st;
    // The real name is "<volume device><sandbox path without drive>". When the program's drive
    // is the session's drive, the volume device is simply the prefix in front of that path - no
    // volume table needed (QueryDosDevice may be restricted inside an AppContainer).
    {
        wchar_t real[700];
        if (!WbSafeCopyUS((PCUNICODE_STRING)ObjectInformation, real, _countof(real)))
            return st;
        const wchar_t* sbRel = sandbox + 6;  // "\??\C:" stripped
        const size_t realLen = wcslen(real), relLen = wcslen(sbRel);
        if (towupper(virt[4]) == towupper(sandbox[4]) && realLen > relLen && _wcsicmp(real + realLen - relLen, sbRel) == 0) {
            const size_t prefix = realLen - relLen;
            _snwprintf_s(device, _TRUNCATE, L"%.*ls%ls", (int)prefix, real, virt + 6);
        } else if (!WbFsVirtualDevicePath(virt, device, _countof(device))) {
            return st;
        }
    }
    const size_t bytes = wcslen(device) * sizeof(wchar_t);
    if (Length < sizeof(UNICODE_STRING) + bytes + sizeof(wchar_t))
        return st;
    auto* buf = (wchar_t*)((BYTE*)ObjectInformation + sizeof(UNICODE_STRING));
    UNICODE_STRING us{(USHORT)bytes, (USHORT)(bytes + sizeof(wchar_t)), buf};
    const ULONG total = (ULONG)(sizeof(UNICODE_STRING) + bytes + sizeof(wchar_t));
    if (WbSafeCopy(buf, device, bytes + sizeof(wchar_t)) && WbSafeCopy(ObjectInformation, &us, sizeof(us)) && ReturnLength)
        WbSafeCopy(ReturnLength, &total, sizeof(total));
    return st;
}

// ======================================================================= handle bookkeeping

WB_HOOK(NTSTATUS, NtQueryDirectoryFile, (HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext,
                                         PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length,
                                         ULONG FileInformationClass, BOOLEAN ReturnSingleEntry, PUNICODE_STRING FileName,
                                         BOOLEAN RestartScan))
{
    if (!ApcRoutine) {  // APC completion cannot be emulated: those calls go to the system
        WbGuard g;
        NTSTATUS st;
        if (g && WbFsQueryDirectory(FileHandle, IoStatusBlock, FileInformation, Length, FileInformationClass,
                                    ReturnSingleEntry != 0, FileName, RestartScan != 0, &st)) {
            if (Event)
                SetEvent(Event);
            return st;
        }
    }
    return O_NtQueryDirectoryFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, FileInformation, Length,
                                  FileInformationClass, ReturnSingleEntry, FileName, RestartScan);
}

WB_HOOK(NTSTATUS, NtQueryDirectoryFileEx, (HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext,
                                           PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length,
                                           ULONG FileInformationClass, ULONG QueryFlags, PUNICODE_STRING FileName))
{
    if (!ApcRoutine && !(QueryFlags & WB_SL_INDEX_SPECIFIED)) {
        WbGuard g;
        NTSTATUS st;
        if (g && WbFsQueryDirectory(FileHandle, IoStatusBlock, FileInformation, Length, FileInformationClass,
                                    (QueryFlags & WB_SL_RETURN_SINGLE_ENTRY) != 0, FileName,
                                    (QueryFlags & WB_SL_RESTART_SCAN) != 0, &st)) {
            if (Event)
                SetEvent(Event);
            return st;
        }
    }
    return O_NtQueryDirectoryFileEx(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, FileInformation, Length,
                                    FileInformationClass, QueryFlags, FileName);
}

WB_HOOK(NTSTATUS, NtClose, (HANDLE Handle))
{
    wchar_t softDelete[600];
    softDelete[0] = 0;
    {
        // Only the program's own closes: the merge engine closes its handles under its lock.
        WbGuard g;
        if (g) {
            WbFsDirectoryClosed(Handle);
            uint32_t hflags = 0;
            if (WbHandleGet(Handle, softDelete, _countof(softDelete), &hflags) && !(hflags & WB_H_DELETE_ON_CLOSE))
                softDelete[0] = 0;
        }
    }
    WbHandleDel(Handle);  // before closing: afterwards the value may be reused by another thread
    const NTSTATUS st = O_NtClose(Handle);
    if (softDelete[0]) {
        WbGuard g;
        if (g) {
            WbFsMarkDeleted(softDelete);
            WbEv ev;
            ev.Begin("NtClose.DeleteOnClose", WB_CAT_FILE, st, RET_ADDR);
            ev.AddStr(softDelete);
            ev.Add(L" [content preserved]");
            ev.Flag(WB_F_MODIFIED, L"sandboxed");
            ev.Send();
        }
    }
    return st;
}

// ======================================================================= installation

int WbInstallDetours(wchar_t* failed, size_t cch)
{
    struct Def {
        const char* name;
        void*       detour;
        void**      original;
    };
#define DEF(n) {#n, (void*)D_##n, (void**)&O_##n}
    const Def defs[] = {
        DEF(NtCreateFile), DEF(NtOpenFile), DEF(NtQueryAttributesFile), DEF(NtQueryFullAttributesFile), DEF(NtReadFile), DEF(NtWriteFile),
        DEF(NtDeleteFile), DEF(NtSetInformationFile),
        DEF(NtCreateKey), DEF(NtOpenKey), DEF(NtOpenKeyEx), DEF(NtSetValueKey), DEF(NtQueryValueKey),
        DEF(NtDeleteKey), DEF(NtDeleteValueKey), DEF(NtEnumerateKey), DEF(NtEnumerateValueKey),
        DEF(NtCreateUserProcess), DEF(NtResumeThread), DEF(NtOpenProcess), DEF(NtTerminateProcess),
        DEF(NtCreateThreadEx), DEF(NtQueueApcThread), DEF(NtSetContextThread), DEF(NtSetInformationThread),
        DEF(NtAllocateVirtualMemory), DEF(NtProtectVirtualMemory), DEF(NtWriteVirtualMemory),
        DEF(NtReadVirtualMemory), DEF(NtMapViewOfSection), DEF(NtUnmapViewOfSection),
        DEF(NtDelayExecution), DEF(NtQuerySystemInformation), DEF(NtQueryInformationProcess), DEF(NtLoadDriver), DEF(NtSetInformationProcess),
        DEF(NtCreateMutant), DEF(NtOpenMutant), DEF(NtDeviceIoControlFile), DEF(NtQueryDirectoryFile), DEF(NtQueryDirectoryFileEx), DEF(NtClose),
        DEF(NtCreateTransaction), DEF(NtCreateSection), DEF(NtOpenSection), DEF(NtCreateProcessEx),
        DEF(NtQueryInformationFile), DEF(NtQueryObject), DEF(NtQueryVolumeInformationFile),
    };
    // Waits and timers are hot paths: hooked only when sleeps are being capped.
    const Def timing[] = {
        DEF(NtWaitForSingleObject), DEF(NtWaitForMultipleObjects), DEF(NtSignalAndWaitForSingleObject),
        DEF(NtSetTimer), DEF(NtSetTimer2),
    };
#undef DEF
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
    auto prepare = [&](const Def& d) {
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
    for (const Def& d : defs)
        prepare(d);
    if (g_cfg.sleepCapMs)
        for (const Def& d : timing)
            prepare(d);
    // Dedicated detours first, so the generic pass skips their stubs.
    if (g_cfg.flags & WB_CFG_TRACE_ALL)
        WbPrepareGenericHooks();
    return WbHookCommit();
}
