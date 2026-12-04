// isolation.cpp - copy-on-write redirection of the file system and the registry.
//
// Files     \??\C:\dir\file  ->  <session>\fs\C\dir\file        (sandbox copy)
//           deletions are recorded as marker files under <session>\deleted\C\dir\file
// Registry  \REGISTRY\MACHINE\X  ->  <regRoot>\MACHINE\X          (shadow key, values copied)
//           deletions are recorded as keys under <regRoot>\.deleted\...
//
// Reads go to the sandbox copy when one exists, otherwise to the real object. The first
// write-capable open creates the copy. The real system is never modified.
//
// Deletions are soft: a file the program deletes inside the sandbox is hidden behind a deletion
// marker but its content stays in <session>\fs, so self-deleting droppers leave their payloads
// behind as evidence. Directory listings and key enumerations merge both views (dirmerge.cpp,
// WbRegEnumerateMerged).
#include "sensor.h"
#include <wchar.h>

namespace {

wchar_t g_fsRoot[300];     // \??\<session>\fs
wchar_t g_delRoot[300];    // \??\<session>\deleted
wchar_t g_histRoot[300];   // \\?\<session>\history (Win32 form): earlier versions of overwritten / re-created files
volatile LONG g_histSeq = 0;
wchar_t g_sessionNt[300];  // \??\<session>
size_t  g_sessionNtLen = 0;
wchar_t g_regRoot[300];    // \REGISTRY\USER\<sid>\Software\WinBox\Sessions\<id>
size_t  g_regRootLen = 0;
bool    g_fs = false, g_reg = false;
// Bumped whenever a real key gets a shadow copy or a tombstone. Read handles opened earlier (by
// the program, or by Windows before the sensor loaded) are re-checked when it has moved on.
volatile LONG g_regGen = 0;

struct Volume {
    wchar_t device[64];  // \Device\HarddiskVolume3
    size_t  len;
    wchar_t letter;
};
Volume g_vols[26];
int    g_volCount = 0;

bool StartsWithI(const wchar_t* s, const wchar_t* prefix, size_t n) { return _wcsnicmp(s, prefix, n) == 0; }

const ACCESS_MASK kFileWrite = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES |
                               FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL |
                               MAXIMUM_ALLOWED;
// MAXIMUM_ALLOWED is deliberately absent: programs use it for plain reads. Writes through such
// a handle are moved to the shadow key when they happen (WbRegShadowForHandle).
const ACCESS_MASK kKeyWrite = KEY_SET_VALUE | KEY_CREATE_SUB_KEY | KEY_CREATE_LINK | DELETE | WRITE_DAC |
                              WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;

// Points r->oa at r->target, keeping the caller's attributes (case, inherit, ...).
void SetTarget(WbRedirect* r, POBJECT_ATTRIBUTES original)
{
    r->us.Buffer = r->target;
    r->us.Length = (USHORT)(wcslen(r->target) * sizeof(wchar_t));
    r->us.MaximumLength = r->us.Length + sizeof(wchar_t);
    OBJECT_ATTRIBUTES copy{};
    WbSafeRead(original, copy);
    r->oa = copy;
    r->oa.Length = sizeof(OBJECT_ATTRIBUTES);
    r->oa.RootDirectory = nullptr;
    r->oa.ObjectName = &r->us;
    r->oa.Attributes |= OBJ_CASE_INSENSITIVE;
    r->redirect = true;
}

// True if the object attributes are relative to a handle that points into the sandbox.
bool RootIsRedirected(POBJECT_ATTRIBUTES oa)
{
    OBJECT_ATTRIBUTES local;
    if (!WbSafeRead(oa, local) || !local.RootDirectory)
        return false;
    uint32_t flags = 0;
    wchar_t unused[4];
    return WbHandleGet(local.RootDirectory, unused, _countof(unused), &flags) && (flags & WB_H_REDIRECTED);
}

// Not redirected, but relative to a sandbox handle: open the real object by absolute path,
// otherwise the kernel would look for it inside the sandbox tree.
void FixRelativeToSandbox(WbRedirect* r, POBJECT_ATTRIBUTES oa)
{
    if (r->redirect || r->notFound || !r->virt[0] || !RootIsRedirected(oa))
        return;
    wcsncpy_s(r->target, r->virt, _TRUNCATE);
    SetTarget(r, oa);
    r->toReal = true;
}

// ===================================================================== file helpers

// Normalises an NT path to "\??\X:\..." form. Returns false for anything that is not a
// path on a lettered local volume (pipes, devices, UNC, the sandbox itself).
bool ToDosPath(const wchar_t* in, wchar_t* out, size_t cch)
{
    const wchar_t* rest = nullptr;
    if (StartsWithI(in, L"\\??\\", 4) || StartsWithI(in, L"\\\\?\\", 4))  // NT form, or Win32 long-path form
        rest = in + 4;
    else if (StartsWithI(in, L"\\DosDevices\\", 12))
        rest = in + 12;
    else if (StartsWithI(in, L"\\GLOBAL??\\", 10))
        rest = in + 10;
    if (rest) {
        if (!iswalpha(rest[0]) || rest[1] != L':' || (rest[2] != L'\\' && rest[2] != 0))
            return false;
        _snwprintf_s(out, cch, _TRUNCATE, L"\\??\\%c:%ls", towupper(rest[0]), rest + 2);
    } else {
        bool mapped = false;
        for (int i = 0; i < g_volCount && !mapped; ++i) {
            const Volume& v = g_vols[i];
            if (StartsWithI(in, v.device, v.len) && (in[v.len] == L'\\' || in[v.len] == 0)) {
                _snwprintf_s(out, cch, _TRUNCATE, L"\\??\\%c:%ls", v.letter, in + v.len);
                mapped = true;
            }
        }
        if (!mapped)
            return false;
    }
    // never redirect the sandbox into itself
    if (StartsWithI(out, g_sessionNt, g_sessionNtLen) && (out[g_sessionNtLen] == L'\\' || out[g_sessionNtLen] == 0))
        return false;
    return true;
}

// "\??\C:\a\b" + root -> "<root>\C\a\b"
void MapUnder(const wchar_t* root, const wchar_t* dos, wchar_t* out, size_t cch)
{
    _snwprintf_s(out, cch, _TRUNCATE, L"%ls\\%c%ls", root, dos[4], dos + 6);
}

// NT "\??\X" -> Win32 "\\?\X" (same object, usable with the W APIs, no MAX_PATH limit)
void ToWin32(const wchar_t* nt, wchar_t* out, size_t cch)
{
    _snwprintf_s(out, cch, _TRUNCATE, L"\\\\?\\%ls", nt + 4);
}

DWORD Attributes(const wchar_t* nt)
{
    wchar_t w[720];
    ToWin32(nt, w, _countof(w));
    return GetFileAttributesW(w);
}

bool Exists(const wchar_t* nt, bool* isDir = nullptr)
{
    DWORD a = Attributes(nt);
    if (a == INVALID_FILE_ATTRIBUTES)
        return false;
    if (isDir)
        *isDir = (a & FILE_ATTRIBUTE_DIRECTORY) != 0;
    return true;
}

// Creates every missing directory above the given NT path (not the leaf itself).
void EnsureParents(const wchar_t* nt)
{
    wchar_t w[720];
    ToWin32(nt, w, _countof(w));
    // skip "\\?\X:\" prefix
    for (wchar_t* p = w + 7; *p; ++p) {
        if (*p == L'\\') {
            *p = 0;
            CreateDirectoryW(w, nullptr);
            *p = L'\\';
        }
    }
}

// A deletion marker is a FILE at the mirrored path. Directories under <session>\deleted only exist
// as parents of markers for deeper paths and do not mean "deleted".
bool IsDeletedMarker(const wchar_t* markerNt)
{
    bool dir = false;
    return Exists(markerNt, &dir) && !dir;
}

// Clean view (common/wb_view.h): is the REAL object at this "\??\C:\..." path visible to the program?
bool RealVisible(const wchar_t* dos)
{
    if (!(g_cfg.flags & WB_CFG_CLEAN_VIEW))
        return true;
    wchar_t lower[600];
    WbViewLower(dos + 4, lower, _countof(lower));  // "c:\..."
    return WbViewPathVisible(g_cfg.view, lower);
}

bool ParentExists(const wchar_t* dos)
{
    wchar_t parent[600];
    wcsncpy_s(parent, dos, _TRUNCATE);
    wchar_t* slash = wcsrchr(parent, L'\\');
    if (!slash || slash - parent <= 6)  // "\??\C:\x" -> parent is the volume root
        return true;
    *slash = 0;
    wchar_t sb[700];
    MapUnder(g_fsRoot, parent, sb, _countof(sb));
    wchar_t del[700];
    MapUnder(g_delRoot, parent, del, _countof(del));
    if (Exists(sb))
        return true;
    if (IsDeletedMarker(del) || !RealVisible(parent))
        return false;  // deleted inside the sandbox, or hidden by the clean view
    if (Exists(parent))
        return true;
    // The container may not even query folders such as the user's Desktop: the controller can.
    WbDirEntry e{};
    return WbFsRealEntry(parent, &e) && (e.attributes & FILE_ATTRIBUTE_DIRECTORY);
}

// ===================================================================== registry helpers

NTSTATUS OpenKeyRaw(const wchar_t* path, ACCESS_MASK access, HANDLE* out)
{
    UNICODE_STRING us;
    RtlInitUnicodeString(&us, path);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    return NtOpenKey(out, access, &oa);
}

bool KeyExists(const wchar_t* path)
{
    HANDLE h;
    if (!NT_SUCCESS(OpenKeyRaw(path, KEY_QUERY_VALUE, &h)))
        return false;
    NtClose(h);
    return true;
}

// Creates every key along the path (including the leaf when includeLeaf).
bool CreateKeyChain(const wchar_t* path, bool includeLeaf)
{
    wchar_t buf[700];
    wcsncpy_s(buf, path, _TRUNCATE);
    const size_t len = wcslen(buf);
    // Start below the shadow root (pre-created by the controller; an AppContainer may not create
    // keys above it), otherwise after "\REGISTRY\USER\".
    size_t first = 15;
    if (_wcsnicmp(buf, g_regRoot, g_regRootLen) == 0 && (buf[g_regRootLen] == L'\\' || buf[g_regRootLen] == 0))
        first = g_regRootLen + 1;
    for (size_t i = first; i <= len; ++i) {
        if (buf[i] != L'\\' && buf[i] != 0)
            continue;
        if (buf[i] == 0 && !includeLeaf)
            break;
        wchar_t saved = buf[i];
        buf[i] = 0;
        UNICODE_STRING us;
        RtlInitUnicodeString(&us, buf);
        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
        HANDLE h;
        ULONG disp;
        NTSTATUS st = NtCreateKey(&h, KEY_CREATE_SUB_KEY, &oa, 0, nullptr, 0, &disp);
        buf[i] = saved;
        if (!NT_SUCCESS(st))
            return false;
        NtClose(h);
    }
    return true;
}

void CopyValues(const wchar_t* from, const wchar_t* to)
{
    HANDLE src, dst;
    if (!NT_SUCCESS(OpenKeyRaw(from, KEY_QUERY_VALUE, &src)))
        return;
    if (!NT_SUCCESS(OpenKeyRaw(to, KEY_SET_VALUE, &dst))) {
        NtClose(src);
        return;
    }
    const ULONG cap = 64 * 1024;
    auto* buf = (BYTE*)VirtualAlloc(nullptr, cap, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (buf) {
        for (ULONG i = 0;; ++i) {
            ULONG len = 0;
            NTSTATUS st = NtEnumerateValueKey(src, i, WbKeyValueFullInformation, buf, cap, &len);
            if (st == (NTSTATUS)0x8000001A /*NO_MORE_ENTRIES*/ || (!NT_SUCCESS(st) && st != (NTSTATUS)0x80000005))
                break;
            if (!NT_SUCCESS(st))
                continue;  // value larger than 64 KB: skipped
            auto* v = (WB_KEY_VALUE_FULL_INFORMATION*)buf;
            UNICODE_STRING name{(USHORT)v->NameLength, (USHORT)v->NameLength, v->Name};
            NtSetValueKey(dst, &name, 0, v->Type, buf + v->DataOffset, v->DataLength);
        }
        VirtualFree(buf, 0, MEM_RELEASE);
    }
    NtClose(dst);
    NtClose(src);
}

// "\REGISTRY\MACHINE\X" -> "<root>\MACHINE\X"; false if not redirectable.
bool ShadowPath(const wchar_t* virt, const wchar_t* root, wchar_t* out, size_t cch)
{
    if (!StartsWithI(virt, L"\\REGISTRY\\", 10))
        return false;
    if (StartsWithI(virt, g_regRoot, g_regRootLen) && (virt[g_regRootLen] == L'\\' || virt[g_regRootLen] == 0))
        return false;  // already inside the shadow tree
    _snwprintf_s(out, cch, _TRUNCATE, L"%ls\\%ls", root, virt + 10);
    return true;
}

wchar_t g_regDelRoot[320];

}  // namespace

// ===================================================================== public: setup

// Inside an AppContainer, LOCALAPPDATA / TEMP / TMP point into ...\Packages\<container>\AC - a
// well-known sandbox fingerprint. With the copy-on-write layer the ordinary folders work just as
// well (writes land in the session), so the program gets the paths of a normal machine.
static void NormalizeEnvironment()
{
    if (!(g_cfg.flags & WB_CFG_CLEAN_VIEW) || !(g_cfg.flags & WB_CFG_ISOLATE_FS))
        return;
    wchar_t profile[MAX_PATH];
    if (!GetEnvironmentVariableW(L"USERPROFILE", profile, MAX_PATH))
        return;
    const struct {
        const wchar_t* name;
        const wchar_t* under;
    } kVars[] = {{L"LOCALAPPDATA", L"\\AppData\\Local"}, {L"TEMP", L"\\AppData\\Local\\Temp"}, {L"TMP", L"\\AppData\\Local\\Temp"}};
    for (const auto& v : kVars) {
        wchar_t cur[MAX_PATH];
        if (!GetEnvironmentVariableW(v.name, cur, MAX_PATH) || !WbContainsI(cur, L"\\Packages\\"))
            continue;
        wchar_t want[MAX_PATH];
        _snwprintf_s(want, _TRUNCATE, L"%ls%ls", profile, v.under);
        SetEnvironmentVariableW(v.name, want);
    }
}

void WbIsolationInit()
{
    if (g_cfg.sessionDir[0]) {
        _snwprintf_s(g_sessionNt, _TRUNCATE, L"\\??\\%ls", g_cfg.sessionDir);
        g_sessionNtLen = wcslen(g_sessionNt);
        _snwprintf_s(g_fsRoot, _TRUNCATE, L"%ls\\fs", g_sessionNt);
        _snwprintf_s(g_delRoot, _TRUNCATE, L"%ls\\deleted", g_sessionNt);
        _snwprintf_s(g_histRoot, _TRUNCATE, L"\\\\?\\%ls\\history", g_cfg.sessionDir);
        g_fs = (g_cfg.flags & WB_CFG_ISOLATE_FS) != 0;
    }
    if (g_cfg.regRoot[0]) {
        wcsncpy_s(g_regRoot, g_cfg.regRoot, _TRUNCATE);
        g_regRootLen = wcslen(g_regRoot);
        _snwprintf_s(g_regDelRoot, _TRUNCATE, L"%ls\\.deleted", g_regRoot);
        g_reg = (g_cfg.flags & WB_CFG_ISOLATE_REG) != 0;
    }
    // \Device\HarddiskVolumeN -> drive letter, for programs that use device paths
    for (wchar_t letter = L'A'; letter <= L'Z'; ++letter) {
        wchar_t drive[3] = {letter, L':', 0};
        Volume& v = g_vols[g_volCount];
        const wchar_t* fromController = g_cfg.volumes[letter - L'A'];
        fromController = fromController[0] && wcsnlen(fromController, 48) < 48 ? fromController : nullptr;
        if (fromController ? (wcsncpy_s(v.device, fromController, _TRUNCATE), true)
                           : QueryDosDeviceW(drive, v.device, _countof(v.device)) != 0) {
            v.len = wcslen(v.device);
            v.letter = letter;
            ++g_volCount;
        }
    }
    if (!g_volCount)
        WbInfo(L"isolation: no drive letters could be resolved to volume devices (device-path opens are not redirected)");
    NormalizeEnvironment();
}

bool WbFsActive() { return g_fs; }
bool WbRegActive() { return g_reg; }

// ===================================================================== public: files

// "\??\C:\x\y" -> "\Device\HarddiskVolume3\x\y" (what NtQueryObject reports for the real file)
bool WbFsVirtualDevicePath(const wchar_t* virt, wchar_t* out, size_t cch)
{
    wchar_t dos[600];
    if (!ToDosPath(virt, dos, _countof(dos)))
        return false;
    for (int i = 0; i < g_volCount; ++i)
        if (towupper(dos[4]) == g_vols[i].letter) {
            _snwprintf_s(out, cch, _TRUNCATE, L"%ls%ls", g_vols[i].device, dos + 6);
            return true;
        }
    return false;
}

bool WbFsTranslate(const wchar_t* virt, wchar_t* out, size_t cch)
{
    wchar_t dos[600];
    if (!g_fs || !ToDosPath(virt, dos, _countof(dos)))
        return false;
    MapUnder(g_fsRoot, dos, out, cch);
    return true;
}

void WbFsMarkDeleted(const wchar_t* virt)
{
    wchar_t dos[600], marker[700], w[720];
    if (!g_fs || !ToDosPath(virt, dos, _countof(dos)))
        return;
    MapUnder(g_delRoot, dos, marker, _countof(marker));
    EnsureParents(marker);
    ToWin32(marker, w, _countof(w));
    HANDLE h = CreateFileW(w, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE)
        CloseHandle(h);
}

void WbFsUnmarkDeleted(const wchar_t* virt)
{
    wchar_t dos[600], marker[700], w[720];
    if (!g_fs || !ToDosPath(virt, dos, _countof(dos)))
        return;
    MapUnder(g_delRoot, dos, marker, _countof(marker));
    ToWin32(marker, w, _countof(w));
    DeleteFileW(w);
}

// Keeps the current content of a sandbox file before it is replaced (overwrite, supersede,
// re-creation after a delete): moved or copied to <session>\history\<seq>_<pid>_<name>.
static void SaveHistory(const wchar_t* sandboxNt, bool move)
{
    wchar_t from[720], to[720];
    ToWin32(sandboxNt, from, _countof(from));
    WIN32_FILE_ATTRIBUTE_DATA fa;
    if (!GetFileAttributesExW(from, GetFileExInfoStandard, &fa) || (fa.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
        (!fa.nFileSizeHigh && !fa.nFileSizeLow))
        return;  // nothing worth keeping
    CreateDirectoryW(g_histRoot, nullptr);
    _snwprintf_s(to, _TRUNCATE, L"%ls\\%04ld_%lu_%ls", g_histRoot, InterlockedIncrement(&g_histSeq), GetCurrentProcessId(),
                 WbBaseName(from));
    if (move)
        MoveFileExW(from, to, MOVEFILE_REPLACE_EXISTING);
    else
        CopyFileW(from, to, FALSE);
}

static void FsPrepareImpl(POBJECT_ATTRIBUTES oa, ACCESS_MASK access, ULONG disp, ULONG options, WbRedirect* r)
{
    r->redirect = r->notFound = r->toReal = false;
    r->virt[0] = 0;
    r->access = access;
    if (!g_fs)
        return;
    wchar_t raw[600], dos[600];
    WbFormatObjectPath(oa, raw, _countof(raw));
    if (!ToDosPath(raw, dos, _countof(dos)))
        return;
    wcsncpy_s(r->virt, dos, _TRUNCATE);

    wchar_t del[700];
    MapUnder(g_fsRoot, dos, r->target, _countof(r->target));
    MapUnder(g_delRoot, dos, del, _countof(del));

    const bool deleted = IsDeletedMarker(del);
    bool sbDir = false, realDir = false;
    const bool inSandbox = Exists(r->target, &sbDir);
    const bool creates = disp == FILE_SUPERSEDE || disp == FILE_CREATE || disp == FILE_OPEN_IF || disp == FILE_OVERWRITE_IF;
    // Clean view: the user's own real files do not exist for the program. Reads of them fail
    // with "not found"; writes create a new file in the sandbox (never a copy of the real one).
    const bool vmTrace = WbHwHiddenPath(dos);  // hardware profile: VM guest files do not exist
    const bool hidden = !RealVisible(dos) || vmTrace;
    if (hidden && !inSandbox && !creates) {
        r->notFound = true;
        r->vmHidden = vmTrace;
        return;
    }
    const bool realExists = !deleted && !hidden && Exists(dos, &realDir);

    // Deletes are soft: the sandbox copy may still exist (as evidence) behind a deletion marker.
    bool inSb = inSandbox;
    if (deleted) {
        if (!creates) {
            r->notFound = true;  // deleted inside the sandbox
            return;
        }
        if (inSb && !sbDir) {
            SaveHistory(r->target, true);  // the old content becomes history, the name is free again
            inSb = false;
        }
        WbFsUnmarkDeleted(dos);  // being re-created
    } else if (inSb && !sbDir && (disp == FILE_SUPERSEDE || disp == FILE_OVERWRITE || disp == FILE_OVERWRITE_IF)) {
        SaveHistory(r->target, false);  // about to be truncated
    }
    if (inSb && !(sbDir && realExists && realDir && !(access & DELETE))) {
        SetTarget(r, oa);
        return;
    }
    // A directory that exists for real is always opened for real (the sandbox copy only holds
    // the files written into it), so listings keep showing the real contents.

    const bool writes = (access & kFileWrite) || (options & FILE_DELETE_ON_CLOSE) ||
                        disp == FILE_SUPERSEDE || disp == FILE_OVERWRITE || disp == FILE_OVERWRITE_IF ||
                        (creates && !realExists);
    if (!writes)
        return;  // plain read of the real object

    if (realExists && realDir && !(access & DELETE)) {
        // Writing to a real directory itself (attributes, notifications): keep the real handle,
        // read-only, so listings still show the real contents.
        r->access = (access & ~kFileWrite) | ((access & (GENERIC_ALL | MAXIMUM_ALLOWED)) ? FILE_GENERIC_READ : 0);
        return;
    }
    if (!realExists && !ParentExists(dos))
        return;  // let the real call fail with PATH_NOT_FOUND

    EnsureParents(r->target);
    if (realExists) {
        wchar_t from[720], to[720];
        ToWin32(dos, from, _countof(from));
        ToWin32(r->target, to, _countof(to));
        if (realDir)
            CreateDirectoryW(to, nullptr);
        else
            CopyFileW(from, to, TRUE);
    }
    SetTarget(r, oa);
}

void WbFsPrepare(POBJECT_ATTRIBUTES oa, ACCESS_MASK access, ULONG disp, ULONG options, WbRedirect* r)
{
    FsPrepareImpl(oa, access, disp, options, r);
    FixRelativeToSandbox(r, oa);
}

bool WbFsDeniedDirectoryFallback(POBJECT_ATTRIBUTES oa, WbRedirect* r)
{
    wchar_t raw[600], dos[600];
    if (!g_fs)
        return false;
    WbFormatObjectPath(oa, raw, _countof(raw));
    if (!ToDosPath(raw, dos, _countof(dos)))
        return false;
    // Only for folders that really exist (the controller can see them): otherwise "cd C:\nonexistent"
    // would succeed. The drive root always exists.
    const bool root = dos[6] == 0 || (dos[6] == L'\\' && dos[7] == 0);
    if (!root && (g_cfg.flags & WB_CFG_REAL_LISTINGS)) {
        wchar_t probe[600];
        wcsncpy_s(probe, dos, _TRUNCATE);
        size_t n = wcslen(probe);
        while (n > 7 && probe[n - 1] == L'\\')
            probe[--n] = 0;
        WbDirEntry e{};
        if (!WbFsRealEntry(probe, &e) || !(e.attributes & FILE_ATTRIBUTE_DIRECTORY))
            return false;
    }
    wcsncpy_s(r->virt, dos, _TRUNCATE);
    MapUnder(g_fsRoot, dos, r->target, _countof(r->target));
    EnsureParents(r->target);
    wchar_t w[720];
    ToWin32(r->target, w, _countof(w));
    CreateDirectoryW(w, nullptr);
    SetTarget(r, oa);
    r->toReal = false;
    return true;
}

// ===================================================================== public: registry

// The tombstone value marks a deleted key; keys above it only exist as parents of deeper markers.
static const wchar_t kTombstone[] = L"WinBox.Deleted";

void WbRegMarkDeleted(const wchar_t* virt)
{
    wchar_t marker[700];
    if (!g_reg || !ShadowPath(virt, g_regDelRoot, marker, _countof(marker)) || !CreateKeyChain(marker, true))
        return;
    InterlockedIncrement(&g_regGen);
    HANDLE h;
    if (NT_SUCCESS(OpenKeyRaw(marker, KEY_SET_VALUE, &h))) {
        UNICODE_STRING name;
        RtlInitUnicodeString(&name, kTombstone);
        DWORD one = 1;
        NtSetValueKey(h, &name, 0, REG_DWORD, &one, sizeof(one));
        NtClose(h);
    }
}

static bool IsRegTombstone(const wchar_t* marker)
{
    HANDLE h;
    if (!NT_SUCCESS(OpenKeyRaw(marker, KEY_QUERY_VALUE, &h)))
        return false;
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, kTombstone);
    BYTE buf[64];
    ULONG len = 0;
    const bool found = NT_SUCCESS(NtQueryValueKey(h, &name, 2 /*KeyValuePartialInformation*/, buf, sizeof(buf), &len));
    NtClose(h);
    return found;
}

static void RegPrepareImpl(POBJECT_ATTRIBUTES oa, ACCESS_MASK access, bool create, WbRedirect* r)
{
    r->redirect = r->notFound = r->toReal = false;
    r->virt[0] = 0;
    r->access = access;
    if (!g_reg)
        return;
    WbFormatObjectPath(oa, r->virt, _countof(r->virt));
    wchar_t marker[700];
    if (!ShadowPath(r->virt, g_regRoot, r->target, _countof(r->target)) ||
        !ShadowPath(r->virt, g_regDelRoot, marker, _countof(marker)))
        return;

    const bool deleted = IsRegTombstone(marker);
    const bool inShadow = KeyExists(r->target);
    if (deleted && !inShadow) {
        if (!create) {
            r->notFound = true;
            return;
        }
        // re-created: remove the tombstone (the key itself may still parent deeper markers)
        HANDLE h;
        if (NT_SUCCESS(OpenKeyRaw(marker, KEY_SET_VALUE | DELETE, &h))) {
            UNICODE_STRING name;
            RtlInitUnicodeString(&name, kTombstone);
            NtDeleteValueKey(h, &name);
            NtDeleteKey(h);  // fails harmlessly while it has subkeys
            NtClose(h);
        }
    }

    bool redirect = inShadow;
    if (!redirect) {
        const bool realExists = !deleted && KeyExists(r->virt);
        const bool writes = (access & kKeyWrite) || (create && !realExists);
        if (writes) {
            if (realExists) {
                if (CreateKeyChain(r->target, true)) {
                    CopyValues(r->virt, r->target);
                    InterlockedIncrement(&g_regGen);  // older handles to the real key are now stale
                    redirect = true;
                }
            } else {
                // only create when the real parent exists, otherwise let the call fail normally
                wchar_t parent[600];
                wcsncpy_s(parent, r->virt, _TRUNCATE);
                if (wchar_t* slash = wcsrchr(parent, L'\\')) {
                    *slash = 0;
                    wchar_t shadowParent[700];
                    ShadowPath(parent, g_regRoot, shadowParent, _countof(shadowParent));
                    if ((KeyExists(parent) || KeyExists(shadowParent)) && CreateKeyChain(r->target, false))
                        redirect = true;
                }
            }
        }
    }
    if (!redirect)
        return;
    SetTarget(r, oa);
}

void WbRegPrepare(POBJECT_ATTRIBUTES oa, ACCESS_MASK access, bool create, WbRedirect* r)
{
    RegPrepareImpl(oa, access, create, r);
    FixRelativeToSandbox(r, oa);
}

HANDLE WbRegShadowForHandle(HANDLE key, bool* mustClose)
{
    *mustClose = false;
    if (!g_reg)
        return key;
    wchar_t virt[600];
    uint32_t flags = 0;
    if (!WbHandleGet(key, virt, _countof(virt), &flags) && !WbResolveHandle(key, virt, _countof(virt)))
        return key;
    if (flags & WB_H_REDIRECTED)
        return key;
    // A write through a handle opened before isolation was active (or read-only): move it to
    // the shadow key so the real registry stays untouched.
    UNICODE_STRING us;
    RtlInitUnicodeString(&us, virt);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    WbRedirect r;
    WbRegPrepare(&oa, KEY_SET_VALUE, false, &r);
    if (!r.redirect)
        return key;
    HANDLE shadow;
    if (!NT_SUCCESS(NtOpenKey(&shadow, KEY_ALL_ACCESS, &r.oa)))
        return key;
    WbHandleSet(key, virt, flags | WB_H_SHADOWED);  // later reads through this handle use the shadow
    *mustClose = true;
    return shadow;
}

// Reads through a handle to a real key go to its shadow copy once there is one - also when the
// copy was made after the handle was opened (through another handle, or the handle predates the
// sensor: Windows' cached HKLM / HKCU handles, keys the loader opened). A handle whose key was
// deleted in the sandbox fails like a deleted key's handle (*failure = STATUS_KEY_DELETED).
// Handles are re-checked only when g_regGen has changed since their last check (kept in the upper
// 16 bits of the handle's flags), so reads cost nothing extra until the program writes.
HANDLE WbRegReadTarget(HANDLE key, bool* mustClose, NTSTATUS* failure)
{
    *mustClose = false;
    *failure = 0;
    const LONG gen = g_regGen;
    if (!g_reg || !gen)
        return key;  // nothing shadowed or deleted yet: every handle is current
    wchar_t virt[600], shadowPath[700], marker[700];
    uint32_t flags = 0;
    bool known = WbHandleGet(key, virt, _countof(virt), &flags);
    if (known && (flags & WB_H_REDIRECTED))
        return key;  // already the sandbox copy
    const uint32_t stamp = ((uint32_t)gen & 0xFFFF) + 1;
    if (known && !(flags & WB_H_SHADOWED) && (flags >> 16) == stamp)
        return key;  // checked since the last change
    if (!known && !WbResolveHandle(key, virt, _countof(virt)))
        return key;
    if (_wcsnicmp(virt, L"\\REGISTRY\\", 10) != 0 || !ShadowPath(virt, g_regRoot, shadowPath, _countof(shadowPath)) ||
        !ShadowPath(virt, g_regDelRoot, marker, _countof(marker)))
        return key;
    if (!(flags & WB_H_SHADOWED)) {
        if (KeyExists(shadowPath)) {
            flags |= WB_H_SHADOWED;
        } else if (IsRegTombstone(marker)) {
            *failure = (NTSTATUS)0xC000017C;  // STATUS_KEY_DELETED
            return key;
        } else {
            WbHandleSet(key, virt, (flags & 0xFFFF) | (stamp << 16));
            return key;
        }
        WbHandleSet(key, virt, flags & 0xFFFF);
    }
    HANDLE shadow;
    if (!NT_SUCCESS(OpenKeyRaw(shadowPath, KEY_READ, &shadow))) {
        if (IsRegTombstone(marker))  // the shadow copy was deleted since: so was the key
            *failure = (NTSTATUS)0xC000017C;
        return key;
    }
    *mustClose = true;
    return shadow;
}

// Subkey enumeration for keys that exist (partly) in the shadow tree: shadow subkeys first, then
// real subkeys that are neither shadowed nor deleted. The WinBox container key is never listed.
bool WbRegEnumerateMerged(HANDLE h, ULONG index, ULONG infoClass, PVOID info, ULONG length, PULONG resultLength,
                          NTSTATUS* status)
{
    if (!g_reg)
        return false;
    {
        // brings the handle's state up to date (a shadow copy or tombstone made since it was opened)
        bool close = false;
        NTSTATUS failure = 0;
        HANDLE t = WbRegReadTarget(h, &close, &failure);
        if (close)
            NtClose(t);
        if (failure) {
            *status = failure;
            return true;
        }
    }
    wchar_t virt[600];
    uint32_t flags = 0;
    if (!WbHandleGet(h, virt, _countof(virt), &flags) && !WbResolveHandle(h, virt, _countof(virt)))
        return false;
    // the parent of our container (HKCU\Software) is merged too, so the container stays hidden
    wchar_t containerParent[320];
    wcsncpy_s(containerParent, g_regRoot, _TRUNCATE);
    if (wchar_t* s = wcsrchr(containerParent, L'\\'))  // ...\Software\<random> -> ...\Software
        *s = 0;
    const bool isContainerParent = _wcsicmp(virt, containerParent) == 0;
    if (!(flags & (WB_H_REDIRECTED | WB_H_SHADOWED)) && !isContainerParent)
        return false;

    wchar_t shadowPath[700], delPath[700];
    if (!ShadowPath(virt, g_regRoot, shadowPath, _countof(shadowPath)) ||
        !ShadowPath(virt, g_regDelRoot, delPath, _countof(delPath)))
        return false;
    HANDLE shadow = nullptr, real = nullptr;
    OpenKeyRaw(shadowPath, KEY_ENUMERATE_SUB_KEYS, &shadow);
    OpenKeyRaw(virt, KEY_ENUMERATE_SUB_KEYS, &real);

    alignas(8) BYTE nameBuf[600];
    auto nameOf = [&](HANDLE key, ULONG i, wchar_t* out, size_t cch) -> NTSTATUS {
        ULONG rl = 0;
        NTSTATUS s = NtEnumerateKey(key, i, WbKeyBasicInformation, nameBuf, sizeof(nameBuf), &rl);
        if (NT_SUCCESS(s)) {
            auto* b = (WB_KEY_BASIC_INFORMATION*)nameBuf;
            size_t n = b->NameLength / sizeof(wchar_t);
            if (n > cch - 1) n = cch - 1;
            wmemcpy(out, b->Name, n);
            out[n] = 0;
        }
        return s;
    };

    NTSTATUS result = (NTSTATUS)0x8000001A;  // STATUS_NO_MORE_ENTRIES
    ULONG count = 0;
    bool done = false;
    wchar_t name[256], child[900];
    for (ULONG j = 0; shadow && !done; ++j) {
        NTSTATUS s = nameOf(shadow, j, name, _countof(name));
        if (!NT_SUCCESS(s))
            break;
        if (count++ == index) {
            result = NtEnumerateKey(shadow, j, infoClass, info, length, resultLength);
            done = true;
        }
    }
    for (ULONG k = 0; real && !done; ++k) {
        NTSTATUS s = nameOf(real, k, name, _countof(name));
        if (!NT_SUCCESS(s))
            break;
        _snwprintf_s(child, _TRUNCATE, L"%ls\\%ls", virt, name);
        if (StartsWithI(g_regRoot, child, wcslen(child)) && g_regRoot[wcslen(child)] == L'\\')
            continue;  // our own container
        _snwprintf_s(child, _TRUNCATE, L"%ls\\%ls", shadowPath, name);
        if (shadow && KeyExists(child))
            continue;  // already listed from the shadow
        _snwprintf_s(child, _TRUNCATE, L"%ls\\%ls", delPath, name);
        if (IsRegTombstone(child))
            continue;  // deleted inside the sandbox
        if (count++ == index) {
            result = NtEnumerateKey(real, k, infoClass, info, length, resultLength);
            done = true;
        }
    }
    if (shadow)
        NtClose(shadow);
    if (real)
        NtClose(real);
    *status = result;
    return true;
}
