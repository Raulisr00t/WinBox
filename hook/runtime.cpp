// runtime.cpp - reentrancy guard, safe memory helpers, module map, handle table.
#include "sensor.h"
#include <wchar.h>
#include <psapi.h>

// ======================================================================= guard

extern "C" unsigned long _tls_index;
static thread_local LONG t_depth = 0;   // constant-initialised -> static TLS, no dynamic init

bool WbTlsReady()
{
    // TEB->ThreadLocalStoragePointer (kTebTlsPointer). During early thread initialisation
    // the loader may not have allocated this module's TLS block yet; touching t_depth then
    // would fault, so check first.
    void** slots = *(void***)((BYTE*)NtCurrentTeb() + kTebTlsPointer);
    return slots && slots[_tls_index];
}

bool WbTryEnter()
{
    if (!g_active || !WbTlsReady())
        return false;
    if (t_depth != 0)
        return false;
    t_depth = 1;
    return true;
}

void WbEnterForce() { ++t_depth; }
void WbLeave()      { --t_depth; }

// ======================================================================= safe memory

bool WbSafeCopy(void* dst, const void* src, size_t size)
{
    if (!src)
        return false;
    __try {
        memcpy(dst, src, size);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

size_t WbSafeCopyWide(const wchar_t* src, size_t maxChars, wchar_t* out, size_t cch)
{
    if (!cch)
        return 0;
    out[0] = 0;
    if (!src)
        return 0;
    size_t n = 0;
    __try {
        while (n < maxChars && n + 1 < cch && src[n]) {
            out[n] = src[n];
            ++n;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    out[n] = 0;
    return n;
}

size_t WbSafeCopyUS(PCUNICODE_STRING us, wchar_t* out, size_t cch)
{
    if (!cch)
        return 0;
    out[0] = 0;
    UNICODE_STRING local;
    if (!WbSafeRead(us, local) || !local.Buffer)
        return 0;
    size_t chars = local.Length / sizeof(wchar_t);
    if (chars > cch - 1)
        chars = cch - 1;
    if (!WbSafeCopy(out, local.Buffer, chars * sizeof(wchar_t)))
        chars = 0;
    out[chars] = 0;
    return chars;
}

size_t WbFormatObjectPath(POBJECT_ATTRIBUTES oa, wchar_t* out, size_t cch)
{
    out[0] = 0;
    OBJECT_ATTRIBUTES local;
    if (!WbSafeRead(oa, local))
        return 0;

    size_t n = 0;
    if (local.RootDirectory) {
        if (WbHandleGet(local.RootDirectory, out, cch) || WbResolveHandle(local.RootDirectory, out, cch))
            n = wcslen(out);
        else {
            int r = _snwprintf_s(out, cch, _TRUNCATE, L"<h:%p>", local.RootDirectory);
            n = r > 0 ? (size_t)r : 0;
        }
        if (n + 1 < cch && (n == 0 || out[n - 1] != L'\\')) {
            out[n++] = L'\\';
            out[n] = 0;
        }
    }
    n += WbSafeCopyUS(local.ObjectName, out + n, cch - n);
    return n;
}

bool WbContainsI(const wchar_t* hay, const wchar_t* needle)
{
    if (!hay || !needle || !*needle)
        return false;
    for (; *hay; ++hay) {
        const wchar_t* h = hay;
        const wchar_t* k = needle;
        while (*h && *k && towlower(*h) == towlower(*k)) {
            ++h;
            ++k;
        }
        if (!*k)
            return true;
    }
    return false;
}

const wchar_t* WbBaseName(const wchar_t* path)
{
    const wchar_t* b = path;
    for (const wchar_t* p = path; *p; ++p)
        if (*p == L'\\' || *p == L'/')
            b = p + 1;
    return b;
}

// ======================================================================= module map

namespace {

struct ModEntry {
    uintptr_t base;
    uintptr_t end;
    bool      plumbing;
    bool      system;    // loaded from the Windows directory
    wchar_t   name[64];
};

wchar_t g_winDir[MAX_PATH] = L"";  // "C:\Windows\" (with trailing backslash)
size_t  g_winDirLen = 0;

// Windows components that live outside the Windows directory and run inside every process
// that uses them (Defender's AMSI provider and client, ...).
wchar_t g_extraSys[4][MAX_PATH];
size_t  g_extraSysLen[4] = {};

bool IsSystemPath(const wchar_t* full, size_t len)
{
    if (!g_winDirLen) {
        UINT n = GetSystemWindowsDirectoryW(g_winDir, MAX_PATH - 1);
        if (n && n < MAX_PATH - 1) {
            if (g_winDir[n - 1] != L'\\')
                g_winDir[n++] = L'\\', g_winDir[n] = 0;
            g_winDirLen = n;
        }
        wchar_t pd[MAX_PATH] = L"", pf[MAX_PATH] = L"";
        GetEnvironmentVariableW(L"ProgramData", pd, MAX_PATH);
        GetEnvironmentVariableW(L"ProgramW6432", pf, MAX_PATH);
        if (!pf[0])
            GetEnvironmentVariableW(L"ProgramFiles", pf, MAX_PATH);
        _snwprintf_s(g_extraSys[0], _TRUNCATE, L"%ls\\Microsoft\\Windows Defender\\", pd);
        _snwprintf_s(g_extraSys[1], _TRUNCATE, L"%ls\\Windows Defender\\", pf);
        _snwprintf_s(g_extraSys[2], _TRUNCATE, L"%ls\\Windows Defender Advanced Threat Protection\\", pf);
        _snwprintf_s(g_extraSys[3], _TRUNCATE, L"%ls\\dotnet\\", pf);  // .NET (Core) runtime
        for (int i = 0; i < 4; ++i)
            g_extraSysLen[i] = (pd[0] || i) ? wcslen(g_extraSys[i]) : 0;
    }
    if (g_winDirLen && len >= g_winDirLen && _wcsnicmp(full, g_winDir, g_winDirLen) == 0)
        return true;
    for (int i = 0; i < 4; ++i)
        if (g_extraSysLen[i] > 2 && len >= g_extraSysLen[i] && _wcsnicmp(full, g_extraSys[i], g_extraSysLen[i]) == 0)
            return true;
    return false;
}

constexpr int kMaxMods = 1024;
ModEntry g_mods[kMaxMods];
int      g_modCount = 0;
SRWLOCK  g_modLock = SRWLOCK_INIT;

// DLLs that only carry a request on its way to the kernel. The "origin" of an event is the
// first stack frame outside these, i.e. the code that actually asked for the operation.
const wchar_t* const kPlumbing[] = {
    L"ntdll.dll", L"kernel32.dll", L"kernelbase.dll", L"advapi32.dll", L"sechost.dll",
    L"ws2_32.dll", L"mswsock.dll", L"rpcrt4.dll", L"ucrtbase.dll", L"msvcrt.dll",
    L"msvcp_win.dll", L"vcruntime140.dll", L"vcruntime140_1.dll", L"msvcp140.dll",
    L"combase.dll", L"ole32.dll", L"oleaut32.dll", L"user32.dll", L"win32u.dll",
    L"gdi32.dll", L"gdi32full.dll", L"shell32.dll", L"shlwapi.dll", L"shcore.dll",
    L"windows.storage.dll", L"wininet.dll", L"winhttp.dll", L"urlmon.dll", L"iertutil.dll",
    L"crypt32.dll", L"bcrypt.dll", L"bcryptprimitives.dll", L"cfgmgr32.dll", L"profapi.dll",
    L"kernel.appcore.dll", L"apphelp.dll", L"dnsapi.dll", L"iphlpapi.dll", L"nsi.dll",
    L"winbox_hook.dll",
};

bool IsPlumbing(const wchar_t* name)
{
    for (const wchar_t* p : kPlumbing)
        if (_wcsicmp(p, name) == 0)
            return true;
    return false;
}

size_t ImageSize(uintptr_t base)
{
    IMAGE_DOS_HEADER dos;
    if (!WbSafeRead((const IMAGE_DOS_HEADER*)base, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE)
        return 0;
    IMAGE_NT_HEADERS nt;
    if (!WbSafeRead((const IMAGE_NT_HEADERS*)(base + dos.e_lfanew), nt) || nt.Signature != IMAGE_NT_SIGNATURE)
        return 0;
    return nt.OptionalHeader.SizeOfImage;
}

void AddLocked(uintptr_t base, size_t size, const wchar_t* name, size_t nameLen, bool system)
{
    if (!size)
        return;
    for (int i = 0; i < g_modCount; ++i)
        if (g_mods[i].base == base)
            return;
    if (g_modCount >= kMaxMods)
        return;
    ModEntry& m = g_mods[g_modCount];
    m.base = base;
    m.end = base + size;
    if (nameLen > _countof(m.name) - 1)
        nameLen = _countof(m.name) - 1;
    wmemcpy(m.name, name, nameLen);
    m.name[nameLen] = 0;
    m.plumbing = IsPlumbing(m.name);
    m.system = system;
    ++g_modCount;
}

}  // namespace

void WbModulesInit()
{
    // Called from DllMain (loader lock held) so walking the PEB module list is safe.
    PEB* peb = NtCurrentTeb()->ProcessEnvironmentBlock;
    LIST_ENTRY* head = &peb->Ldr->InMemoryOrderModuleList;
    AcquireSRWLockExclusive(&g_modLock);
    for (LIST_ENTRY* e = head->Flink; e != head; e = e->Flink) {
        auto* m = CONTAINING_RECORD(e, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
        if (!m->DllBase || !m->FullDllName.Buffer)
            continue;
        const wchar_t* full = m->FullDllName.Buffer;
        size_t len = m->FullDllName.Length / sizeof(wchar_t);
        size_t start = 0;
        for (size_t i = 0; i < len; ++i)
            if (full[i] == L'\\')
                start = i + 1;
        AddLocked((uintptr_t)m->DllBase, ImageSize((uintptr_t)m->DllBase), full + start, len - start, IsSystemPath(full, len));
    }
    ReleaseSRWLockExclusive(&g_modLock);
}

void WbModulesOnLoad(uintptr_t base, size_t size, PCUNICODE_STRING baseName, PCUNICODE_STRING fullName)
{
    wchar_t name[64], full[MAX_PATH];
    size_t n = WbSafeCopyUS(baseName, name, _countof(name));
    size_t fn = WbSafeCopyUS(fullName, full, _countof(full));
    const bool system = IsSystemPath(full, fn);
    AcquireSRWLockExclusive(&g_modLock);
    AddLocked(base, size, name, n, system);
    ReleaseSRWLockExclusive(&g_modLock);
}

void WbModulesOnUnload(uintptr_t base)
{
    AcquireSRWLockExclusive(&g_modLock);
    for (int i = 0; i < g_modCount; ++i) {
        if (g_mods[i].base == base) {
            g_mods[i] = g_mods[g_modCount - 1];
            --g_modCount;
            break;
        }
    }
    ReleaseSRWLockExclusive(&g_modLock);
}

bool WbLookupAddress(const void* addr, WbModInfo* out)
{
    const uintptr_t a = (uintptr_t)addr;
    bool found = false;
    AcquireSRWLockShared(&g_modLock);
    for (int i = 0; i < g_modCount; ++i) {
        if (a >= g_mods[i].base && a < g_mods[i].end) {
            out->base = g_mods[i].base;
            out->plumbing = g_mods[i].plumbing;
            out->system = g_mods[i].system;
            wcscpy_s(out->name, g_mods[i].name);
            found = true;
            break;
        }
    }
    ReleaseSRWLockShared(&g_modLock);
    if (found)
        return true;

    // Not in the loader list: an image that is mapped but not yet registered (mid-load) is
    // still "backed"; private memory is not.
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(addr, &mbi, sizeof(mbi)) || mbi.Type != MEM_IMAGE)
        return false;
    out->base = (uintptr_t)mbi.AllocationBase;
    out->plumbing = false;
    out->system = false;
    wchar_t mapped[MAX_PATH];
    if (K32GetMappedFileNameW(GetCurrentProcess(), mbi.AllocationBase, mapped, MAX_PATH))
        wcsncpy_s(out->name, WbBaseName(mapped), _TRUNCATE);
    else
        wcscpy_s(out->name, L"<image>");
    return true;
}

// ======================================================================= call-stack queries

// Start address of the function containing pc, following chained unwind info so that
// split (hot/cold) function bodies map to their primary entry point.
[[maybe_unused]] static uintptr_t FunctionStart(const void* pc)
{
#ifndef _WIN64
    // x86 has no unwind tables: WbInCreateProcess compares against a size window instead.
    return (uintptr_t)pc;
#else
    DWORD64 imageBase = 0;
    PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry((DWORD64)pc, &imageBase, nullptr);
    for (int i = 0; rf && i < 16; ++i) {
        if (rf->UnwindData & 1) {  // indirect entry: points at another RUNTIME_FUNCTION
            rf = (PRUNTIME_FUNCTION)(imageBase + (rf->UnwindData & ~1u));
            continue;
        }
        const BYTE* ui = (const BYTE*)(imageBase + rf->UnwindData);
        if (!((ui[0] >> 3) & UNW_FLAG_CHAININFO))
            break;
        const size_t codeSlots = ((size_t)ui[2] + 1) & ~(size_t)1;  // UNWIND_CODEs, padded to even
        rf = (PRUNTIME_FUNCTION)(ui + 4 + codeSlots * 2);
    }
    return rf ? (uintptr_t)(imageBase + rf->BeginAddress) : 0;
#endif
}

uintptr_t g_createProcessInternalW = 0;  // resolved in DllMain
uintptr_t g_createProcessInternalEnd = 0;

bool WbInCreateProcess()
{
    const uintptr_t target = g_createProcessInternalW;
    if (!target)
        return false;
    void* frames[64];
    USHORT n = RtlCaptureStackBackTrace(0, _countof(frames), frames, nullptr);
    for (USHORT i = 0; i < n; ++i)
#ifdef _WIN64
        if (FunctionStart(frames[i]) == target)
            return true;
#else
        if ((uintptr_t)frames[i] > target && (uintptr_t)frames[i] < g_createProcessInternalEnd)
            return true;  // inside CreateProcessInternalW (bounded by the next export)
#endif
    return false;
}

bool WbResolveHandle(HANDLE h, wchar_t* out, size_t cch)
{
    if (!h || h == INVALID_HANDLE_VALUE)
        return false;
    alignas(8) BYTE buf[1024];
    ULONG len = 0;
    if (!NT_SUCCESS(NtQueryObject(h, ObjectTypeInformation, buf, sizeof(buf), &len)))
        return false;
    wchar_t type[32];
    WbSafeCopyUS(&((PUBLIC_OBJECT_TYPE_INFORMATION*)buf)->TypeName, type, _countof(type));

    if (_wcsicmp(type, L"File") == 0) {
        // Never ask a file object for its name generically: on synchronous pipes that can
        // block forever. Classify first, and only query disk files.
        switch (GetFileType(h)) {
        case FILE_TYPE_CHAR:
            wcsncpy_s(out, cch, L"<console>", _TRUNCATE);
            break;
        case FILE_TYPE_PIPE:
            _snwprintf_s(out, cch, _TRUNCATE, L"<pipe h:0x%p>", h);
            break;
        case FILE_TYPE_DISK:
            if (!GetFinalPathNameByHandleW(h, out, (DWORD)cch, FILE_NAME_NORMALIZED))
                return false;
            if (wcsncmp(out, L"\\\\?\\", 4) == 0)  // "\\?\C:\x" -> NT form "\??\C:\x"
                out[1] = L'?';
            break;
        default:
            return false;
        }
    } else {
        // Directories, keys, sections, ...: ObjectNameInformation (class 1) is safe.
        if (!NT_SUCCESS(NtQueryObject(h, (OBJECT_INFORMATION_CLASS)1, buf, sizeof(buf), &len)))
            return false;
        if (!WbSafeCopyUS((PCUNICODE_STRING)buf, out, cch))
            return false;
    }
    WbHandleSet(h, out);
    return true;
}

// ======================================================================= handle table

namespace {

struct HNode {
    HANDLE   h;
    HNode*   next;
    uint32_t flags;
    wchar_t  name[300];
};

constexpr size_t kBuckets = 1024;
constexpr size_t kNodes = 4096;
HNode*  g_buckets[kBuckets];
HNode*  g_freeList = nullptr;
SRWLOCK g_hLock = SRWLOCK_INIT;
bool    g_hReady = false;

inline size_t Bucket(HANDLE h) { return ((uintptr_t)h >> 2) & (kBuckets - 1); }

}  // namespace

void WbHandlesInit()
{
    auto* pool = (HNode*)VirtualAlloc(nullptr, kNodes * sizeof(HNode), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pool)
        return;
    for (size_t i = 0; i < kNodes; ++i) {
        pool[i].next = g_freeList;
        g_freeList = &pool[i];
    }
    g_hReady = true;
}

void WbHandleSet(HANDLE h, const wchar_t* name, uint32_t flags)
{
    if (!g_hReady || !h || h == INVALID_HANDLE_VALUE)
        return;
    AcquireSRWLockExclusive(&g_hLock);
    HNode* n = g_buckets[Bucket(h)];
    while (n && n->h != h)
        n = n->next;
    if (!n && g_freeList) {
        n = g_freeList;
        g_freeList = n->next;
        n->h = h;
        n->next = g_buckets[Bucket(h)];
        g_buckets[Bucket(h)] = n;
    }
    if (n) {
        wcsncpy_s(n->name, name, _TRUNCATE);
        n->flags = flags;
    }
    ReleaseSRWLockExclusive(&g_hLock);
}

bool WbHandleGet(HANDLE h, wchar_t* out, size_t cch, uint32_t* flags)
{
    if (!g_hReady || !h)
        return false;
    bool ok = false;
    AcquireSRWLockShared(&g_hLock);
    for (HNode* n = g_buckets[Bucket(h)]; n; n = n->next) {
        if (n->h == h) {
            wcsncpy_s(out, cch, n->name, _TRUNCATE);
            if (flags)
                *flags = n->flags;
            ok = true;
            break;
        }
    }
    ReleaseSRWLockShared(&g_hLock);
    return ok;
}

void WbHandleDel(HANDLE h)
{
    if (!g_hReady || !h)
        return;
    AcquireSRWLockExclusive(&g_hLock);
    HNode** pp = &g_buckets[Bucket(h)];
    while (*pp && (*pp)->h != h)
        pp = &(*pp)->next;
    if (HNode* n = *pp) {
        *pp = n->next;
        n->next = g_freeList;
        g_freeList = n;
    }
    ReleaseSRWLockExclusive(&g_hLock);
}
