// generic.cpp - log-only hooks for every system call without a dedicated detour.
//
// Covers every standard syscall stub of ntdll (Nt*) and win32u (NtUser*, NtGdi*, ...), except the
// few control-flow calls that never return to their caller (NtContinue, NtCallbackReturn, ...).
// Each call is counted; the first --trace-limit calls of each syscall are logged in full (with
// the first four arguments and the status), the rest only counted - a GUI message loop makes
// tens of thousands of calls. A per-syscall summary is sent when the process exits.
#include "sensor.h"
#include <wchar.h>

extern "C" void WbGenericEntry();

constexpr int kMaxGeneric = 2560;  // ~480 ntdll + ~1400 win32u stubs, with room to spare
extern "C" void* g_genericOriginal[kMaxGeneric] = {};  // trampolines, indexed by hook index
extern "C" ULONG g_genericArgc[kMaxGeneric] = {};      // x86: stack arguments (from the stub's `ret N`)

namespace {

const char*   g_genericName[kMaxGeneric];
bool          g_genericUi[kMaxGeneric];   // win32u: logged in the UI category
volatile LONG g_genericCalls[kMaxGeneric];
volatile LONG g_genericCount = 0;
SRWLOCK       g_prepareLock = SRWLOCK_INIT;

// Calls that do not return to their caller (wrapping them would leave a frame behind), and
// NtQueryVirtualMemory, which the sensor itself uses to classify every address it logs:
// tracing it re-enters the sensor while it installs its hooks and hangs the process.
const char* const kExcluded[] = {"NtContinue", "NtContinueEx", "NtCallbackReturn", "NtRaiseException",
                                 "NtQueryVirtualMemory"};

bool Excluded(const char* name)
{
    for (const char* e : kExcluded)
        if (strcmp(e, name) == 0)
            return true;
    // troubleshooting: WINBOX_SKIP_HOOKS=NtFoo,NtBar (see detours_common.cpp) applies here as well
    static char skip[2048] = "";
    static bool loaded = false;
    if (!loaded) {
        loaded = true;
        GetEnvironmentVariableA("WINBOX_SKIP_HOOKS", skip, sizeof(skip));
    }
    // entries are exact names or prefixes ending in '*' (NtUser*)
    for (const char* p = skip; *p;) {
        const char* end = strchr(p, ',');
        const size_t len = end ? (size_t)(end - p) : strlen(p);
        if (len && p[len - 1] == '*' ? strncmp(name, p, len - 1) == 0 : (strlen(name) == len && strncmp(name, p, len) == 0))
            return true;
        if (!end)
            break;
        p = end + 1;
    }
    return false;
}

}  // namespace

// Called by WbGenericEntry after the real call.
extern "C" void WbGenericLog(ULONG index, NTSTATUS status, const ULONG_PTR* args, void* ret)
{
    if (index >= (ULONG)g_genericCount)
        return;
    WbGuard g;  // the sensor's own calls are neither counted nor logged
    if (!g)
        return;
    const LONG n = InterlockedIncrement(&g_genericCalls[index]);
    // Shellcode calling ntdll directly: the stub's return address is in private memory.
    WbModInfo mi;
    const bool unbacked = ret && !WbLookupAddress(ret, &mi) && !WbInTrustedRegion(ret);
    if (g_cfg.traceLimit && n > (LONG)g_cfg.traceLimit && !unbacked)
        return;  // counted only (see WbGenericSummary)
    if (unbacked) {  // once per call site
        static uintptr_t seen[256];
        static volatile LONG seenCount = 0;
        static SRWLOCK seenLock = SRWLOCK_INIT;
        bool fresh = true;
        AcquireSRWLockExclusive(&seenLock);
        for (LONG i = 0; i < seenCount && fresh; ++i)
            fresh = seen[i] != (uintptr_t)ret;
        if (fresh && seenCount < (LONG)_countof(seen))
            seen[seenCount++] = (uintptr_t)ret;
        ReleaseSRWLockExclusive(&seenLock);
        if (!fresh && g_cfg.traceLimit && n > (LONG)g_cfg.traceLimit)
            return;
    }
    WbEv ev;
    ev.Begin(g_genericName[index], g_genericUi[index] ? WB_CAT_UI : WB_CAT_SYS, status, ret, false);  // no stack walk
    ev.e.flags |= WB_F_TRACE;
    ev.Add(L"a1=0x%llx a2=0x%llx a3=0x%llx a4=0x%llx", (unsigned long long)args[0], (unsigned long long)args[1],
           (unsigned long long)args[2], (unsigned long long)args[3]);
    if (unbacked) {
        ev.e.flags &= ~WB_F_TRACE;
        ev.Flag(WB_F_SUSPICIOUS, L"syscall made on behalf of unbacked code", "T1620");
    } else if (g_cfg.traceLimit && n == (LONG)g_cfg.traceLimit) {
        ev.Add(L" [trace limit reached: further calls are only counted]");
    }
    ev.Send();
    if (unbacked) {
        wchar_t file[260];
        WbDumpRegion(ret, "code making syscalls from private memory", file, _countof(file));
    }
}

// Prepares log-only hooks for every standard syscall stub of `module` not already taken.
static int PrepareIn(HMODULE module, bool ui)
{
    if (!module)
        return 0;
    AcquireSRWLockExclusive(&g_prepareLock);
    // thunks: one region per module (a region in use is never made writable again)
    const int first = g_genericCount;
    BYTE* thunks = (BYTE*)VirtualAlloc(nullptr, (size_t)(kMaxGeneric - first) * 32, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!thunks) {
        ReleaseSRWLockExclusive(&g_prepareLock);
        return 0;
    }
    WbOwnRegion(thunks);
    WbProtectRegion(thunks, (size_t)(kMaxGeneric - first) * 32);
    const uintptr_t base = (uintptr_t)module;
    auto* nt = WbNt(base);
    auto* exp = (IMAGE_EXPORT_DIRECTORY*)(base + nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
    auto* names = (DWORD*)(base + exp->AddressOfNames);
    int added = 0;
    for (DWORD i = 0; i < exp->NumberOfNames && g_genericCount < kMaxGeneric; ++i) {
        const char* name = (const char*)(base + names[i]);
        if (name[0] != 'N' || name[1] != 't' || Excluded(name))
            continue;
        const int index = g_genericCount;
        BYTE* t = thunks + (size_t)(index - first) * 32;
        WbEmitIndexThunk(t, (UINT32)index, (const void*)&WbGenericEntry);
#ifndef _WIN64
        {
            const BYTE* stub = (const BYTE*)GetProcAddress(module, name);
            BYTE b[15] = {};
            // generic hooks need the standard shape: the argument count comes from its `ret N`
            if (!stub || !WbSafeCopy(b, stub, sizeof(b)) || b[5] != 0xBA || b[10] != 0xFF || (b[12] != 0xC2 && b[12] != 0xC3))
                continue;
            g_genericArgc[index] = b[12] == 0xC2 ? (ULONG)(*(USHORT*)(b + 13) / 4) : 0;
        }
#endif
        // Fails for stubs that are already prepared (dedicated detours) or non-standard ones.
        if (WbHookPrepareIn(module, name, t, &g_genericOriginal[index])) {
            g_genericName[index] = name;
            g_genericUi[index] = ui;
            InterlockedIncrement(&g_genericCount);
            ++added;
        }
    }
    DWORD old;
    VirtualProtect(thunks, (size_t)(kMaxGeneric - first) * 32, PAGE_EXECUTE_READ, &old);
    FlushInstructionCache(GetCurrentProcess(), thunks, (size_t)(kMaxGeneric - first) * 32);
    ReleaseSRWLockExclusive(&g_prepareLock);
    return added;
}

int WbPrepareGenericHooks()
{
    return PrepareIn(GetModuleHandleW(L"ntdll.dll"), false);
}

// win32u: called once it is loaded (prepare + commit).
int WbGenericHooksForWin32u(HMODULE win32u)
{
    if (!(g_cfg.flags & WB_CFG_TRACE_ALL))
        return 0;
    const int n = PrepareIn(win32u, true);
    WbHookCommit();
    return n;
}

// One summary event per process: how often each traced syscall was called.
void WbGenericSummary()
{
    const LONG count = g_genericCount;
    if (!count)
        return;
    // top 15 by call count (selection, no heap)
    int top[15];
    int nTop = 0;
    unsigned long long total = 0;
    int used = 0;
    for (LONG i = 0; i < count; ++i) {
        const LONG c = g_genericCalls[i];
        if (!c)
            continue;
        total += (unsigned long long)c;
        ++used;
        int pos = nTop;
        while (pos > 0 && g_genericCalls[top[pos - 1]] < c)
            --pos;
        if (pos >= (int)_countof(top))
            continue;
        if (nTop < (int)_countof(top))
            ++nTop;
        for (int k = nTop - 1; k > pos; --k)
            top[k] = top[k - 1];
        top[pos] = (int)i;
    }
    WbEv ev;
    ev.Begin("Trace.Summary", WB_CAT_SYS, 0, nullptr);
    ev.Add(L"%llu calls to %d different traced syscalls (%ld hooked); most frequent:", total, used, count);
    for (int k = 0; k < nTop; ++k)
        ev.Add(L" %hs x%ld", g_genericName[top[k]], g_genericCalls[top[k]]);
    ev.Send();
}
