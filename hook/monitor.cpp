// monitor.cpp - detection of syscalls that bypass the hooks, and of tampering with the sensor.
//
// Instrumentation callback (ProcessInstrumentationCallback): runs on every kernel -> user
// return with the resume address.
//   * resume address outside ntdll / win32u, right after a `syscall` instruction
//       -> the program executed its own syscall instruction ("direct syscall")
//   * resume address right after the `syscall` of a stub WE hooked, while the stub's return
//     address (top of the user stack) is not inside the sensor
//       -> someone jumped straight to that stub's syscall instruction with their own SSN
//          ("indirect syscall": SysWhispers3, HellsHall, ...). Our own trampolines always
//          return into the sensor, so this rule has no false positives from normal calls.
//   * resume address inside an unhooked ntdll stub whose return address lies in private,
//     non-image memory
//       -> a syscall issued on behalf of shellcode / unbacked code
// Watchdog thread (once a second):
//   * verifies the stub patches (unhooking) and restores them,
//   * checks that the callback ran at all since the last check: the watchdog's own Sleep()
//     returns through it, so silence means the callback was removed or replaced by a direct
//     NtSetInformationProcess - reported, then re-armed,
//   * dumps memory that the callback asked for (dumping from inside the callback itself could
//     run at a point where the interrupted thread holds locks).
#include "sensor.h"
#include <wchar.h>

//
// x86 (WoW64) build: there is no instrumentation callback for 32-bit code. Instead every syscall
// passes the gate in front of wow64cpu's far jump to 64-bit mode (gate32.asm); a caller outside
// ntdll / win32u is a direct syscall. The watchdog re-checks that the gate is still in place and
// that ntdll!Wow64Transition / fs:[0C0h] still lead to it. A program doing its own far jump to
// 64-bit code ("Heaven's Gate") skips the gate; the controller's exit scan looks for that code.
#ifdef _WIN64
extern "C" void WbInstrumentationThunk();
#else
extern "C" void WbGate32();
extern "C" {
uintptr_t     g_gateLo1 = 0, g_gateHi1 = 0, g_gateLo2 = 0, g_gateHi2 = 0;
uintptr_t     g_gateSelfLo = 0, g_gateSelfHi = 0;  // the sensor's image: callers of hooked stubs
void*         g_gateContinue = nullptr;  // copy of the original far jump
volatile LONG g_gateTicks = 0;
}
#endif

namespace {

struct Range {
    uintptr_t start = 0, end = 0;
    bool contains(uintptr_t a) const { return a >= start && a < end; }
};
Range g_ntdllText, g_win32uText;

// SSN / stub address -> name, built from ntdll before our hooks patch it.
struct SyscallName {
    uintptr_t   stub;
    DWORD       ssn;
    const char* name;  // points into ntdll's export name table
};
SyscallName g_names[1024];
int         g_nameCount = 0;

volatile LONG g_monitorActive = 0;
volatile LONG g_icTicks = 0;      // incremented on every callback invocation (heartbeat)
thread_local int t_inCallback = 0;

// Each distinct site is reported once.
uintptr_t g_reported[256];
volatile LONG g_reportedCount = 0;
SRWLOCK g_reportLock = SRWLOCK_INIT;

// Addresses the callback wants dumped, processed by the watchdog.
uintptr_t     g_dumpQueue[32];
const char*   g_dumpReason[32];
volatile LONG g_dumpCount = 0;
SRWLOCK       g_dumpLock = SRWLOCK_INIT;

bool FirstReport(uintptr_t key)
{
    bool fresh = true;
    AcquireSRWLockExclusive(&g_reportLock);
    for (LONG i = 0; i < g_reportedCount; ++i)
        if (g_reported[i] == key)
            fresh = false;
    if (fresh && g_reportedCount < (LONG)_countof(g_reported))
        g_reported[g_reportedCount++] = key;
    else if (fresh)
        fresh = false;  // table full: stay quiet rather than flood
    ReleaseSRWLockExclusive(&g_reportLock);
    return fresh;
}

void QueueDump(uintptr_t addr, const char* reason)
{
    if (!(g_cfg.flags & WB_CFG_DUMPS))
        return;
    AcquireSRWLockExclusive(&g_dumpLock);
    if (g_dumpCount < (LONG)_countof(g_dumpQueue)) {
        g_dumpQueue[g_dumpCount] = addr;
        g_dumpReason[g_dumpCount] = reason;
        ++g_dumpCount;
    }
    ReleaseSRWLockExclusive(&g_dumpLock);
}

Range TextSection(HMODULE m)
{
    Range r;
    if (!m)
        return r;
    auto* dos = (IMAGE_DOS_HEADER*)m;
    auto* nt = (IMAGE_NT_HEADERS*)((BYTE*)m + dos->e_lfanew);
    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec)
        if (memcmp(sec->Name, ".text", 5) == 0) {
            r.start = (uintptr_t)m + sec->VirtualAddress;
            r.end = r.start + sec->Misc.VirtualSize;
        }
    return r;
}

const char* NameForStub(uintptr_t stub)
{
    for (int i = 0; i < g_nameCount; ++i)
        if (g_names[i].stub == stub)
            return g_names[i].name;
    return nullptr;
}

const char* NameForSsn(DWORD ssn)
{
    for (int i = 0; i < g_nameCount; ++i)
        if (g_names[i].ssn == ssn)
            return g_names[i].name;
    return nullptr;
}

void Describe(WbEv& ev, uintptr_t addr)
{
    WbModInfo mi;
    if (WbLookupAddress((void*)addr, &mi))
        ev.Add(L"%ls+0x%llx", mi.name, (unsigned long long)(addr - mi.base));
    else
        ev.Add(L"private memory 0x%p", (void*)addr);
}

enum class Kind { Direct, Indirect, FromUnbacked, Gate };

// `ssnName`: x86 only - the service the caller really asked for, when it differs from the stub's.
void Report(Kind kind, uintptr_t site, uintptr_t returnTo, const char* syscall, const char* ssnName = nullptr)
{
    const char* api = kind == Kind::Direct || kind == Kind::Gate ? "Syscall.Direct" : kind == Kind::Indirect ? "Syscall.Indirect" : "Syscall.FromUnbacked";
    WbEv ev;
    ev.Begin(api, WB_CAT_SYS, 0, (void*)(returnTo ? returnTo : site));
    ev.e.flags |= WB_F_SUSPICIOUS | WB_F_PRECALL;
    WbModInfo mi;
    const uintptr_t codeAt = kind == Kind::Direct || kind == Kind::Gate ? site : returnTo;
    const bool backed = WbLookupAddress((void*)codeAt, &mi);
    if (!backed)
        ev.e.flags |= WB_F_UNBACKED;
    switch (kind) {
    case Kind::Direct:
        ev.Add(L"syscall instruction executed at ");
        Describe(ev, site - 2);
        if (syscall)
            ev.Add(L" (%hs)", syscall);
        ev.Flag(0, L"direct syscall: ntdll bypassed", "T1106,T1562.001");
        break;
    case Kind::Gate:
        ev.Add(L"64-bit syscall gate entered from ");
        Describe(ev, site);
        if (syscall)
            ev.Add(L" (%hs)", syscall);
        ev.Flag(0, L"direct syscall (WoW64 gate): ntdll bypassed", "T1106,T1562.001");
        break;
    case Kind::Indirect:
        if (ssnName)
            ev.Add(L"jumped into the tail of %hs with the service number of %hs, returning to ", syscall ? syscall : "a stub", ssnName);
        else
            ev.Add(L"jumped to the syscall instruction of hooked %hs, returning to ", syscall ? syscall : "stub");
        Describe(ev, returnTo);
        ev.Flag(0, L"indirect syscall: hook bypassed", "T1106,T1562.001");
        break;
    case Kind::FromUnbacked:
        ev.Add(L"%hs returned to ", syscall ? syscall : "syscall");
        Describe(ev, returnTo);
        ev.Flag(0, L"syscall made on behalf of unbacked code", "T1620");
        break;
    }
    // Dump right away: shellcode is often freed moments later. This runs inside the callback on
    // the thread that just made the syscall (its own shellcode context), and t_inCallback keeps
    // the capture's own syscalls from re-entering.
    if (!backed) {
        wchar_t file[260];
        if (WbDumpRegion((const void*)codeAt, kind == Kind::Direct || kind == Kind::Gate ? "direct syscall site" : "code making syscalls from private memory",
                         file, _countof(file)))
            ev.Flag(WB_F_EVIDENCE, file);
    }
    ev.Send();
}

}  // namespace

#ifdef _WIN64
// Called from WbInstrumentationThunk on every kernel -> user transition. Keep it cheap.
extern "C" void WbInstrumentationHandler(uintptr_t resume, uintptr_t* userRsp)
{
    ++g_icTicks;
    if (!g_monitorActive || !WbTlsReady() || t_inCallback)
        return;
    t_inCallback = 1;

    if (g_ntdllText.contains(resume) || g_win32uText.contains(resume)) {
        // Return from a stub's syscall: resume points at the stub's `ret` (+0x14), or at the
        // `ret` after `int 2Eh` (+0x17).
        const BYTE* p = (const BYTE*)resume;
        uintptr_t stub = 0;
        if (p[0] == 0xC3 && p[-2] == 0x0F && p[-1] == 0x05)
            stub = resume - 0x14;
        else if (p[0] == 0xC3 && p[-2] == 0xCD && p[-1] == 0x2E)
            stub = resume - 0x17;
        uintptr_t returnTo = 0;
        if (stub && WbSafeRead((const uintptr_t*)userRsp, returnTo) && returnTo) {
            if (WbHookIsHookedStub(stub)) {
                // our trampolines always return into the sensor
                if (!WbIsSelf(returnTo) && FirstReport(returnTo))
                    Report(Kind::Indirect, resume, returnTo, NameForStub(stub));
            } else if (g_ntdllText.contains(resume)) {
                WbModInfo mi;
                if (!WbLookupAddress((void*)returnTo, &mi) && !WbInTrustedRegion((void*)returnTo) && FirstReport(returnTo))
                    Report(Kind::FromUnbacked, resume, returnTo, NameForStub(stub));
            }
        }
    } else {
        BYTE before[12];
        if (WbSafeCopy(before, (const BYTE*)resume - 12, sizeof(before)) && before[10] == 0x0F && before[11] == 0x05 &&
            !WbInTrustedRegion((void*)resume) && FirstReport(resume)) {
            // `mov r10, rcx ; mov eax, SSN ; syscall` - name the syscall when the classic stub shape is there
            const char* name = nullptr;
            if (before[2] == 0x4C && before[3] == 0x8B && before[4] == 0xD1 && before[5] == 0xB8)
                name = NameForSsn(*(DWORD*)(before + 6));
            Report(Kind::Direct, resume, 0, name);
        }
    }
    t_inCallback = 0;
}
#else
// Called by WbGate32 when the gate's caller is not ntdll / win32u code.
extern "C" void WbGateHandler(uintptr_t returnTo, ULONG eax)
{
    if (!g_monitorActive || !WbTlsReady() || t_inCallback || WbInTrustedRegion((void*)returnTo))
        return;
    WbModInfo mi;
    if (WbLookupAddress((void*)returnTo, &mi) && mi.system)
        return;  // Windows' own DLLs (kernelbase's process-creation path) use the gate directly
    t_inCallback = 1;
    if (FirstReport(returnTo))
        Report(Kind::Gate, returnTo, 0, NameForSsn(eax));
    t_inCallback = 0;
}

// Called by WbGate32 when a system stub was entered past its start: its service number is not the
// one in eax, or it is hooked and its caller is not the sensor (see gate32.asm).
extern "C" void WbGateIndirect(uintptr_t stubReturn, uintptr_t returnTo, ULONG eax)
{
    if (!g_monitorActive || !WbTlsReady() || t_inCallback || WbIsSelf(returnTo))
        return;
    t_inCallback = 1;
    if (!WbInTrustedRegion((void*)returnTo) && FirstReport(returnTo)) {
        const uintptr_t stub = stubReturn - 12;
        const char* stubName = NameForStub(stub);
        const char* asked = NameForSsn(eax);
        const bool borrowed = asked && (!stubName || strcmp(asked, stubName) != 0);
        Report(Kind::Indirect, stubReturn, returnTo, stubName, borrowed ? asked : nullptr);
    }
    t_inCallback = 0;
}
#endif

void WbSyscallTableInit()
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    g_ntdllText = TextSection(ntdll);
    const uintptr_t base = (uintptr_t)ntdll;
    auto* nt = (IMAGE_NT_HEADERS*)(base + ((IMAGE_DOS_HEADER*)base)->e_lfanew);
    auto* exp = (IMAGE_EXPORT_DIRECTORY*)(base + nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
    auto* names = (DWORD*)(base + exp->AddressOfNames);
    auto* ords = (WORD*)(base + exp->AddressOfNameOrdinals);
    auto* funcs = (DWORD*)(base + exp->AddressOfFunctions);
    for (DWORD i = 0; i < exp->NumberOfNames && g_nameCount < (int)_countof(g_names); ++i) {
        const char* name = (const char*)(base + names[i]);
        if (name[0] != 'N' || name[1] != 't')
            continue;
        const BYTE* stub = (const BYTE*)(base + funcs[ords[i]]);
#ifdef _WIN64
        if (stub[0] == 0x4C && stub[1] == 0x8B && stub[2] == 0xD1 && stub[3] == 0xB8)
            g_names[g_nameCount++] = {(uintptr_t)stub, *(const DWORD*)(stub + 4), name};
#else
        if (stub[0] == 0xB8)
            g_names[g_nameCount++] = {(uintptr_t)stub, *(const DWORD*)(stub + 1), name};
#endif
    }
}

const char* WbSyscallNameForStub(const void* stub) { return NameForStub((uintptr_t)stub); }

#ifndef _WIN64
// The far jump ntdll!Wow64Transition points at: EA <offset32> 33 00  (jmp 0033:offset).
static BYTE*  g_gateSite = nullptr;
static UINT64 g_gatePatch = 0;
static void** g_wow64Transition = nullptr;

static bool WriteGate()
{
    DWORD old;
    if (!VirtualProtect(g_gateSite, 8, PAGE_EXECUTE_READWRITE, &old))
        return false;
    InterlockedExchange64((volatile LONG64*)g_gateSite, (LONG64)g_gatePatch);
    VirtualProtect(g_gateSite, 8, old, &old);
    FlushInstructionCache(GetCurrentProcess(), g_gateSite, 8);
    return true;
}

static NTSTATUS ArmCallback()
{
    if (g_gateSite)  // re-arm: restore the patch
        return WriteGate() ? 0 : (NTSTATUS)0xC0000022;
    g_wow64Transition = (void**)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "Wow64Transition");
    if (!g_wow64Transition || !*g_wow64Transition)
        return (NTSTATUS)0xC0000034;
    BYTE* site = (BYTE*)*g_wow64Transition;
    BYTE orig[8];
    if (!WbSafeCopy(orig, site, 8) || orig[0] != 0xEA || orig[5] != 0x33 || orig[6] != 0x00 || ((uintptr_t)site & 7))
        return (NTSTATUS)0xC00000BB;  // unknown gate shape: not supported
    BYTE* copy = (BYTE*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!copy)
        return (NTSTATUS)0xC0000017;
    memcpy(copy, orig, 7);  // jmp far 0033:offset - absolute, runs from anywhere
    DWORD old;
    VirtualProtect(copy, 4096, PAGE_EXECUTE_READ, &old);
    WbOwnRegion(copy);
    WbProtectRegion(copy, 4096);
    g_gateContinue = copy;
    g_ntdllText = TextSection(GetModuleHandleW(L"ntdll.dll"));
    g_gateLo1 = g_ntdllText.start;
    g_gateHi1 = g_ntdllText.end;
    g_gateLo2 = g_win32uText.start;
    g_gateHi2 = g_win32uText.end;
    g_gateSelfLo = (uintptr_t)g_self;
    g_gateSelfHi = g_selfEnd;
    BYTE patch[8];
    memcpy(patch, orig, 8);
    patch[0] = 0xE9;
    *(INT32*)(patch + 1) = (INT32)((intptr_t)&WbGate32 - ((intptr_t)site + 5));
    memcpy(&g_gatePatch, patch, 8);
    g_gateSite = site;
    WbOwnRegion(site);  // a patch site, not an allocation: the exit scan excludes these 8 bytes
    return WriteGate() ? 0 : (NTSTATUS)0xC0000022;
}

// Still armed? The patch, and both ways 32-bit code finds the gate.
static bool GateIntact()
{
    UINT64 now = 0;
    return WbSafeCopy(&now, g_gateSite, 8) && now == g_gatePatch && *g_wow64Transition == g_gateSite &&
           (BYTE*)__readfsdword(0xC0) == g_gateSite;
}
#else
static NTSTATUS ArmCallback()
{
    typedef NTSTATUS(NTAPI * SetInfo_t)(HANDLE, ULONG, PVOID, ULONG);
    static SetInfo_t setInfo = (SetInfo_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSetInformationProcess");
    struct {
        ULONG Version;
        ULONG Reserved;
        PVOID Callback;
    } info{0, 0, (PVOID)WbInstrumentationThunk};
    // Called with the guard held, so our own NtSetInformationProcess detour lets it through.
    return setInfo ? setInfo(GetCurrentProcess(), 40 /*ProcessInstrumentationCallback*/, &info, sizeof(info))
                   : (NTSTATUS)0xC0000002;
}
#endif

static void OnTampered(const char* name)
{
    WbEv ev;
    ev.Begin("Hook.Tampered", WB_CAT_SYS, 0, nullptr);
    ev.e.flags |= WB_F_PRECALL;
    ev.Add(L"%hs: syscall stub was overwritten (unhooking) - hook restored", name);
    ev.Flag(WB_F_SUSPICIOUS, nullptr, "T1562.001");
    ev.Send();
}

static void OnExportTampered(const char* name, const wchar_t* module)
{
    WbEv ev;
    ev.Begin("Hook.Tampered", WB_CAT_SYS, 0, nullptr);
    ev.e.flags |= WB_F_PRECALL;
    ev.Add(L"%ls!%hs: overwritten - restored", module, name);
    if (_wcsicmp(module, L"amsi.dll") == 0)
        ev.Flag(WB_F_SUSPICIOUS, L"AMSI bypass", "T1562.001");
    else
        ev.Flag(WB_F_SUSPICIOUS, L"monitored API patched", "T1562.001");
    ev.Send();
}

static DWORD WINAPI Watchdog(LPVOID)
{
    WbEnterForce();  // this thread's own syscalls are never logged
    bool reportedBlind = false;
    for (;;) {
        const LONG before = g_icTicks;
        Sleep(1000);
        WbHookVerify(OnTampered);
        WbExportStubsVerify(OnExportTampered);
        WbOwnRegionsPublish();  // JIT / self-patching regions found since the last round
        if (g_monitorActive) {
            // The return from our own Sleep passes through the callback. No tick at all means
            // the process's instrumentation callback is no longer ours.
#ifdef _WIN64
            const bool blind = g_icTicks == before;
#else
            (void)before;
            const bool blind = !GateIntact();
            if (blind && *g_wow64Transition != g_gateSite) {  // pointed elsewhere: back to the gated jump
                DWORD old;
                if (VirtualProtect(g_wow64Transition, sizeof(void*), PAGE_READWRITE, &old)) {
                    *g_wow64Transition = g_gateSite;
                    VirtualProtect(g_wow64Transition, sizeof(void*), old, &old);
                }
            }
#endif
            if (blind && !reportedBlind) {
                reportedBlind = true;
                WbEv ev;
                ev.Begin("Monitor.CallbackRemoved", WB_CAT_SYS, 0, nullptr);
                ev.e.flags |= WB_F_PRECALL;
#ifdef _WIN64
                ev.Add(L"the instrumentation callback was removed or replaced (direct NtSetInformationProcess?) - re-armed");
#else
                ev.Add(L"the WoW64 syscall gate was restored or redirected (Wow64Transition / fs:[0xC0] patched) - re-armed");
#endif
                ev.Flag(WB_F_SUSPICIOUS, L"anti-monitoring", "T1562.001");
                ev.Send();
            }
            ArmCallback();
        }
        // dumps requested by the callback
        uintptr_t addr[_countof(g_dumpQueue)];
        const char* reason[_countof(g_dumpQueue)];
        LONG n;
        AcquireSRWLockExclusive(&g_dumpLock);
        n = g_dumpCount;
        memcpy(addr, g_dumpQueue, sizeof(uintptr_t) * n);
        memcpy(reason, g_dumpReason, sizeof(char*) * n);
        g_dumpCount = 0;
        ReleaseSRWLockExclusive(&g_dumpLock);
        for (LONG i = 0; i < n; ++i)
            WbDumpRegion((const void*)addr[i], reason[i]);
    }
}

void WbSyscallMonitorInit()
{
    g_win32uText = TextSection(GetModuleHandleW(L"win32u.dll"));
    if (g_cfg.flags & WB_CFG_SYSCALL_MONITOR) {
        g_monitorActive = 1;
        NTSTATUS st = ArmCallback();  // caller holds the guard: our detour lets it through
        if (!NT_SUCCESS(st)) {
            g_monitorActive = 0;
            WbInfo(L"syscall monitor unavailable (NtSetInformationProcess 0x%08X)", (unsigned)st);
        } else {
            WbInfo(L"syscall monitor active (%d syscalls named)", g_nameCount);
        }
    }
    if (HANDLE t = CreateThread(nullptr, 0, Watchdog, nullptr, 0, nullptr)) {
        WbProtectThread(t);
        CloseHandle(t);
    }
}

void WbSyscallMonitorOnModule(const wchar_t* baseName, HMODULE module)
{
    if (_wcsicmp(baseName, L"win32u.dll") == 0) {
        g_win32uText = TextSection(module);
#ifndef _WIN64
        g_gateLo2 = g_win32uText.start;
        g_gateHi2 = g_win32uText.end;
#endif
    }
}
