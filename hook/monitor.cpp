// monitor.cpp - detection of syscalls that bypass ntdll, and of hook tampering.
//
// Instrumentation callback (ProcessInstrumentationCallback): runs on every kernel -> user
// return with the resume address.
//   * resume address outside ntdll / win32u, right after a `syscall` instruction
//       -> the program executed its own syscall instruction ("direct syscall")
//   * resume address inside an ntdll stub, but that stub's return address (top of the user
//     stack) lies in private, non-image memory
//       -> a syscall issued on behalf of shellcode / unbacked code
// Watchdog thread: verifies once a second that the ntdll stub patches are intact (unhooking),
// restores them, and re-arms the instrumentation callback.
#include "sensor.h"
#include <wchar.h>

extern "C" void WbInstrumentationThunk();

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
thread_local int t_inCallback = 0;

// Each distinct site is reported once.
uintptr_t g_reported[256];
volatile LONG g_reportedCount = 0;
SRWLOCK g_reportLock = SRWLOCK_INIT;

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

Range TextSection(HMODULE m)
{
    Range r;
    if (!m)
        return r;
    auto* dos = (IMAGE_DOS_HEADER*)m;
    auto* nt = (IMAGE_NT_HEADERS64*)((BYTE*)m + dos->e_lfanew);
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

void Report(const char* api, uintptr_t site, uintptr_t returnTo, const char* syscall, bool directSyscall)
{
    WbEv ev;
    ev.Begin(api, WB_CAT_SYS, 0, (void*)(returnTo ? returnTo : site));
    ev.e.flags |= WB_F_SUSPICIOUS | WB_F_PRECALL;
    WbModInfo mi;
    const bool backed = WbLookupAddress((void*)(directSyscall ? site : returnTo), &mi);
    if (!backed)
        ev.e.flags |= WB_F_UNBACKED;
    if (directSyscall) {
        ev.Add(L"syscall instruction executed at ");
        Describe(ev, site - 2);
        if (syscall)
            ev.Add(L" (%hs)", syscall);
        ev.Add(L" [direct syscall: ntdll bypassed]");
    } else {
        ev.Add(L"%hs returned to ", syscall ? syscall : "syscall");
        Describe(ev, returnTo);
        ev.Add(L" [syscall made on behalf of unbacked code]");
    }
    ev.Send();
}

}  // namespace

// Called from WbInstrumentationThunk on every kernel -> user transition. Keep it cheap.
extern "C" void WbInstrumentationHandler(uintptr_t resume, uintptr_t* userRsp)
{
    if (!g_monitorActive || !WbTlsReady() || t_inCallback)
        return;
    t_inCallback = 1;

    if (g_ntdllText.contains(resume)) {
        // Return from an ntdll stub's syscall: resume points at the stub's `ret`.
        const BYTE* p = (const BYTE*)resume;
        if (p[0] == 0xC3 && p[-2] == 0x0F && p[-1] == 0x05) {
            uintptr_t returnTo = 0;
            if (WbSafeRead((const uintptr_t*)userRsp, returnTo) && returnTo) {
                WbModInfo mi;
                if (!WbLookupAddress((void*)returnTo, &mi) && FirstReport(returnTo))
                    Report("Syscall.FromUnbacked", resume, returnTo, NameForStub(resume - 0x14), false);
            }
        }
    } else if (!g_win32uText.contains(resume)) {
        BYTE before[12];
        if (WbSafeCopy(before, (const BYTE*)resume - 12, sizeof(before)) && before[10] == 0x0F && before[11] == 0x05 &&
            FirstReport(resume)) {
            // `mov r10, rcx ; mov eax, SSN ; syscall` - name the syscall when the classic stub shape is there
            const char* name = nullptr;
            if (before[2] == 0x4C && before[3] == 0x8B && before[4] == 0xD1 && before[5] == 0xB8)
                name = NameForSsn(*(DWORD*)(before + 6));
            Report("Syscall.Direct", resume, 0, name, true);
        }
    }
    t_inCallback = 0;
}

void WbSyscallTableInit()
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    g_ntdllText = TextSection(ntdll);
    const uintptr_t base = (uintptr_t)ntdll;
    auto* nt = (IMAGE_NT_HEADERS64*)(base + ((IMAGE_DOS_HEADER*)base)->e_lfanew);
    auto* exp = (IMAGE_EXPORT_DIRECTORY*)(base + nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
    auto* names = (DWORD*)(base + exp->AddressOfNames);
    auto* ords = (WORD*)(base + exp->AddressOfNameOrdinals);
    auto* funcs = (DWORD*)(base + exp->AddressOfFunctions);
    for (DWORD i = 0; i < exp->NumberOfNames && g_nameCount < (int)_countof(g_names); ++i) {
        const char* name = (const char*)(base + names[i]);
        if (name[0] != 'N' || name[1] != 't')
            continue;
        const BYTE* stub = (const BYTE*)(base + funcs[ords[i]]);
        if (stub[0] == 0x4C && stub[1] == 0x8B && stub[2] == 0xD1 && stub[3] == 0xB8)
            g_names[g_nameCount++] = {(uintptr_t)stub, *(const DWORD*)(stub + 4), name};
    }
}

const char* WbSyscallNameForStub(const void* stub) { return NameForStub((uintptr_t)stub); }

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

static void OnTampered(const char* name)
{
    WbEv ev;
    ev.Begin("Hook.Tampered", WB_CAT_SYS, 0, nullptr);
    ev.e.flags |= WB_F_SUSPICIOUS | WB_F_PRECALL;
    ev.Add(L"%hs: ntdll stub was overwritten (unhooking) - hook restored", name);
    ev.Send();
}

static DWORD WINAPI Watchdog(LPVOID)
{
    WbEnterForce();  // this thread's own syscalls are never logged
    for (;;) {
        Sleep(1000);
        WbHookVerify(OnTampered);
        if (g_cfg.flags & WB_CFG_SYSCALL_MONITOR)
            ArmCallback();
    }
}

void WbSyscallMonitorInit()
{
    g_win32uText = TextSection(GetModuleHandleW(L"win32u.dll"));
    if (g_cfg.flags & WB_CFG_SYSCALL_MONITOR) {
        g_monitorActive = 1;
        WbEnterForce();  // our own NtSetInformationProcess detour must let this one through
        NTSTATUS st = ArmCallback();
        WbLeave();
        if (!NT_SUCCESS(st)) {
            g_monitorActive = 0;
            WbInfo(L"syscall monitor unavailable (NtSetInformationProcess 0x%08X)", (unsigned)st);
        } else {
            WbInfo(L"syscall monitor active (%d syscalls named)", g_nameCount);
        }
    }
    if (HANDLE t = CreateThread(nullptr, 0, Watchdog, nullptr, 0, nullptr))
        CloseHandle(t);
}

void WbSyscallMonitorOnModule(const wchar_t* baseName, HMODULE module)
{
    if (_wcsicmp(baseName, L"win32u.dll") == 0)
        g_win32uText = TextSection(module);
}
