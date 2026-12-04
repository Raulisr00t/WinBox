// detours_mem.cpp - virtual memory (see detours.h).
#include "detours.h"

using namespace wbd;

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
    SIZE_T requestedSize = 0;
    WbSafeRead(RegionSize, requestedSize);
    if (WbTamperMemory("NtProtectVirtualMemory", ProcessHandle, requested, requestedSize, RET_ADDR))
        return (NTSTATUS)0xC0000022;  // STATUS_ACCESS_DENIED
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
    if (WbTamperMemory("NtWriteVirtualMemory", ProcessHandle, BaseAddress, Size, RET_ADDR))
        return (NTSTATUS)0xC0000022;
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
    if (WbTamperMemory("NtUnmapViewOfSection", ProcessHandle, BaseAddress, 1, RET_ADDR))
        return (NTSTATUS)0xC0000022;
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


// Freeing memory is not logged; it is checked so the sensor's trampolines cannot be released.
WB_HOOK(NTSTATUS, NtFreeVirtualMemory, (HANDLE ProcessHandle, PVOID* BaseAddress, PSIZE_T RegionSize, ULONG FreeType))
{
    PVOID base = nullptr;
    SIZE_T size = 0;
    WbSafeRead(BaseAddress, base);
    WbSafeRead(RegionSize, size);
    if (WbTamperMemory("NtFreeVirtualMemory", ProcessHandle, base, size, RET_ADDR))
        return (NTSTATUS)0xC0000022;
    return O_NtFreeVirtualMemory(ProcessHandle, BaseAddress, RegionSize, FreeType);
}

// ======================================================================= installation table

const WbDetourDef g_memDetours[] = {
    WB_DEF(NtAllocateVirtualMemory),
    WB_DEF(NtProtectVirtualMemory),
    WB_DEF(NtWriteVirtualMemory),
    WB_DEF(NtReadVirtualMemory),
    WB_DEF(NtMapViewOfSection),
    WB_DEF(NtUnmapViewOfSection),
    WB_DEF(NtFreeVirtualMemory),
};
const size_t g_memDetourCount = _countof(g_memDetours);
