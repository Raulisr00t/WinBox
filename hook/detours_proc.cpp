// detours_proc.cpp - processes, threads, sections, transactions, legacy process creation (see detours.h).
#include "detours.h"

using namespace wbd;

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
    if (WbTamperThread("NtQueueApcThread", ThreadHandle, RET_ADDR))
        return (NTSTATUS)0xC0000022;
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
    if (WbTamperThread("NtSetContextThread", ThreadHandle, RET_ADDR))
        return (NTSTATUS)0xC0000022;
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


// The sensor's own threads may not be stopped by the program (not logged otherwise: the generic
// trace covers them when it is on).
WB_HOOK(NTSTATUS, NtSuspendThread, (HANDLE ThreadHandle, PULONG PreviousSuspendCount))
{
    if (WbTamperThread("NtSuspendThread", ThreadHandle, RET_ADDR))
        return (NTSTATUS)0xC0000022;
    return O_NtSuspendThread(ThreadHandle, PreviousSuspendCount);
}

WB_HOOK(NTSTATUS, NtTerminateThread, (HANDLE ThreadHandle, NTSTATUS ExitStatus))
{
    if (WbTamperThread("NtTerminateThread", ThreadHandle, RET_ADDR))
        return (NTSTATUS)0xC0000022;
    return O_NtTerminateThread(ThreadHandle, ExitStatus);
}

// ======================================================================= installation table

const WbDetourDef g_procDetours[] = {
    WB_DEF(NtCreateUserProcess),
    WB_DEF(NtResumeThread),
    WB_DEF(NtOpenProcess),
    WB_DEF(NtTerminateProcess),
    WB_DEF(NtCreateThreadEx),
    WB_DEF(NtQueueApcThread),
    WB_DEF(NtSetContextThread),
    WB_DEF(NtSetInformationThread),
    WB_DEF(NtSuspendThread),
    WB_DEF(NtTerminateThread),
    WB_DEF(NtCreateTransaction),
    WB_DEF(NtCreateSection),
    WB_DEF(NtOpenSection),
    WB_DEF(NtCreateProcessEx),
};
const size_t g_procDetourCount = _countof(g_procDetours);
