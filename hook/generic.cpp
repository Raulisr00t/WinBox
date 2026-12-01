// generic.cpp - log-only hooks for every Nt* syscall without a dedicated detour.
#include "sensor.h"
#include <wchar.h>

extern "C" void WbGenericEntry();

constexpr int kMaxGeneric = 768;
extern "C" void* g_genericOriginal[kMaxGeneric] = {};  // trampolines, indexed by hook index

namespace {

const char* g_genericName[kMaxGeneric];
int         g_genericCount = 0;
BYTE*       g_thunks = nullptr;

// Hot paths and control-flow syscalls: hooking them only adds noise or risk.
const char* const kExcluded[] = {
    "NtContinue", "NtContinueEx", "NtCallbackReturn", "NtRaiseException", "NtTestAlert",
    "NtWaitForSingleObject", "NtWaitForMultipleObjects", "NtWaitForMultipleObjects32",
    "NtWaitForAlertByThreadId", "NtAlertThreadByThreadId", "NtAlertThreadByThreadIdEx",
    "NtSignalAndWaitForSingleObject", "NtYieldExecution", "NtQueryPerformanceCounter",
    "NtQueryVirtualMemory", "NtQueryInformationThread", "NtRemoveIoCompletion", "NtRemoveIoCompletionEx",
    "NtSetIoCompletion", "NtSetIoCompletionEx", "NtWaitForWorkViaWorkerFactory", "NtWorkerFactoryWorkerReady",
    "NtReleaseWorkerFactoryWorker", "NtSetInformationWorkerFactory", "NtSetEvent", "NtSetEventEx",
    "NtResetEvent", "NtClearEvent", "NtPulseEvent", "NtReleaseSemaphore", "NtReleaseMutant",
    "NtWaitForKeyedEvent", "NtReleaseKeyedEvent", "NtAssociateWaitCompletionPacket",
    "NtCancelWaitCompletionPacket", "NtFlushProcessWriteBuffers", "NtGetCurrentProcessorNumber",
    "NtGetCurrentProcessorNumberEx", "NtQuerySystemTime", "NtQueryDefaultLocale", "NtQueryDefaultUILanguage",
    "NtQueryInformationToken", "NtOpenThreadTokenEx", "NtOpenProcessTokenEx", "NtQueryInformationFile",
    "NtQueryVolumeInformationFile", "NtFsControlFile", "NtAlpcSendWaitReceivePort", "NtQueryKey",
    "NtQueryObject", "NtDuplicateObject", "NtTraceEvent", "NtTraceControl", "NtQueryWnfStateData",
    "NtUpdateWnfStateData", "NtSetTimer", "NtSetTimerEx", "NtCancelTimer", "NtSetTimer2", "NtCancelTimer2",
    "NtCreateTimer2", "NtApphelpCacheControl", "NtQueryInformationJobObject",
};

bool Excluded(const char* name)
{
    for (const char* e : kExcluded)
        if (strcmp(e, name) == 0)
            return true;
    return false;
}

}  // namespace

// Called by WbGenericEntry after the real call.
extern "C" void WbGenericLog(ULONG index, NTSTATUS status, const ULONG_PTR* args, void* ret)
{
    if (index >= (ULONG)g_genericCount)
        return;
    WbGuard g;
    if (!g)
        return;
    WbEv ev;
    ev.Begin(g_genericName[index], WB_CAT_SYS, status, ret, false);  // no stack walk: keep it cheap
    ev.e.flags |= WB_F_TRACE;
    ev.Add(L"a1=0x%llx a2=0x%llx a3=0x%llx a4=0x%llx", (unsigned long long)args[0], (unsigned long long)args[1],
           (unsigned long long)args[2], (unsigned long long)args[3]);
    ev.Send();
}

// Prepares log-only hooks for every standard Nt* stub not already taken. Returns the number.
int WbPrepareGenericHooks()
{
    if (!g_thunks) {
        g_thunks = (BYTE*)VirtualAlloc(nullptr, kMaxGeneric * 32, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!g_thunks)
            return 0;
        WbOwnRegion(g_thunks);
    }
    const uintptr_t base = (uintptr_t)GetModuleHandleW(L"ntdll.dll");
    auto* nt = (IMAGE_NT_HEADERS64*)(base + ((IMAGE_DOS_HEADER*)base)->e_lfanew);
    auto* exp = (IMAGE_EXPORT_DIRECTORY*)(base + nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
    auto* names = (DWORD*)(base + exp->AddressOfNames);
    for (DWORD i = 0; i < exp->NumberOfNames && g_genericCount < kMaxGeneric; ++i) {
        const char* name = (const char*)(base + names[i]);
        if (name[0] != 'N' || name[1] != 't' || Excluded(name))
            continue;
        const int index = g_genericCount;
        BYTE* t = g_thunks + (size_t)index * 32;
        t[0] = 0x41;  // mov r11d, imm32
        t[1] = 0xBB;
        *(UINT32*)(t + 2) = (UINT32)index;
        t[6] = 0xFF;  // jmp qword ptr [rip+0]
        t[7] = 0x25;
        *(UINT32*)(t + 8) = 0;
        *(UINT64*)(t + 12) = (UINT64)&WbGenericEntry;
        // Fails for stubs that are already prepared (dedicated detours) or non-standard ones.
        if (WbHookPrepare(name, t, &g_genericOriginal[index])) {
            g_genericName[index] = name;
            ++g_genericCount;
        }
    }
    DWORD old;
    VirtualProtect(g_thunks, kMaxGeneric * 32, PAGE_EXECUTE_READ, &old);
    FlushInstructionCache(GetCurrentProcess(), g_thunks, kMaxGeneric * 32);
    return g_genericCount;
}
