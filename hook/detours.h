// detours.h - shared by the detour modules (detours_*.cpp): one detour per hooked syscall.
//
// Pattern: call the original first (with no guard held, so APCs delivered during the call are
// still observed), then take the guard and log. Calls whose arguments we change, or that may
// not return (NtTerminateProcess), log before calling.
//
//   detours_common.cpp  helpers shared by the modules, child-process injection, installation
//   detours_fs.cpp      files, directories, names of sandboxed handles, NtClose
//   detours_reg.cpp     registry
//   detours_proc.cpp    processes, threads, sections, transactions, legacy process creation
//   detours_mem.cpp     virtual memory (allocation, protection, cross-process access, views)
//   detours_sys.cpp     sleeps / waits / timers, system and process information, drivers, mutexes
//   detours_net.cpp     AFD (sockets): the redirect to the fake internet
#pragma once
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

// A module's detours, collected by WbInstallDetours.
struct WbDetourDef {
    const char* name;
    void*       detour;
    void**      original;
    bool        timing;  // waits / timers: hooked only when sleeps are capped
};
#define WB_DEF(n) {#n, (void*)D_##n, (void**)&O_##n, false}
#define WB_DEF_TIMING(n) {#n, (void*)D_##n, (void**)&O_##n, true}

namespace wbd {

const HANDLE kCurrentProcess = (HANDLE)(LONG_PTR)-1;
const HANDLE kCurrentThread = (HANDLE)(LONG_PTR)-2;

bool IsExec(ULONG prot);
bool IsWritable(ULONG prot);
const wchar_t* ProtStr(ULONG p);
const wchar_t* DispStr(ULONG d);
typedef NTSTATUS(NTAPI* NtCompareObjects_t)(HANDLE, HANDLE);
extern NtCompareObjects_t g_compareObjects;  // Windows 10+, resolved at install time
bool IsRemoteProcess(HANDLE h, DWORD* pid);
bool IsRemoteThread(HANDLE h, DWORD* pid);
bool LooksLikeVmCheck(const wchar_t* s);
bool LooksLikePersistence(const wchar_t* keyPath);
void AddRegion(WbEv& ev, const void* addr);
bool MarkRemote(WbEv& ev, DWORD pid, const wchar_t* tag);
void ClassifyCodePatch(WbEv& ev, const void* addr, const WbModInfo& mi);
void HideProcess(PVOID info, ULONG length, DWORD pid);
void AddFileName(WbEv& ev, HANDLE h);

struct PendingChild {
    DWORD  tid;
    DWORD  pid;
    HANDLE process;  // our own duplicate
};
void AddPendingChild(DWORD tid, DWORD pid, HANDLE process);
bool TakePendingChild(DWORD tid, PendingChild* out);
void AddLegacyChild(DWORD pid, HANDLE process);
bool TakeLegacyChild(DWORD pid, PendingChild* out);
void InjectChild(HANDLE process, DWORD pid);
extern volatile LONG g_childCount, g_legacyCount;  // children waiting for their sensor

// file / key opens: name the handle, log the event (files and registry)
const wchar_t* RedirectTag(const WbRedirect& r, ACCESS_MASK requested);
void LogOpen(const char* api, uint16_t cat, NTSTATUS st, void* ret, PHANDLE ph, ACCESS_MASK access, POBJECT_ATTRIBUTES oa,
             ULONG disp, ULONG opts, PULONG keyDisposition, const WbRedirect& r, uint32_t extraFlags = 0);

}  // namespace wbd

#define WB_MODULE(m) extern const WbDetourDef g_##m##Detours[]; extern const size_t g_##m##DetourCount;
WB_MODULE(fs)
WB_MODULE(reg)
WB_MODULE(proc)
WB_MODULE(mem)
WB_MODULE(sys)
WB_MODULE(net)
#undef WB_MODULE
