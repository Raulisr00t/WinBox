// memory.cpp - evidence requests for executable memory (unpacking, injection, shellcode).
//
// The sensor only decides WHEN something is worth keeping; the controller reads the memory with
// ReadProcessMemory and stores it outside the sandbox (WB_MSG_CAPTURE), so the program cannot
// tamper with the dump. The sensor's own executable allocations (hook trampolines, export
// stubs) are registered with the controller so memory scans leave them out.
#include "sensor.h"

namespace {

uint64_t      g_own[512];
volatile LONG g_ownCount = 0;
volatile LONG g_ownPublished = 0;
SRWLOCK       g_ownLock = SRWLOCK_INIT;

// (allocation base, reason) pairs already dumped by this process
struct Dumped {
    uintptr_t   base;
    const char* reason;
};
Dumped        g_dumped[128];
int           g_dumpedCount = 0;
SRWLOCK       g_dumpedLock = SRWLOCK_INIT;
volatile LONG g_exitScanned = 0;

}  // namespace

void WbOwnRegion(const void* base)
{
    AcquireSRWLockExclusive(&g_ownLock);
    bool known = false;
    for (LONG i = 0; i < g_ownCount && !known; ++i)
        known = g_own[i] == (uint64_t)base;
    if (!known && g_ownCount < (LONG)_countof(g_own))
        g_own[g_ownCount++] = (uint64_t)base;
    ReleaseSRWLockExclusive(&g_ownLock);
}

// Is addr inside an allocation registered as sensor-owned or JIT (created by system code)?
bool WbInTrustedRegion(const void* addr)
{
    if (!g_ownCount)
        return false;
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(addr, &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT)
        return false;
    const uint64_t base = (uint64_t)mbi.AllocationBase;
    bool found = false;
    AcquireSRWLockShared(&g_ownLock);
    for (LONG i = 0; i < g_ownCount && !found; ++i)
        found = g_own[i] == base;
    ReleaseSRWLockShared(&g_ownLock);
    return found;
}

void WbOwnRegionsPublish()
{
    if (!g_active || g_ownPublished == g_ownCount)
        return;
    g_ownPublished = g_ownCount;
    const bool tls = WbTlsReady();
    if (tls)
        WbEnterForce();
    WbIpcCapture(WB_CAP_OWN_REGIONS, g_own, (uint64_t)g_ownCount, "own", nullptr);
    if (tls)
        WbLeave();
}

bool WbDumpRegion(const void* addr, const char* reason, wchar_t* file, size_t cch)
{
    if (file && cch)
        file[0] = 0;
    if (!(g_cfg.flags & WB_CFG_DUMPS) || !addr)
        return false;
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(addr, &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT)
        return false;
    const uintptr_t base = (uintptr_t)mbi.AllocationBase;
    AcquireSRWLockExclusive(&g_dumpedLock);
    bool seen = false;
    for (int i = 0; i < g_dumpedCount; ++i)
        if (g_dumped[i].base == base && g_dumped[i].reason == reason)
            seen = true;
    if (!seen && g_dumpedCount < (int)_countof(g_dumped))
        g_dumped[g_dumpedCount++] = {base, reason};
    ReleaseSRWLockExclusive(&g_dumpedLock);
    if (seen)
        return false;
    WbCaptureReply reply{};
    if (!WbIpcCapture(WB_CAP_REGION, addr, 0, reason, nullptr, &reply) || !reply.files)
        return false;
    if (file && cch)
        wcsncpy_s(file, cch, reply.file, _TRUNCATE);
    return true;
}

void WbExitScan()
{
    if (!(g_cfg.flags & WB_CFG_DUMPS) || InterlockedExchange(&g_exitScanned, 1))
        return;
    WbOwnRegionsPublish();  // the latest JIT / self-patching regions, so the scan skips them
    WbIpcCapture(WB_CAP_EXIT_SCAN, nullptr, 0, "exit", nullptr);
}
