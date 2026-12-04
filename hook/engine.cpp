// engine.cpp - syscall-stub hooking without a disassembler (ntdll and win32u).
//
// Every Nt* export on x64 Windows 10/11 (ntdll) and every NtUser* / NtGdi* export (win32u) is
// the same 32-byte stub:
//
//   +00  4C 8B D1                  mov  r10, rcx
//   +03  B8 xx xx xx xx            mov  eax, <SSN>
//   +08  F6 04 25 08 03 FE 7F 01   test byte ptr [7FFE0308h], 1   ; SharedUserData->SystemCall
//   +10  75 03                     jne  +15
//   +12  0F 05                     syscall
//   +14  C3                        ret
//   +15  CD 2E                     int  2Eh
//   +17  C3                        ret
//
// Patch: the first 8 bytes become `jmp rel32` (E9 xx xx xx xx) followed by the original bytes
// 5..7, written with ONE aligned 8-byte interlocked store - other threads executing the stub see
// either the old or the new instruction bytes, never a torn mix. The rel32 target is a slot in a
// pool allocated within 2 GB of the module:
//
//   slot +00  FF 25 00000000 <detour>      ; relay to the detour (anywhere in the address space)
//   slot +16  trampoline: mov r10,rcx ; mov eax,SSN ; test [7FFE0308h],1 ; jne +0E
//                         jmp [rip] stub+0x12   (syscall ; ret  - executed inside the module)
//                         jmp [rip] stub+0x15   (int 2Eh ; ret)
//
// The kernel transition therefore still happens from the module's own code.
//
// x86 (WoW64) stubs:  B8 SSN | BA <Wow64SystemServiceCall> | FF D2 call edx | C2 nn nn ret N (or C3)
// Patch: the first 8 bytes become `jmp rel32` straight to the slot; the trampoline is
// `mov eax, SSN ; mov edx, ... ; jmp stub+10` (the call into the 64-bit gate stays in the module).
#include "sensor.h"

namespace {

struct Hook {
    BYTE*       stub;
    void*       detour;
    const char* name;
    UINT64      patched;  // expected first 8 bytes once committed
};

constexpr size_t kSlot = 64;
constexpr size_t kPoolBytes = 0x10000;              // 1024 slots per pool
constexpr int    kMaxHooks = 2048;

struct Pool {
    uintptr_t moduleBase = 0;
    BYTE*     mem = nullptr;
    size_t    used = 0;
};
Pool g_pools[4];

Hook  g_pending[kMaxHooks];
int   g_pendingCount = 0;
Hook  g_installed[kMaxHooks];  // committed patches, verified by the watchdog
int   g_installedCount = 0;
SRWLOCK g_lock = SRWLOCK_INIT;

// Sorted addresses of hooked stubs, read lock-free by the instrumentation callback.
uintptr_t* volatile g_sorted = nullptr;
volatile LONG       g_sortedCount = 0;

void EmitAbsJmp(BYTE* at, const void* target) { WbEmitJump(at, target); }

bool IsStandardStub(const BYTE* p)
{
#ifndef _WIN64
    BYTE b[16];
    if (!WbSafeCopy(b, p, sizeof(b)))
        return false;
    // Every x86 stub starts with the self-contained 5-byte `mov eax, SSN`; what follows varies
    // (standard: mov edx / call edx; a few, like NtQueryInformationProcess: call $+5 / pop edx /
    // self-check / call fs:[0C0h]). Only those 5 bytes are relocated, so both shapes work.
    return b[0] == 0xB8 && (b[5] == 0xBA || b[5] == 0xE8);
#else
    static const BYTE kTest[] = {0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01};
    BYTE b[0x18];
    if (!WbSafeCopy(b, p, sizeof(b)))
        return false;
    return b[0x00] == 0x4C && b[0x01] == 0x8B && b[0x02] == 0xD1 && b[0x03] == 0xB8 &&
           memcmp(b + 0x08, kTest, sizeof(kTest)) == 0 &&
           b[0x10] == 0x75 && b[0x11] == 0x03 &&
           b[0x12] == 0x0F && b[0x13] == 0x05 && b[0x14] == 0xC3 &&
           b[0x15] == 0xCD && b[0x16] == 0x2E && b[0x17] == 0xC3;
#endif
}

size_t ImageSize(uintptr_t base)
{
    return WbNt(base)->OptionalHeader.SizeOfImage;
}

// A slot within +-2 GB of the module, so `jmp rel32` from its stubs can reach it.
BYTE* AllocSlot(uintptr_t moduleBase)
{
    Pool* pool = nullptr;
    for (Pool& p : g_pools)
        if (p.moduleBase == moduleBase && p.used + kSlot <= kPoolBytes) {
            pool = &p;
            break;
        }
    if (!pool) {
        for (Pool& p : g_pools)
            if (!p.moduleBase) {
                pool = &p;
                break;
            }
        if (!pool)
            return nullptr;
#ifndef _WIN64
        pool->mem = (BYTE*)VirtualAlloc(nullptr, kPoolBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
#else
        const uintptr_t gran = 0x10000;
        const uintptr_t end = moduleBase + ImageSize(moduleBase);
        // above the image first, then below it
        for (uintptr_t a = (end + gran - 1) & ~(gran - 1); a < moduleBase + 0x70000000ull && !pool->mem; a += gran)
            pool->mem = (BYTE*)VirtualAlloc((void*)a, kPoolBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        for (uintptr_t a = (moduleBase - kPoolBytes) & ~(gran - 1); a > moduleBase - 0x70000000ull && a > 0x10000 && !pool->mem; a -= gran)
            pool->mem = (BYTE*)VirtualAlloc((void*)a, kPoolBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
#endif
        if (!pool->mem)
            return nullptr;
        pool->moduleBase = moduleBase;
        WbOwnRegion(pool->mem);
        WbProtectRegion(pool->mem, kPoolBytes);
    }
    BYTE* slot = pool->mem + pool->used;
    pool->used += kSlot;
    return slot;
}

void SetPoolProtection(DWORD prot)
{
    for (Pool& p : g_pools)
        if (p.mem) {
            DWORD old;
            VirtualProtect(p.mem, kPoolBytes, prot, &old);
            FlushInstructionCache(GetCurrentProcess(), p.mem, kPoolBytes);
        }
}

bool Taken(const BYTE* stub)
{
    for (int i = 0; i < g_pendingCount; ++i)
        if (g_pending[i].stub == stub)
            return true;
    for (int i = 0; i < g_installedCount; ++i)
        if (g_installed[i].stub == stub)
            return true;
    return false;
}

// Writes the 8-byte patch. Stubs are 16-byte aligned in practice; the interlocked store needs
// 8-byte alignment, otherwise we fall back to a plain copy (still only 5 bytes change).
bool WritePatch(BYTE* stub, UINT64 value)
{
    DWORD old;
    if (!VirtualProtect(stub, 8, PAGE_EXECUTE_READWRITE, &old))
        return false;
    if (((uintptr_t)stub & 7) == 0)
        InterlockedExchange64((volatile LONG64*)stub, (LONG64)value);
    else
        memcpy(stub, &value, 5);
    VirtualProtect(stub, 8, old, &old);
    FlushInstructionCache(GetCurrentProcess(), stub, 8);
    return true;
}

void RebuildSorted()
{
    auto* arr = (uintptr_t*)VirtualAlloc(nullptr, sizeof(uintptr_t) * kMaxHooks, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!arr)
        return;
    int n = 0;
    for (int i = 0; i < g_installedCount; ++i)
        arr[n++] = (uintptr_t)g_installed[i].stub;
    for (int i = 1; i < n; ++i) {  // insertion sort: ~500 entries, runs a few times per process
        uintptr_t v = arr[i];
        int j = i - 1;
        while (j >= 0 && arr[j] > v) {
            arr[j + 1] = arr[j];
            --j;
        }
        arr[j + 1] = v;
    }
    // Publish: readers that still hold the previous array keep using it (it is never freed).
    InterlockedExchange(&g_sortedCount, 0);
    InterlockedExchangePointer((PVOID volatile*)&g_sorted, arr);
    InterlockedExchange(&g_sortedCount, n);
}

}  // namespace

bool WbHookPrepareIn(HMODULE module, const char* name, void* detour, void** original)
{
    if (!module)
        return false;
    BYTE* stub = (BYTE*)GetProcAddress(module, name);
    AcquireSRWLockExclusive(&g_lock);
    bool ok = false;
    if (stub && IsStandardStub(stub) && !Taken(stub) && g_pendingCount < kMaxHooks && g_installedCount + g_pendingCount < kMaxHooks) {
        BYTE* slot = AllocSlot((uintptr_t)module);
        // A pool that already holds committed hooks is execute-only: make the new slot writable
        // again - keeping it executable, other slots on the same page may be running right now.
        // WbHookCommit seals the pools again.
        DWORD oldProt;
        if (slot && !VirtualProtect(slot, kSlot, PAGE_EXECUTE_READWRITE, &oldProt))
            slot = nullptr;
        if (slot) {
            EmitAbsJmp(slot, detour);  // relay
            BYTE* t = slot + 16;
            size_t i = 0;
#ifndef _WIN64
            memcpy(t, stub, 5);                     // mov eax, SSN
            WbEmitJump(t + 5, stub + 5);            // -> the rest of the stub, inside the module
            (void)i;
#else
            memcpy(t + i, stub, 8);  i += 8;        // mov r10, rcx ; mov eax, SSN
            memcpy(t + i, stub + 8, 8);  i += 8;    // test byte ptr [7FFE0308h], 1
            t[i++] = 0x75;                          // jne -> int 2Eh path (skip the 14-byte jmp)
            t[i++] = 0x0E;
            EmitAbsJmp(t + i, stub + 0x12);  i += 14;   // -> syscall ; ret
            EmitAbsJmp(t + i, stub + 0x15);  i += 14;   // -> int 2Eh ; ret
#endif

            BYTE patch[8];
            memcpy(patch, stub, 8);
            patch[0] = 0xE9;
            *(INT32*)(patch + 1) = (INT32)((intptr_t)slot - ((intptr_t)stub + 5));
            *original = t;
            g_pending[g_pendingCount++] = {stub, detour, name, *(UINT64*)patch};
            ok = true;
        }
    }
    ReleaseSRWLockExclusive(&g_lock);
    return ok;  // false: missing, already taken, or not a standard stub (patched by an EDR, ...)
}

bool WbHookPrepare(const char* name, void* detour, void** original)
{
    return WbHookPrepareIn(GetModuleHandleW(L"ntdll.dll"), name, detour, original);
}

int WbHookCommit()
{
    AcquireSRWLockExclusive(&g_lock);
    SetPoolProtection(PAGE_EXECUTE_READ);
    int installed = 0;
    for (int i = 0; i < g_pendingCount; ++i) {
        if (!WritePatch(g_pending[i].stub, g_pending[i].patched))
            continue;
        g_installed[g_installedCount++] = g_pending[i];
        ++installed;
    }
    g_pendingCount = 0;
    RebuildSorted();
    ReleaseSRWLockExclusive(&g_lock);
    WbOwnRegionsPublish();
    return installed;
}

int WbHookVerify(void (*onTampered)(const char* name))
{
    int restored = 0;
    for (int i = 0; i < g_installedCount; ++i) {
        UINT64 current = 0;
        if (!WbSafeCopy(&current, g_installed[i].stub, sizeof(current)) || current == g_installed[i].patched)
            continue;
        if (onTampered)
            onTampered(g_installed[i].name);
        if (WritePatch(g_installed[i].stub, g_installed[i].patched))
            ++restored;
    }
    return restored;
}

bool WbHookIsHookedStub(uintptr_t stub)
{
    const uintptr_t* arr = g_sorted;
    LONG lo = 0, hi = g_sortedCount - 1;
    if (!arr)
        return false;
    while (lo <= hi) {
        const LONG mid = (lo + hi) / 2;
        if (arr[mid] == stub)
            return true;
        if (arr[mid] < stub)
            lo = mid + 1;
        else
            hi = mid - 1;
    }
    return false;
}
