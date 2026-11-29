// engine.cpp - ntdll syscall-stub hooking without a disassembler.
//
// Every Nt* export on x64 Windows 10/11 is the same 32-byte stub:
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
// We overwrite +00..+0D with `jmp [rip+0]; dq detour` and build a trampoline that redoes the
// first three instructions and then jumps back to the untouched `syscall`/`int 2Eh` tail inside
// ntdll. The transition to the kernel therefore still happens from ntdll's own code.
#include "sensor.h"

namespace {

struct Pending {
    BYTE*       stub;
    void*       detour;
    const char* name;
};

constexpr size_t kPoolSize = 0x10000;
constexpr size_t kSlot = 64;
constexpr int    kMaxHooks = kPoolSize / kSlot;

BYTE*   g_pool = nullptr;
int     g_used = 0;
Pending g_pending[kMaxHooks];
int     g_pendingCount = 0;
Pending g_installed[kMaxHooks];  // committed patches, verified by the watchdog
int     g_installedCount = 0;

void EmitAbsJmp(BYTE* at, const void* target)
{
    at[0] = 0xFF;  // jmp qword ptr [rip+0]
    at[1] = 0x25;
    *(UINT32*)(at + 2) = 0;
    *(UINT64*)(at + 6) = (UINT64)target;
}

bool IsStandardStub(const BYTE* p)
{
    static const BYTE kTest[] = {0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01};
    return p[0x00] == 0x4C && p[0x01] == 0x8B && p[0x02] == 0xD1 && p[0x03] == 0xB8 &&
           memcmp(p + 0x08, kTest, sizeof(kTest)) == 0 &&
           p[0x10] == 0x75 && p[0x11] == 0x03 &&
           p[0x12] == 0x0F && p[0x13] == 0x05 && p[0x14] == 0xC3 &&
           p[0x15] == 0xCD && p[0x16] == 0x2E && p[0x17] == 0xC3;
}

}  // namespace

bool WbHookPrepare(const char* name, void* detour, void** original)
{
    if (!g_pool) {
        g_pool = (BYTE*)VirtualAlloc(nullptr, kPoolSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!g_pool)
            return false;
    }
    if (g_used >= kMaxHooks)
        return false;

    BYTE* stub = (BYTE*)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), name);
    if (!stub || !IsStandardStub(stub))
        return false;  // missing, or already patched by someone else (EDR, another tool)
    for (int i = 0; i < g_pendingCount; ++i)
        if (g_pending[i].stub == stub)
            return false;  // already taken by another hook (dedicated detours are prepared first)
    for (int i = 0; i < g_installedCount; ++i)
        if (g_installed[i].stub == stub)
            return false;

    BYTE* t = g_pool + (size_t)g_used * kSlot;
    size_t i = 0;
    memcpy(t + i, stub, 8);  i += 8;        // mov r10, rcx ; mov eax, SSN
    memcpy(t + i, stub + 8, 8);  i += 8;    // test byte ptr [7FFE0308h], 1
    t[i++] = 0x75;                          // jne -> int 2Eh path (skip the 14-byte jmp)
    t[i++] = 0x0E;
    EmitAbsJmp(t + i, stub + 0x12);  i += 14;   // -> syscall ; ret
    EmitAbsJmp(t + i, stub + 0x15);  i += 14;   // -> int 2Eh ; ret

    *original = t;
    g_pending[g_pendingCount++] = {stub, detour, name};
    ++g_used;
    return true;
}

int WbHookCommit()
{
    if (!g_pool)
        return 0;
    DWORD old;
    VirtualProtect(g_pool, kPoolSize, PAGE_EXECUTE_READ, &old);
    FlushInstructionCache(GetCurrentProcess(), g_pool, kPoolSize);

    int installed = 0;
    for (int i = 0; i < g_pendingCount; ++i) {
        BYTE* stub = g_pending[i].stub;
        if (!VirtualProtect(stub, 14, PAGE_EXECUTE_READWRITE, &old))
            continue;
        BYTE patch[14];
        EmitAbsJmp(patch, g_pending[i].detour);
        memcpy(stub, patch, sizeof(patch));
        VirtualProtect(stub, 14, old, &old);
        FlushInstructionCache(GetCurrentProcess(), stub, 14);
        g_installed[g_installedCount++] = g_pending[i];
        ++installed;
    }
    g_pendingCount = 0;
    return installed;
}

int WbHookVerify(void (*onTampered)(const char* name))
{
    int restored = 0;
    for (int i = 0; i < g_installedCount; ++i) {
        BYTE expected[14], current[14];
        EmitAbsJmp(expected, g_installed[i].detour);
        if (!WbSafeCopy(current, g_installed[i].stub, sizeof(current)) || memcmp(current, expected, sizeof(expected)) == 0)
            continue;
        if (onTampered)
            onTampered(g_installed[i].name);
        DWORD old;
        if (VirtualProtect(g_installed[i].stub, 14, PAGE_EXECUTE_READWRITE, &old)) {
            memcpy(g_installed[i].stub, expected, sizeof(expected));
            VirtualProtect(g_installed[i].stub, 14, old, &old);
            FlushInstructionCache(GetCurrentProcess(), g_installed[i].stub, 14);
            ++restored;
        }
    }
    return restored;
}
