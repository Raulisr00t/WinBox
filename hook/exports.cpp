// exports.cpp - hooking ordinary DLL exports (not syscall stubs).
//
// An export is redirected in two places:
//   * the export table (EAT) of its DLL, so GetProcAddress callers and modules that import it
//     later bind to the detour. EAT entries are 32-bit RVAs, so the entry points at a small
//     jump stub allocated just above the module;
//   * the import tables (IAT) of modules that already bound to it.
#include "sensor.h"

namespace {

struct StubPool {
    uintptr_t moduleBase = 0;
    BYTE*     mem = nullptr;
    size_t    used = 0;
};
StubPool g_pools[24];
SRWLOCK  g_poolLock = SRWLOCK_INIT;

// Every export stub, so tampering can be named and repaired. GetProcAddress hands out the
// stub's address: a sample that patches "AmsiScanBuffer" it resolved that way patches our stub.
struct StubInfo {
    BYTE*          stub;
    const char*    name;     // export name (static string from the hook tables)
    wchar_t        module[24];
    BYTE           expected[14];
};
StubInfo g_stubs[128];
int      g_stubCount = 0;

// A 4 KB page above the module (within 2 GB of its base, so it can be expressed as an RVA).
BYTE* AllocStub(uintptr_t base, size_t imageSize, const void* target)
{
    AcquireSRWLockExclusive(&g_poolLock);
    StubPool* pool = nullptr;
    for (StubPool& p : g_pools)
        if (p.moduleBase == base && p.used + 16 <= 4096) {
            pool = &p;
            break;
        }
    if (!pool)
        for (StubPool& p : g_pools)
            if (!p.moduleBase) {
                pool = &p;
                break;
            }
    BYTE* stub = nullptr;
    if (pool) {
        if (!pool->mem) {
            SYSTEM_INFO si;
            GetSystemInfo(&si);
            const uintptr_t gran = si.dwAllocationGranularity;
#ifndef _WIN64
            pool->mem = (BYTE*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            (void)gran;
            (void)imageSize;
#else
            for (uintptr_t a = (base + imageSize + gran - 1) & ~(gran - 1); a < base + 0x7FF00000ull; a += gran) {
                pool->mem = (BYTE*)VirtualAlloc((void*)a, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (pool->mem)
                    break;
            }
#endif
            if (pool->mem) {
                pool->moduleBase = base;
                WbOwnRegion(pool->mem);
                // not WbProtectRegion: these stubs are what GetProcAddress returns, so a patch of
                // "AmsiScanBuffer" lands here - reported as the AMSI / ETW / API patch it is, and
                // restored by the watchdog
            }
        }
        if (pool->mem && pool->used + 16 <= 4096) {
            stub = pool->mem + pool->used;
            pool->used += 16;
            DWORD old;
            VirtualProtect(pool->mem, 4096, PAGE_READWRITE, &old);
            WbEmitJump(stub, target);
            VirtualProtect(pool->mem, 4096, PAGE_EXECUTE_READ, &old);
            FlushInstructionCache(GetCurrentProcess(), stub, 16);
        }
    }
    ReleaseSRWLockExclusive(&g_poolLock);
    return stub;
}

WbNtHeaders* NtHeaders(uintptr_t base) { return WbNt(base); }

}  // namespace

// Rewrites IAT slots holding `original` in every loaded module (except the sensor).
void WbPatchImports(void* original, void* detour)
{
    PEB* peb = NtCurrentTeb()->ProcessEnvironmentBlock;
    LIST_ENTRY* head = &peb->Ldr->InMemoryOrderModuleList;
    for (LIST_ENTRY* e = head->Flink; e != head; e = e->Flink) {
        auto* m = CONTAINING_RECORD(e, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
        const uintptr_t base = (uintptr_t)m->DllBase;
        if (!base || base == (uintptr_t)g_self)
            continue;
        auto* nt = NtHeaders(base);
        const IMAGE_DATA_DIRECTORY& imp = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (!imp.VirtualAddress)
            continue;
        __try {
            for (auto* d = (IMAGE_IMPORT_DESCRIPTOR*)(base + imp.VirtualAddress); d->Name; ++d) {
                for (auto* t = (WbThunkData*)(base + d->FirstThunk); t->u1.Function; ++t) {
                    if ((void*)t->u1.Function != original)
                        continue;
                    DWORD old;
                    if (VirtualProtect(&t->u1.Function, sizeof(t->u1.Function), PAGE_READWRITE, &old)) {
                        t->u1.Function = (ULONG_PTR)detour;
                        VirtualProtect(&t->u1.Function, sizeof(t->u1.Function), old, &old);
                    }
                }
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
    }
}

bool WbHookExport(HMODULE module, const char* name, void* detour, void** original)
{
    if (!module || *original)
        return false;
    const uintptr_t base = (uintptr_t)module;
    auto* nt = NtHeaders(base);
    const IMAGE_DATA_DIRECTORY& dirEntry = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dirEntry.VirtualAddress)
        return false;
    auto* exp = (IMAGE_EXPORT_DIRECTORY*)(base + dirEntry.VirtualAddress);
    auto* names = (DWORD*)(base + exp->AddressOfNames);
    auto* ordinals = (WORD*)(base + exp->AddressOfNameOrdinals);
    auto* functions = (DWORD*)(base + exp->AddressOfFunctions);
    for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
        if (strcmp((const char*)(base + names[i]), name) != 0)
            continue;
        DWORD* slot = &functions[ordinals[i]];
        const DWORD rva = *slot;
        if (rva >= dirEntry.VirtualAddress && rva < dirEntry.VirtualAddress + dirEntry.Size)
            return false;  // forwarder: the caller hooks the target module instead
        BYTE* stub = AllocStub(base, nt->OptionalHeader.SizeOfImage, detour);
        if (!stub)
            return false;
        AcquireSRWLockExclusive(&g_poolLock);
        if (g_stubCount < (int)_countof(g_stubs)) {
            StubInfo& si = g_stubs[g_stubCount++];
            si.stub = stub;
            si.name = name;
            wchar_t path[MAX_PATH];
            GetModuleFileNameW(module, path, MAX_PATH);
            wcsncpy_s(si.module, WbBaseName(path), _TRUNCATE);
            memcpy(si.expected, stub, sizeof(si.expected));
        }
        ReleaseSRWLockExclusive(&g_poolLock);
        *original = (void*)(base + rva);
        DWORD old;
        if (!VirtualProtect(slot, sizeof(DWORD), PAGE_READWRITE, &old)) {
            *original = nullptr;
            return false;
        }
        *slot = (DWORD)((uintptr_t)stub - base);
        VirtualProtect(slot, sizeof(DWORD), old, &old);
        WbPatchImports(*original, detour);
        return true;
    }
    return false;
}

bool WbExportStubAt(const void* addr, const char** name, const wchar_t** module)
{
    // Protection changes are page-granular: any stub on the same page matches, an exact hit wins.
    const uintptr_t a = (uintptr_t)addr;
    int match = -1;
    AcquireSRWLockShared(&g_poolLock);
    for (int i = 0; i < g_stubCount; ++i) {
        const uintptr_t s = (uintptr_t)g_stubs[i].stub;
        if (a >= s && a < s + 16) {
            match = i;
            break;
        }
        if (match < 0 && (a & ~(uintptr_t)0xFFF) == (s & ~(uintptr_t)0xFFF))
            match = i;
    }
    if (match >= 0) {
        *name = g_stubs[match].name;
        *module = g_stubs[match].module;
    }
    ReleaseSRWLockShared(&g_poolLock);
    return match >= 0;
}

int WbExportStubsVerify(void (*onTampered)(const char* name, const wchar_t* module))
{
    int restored = 0;
    for (int i = 0; i < g_stubCount; ++i) {
        BYTE now[14];
        if (!WbSafeCopy(now, g_stubs[i].stub, sizeof(now)) || memcmp(now, g_stubs[i].expected, sizeof(now)) == 0)
            continue;
        if (onTampered)
            onTampered(g_stubs[i].name, g_stubs[i].module);
        DWORD old;
        if (VirtualProtect(g_stubs[i].stub, 16, PAGE_EXECUTE_READWRITE, &old)) {
            memcpy(g_stubs[i].stub, g_stubs[i].expected, sizeof(g_stubs[i].expected));
            VirtualProtect(g_stubs[i].stub, 16, PAGE_EXECUTE_READ, &old);
            FlushInstructionCache(GetCurrentProcess(), g_stubs[i].stub, 16);
            ++restored;
        }
    }
    return restored;
}

// "module!Export" for an address that is an exported function's entry (or our stub for one).
bool WbExportName(const void* addr, wchar_t* out, size_t cch)
{
    const char* name = nullptr;
    const wchar_t* module = nullptr;
    if (WbExportStubAt(addr, &name, &module) && name) {
        _snwprintf_s(out, cch, _TRUNCATE, L"%ls!%hs", module, name);
        return true;
    }
    WbModInfo mi;
    if (!WbLookupAddress(addr, &mi))
        return false;
    __try {
        const uintptr_t base = mi.base;
        const IMAGE_DATA_DIRECTORY& d = NtHeaders(base)->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (!d.VirtualAddress)
            return false;
        auto* exp = (IMAGE_EXPORT_DIRECTORY*)(base + d.VirtualAddress);
        auto* names = (DWORD*)(base + exp->AddressOfNames);
        auto* ords = (WORD*)(base + exp->AddressOfNameOrdinals);
        auto* funcs = (DWORD*)(base + exp->AddressOfFunctions);
        const DWORD rva = (DWORD)((uintptr_t)addr - base);
        for (DWORD i = 0; i < exp->NumberOfNames; ++i)
            if (funcs[ords[i]] == rva) {
                _snwprintf_s(out, cch, _TRUNCATE, L"%ls!%hs", mi.name, (const char*)(base + names[i]));
                return true;
            }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    return false;
}

bool WbHookExportByName(const wchar_t* moduleName, const char* name, void* detour, void** original)
{
    return WbHookExport(GetModuleHandleW(moduleName), name, detour, original);
}
