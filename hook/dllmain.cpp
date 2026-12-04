// dllmain.cpp - sensor bootstrap: find the boot block, connect to the controller, map modules,
// install hooks.
//
// Two ways in (see common/wb_inject.h):
//   * import-table injection: the loader loads us while initialising the process. DllMain finds
//     the WbBoot block through the executable's (patched) import directory, restores the
//     original directory and starts the sensor - before the program's TLS callbacks and the
//     DllMain of the DLLs it imports.
//   * fallback: LoadLibraryW from a remote thread (DllMain finds no boot block and does
//     nothing), then WbStartRemote(boot) from a second remote thread.
#include "sensor.h"
#include <wchar.h>

HMODULE  g_self = nullptr;
uintptr_t g_selfEnd = 0;
wchar_t  g_selfPath[MAX_PATH] = L"";
wchar_t  g_selfImage[260] = L"";
WbConfig g_cfg = {};
volatile LONG g_active = 0;

static PVOID g_dllCookie = nullptr;
static volatile LONG g_started = 0;

// Import-table injection binds to this export by ordinal; it is never called.
#ifdef _WIN64
#define WB_EXPORT __declspec(dllexport)
#else
// x86: export undecorated names (stdcall would export _Name@N), the anchor as ordinal 1
#define WB_EXPORT
#pragma comment(linker, "/EXPORT:WbImportAnchor=_WbImportAnchor@0,@1")
#pragma comment(linker, "/EXPORT:WbStartRemote=_WbStartRemote@4,@2")
#endif
extern "C" WB_EXPORT void WINAPI WbImportAnchor() {}
#pragma comment(linker, "/EXPORT:WbImportAnchor,@1")

static VOID CALLBACK OnDllNotification(ULONG reason, const WB_LDR_DLL_NOTIFICATION_DATA* data, PVOID)
{
    if (reason == LDR_DLL_NOTIFICATION_REASON_LOADED) {
        WbModulesOnLoad((uintptr_t)data->DllBase, data->SizeOfImage, data->BaseDllName, data->FullDllName);
        if (g_active) {
            wchar_t base[64];
            WbSafeCopyUS(data->BaseDllName, base, _countof(base));
            // Our own patching (export stubs, hooks) must not show up as the program's activity.
            const bool tls = WbTlsReady();
            if (tls)
                WbEnterForce();
            WbOnModuleLoaded((HMODULE)data->DllBase, base);
            if (tls)
                WbLeave();
        }
        WbGuard g;
        if (g) {
            WbEv ev;
            ev.Begin("ImageLoad", WB_CAT_IMAGE, 0, nullptr);
            ev.AddUS(data->FullDllName);
            ev.Add(L" base=0x%p size=0x%lx", data->DllBase, data->SizeOfImage);
            ev.Send();
        }
    } else if (reason == LDR_DLL_NOTIFICATION_REASON_UNLOADED) {
        {
            WbGuard g;
            if (g) {
                WbEv ev;
                ev.Begin("ImageUnload", WB_CAT_IMAGE, 0, nullptr);
                ev.AddUS(data->FullDllName);
                ev.Send();
            }
        }
        WbModulesOnUnload((uintptr_t)data->DllBase);
    }
}

static void BuildHello(WbHello& hello)
{
    memset(&hello, 0, sizeof(hello));
    hello.h.size = sizeof(hello);
    hello.h.kind = WB_MSG_HELLO;
    hello.h.version = WB_PROTOCOL_VERSION;
    hello.pid = GetCurrentProcessId();

    PROCESS_BASIC_INFORMATION pbi{};
    if (NT_SUCCESS(NtQueryInformationProcess(GetCurrentProcess(), ProcessBasicInformation, &pbi, sizeof(pbi), nullptr)))
        hello.ppid = (uint32_t)(ULONG_PTR)pbi.Reserved3;  // InheritedFromUniqueProcessId

    RTL_USER_PROCESS_PARAMETERS* params = NtCurrentTeb()->ProcessEnvironmentBlock->ProcessParameters;
    if (params) {
        WbSafeCopyUS(&params->ImagePathName, hello.image, _countof(hello.image));
        WbSafeCopyUS(&params->CommandLine, hello.cmdline, _countof(hello.cmdline));
    }
    wcsncpy_s(g_selfImage, hello.image, _TRUNCATE);
}

static BOOL Start(const WbBoot& boot, const wchar_t* method)
{
    if (InterlockedExchange(&g_started, 1))
        return TRUE;
    wcsncpy_s(g_pipeName, boot.pipe, _TRUNCATE);

    WbHello hello;
    BuildHello(hello);
    if (!WbIpcConnect(hello))
        return FALSE;  // no controller: refuse to start, the process runs uninstrumented

    // Once the stubs point into this module it must never unload.
    HMODULE pinned;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCWSTR)&Start, &pinned);

    WbModulesInit();
    WbHandlesInit();
    WbIsolationInit();
    if (HMODULE kb = GetModuleHandleW(L"kernelbase.dll")) {
        g_createProcessInternalW = (uintptr_t)GetProcAddress(kb, "CreateProcessInternalW");
        // x86 has no unwind data to find the function's end: the next exported function bounds it
        const uintptr_t base = (uintptr_t)kb;
        const IMAGE_DATA_DIRECTORY& ed = WbNt(base)->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (g_createProcessInternalW && ed.VirtualAddress) {
            auto* exp = (IMAGE_EXPORT_DIRECTORY*)(base + ed.VirtualAddress);
            auto* funcs = (DWORD*)(base + exp->AddressOfFunctions);
            uintptr_t end = g_createProcessInternalW + 0x10000;
            for (DWORD i = 0; i < exp->NumberOfFunctions; ++i) {
                const uintptr_t f = base + funcs[i];
                if (f > g_createProcessInternalW && f < end && (funcs[i] < ed.VirtualAddress || funcs[i] >= ed.VirtualAddress + ed.Size))
                    end = f;  // (forwarders point into the export directory: not code)
            }
            g_createProcessInternalEnd = end;
        }
    }

    auto reg = (WB_LdrRegisterDllNotification_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "LdrRegisterDllNotification");
    if (reg)
        reg(0, OnDllNotification, nullptr, &g_dllCookie);

    WbSyscallTableInit();  // must read ntdll before the stubs are patched
    wchar_t failed[512];
    int installed = WbInstallDetours(failed, _countof(failed));
    InterlockedExchange(&g_active, 1);

    if (failed[0])
        WbInfo(L"sensor active (%ls): %d syscall hooks installed; not hooked:%ls", method, installed, failed);
    else
        WbInfo(L"sensor active (%ls): %d syscall hooks installed", method, installed);

    // Everything below patches memory or starts threads on our own behalf: never logged.
    WbEnterForce();
    WbExtrasInit();          // export hooks: DNS, AMSI, clocks, sockets, RPC/COM
    WbSyscallMonitorInit();  // instrumentation callback + watchdog
    WbIpcStartSender();
    WbLeave();
    return TRUE;
}

// Fallback path: called in a remote thread after LoadLibraryW.
extern "C" WB_EXPORT DWORD WINAPI WbStartRemote(LPVOID param)
{
    WbBoot boot{};
    if (!WbSafeRead((const WbBoot*)param, boot) || boot.magic != WB_BOOT_MAGIC)
        return 0;
    boot.pipe[_countof(boot.pipe) - 1] = 0;
    return Start(boot, L"remote thread") ? 1 : 0;
}

// Import-table path: the executable's import directory points into the boot block.
static bool FindBoot(WbBoot* out)
{
    const uintptr_t exe = (uintptr_t)NtCurrentTeb()->ProcessEnvironmentBlock->Reserved3[1];  // ImageBaseAddress
    if (!exe)
        return false;
    auto* nt = (IMAGE_NT_HEADERS*)(exe + ((IMAGE_DOS_HEADER*)exe)->e_lfanew);
    IMAGE_DATA_DIRECTORY* dirs = nt->OptionalHeader.DataDirectory;
    const DWORD rva = dirs[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (!rva)
        return false;
    // descriptors start 16-byte aligned right after the WbBoot structure
    const uintptr_t desc = exe + rva;
    const uintptr_t bootAt = desc - ((sizeof(WbBoot) + 15) & ~(size_t)15);
    WbBoot boot{};
    if (!WbSafeRead((const WbBoot*)bootAt, boot) || boot.magic != WB_BOOT_MAGIC || boot.blockBase != bootAt)
        return false;
    boot.pipe[_countof(boot.pipe) - 1] = 0;
    *out = boot;

    // Put the program's own import directory back (imports are already bound at this point).
    DWORD old;
    if (VirtualProtect(&dirs[IMAGE_DIRECTORY_ENTRY_IMPORT], sizeof(IMAGE_DATA_DIRECTORY) * 12, PAGE_READWRITE, &old)) {
        dirs[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = boot.origImportRva;
        dirs[IMAGE_DIRECTORY_ENTRY_IMPORT].Size = boot.origImportSize;
        dirs[IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT].VirtualAddress = boot.origBoundRva;
        dirs[IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT].Size = boot.origBoundSize;
        VirtualProtect(&dirs[IMAGE_DIRECTORY_ENTRY_IMPORT], sizeof(IMAGE_DATA_DIRECTORY) * 12, old, &old);
    }
    SecureZeroMemory((void*)bootAt, sizeof(WbBoot));
    // The block also holds the IAT slot of our anchor import, which the loader keeps no
    // reference to after binding; release it so nothing of the injection remains.
    VirtualFree((void*)bootAt, 0, MEM_RELEASE);
    return true;
}

static void InitSelf(HMODULE module)
{
    g_self = module;
    GetModuleFileNameW(module, g_selfPath, MAX_PATH);
    auto* nt = (IMAGE_NT_HEADERS*)((BYTE*)module + ((IMAGE_DOS_HEADER*)module)->e_lfanew);
    g_selfEnd = (uintptr_t)module + nt->OptionalHeader.SizeOfImage;
    WbSelfProtectInit();
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID)
{
    // Note: no DisableThreadLibraryCalls - the static CRT and static TLS need thread notifications.
    if (reason == DLL_PROCESS_ATTACH) {
        InitSelf(module);
        WbBoot boot;
        if (FindBoot(&boot))
            return Start(boot, L"import table");
        return TRUE;  // loaded by the fallback injector: WbStartRemote follows
    }
    if (reason == DLL_PROCESS_DETACH)
        WbIpcDrain(true);
    return TRUE;
}
