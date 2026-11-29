// dllmain.cpp - sensor bootstrap: connect to the controller, map modules, install hooks.
#include "sensor.h"
#include <wchar.h>

HMODULE  g_self = nullptr;
wchar_t  g_selfPath[MAX_PATH] = L"";
WbConfig g_cfg = {};
volatile LONG g_active = 0;

static PVOID g_dllCookie = nullptr;

static VOID CALLBACK OnDllNotification(ULONG reason, const WB_LDR_DLL_NOTIFICATION_DATA* data, PVOID)
{
    if (reason == LDR_DLL_NOTIFICATION_REASON_LOADED) {
        WbModulesOnLoad((uintptr_t)data->DllBase, data->SizeOfImage, data->BaseDllName);
        if (g_active) {
            // resolver DLLs: hook their exports before anyone binds to them
            wchar_t base[64];
            WbSafeCopyUS(data->BaseDllName, base, _countof(base));
            WbDnsOnModule((HMODULE)data->DllBase, base);
            WbSyscallMonitorOnModule(base, (HMODULE)data->DllBase);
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
    WbSafeCopyUS(&params->ImagePathName, hello.image, _countof(hello.image));
    WbSafeCopyUS(&params->CommandLine, hello.cmdline, _countof(hello.cmdline));
}

static BOOL Attach(HMODULE self)
{
    g_self = self;
    GetModuleFileNameW(self, g_selfPath, MAX_PATH);

    WbHello hello;
    BuildHello(hello);
    if (!WbIpcConnect(hello))
        return FALSE;  // no controller: refuse to load, the process runs uninstrumented

    // Once the stubs point into this module it must never unload.
    HMODULE pinned;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCWSTR)&Attach, &pinned);

    WbModulesInit();
    WbHandlesInit();
    WbIsolationInit();
    if (HMODULE kb = GetModuleHandleW(L"kernelbase.dll"))
        g_createProcessInternalW = (uintptr_t)GetProcAddress(kb, "CreateProcessInternalW");

    auto reg = (WB_LdrRegisterDllNotification_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "LdrRegisterDllNotification");
    if (reg)
        reg(0, OnDllNotification, nullptr, &g_dllCookie);

    WbSyscallTableInit();  // must read ntdll before the stubs are patched
    wchar_t failed[512];
    int installed = WbInstallDetours(failed, _countof(failed));
    InterlockedExchange(&g_active, 1);

    if (failed[0])
        WbInfo(L"sensor active: %d syscall hooks installed; not hooked:%ls", installed, failed);
    else
        WbInfo(L"sensor active: %d syscall hooks installed", installed);
    WbDnsInit();
    WbSyscallMonitorInit();
    return TRUE;
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID)
{
    // Note: no DisableThreadLibraryCalls - the static CRT and static TLS need thread notifications.
    if (reason == DLL_PROCESS_ATTACH)
        return Attach(module);
    return TRUE;
}
