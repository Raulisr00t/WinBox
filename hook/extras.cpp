// extras.cpp - start-up and module-load fan-out for the sensors beyond the ntdll detours.
//
//   dns.cpp       resolver + getpeername hooks (ws2_32, dnsapi)
//   amsi.cpp      script / assembly content (amsi)
//   timewarp.cpp  clocks consistent with shortened sleeps (kernel32, kernelbase, ntdll, winmm)
//   rpc.cpp       RPC interfaces and COM classes (rpcrt4, combase)
//   ui.cpp        keyboard / clipboard / screen / window probing (win32u stubs)
#include "sensor.h"

void WbExtrasInit()
{
    WbDnsInit();
    WbAmsiInit();
    WbTimeInit();
    WbRpcInit();
    WbUiInit();
    WbIdInit();
    WbHwInit();
    WbCryptInit();
    WbTlsInit();
    WbEvasionInit();
    WbUserInit();
    WbOwnRegionsPublish();
}

void WbOnModuleLoaded(HMODULE module, const wchar_t* baseName)
{
    WbDnsOnModule(module, baseName);
    WbAmsiOnModule(module, baseName);
    WbTimeOnModule(module, baseName);
    WbRpcOnModule(module, baseName);
    WbUiOnModule(module, baseName);
    WbHwOnModule(module, baseName);
    WbCryptOnModule(module, baseName);
    WbTlsOnModule(module, baseName);
    WbUserOnModule(module, baseName);
    WbSyscallMonitorOnModule(baseName, module);
    WbOwnRegionsPublish();
}
