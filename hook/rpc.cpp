// rpc.cpp - which RPC interfaces and COM classes the program uses.
//
// Services, scheduled tasks, WMI, the event log, LSA and the SAM are all driven over RPC / COM.
// The AppContainer blocks most of these calls - but the ATTEMPT is exactly the behaviour an
// analyst needs to see ("tried to create a service", "tried to register a scheduled task").
//
//   RPC: rpcrt4!NdrClientCall2 / NdrClientCall3 / NdrAsyncClientCall / Ndr64AsyncClientCall.
//        Interface UUID + procedure number are decoded; well-known interfaces get names and
//        their dangerous procedures are flagged.
//   COM: combase!CoCreateInstance / CoCreateInstanceEx / CoGetClassObject / CoGetObject.
//        The class id is decoded; classes commonly abused by malware are flagged, and
//        "Elevation:" monikers (UAC bypass) are reported.
#include "sensor.h"
#include <objbase.h>
#include <wchar.h>
#include <intrin.h>

#pragma intrinsic(_ReturnAddress)

extern "C" void WbPreEntry();
constexpr int kMaxPre = 16;
extern "C" void* g_preOriginal[kMaxPre] = {};

namespace {

enum PreKind { PRE_NDR2, PRE_NDR3 };
struct PreHook {
    const wchar_t* module;
    const char*    name;
    PreKind        kind;
};
const PreHook kPre[] = {
    {L"rpcrt4.dll", "NdrClientCall2", PRE_NDR2},
    {L"rpcrt4.dll", "NdrAsyncClientCall", PRE_NDR2},
    {L"rpcrt4.dll", "NdrClientCall3", PRE_NDR3},
    {L"rpcrt4.dll", "Ndr64AsyncClientCall", PRE_NDR3},
};
BYTE* g_preThunks = nullptr;

// ---- well-known RPC interfaces
struct Op {
    uint16_t       opnum;
    const wchar_t* name;
    const char*    attack;  // non-null: suspicious
};
struct Iface {
    const wchar_t* uuid;   // lower-case
    const wchar_t* name;
    Op             ops[10];
};
const Iface kIfaces[] = {
    {L"367abb81-9844-35f1-ad32-98f038001003", L"Service Control Manager (svcctl)",
     {{12, L"RCreateServiceW", "T1543.003"}, {24, L"RCreateServiceA", "T1543.003"}, {11, L"RChangeServiceConfigW", "T1543.003"},
      {19, L"RStartServiceW", "T1569.002"}, {2, L"RDeleteService", "T1489"}, {1, L"RControlService", "T1489"},
      {15, L"ROpenSCManagerW", nullptr}, {16, L"ROpenServiceW", nullptr}, {64, L"ROpenSCManager2", nullptr}}},
    {L"86d35949-83c9-4044-b424-db363231fd0c", L"Task Scheduler (ITaskSchedulerService)",
     {{1, L"SchRpcRegisterTask", "T1053.005"}, {12, L"SchRpcRun", "T1053.005"}, {13, L"SchRpcDelete", "T1053.005"}}},
    {L"1ff70682-0a51-30e8-076d-740be8cee98b", L"Task Scheduler (ATSvc)", {{0, L"NetrJobAdd", "T1053.002"}}},
    {L"378e52b0-c0a9-11cf-822d-00aa0051e40f", L"Task Scheduler (SASec)", {{0, L"SASetAccountInformation", "T1053.005"}}},
    {L"338cd001-2244-31f1-aaaa-900038001003", L"Remote Registry (winreg)", {{22, L"BaseRegSetValue", "T1112"}}},
    {L"82273fdc-e32a-18c3-3f78-827929dc23ea", L"Event Log (eventlog)",
     {{0, L"ElfrClearELFW", "T1070.001"}, {1, L"ElfrBackupELFW", nullptr}}},
    {L"f6beaff7-1e19-4fbb-9f8f-b89e2018337c", L"Event Log (even6)", {{6, L"EvtRpcClearLog", "T1070.001"}}},
    {L"12345778-1234-abcd-ef00-0123456789ab", L"LSA (lsarpc)",
     {{43, L"LsarRetrievePrivateData", "T1003.004"}, {42, L"LsarStorePrivateData", nullptr}}},
    {L"12345778-1234-abcd-ef00-0123456789ac", L"SAM (samr)",
     {{17, L"SamrLookupNamesInDomain", "T1087"}, {13, L"SamrEnumerateUsersInDomain", "T1087.001"},
      {50, L"SamrCreateUser2InDomain", "T1136.001"}, {58, L"SamrSetInformationUser2", "T1098"}}},
    {L"e3514235-4b06-11d1-ab04-00c04fc2dcd2", L"Directory Replication (drsuapi)", {{3, L"IDL_DRSGetNCChanges", "T1003.006"}}},
    {L"12345678-1234-abcd-ef00-01234567cffb", L"Netlogon", {{30, L"NetrServerPasswordSet2", "T1210"}}},
    {L"4b324fc8-1670-01d3-1278-5a47bf6ee188", L"Server service (srvsvc)",
     {{15, L"NetrShareEnum", "T1135"}, {14, L"NetrShareAdd", nullptr}}},
    {L"6bffd098-a112-3610-9833-46c3f87e345a", L"Workstation service (wkssvc)", {{2, L"NetrWkstaUserEnum", "T1033"}}},
    {L"c681d488-d850-11d0-8c52-00c04fd90f7e", L"EFS (efsrpc)", {{0, L"EfsRpcOpenFileRaw", "T1187"}}},
    {L"12345678-1234-abcd-ef00-0123456789ab", L"Print spooler (spoolss)",
     {{65, L"RpcRemoteFindFirstPrinterChangeNotificationEx", "T1187"}, {89, L"RpcAddPrinterDriverEx", "T1547.012"}}},
    {L"45776b01-5956-4485-9f80-f428f7d60129", L"DNS client cache", {}},
};

const Iface* FindIface(const wchar_t* uuid)
{
    for (const Iface& i : kIfaces)
        if (_wcsicmp(i.uuid, uuid) == 0)
            return &i;
    return nullptr;
}

void GuidText(const GUID& g, wchar_t* out, size_t cch)
{
    _snwprintf_s(out, cch, _TRUNCATE, L"%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x", g.Data1, g.Data2, g.Data3,
                 g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3], g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
}

// RPC_CLIENT_INTERFACE { UINT Length; RPC_SYNTAX_IDENTIFIER InterfaceId { GUID; RPC_VERSION }; ... }
bool InterfaceFromStubDesc(const void* stubDesc, GUID* out)
{
    const void* info = nullptr;  // MIDL_STUB_DESC::RpcInterfaceInformation is the first member
    return WbSafeRead((const void* const*)stubDesc, info) && info && WbSafeRead((const GUID*)((const BYTE*)info + 4), *out);
}

void LogRpc(const GUID& iface, uint32_t opnum, void* ret)
{
    wchar_t uuid[40];
    GuidText(iface, uuid, _countof(uuid));
    const Iface* known = FindIface(uuid);
    const Op* op = nullptr;
    if (known)
        for (const Op& o : known->ops)
            if (o.name && o.opnum == opnum)
                op = &o;
    if (known && !known->ops[0].name)
        return;  // known and uninteresting (resolver cache, ...)
    WbEv ev;
    ev.Begin("RPC.Call", WB_CAT_RPC, 0, ret);
    ev.e.flags |= WB_F_PRECALL;
    if (known)
        ev.Add(L"%ls", known->name);
    else
        ev.Add(L"interface {%ls}", uuid);
    if (op)
        ev.Add(L" %ls", op->name);
    else
        ev.Add(L" opnum=%u", opnum);
    if (known)
        ev.Add(L" {%ls}", uuid);
    if (op && op->attack && !ev.systemOrigin)  // Windows components start services etc. on their own
        ev.Flag(WB_F_SUSPICIOUS, L"sensitive RPC procedure", op->attack);
    else if (op && op->attack)
        ev.Attack(op->attack);
    else if (!known)
        ev.e.flags |= WB_F_TRACE;
    ev.Send();
}

// ---- COM classes
struct Clsid {
    const wchar_t* clsid;  // lower-case, no braces
    const wchar_t* name;
    const char*    attack; // non-null: suspicious
};
const Clsid kClsids[] = {
    // WMI itself is everyday plumbing (systeminfo, tasklist, getmac ...): what is asked of it is
    // classified in wmi.cpp
    {L"4590f811-1d3a-11d0-891f-00aa004b2e24", L"WbemLocator (WMI)", nullptr},
    {L"76a64158-cb41-11d1-8b02-00600806d9b6", L"WbemScripting.SWbemLocator (WMI)", nullptr},
    {L"0f87369f-a4e5-4cfc-bd3e-73e6154572dd", L"Schedule.Service (Task Scheduler)", "T1053.005"},
    {L"4991d34b-80a1-4291-83b6-3328366b9097", L"BITS BackgroundCopyManager", "T1197"},
    {L"f935dc22-1cf0-11d0-adb9-00c04fd58a0b", L"WScript.Shell", "T1059"},
    {L"72c24dd5-d70a-438b-8a42-98424b88afb8", L"WScript.Shell (Windows Script Host)", "T1059"},
    {L"13709620-c279-11ce-a49e-444553540000", L"Shell.Application", "T1059"},
    {L"9ba05972-f6a8-11cf-a442-00a0c90a8f39", L"ShellWindows", "T1021.003"},
    {L"c08afd90-f2a1-11d1-8455-00a0c91f3880", L"ShellBrowserWindow", "T1021.003"},
    {L"49b2791a-b1ae-4c90-9b8e-e860ba07f889", L"MMC20.Application", "T1021.003"},
    {L"3e5fc7f9-9a51-4367-9063-a120244fbec7", L"CMSTPLUA (UAC bypass)", "T1548.002"},
    {L"d2e7041b-2927-42fb-8e9f-7ce93b6dc937", L"ColorDataProxy (UAC bypass)", "T1548.002"},
    {L"0002df01-0000-0000-c000-000000000046", L"InternetExplorer.Application", "T1559.001"},
    {L"0006f03a-0000-0000-c000-000000000046", L"Outlook.Application", "T1114"},
    {L"00024500-0000-0000-c000-000000000046", L"Excel.Application", "T1559.001"},
    {L"000209ff-0000-0000-c000-000000000046", L"Word.Application", "T1559.001"},
    {L"e2b3c97f-6ae1-41ac-817a-f6f92166d7dd", L"HNetCfg.FwPolicy2 (firewall)", "T1562.004"},
    {L"2087c2f4-2cef-4953-a8ab-66779b670495", L"WinHttp.WinHttpRequest", "T1105"},
    {L"f6d90f16-9c73-11d3-b32e-00c04f990bb4", L"Msxml2.XMLHTTP", "T1105"},
    {L"afba6b42-5692-48ea-8141-dc517dcf0ef1", L"Msxml2.ServerXMLHTTP", "T1105"},
    {L"00000566-0000-0010-8000-00aa006d2ea4", L"ADODB.Stream", "T1105"},
    {L"0d43fe01-f093-11cf-8940-00a0c9054228", L"Scripting.FileSystemObject", nullptr},
    {L"dc12a687-737f-11cf-884d-00aa004b2e24", L"WbemObjectTextSrc (WMI)", "T1047"},
    // Windows 11 stubs such as System32\calc.exe hand over to the Store app through this broker
    {L"6c3ee638-b588-4d7d-b30a-e7e36759305d", L"Packaged app activation broker", nullptr},
    {L"45ba127d-10a8-46ea-8ab7-56ea9078943c", L"ApplicationActivationManager (packaged apps)", nullptr},
};

const Clsid* FindClsid(const wchar_t* text)
{
    for (const Clsid& c : kClsids)
        if (_wcsicmp(c.clsid, text) == 0)
            return &c;
    return nullptr;
}

void LogCom(const char* api, const CLSID* clsid, HRESULT hr, void* ret, const wchar_t* extra = nullptr)
{
    GUID g{};
    if (!WbSafeRead(clsid, g))
        return;
    wchar_t text[40];
    GuidText(g, text, _countof(text));
    const Clsid* known = FindClsid(text);
    WbEv ev;
    ev.Begin(api, WB_CAT_RPC, hr, ret);
    if (known)
        ev.Add(L"%ls {%ls}", known->name, text);
    else
        ev.Add(L"{%ls}", text);
    if (extra)
        ev.Add(L" %ls", extra);
    if (known && known->attack)
        ev.Flag(WB_F_SUSPICIOUS, L"COM class often abused by malware", known->attack);
    ev.Send();
}

typedef HRESULT(STDAPICALLTYPE* CoCreateInstance_t)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID*);
typedef HRESULT(STDAPICALLTYPE* CoCreateInstanceEx_t)(REFCLSID, IUnknown*, DWORD, COSERVERINFO*, DWORD, MULTI_QI*);
typedef HRESULT(STDAPICALLTYPE* CoGetClassObject_t)(REFCLSID, DWORD, LPVOID, REFIID, LPVOID*);
typedef HRESULT(STDAPICALLTYPE* CoGetObject_t)(LPCWSTR, BIND_OPTS*, REFIID, void**);
CoCreateInstance_t   O_CoCreateInstance = nullptr;
CoCreateInstanceEx_t O_CoCreateInstanceEx = nullptr;
CoGetClassObject_t   O_CoGetClassObject = nullptr;
CoGetObject_t        O_CoGetObject = nullptr;

HRESULT STDAPICALLTYPE H_CoCreateInstance(REFCLSID clsid, LPUNKNOWN outer, DWORD ctx, REFIID iid, LPVOID* out)
{
    const HRESULT hr = O_CoCreateInstance(clsid, outer, ctx, iid, out);
    void* obj = nullptr;
    if (SUCCEEDED(hr) && out && WbSafeRead(out, obj) && obj)
        WbWmiOnCreated(clsid, obj);
    WbGuard g;
    if (g)
        LogCom("COM.CoCreateInstance", &clsid, hr, _ReturnAddress());
    return hr;
}

HRESULT STDAPICALLTYPE H_CoCreateInstanceEx(REFCLSID clsid, IUnknown* outer, DWORD ctx, COSERVERINFO* server, DWORD n, MULTI_QI* qi)
{
    const HRESULT hr = O_CoCreateInstanceEx(clsid, outer, ctx, server, n, qi);
    if (SUCCEEDED(hr) && qi)
        for (DWORD i = 0; i < n && i < 16; ++i) {
            MULTI_QI q{};
            if (WbSafeRead(&qi[i], q) && SUCCEEDED(q.hr) && q.pItf) {
                WbWmiOnCreated(clsid, q.pItf);
                break;
            }
        }
    WbGuard g;
    if (g) {
        wchar_t host[128] = L"";
        COSERVERINFO si{};
        if (server && WbSafeRead(server, si) && si.pwszName) {
            wchar_t name[100];
            WbSafeCopyWide(si.pwszName, 99, name, _countof(name));
            _snwprintf_s(host, _TRUNCATE, L"on %ls", name);
        }
        LogCom("COM.CoCreateInstanceEx", &clsid, hr, _ReturnAddress(), host[0] ? host : nullptr);
    }
    return hr;
}

HRESULT STDAPICALLTYPE H_CoGetClassObject(REFCLSID clsid, DWORD ctx, LPVOID info, REFIID iid, LPVOID* out)
{
    const HRESULT hr = O_CoGetClassObject(clsid, ctx, info, iid, out);
    WbGuard g;
    if (g)
        LogCom("COM.CoGetClassObject", &clsid, hr, _ReturnAddress());
    return hr;
}

HRESULT STDAPICALLTYPE H_CoGetObject(LPCWSTR name, BIND_OPTS* opts, REFIID iid, void** out)
{
    const HRESULT hr = O_CoGetObject(name, opts, iid, out);
    WbGuard g;
    if (g) {
        wchar_t text[300];
        WbSafeCopyWide(name, 299, text, _countof(text));
        WbEv ev;
        ev.Begin("COM.CoGetObject", WB_CAT_RPC, hr, _ReturnAddress());
        ev.AddStr(text);
        if (WbContainsI(text, L"Elevation:"))
            ev.Flag(WB_F_SUSPICIOUS, L"elevation moniker (UAC bypass?)", "T1548.002");
        else if (WbContainsI(text, L"winmgmts:"))
            ev.Flag(WB_F_SUSPICIOUS, L"WMI moniker", "T1047");
        ev.Send();
    }
    return hr;
}

void InstallRpc(HMODULE m)
{
    if (!g_preThunks) {
        g_preThunks = (BYTE*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!g_preThunks)
            return;
        for (int i = 0; i < (int)_countof(kPre); ++i) {
            BYTE* t = g_preThunks + i * 32;
            WbEmitIndexThunk(t, (UINT32)i, (const void*)&WbPreEntry);
        }
        DWORD old;
        VirtualProtect(g_preThunks, 4096, PAGE_EXECUTE_READ, &old);
        FlushInstructionCache(GetCurrentProcess(), g_preThunks, 4096);
        WbOwnRegion(g_preThunks);
    }
    int n = 0;
    for (int i = 0; i < (int)_countof(kPre); ++i)
        n += WbHookExport(m, kPre[i].name, g_preThunks + i * 32, &g_preOriginal[i]);
    if (n)
        WbInfo(L"RPC hooks: %d NDR client entry points hooked", n);
}

void InstallCom(HMODULE m)
{
    int n = 0;
    n += WbHookExport(m, "CoCreateInstance", (void*)H_CoCreateInstance, (void**)&O_CoCreateInstance);
    n += WbHookExport(m, "CoCreateInstanceEx", (void*)H_CoCreateInstanceEx, (void**)&O_CoCreateInstanceEx);
    n += WbHookExport(m, "CoGetClassObject", (void*)H_CoGetClassObject, (void**)&O_CoGetClassObject);
    n += WbHookExport(m, "CoGetObject", (void*)H_CoGetObject, (void**)&O_CoGetObject);
    if (n)
        WbInfo(L"COM hooks: %d activation functions hooked", n);
}

}  // namespace

// Called by WbPreEntry before an NDR client call proceeds.
extern "C" void WbPreLog(ULONG index, const void* a1, ULONG_PTR a2, void* ret)
{
    if (index >= _countof(kPre))
        return;
    WbGuard g;
    if (!g)
        return;
    GUID iface{};
    uint32_t opnum = 0;
    if (kPre[index].kind == PRE_NDR2) {
        // (PMIDL_STUB_DESC, PFORMAT_STRING): Oi header = handle type, Oi flags, [rpc flags x4], proc num
        BYTE hdr[8] = {};
        if (!InterfaceFromStubDesc(a1, &iface) || !WbSafeCopy(hdr, (const void*)a2, sizeof(hdr)))
            return;
        const size_t at = (hdr[1] & 0x08) ? 6 : 2;
        opnum = (uint32_t)(hdr[at] | (hdr[at + 1] << 8));
    } else {
        // (PMIDL_STUBLESS_PROXY_INFO, procnum): pProxyInfo->pStubDesc is the first member
        const void* desc = nullptr;
        if (!WbSafeRead((const void* const*)a1, desc) || !InterfaceFromStubDesc(desc, &iface))
            return;
        opnum = (uint32_t)a2;
    }
    LogRpc(iface, opnum, ret);
}

void WbRpcInit()
{
    if (!(g_cfg.flags & WB_CFG_RPC))
        return;
    if (HMODULE m = GetModuleHandleW(L"rpcrt4.dll"))
        InstallRpc(m);
    if (HMODULE m = GetModuleHandleW(L"combase.dll"))
        InstallCom(m);
}

void WbRpcOnModule(HMODULE module, const wchar_t* baseName)
{
    if (!(g_cfg.flags & WB_CFG_RPC))
        return;
    if (_wcsicmp(baseName, L"rpcrt4.dll") == 0)
        InstallRpc(module);
    else if (_wcsicmp(baseName, L"combase.dll") == 0)
        InstallCom(module);
}
