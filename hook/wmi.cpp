// wmi.cpp - what the program asks WMI (WQL queries, method calls, event subscriptions).
//
// WMI is COM: the program creates a WbemLocator, connects to a namespace and gets an
// IWbemServices proxy from wbemprox / fastprox. Those objects' virtual tables are shared by all
// instances in the process, so their entries are patched once, right after the first
// WbemLocator is created (COM.CoCreateInstance hook, rpc.cpp):
//   IWbemLocator::ConnectServer        -> namespace; patches the IWbemServices it returns
//   IWbemServices::ExecQuery(+Async), ExecNotificationQuery(+Async)  -> the WQL text
//   IWbemServices::ExecMethod          -> e.g. Win32_Process::Create (process creation through WMI)
//   IWbemServices::PutInstance         -> __EventFilter / consumers / bindings (persistence)
//   IEnumWbemClassObject::Next + IWbemClassObject::Get -> VM vendor strings in results are
//                                         replaced (hardware profile), like in the registry
// Classic VM / sandbox checks (Win32_ComputerSystem, Win32_BIOS, thermal zones, fans, ...) and
// security-product discovery (root\SecurityCenter2) are tagged.
// ConnectServer to a local namespace fails inside an AppContainer; then the program gets the
// WMI broker's emulated machine instead (wmibroker.cpp), and its events say so.
#include "sensor.h"
#include <objbase.h>
#include <oleauto.h>
#include <wchar.h>
#include <intrin.h>

#pragma intrinsic(_ReturnAddress)

namespace {

const GUID kClsidWbemLocator = {0x4590f811, 0x1d3a, 0x11d0, {0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24}};
const GUID kIidWbemLocator = {0xdc12a687, 0x737f, 0x11cf, {0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24}};

// One patched slot per (vtable, index); the detour finds its original through the object's vtable.
struct Slot {
    void** vtable;
    int    index;
    void*  original;
};
Slot    g_slots[64];
LONG    g_slotCount = 0;
SRWLOCK g_slotLock = SRWLOCK_INIT;

void* Original(void* obj, int index)
{
    void** vt = *(void***)obj;
    AcquireSRWLockShared(&g_slotLock);
    void* r = nullptr;
    for (LONG i = 0; i < g_slotCount && !r; ++i)
        if (g_slots[i].vtable == vt && g_slots[i].index == index)
            r = g_slots[i].original;
    ReleaseSRWLockShared(&g_slotLock);
    return r;
}

void Patch(void* obj, int index, void* detour)
{
    if (!obj)
        return;
    void** vt = nullptr;
    if (!WbSafeRead((void** const*)obj, vt) || !vt)
        return;
    AcquireSRWLockExclusive(&g_slotLock);
    bool done = false;
    for (LONG i = 0; i < g_slotCount && !done; ++i)
        done = g_slots[i].vtable == vt && g_slots[i].index == index;
    if (!done && g_slotCount < (LONG)_countof(g_slots) && vt[index] != detour) {
        DWORD old;
        if (VirtualProtect(&vt[index], sizeof(void*), PAGE_READWRITE, &old)) {
            g_slots[g_slotCount++] = {vt, index, vt[index]};
            InterlockedExchangePointer(&vt[index], detour);
            VirtualProtect(&vt[index], sizeof(void*), old, &old);
        }
    }
    ReleaseSRWLockExclusive(&g_slotLock);
}

// oleaut32 is loaded by every WMI client; the sensor itself does not import it
void ClearVariant(VARIANT* v)
{
    typedef HRESULT(WINAPI * VariantClear_t)(VARIANT*);
    static VariantClear_t clear = nullptr;
    if (!clear)
        if (HMODULE m = GetModuleHandleW(L"oleaut32.dll"))
            clear = (VariantClear_t)GetProcAddress(m, "VariantClear");
    if (clear)
        clear(v);
}

UINT BstrLen(BSTR b) { return b ? ((const UINT*)b)[-1] / sizeof(wchar_t) : 0; }  // the BSTR length prefix

void Text(BSTR s, wchar_t* out, size_t cch)
{
    out[0] = 0;
    if (s)
        WbSafeCopyWide(s, cch - 1, out, cch);
}

// tags for well-known WQL / class names
void Classify(WbEv& ev, const wchar_t* text)
{
    // Hardware inventory is what systeminfo, getmac, installers and every asset tool read: system
    // information discovery. Classes that only matter for telling a VM from a PC (fans, thermal
    // zones, caches, ports, probes) and queries naming a hypervisor are VM checks.
    static const wchar_t* const kVm[] = {L"Win32_Fan", L"MSAcpi_ThermalZoneTemperature", L"Win32_CacheMemory",
                                         L"Win32_PortConnector", L"Win32_TemperatureProbe", L"Win32_VoltageProbe",
                                         L"CIM_TemperatureSensor", L"CIM_Fan", L"Win32_PerfFormattedData_Counters_ThermalZoneInformation"};
    static const wchar_t* const kInventory[] = {L"Win32_ComputerSystem", L"Win32_BIOS", L"Win32_BaseBoard", L"Win32_DiskDrive",
                                                L"Win32_VideoController", L"Win32_PnPEntity", L"Win32_PhysicalMemory",
                                                L"Win32_Processor", L"CIM_Memory", L"Win32_NetworkAdapter", L"Win32_OperatingSystem",
                                                L"Win32_LogicalDisk", L"Win32_ComputerSystemProduct"};
    static const wchar_t* const kHypervisors[] = {L"vmware", L"virtualbox", L"vbox", L"qemu", L"xen", L"kvm", L"hyper-v",
                                                  L"parallels", L"virtual machine", L"bochs", L"innotek"};
    if (WbContainsI(text, L"AntiVirusProduct") || WbContainsI(text, L"FirewallProduct") || WbContainsI(text, L"AntiSpywareProduct")) {
        ev.Flag(WB_F_SUSPICIOUS, L"security software discovery (WMI)", "T1518.001");
        return;
    }
    if (WbContainsI(text, L"Win32_ShadowCopy")) {
        ev.Flag(WB_F_SUSPICIOUS, L"shadow copies (WMI)", "T1490");
        return;
    }
    if (WbContainsI(text, L"__EventFilter") || WbContainsI(text, L"EventConsumer") || WbContainsI(text, L"__FilterToConsumerBinding")) {
        ev.Flag(WB_F_SUSPICIOUS, L"WMI event subscription (persistence)", "T1546.003");
        return;
    }
    // hypervisor names count inside the query's quoted values only ("QuickFixEngineering" is not Xen)
    for (const wchar_t* q = text; *q; ++q) {
        if (*q != L'\'' && *q != L'"')
            continue;
        const wchar_t quote = *q;
        const wchar_t* end = wcschr(q + 1, quote);
        if (!end)
            break;
        wchar_t literal[128];
        const size_t n = (size_t)(end - q - 1) < _countof(literal) - 1 ? (size_t)(end - q - 1) : _countof(literal) - 1;
        wcsncpy_s(literal, q + 1, n);
        for (const wchar_t* h : kHypervisors)
            if (WbContainsI(literal, h)) {
                ev.Flag(WB_F_SUSPICIOUS, L"vm-check (WMI)", "T1497.001");
                return;
            }
        q = end;
    }
    for (const wchar_t* c : kVm)
        if (WbContainsI(text, c)) {
            ev.Flag(WB_F_SUSPICIOUS, L"vm-check (WMI)", "T1497.001");
            return;
        }
    for (const wchar_t* c : kInventory)
        if (WbContainsI(text, c)) {
            ev.Add(L" [hardware / system inventory]");
            ev.Attack("T1082");
            return;
        }
    if (WbContainsI(text, L"Win32_Process"))
        ev.Attack("T1057");
}

typedef HRESULT(STDMETHODCALLTYPE* ConnectServer_t)(void*, BSTR, BSTR, BSTR, BSTR, long, BSTR, void*, void**);
typedef HRESULT(STDMETHODCALLTYPE* ExecQuery_t)(void*, BSTR, BSTR, long, void*, void**);
typedef HRESULT(STDMETHODCALLTYPE* ExecMethod_t)(void*, BSTR, BSTR, long, void*, void*, void**, void**);
typedef HRESULT(STDMETHODCALLTYPE* PutInstance_t)(void*, void*, long, void*, void**);
typedef HRESULT(STDMETHODCALLTYPE* Next_t)(void*, long, ULONG, void**, ULONG*);
typedef HRESULT(STDMETHODCALLTYPE* Get_t)(void*, LPCWSTR, long, VARIANT*, long*, long*);

enum { kConnect = 3, kExecQuery = 20, kExecQueryAsync = 21, kExecNotif = 22, kExecNotifAsync = 23, kExecMethod = 24,
       kExecMethodAsync = 25, kPutInstance = 14, kPutInstanceAsync = 15, kNext = 4, kGet = 4 };

void PatchServices(void* svc);
void PatchEnum(void* e);

HRESULT STDMETHODCALLTYPE H_Get(void* self, LPCWSTR name, long flags, VARIANT* v, long* type, long* flavor)
{
    const HRESULT hr = ((Get_t)Original(self, kGet))(self, name, flags, v, type, flavor);
    if (SUCCEEDED(hr) && v && WbHwActive())
        __try {
            if (v->vt == VT_BSTR && v->bstrVal)
                WbHwScrubW(v->bstrVal, BstrLen(v->bstrVal));
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
    return hr;
}

HRESULT STDMETHODCALLTYPE H_Next(void* self, long timeout, ULONG count, void** objs, ULONG* returned)
{
    const HRESULT hr = ((Next_t)Original(self, kNext))(self, timeout, count, objs, returned);
    if (SUCCEEDED(hr) && objs && WbHwActive()) {
        void* first = nullptr;
        if (WbSafeRead(objs, first) && first)
            Patch(first, kGet, (void*)H_Get);
    }
    return hr;
}

void LogQuery(const char* api, BSTR lang, BSTR query, HRESULT hr, void* ret, bool emulated = false)
{
    WbGuard g;
    if (!g)
        return;
    wchar_t q[400], l[16];
    Text(query, q, _countof(q));
    Text(lang, l, _countof(l));
    WbEv ev;
    ev.Begin(api, WB_CAT_RPC, hr, ret);
    ev.Add(L"%ls: %ls", l[0] ? l : L"WQL", q);
    Classify(ev, q);
    if (emulated)
        ev.Flag(WB_F_MODIFIED, L"answered by the WMI emulation");
    if (ev.systemOrigin && !(ev.e.flags & WB_F_SUSPICIOUS))
        ev.e.flags |= WB_F_TRACE;
    ev.Send();
}

#define QUERY_DETOUR(name, index, last)                                                                       \
    HRESULT STDMETHODCALLTYPE H_##name(void* self, BSTR lang, BSTR query, long flags, void* ctx, void** out)  \
    {                                                                                                         \
        const HRESULT hr = ((ExecQuery_t)Original(self, index))(self, lang, query, flags, ctx, out);          \
        if (last && SUCCEEDED(hr) && out) {                                                                   \
            void* e = nullptr;                                                                                \
            if (WbSafeRead(out, e) && e)                                                                      \
                PatchEnum(e);                                                                                 \
        }                                                                                                     \
        LogQuery("WMI." #name, lang, query, hr, _ReturnAddress());                                           \
        return hr;                                                                                            \
    }
QUERY_DETOUR(ExecQuery, kExecQuery, true)
QUERY_DETOUR(ExecQueryAsync, kExecQueryAsync, false)
QUERY_DETOUR(ExecNotificationQuery, kExecNotif, false)
QUERY_DETOUR(ExecNotificationQueryAsync, kExecNotifAsync, false)

void LogMethod(BSTR path, BSTR method, HRESULT hr, void* ret, bool emulated = false)
{
    WbGuard g;
    if (!g)
        return;
    wchar_t p[260], m[64];
    Text(path, p, _countof(p));
    Text(method, m, _countof(m));
    WbEv ev;
    ev.Begin("WMI.ExecMethod", WB_CAT_RPC, hr, ret);
    ev.Add(L"%ls::%ls", p, m);
    if (WbContainsI(p, L"Win32_Process") && _wcsicmp(m, L"Create") == 0)
        ev.Flag(WB_F_SUSPICIOUS, L"process created through WMI", "T1047");
    else if (WbContainsI(p, L"Win32_ShadowCopy") && _wcsicmp(m, L"Delete") == 0)
        ev.Flag(WB_F_SUSPICIOUS, L"shadow copy deleted (WMI)", "T1490");
    else if (WbContainsI(p, L"StdRegProv") && (_wcsnicmp(m, L"Set", 3) == 0 || _wcsnicmp(m, L"Create", 6) == 0 ||
                                                 _wcsnicmp(m, L"Delete", 6) == 0))
        ev.Flag(WB_F_SUSPICIOUS, L"registry changed through WMI", "T1112");
    else if (WbContainsI(p, L"StdRegProv"))
        ev.Add(L" [registry read through WMI]"), ev.Attack("T1012");
    else
        Classify(ev, p);
    if (emulated)
        ev.Flag(WB_F_MODIFIED, L"answered by the WMI emulation");
    ev.Send();
}

HRESULT STDMETHODCALLTYPE H_ExecMethod(void* self, BSTR path, BSTR method, long flags, void* ctx, void* in, void** out, void** result)
{
    const HRESULT hr = ((ExecMethod_t)Original(self, kExecMethod))(self, path, method, flags, ctx, in, out, result);
    LogMethod(path, method, hr, _ReturnAddress());
    return hr;
}

HRESULT STDMETHODCALLTYPE H_ExecMethodAsync(void* self, BSTR path, BSTR method, long flags, void* ctx, void* in, void* sink)
{
    typedef HRESULT(STDMETHODCALLTYPE * F)(void*, BSTR, BSTR, long, void*, void*, void*);
    const HRESULT hr = ((F)Original(self, kExecMethodAsync))(self, path, method, flags, ctx, in, sink);
    LogMethod(path, method, hr, _ReturnAddress());
    return hr;
}

// the class of an object being written (__EventFilter, CommandLineEventConsumer, ...)
void ClassOf(void* inst, wchar_t* cls, size_t cch)
{
    __try {
        VARIANT v;
        memset(&v, 0, sizeof(v));  // VT_EMPTY
        void* get = (*(void***)inst)[kGet];
        Get_t f = (Get_t)(get == (void*)H_Get ? Original(inst, kGet) : get);
        if (f && SUCCEEDED(f(inst, L"__CLASS", 0, &v, nullptr, nullptr)) && v.vt == VT_BSTR && v.bstrVal)
            WbSafeCopyWide(v.bstrVal, cch - 1, cls, cch);
        ClearVariant(&v);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

void LogPut(void* inst, HRESULT hr, void* ret, bool emulated = false)
{
    WbGuard g;
    if (!g)
        return;
    wchar_t cls[128] = L"?";
    ClassOf(inst, cls, _countof(cls));
    WbEv ev;
    ev.Begin("WMI.PutInstance", WB_CAT_RPC, hr, ret);
    ev.Add(L"instance of %ls", cls);
    Classify(ev, cls);
    if (emulated)
        ev.Flag(WB_F_MODIFIED, L"answered by the WMI emulation");
    ev.Send();
}

HRESULT STDMETHODCALLTYPE H_PutInstance(void* self, void* inst, long flags, void* ctx, void** result)
{
    const HRESULT hr = ((PutInstance_t)Original(self, kPutInstance))(self, inst, flags, ctx, result);
    LogPut(inst, hr, _ReturnAddress());
    return hr;
}

HRESULT STDMETHODCALLTYPE H_PutInstanceAsync(void* self, void* inst, long flags, void* ctx, void** sink)
{
    const HRESULT hr = ((PutInstance_t)Original(self, kPutInstanceAsync))(self, inst, flags, ctx, sink);
    LogPut(inst, hr, _ReturnAddress());
    return hr;
}

bool StoreOut(void** out, void* v)
{
    __try {
        *out = v;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

HRESULT STDMETHODCALLTYPE H_ConnectServer(void* self, BSTR ns, BSTR user, BSTR pw, BSTR locale, long flags, BSTR authority,
                                          void* ctx, void** out)
{
    HRESULT hr = ((ConnectServer_t)Original(self, kConnect))(self, ns, user, pw, locale, flags, authority, ctx, out);
    void* svc = nullptr;
    bool emulated = false;
    if (SUCCEEDED(hr) && out && WbSafeRead(out, svc) && svc) {
        PatchServices(svc);
    } else if (FAILED(hr) && out) {
        // refused (AppContainer): a real machine always answers a local query - the broker does
        wchar_t n[200];
        Text(ns, n, _countof(n));
        if (SUCCEEDED(WbWmiBrokerConnect(n, &svc))) {
            if (StoreOut(out, svc)) {
                hr = S_OK;
                emulated = true;
            } else {
                ((IUnknown*)svc)->Release();
            }
        }
    }
    WbGuard g;
    if (g) {
        wchar_t n[200];
        Text(ns, n, _countof(n));
        WbEv ev;
        ev.Begin("WMI.ConnectServer", WB_CAT_RPC, hr, _ReturnAddress());
        ev.Add(L"namespace %ls", n);
        if (emulated)
            ev.Flag(WB_F_MODIFIED, L"answered by the WMI emulation");
        if (WbContainsI(n, L"SecurityCenter"))
            ev.Flag(WB_F_SUSPICIOUS, L"security software discovery (WMI)", "T1518.001");
        else if (WbContainsI(n, L"\\\\") && !WbContainsI(n, L"\\\\.\\") && !WbContainsI(n, L"localhost") &&
                 !WbContainsI(n, WbIdComputerName()))
            ev.Flag(WB_F_SUSPICIOUS, L"remote WMI", "T1047");
        else if (ev.systemOrigin)
            ev.e.flags |= WB_F_TRACE;
        ev.Send();
    }
    return hr;
}

void PatchServices(void* svc)
{
    Patch(svc, kExecQuery, (void*)H_ExecQuery);
    Patch(svc, kExecQueryAsync, (void*)H_ExecQueryAsync);
    Patch(svc, kExecNotif, (void*)H_ExecNotificationQuery);
    Patch(svc, kExecNotifAsync, (void*)H_ExecNotificationQueryAsync);
    Patch(svc, kExecMethod, (void*)H_ExecMethod);
    Patch(svc, kExecMethodAsync, (void*)H_ExecMethodAsync);
    Patch(svc, kPutInstance, (void*)H_PutInstance);
    Patch(svc, kPutInstanceAsync, (void*)H_PutInstanceAsync);
}

void PatchEnum(void* e)
{
    if (WbHwActive())
        Patch(e, kNext, (void*)H_Next);
}

}  // namespace

// Logging for the WMI broker's own IWbemServices (always "emulated").
void WbWmiLogQuery(const char* api, const wchar_t* lang, const wchar_t* query, HRESULT hr, void* ret)
{
    LogQuery(api, (BSTR)lang, (BSTR)query, hr, ret, true);
}
void WbWmiLogMethod(const wchar_t* path, const wchar_t* method, HRESULT hr, void* ret)
{
    LogMethod((BSTR)path, (BSTR)method, hr, ret, true);
}
void WbWmiLogPut(void* instance, HRESULT hr, void* ret) { LogPut(instance, hr, ret, true); }

// After CoCreateInstance(Ex) / CoGetClassObject+CreateInstance: a WbemLocator gets watched.
void WbWmiOnCreated(REFCLSID clsid, void* obj)
{
    if (!obj || !(g_cfg.flags & WB_CFG_RPC) || memcmp(&clsid, &kClsidWbemLocator, sizeof(GUID)) != 0)
        return;
    __try {
        IUnknown* unk = (IUnknown*)obj;
        void* loc = nullptr;
        if (SUCCEEDED(unk->QueryInterface(kIidWbemLocator, &loc)) && loc) {
            Patch(loc, kConnect, (void*)H_ConnectServer);
            ((IUnknown*)loc)->Release();
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}
