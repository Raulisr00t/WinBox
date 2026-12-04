// wmibroker.cpp - answers WMI inside the sandbox with an emulated, believable machine.
//
// An AppContainer may create a WbemLocator, but IWbemLocator::ConnectServer is refused. A real
// machine never refuses a local WMI query, so a sample that checks Win32_ComputerSystem, counts
// fans, asks SecurityCenter2 for the antivirus or starts a process through Win32_Process.Create
// would see the sandbox - and the analysis would miss what it does next. When ConnectServer to a
// local namespace fails, wmi.cpp asks this broker for an IWbemServices instead. It is a plain
// in-process COM object:
//
//   IWbemServices         ExecQuery(+Async), CreateInstanceEnum(+Async), GetObject(+Async),
//                         ExecMethod(+Async), PutInstance(+Async), Delete*, OpenNamespace,
//                         ExecNotificationQuery (an event that never comes, like an idle machine)
//   IClientSecurity       so CoSetProxyBlanket on the "proxy" succeeds
//   IEnumWbemClassObject  over the query's results
//   IWbemClassObject      Get / Put / GetNames / BeginEnumeration-Next / Clone / SpawnInstance /
//                         GetMethod / GetObjectText, with the __CLASS / __PATH / ... system properties
//
// The machine is the one the rest of the sensor shows: the session's computer name and identity
// seed (identity.cpp), at least the hardware profile's cores / memory / disk / uptime
// (hwprofile.cpp), the process list without the sandbox's helpers, a Dell desktop with fans,
// thermal zones, caches, ports, memory sticks and Windows Defender. WQL is parsed here:
// SELECT <props | *> FROM <class> [WHERE ...] with AND / OR / NOT / parentheses, = <> != < > <= >=,
// LIKE ('%', '_'), IS [NOT] NULL.
//
// Win32_Process.Create really starts the command - inside the sandbox, as a child that is
// instrumented like any other - so a chain that hands its next stage to WMI keeps running.
// Everything the program asks is logged by wmi.cpp's helpers with the program's return address.
#include "sensor.h"
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>
#include <intrin.h>
#include <wchar.h>

#pragma intrinsic(_ReturnAddress)

namespace {

// ===================================================================== oleaut32 (not imported)

struct Ole {
    BSTR(WINAPI* SysAllocString)(const OLECHAR*) = nullptr;
    void(WINAPI* SysFreeString)(BSTR) = nullptr;
    SAFEARRAY*(WINAPI* SafeArrayCreateVector)(VARTYPE, LONG, ULONG) = nullptr;
    HRESULT(WINAPI* SafeArrayPutElement)(SAFEARRAY*, LONG*, void*) = nullptr;
    HRESULT(WINAPI* VariantClear)(VARIANTARG*) = nullptr;
    bool ok = false;
} g_ole;

bool OleReady()
{
    if (g_ole.ok)
        return true;
    HMODULE m = GetModuleHandleW(L"oleaut32.dll");
    if (!m)
        m = LoadLibraryW(L"oleaut32.dll");
    if (!m)
        return false;
    *(FARPROC*)&g_ole.SysAllocString = GetProcAddress(m, "SysAllocString");
    *(FARPROC*)&g_ole.SysFreeString = GetProcAddress(m, "SysFreeString");
    *(FARPROC*)&g_ole.SafeArrayCreateVector = GetProcAddress(m, "SafeArrayCreateVector");
    *(FARPROC*)&g_ole.SafeArrayPutElement = GetProcAddress(m, "SafeArrayPutElement");
    *(FARPROC*)&g_ole.VariantClear = GetProcAddress(m, "VariantClear");
    g_ole.ok = g_ole.SysAllocString && g_ole.SysFreeString && g_ole.SafeArrayCreateVector && g_ole.SafeArrayPutElement &&
               g_ole.VariantClear;
    return g_ole.ok;
}

void* Alloc(size_t n) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n); }

// The objects are free-threaded: they aggregate COM's free-threaded marshaler, so a client that
// moves them between apartments (.NET's System.Management does) gets the same pointer back
// instead of needing proxy / stub registrations that do not exist for them.
struct Ftm {
    IUnknown* inner = nullptr;
    HRESULT Query(IUnknown* outer, REFIID iid, void** out)
    {
        if (!inner) {
            typedef HRESULT(WINAPI * Create_t)(LPUNKNOWN, LPUNKNOWN*);
            static Create_t create = (Create_t)GetProcAddress(GetModuleHandleW(L"ole32.dll"), "CoCreateFreeThreadedMarshaler");
            IUnknown* u = nullptr;
            if (!create || FAILED(create(outer, &u)) || !u)
                return E_NOINTERFACE;
            if (InterlockedCompareExchangePointer((void**)&inner, u, nullptr) != nullptr)
                u->Release();
        }
        return inner->QueryInterface(iid, out);
    }
    void Release()
    {
        if (inner)
            inner->Release();
        inner = nullptr;
    }
};
void  Free(void* p)
{
    if (p)
        HeapFree(GetProcessHeap(), 0, p);
}
wchar_t* Dup(const wchar_t* s)
{
    if (!s)
        return nullptr;
    const size_t n = wcslen(s) + 1;
    auto* d = (wchar_t*)Alloc(n * sizeof(wchar_t));
    if (d)
        memcpy(d, s, n * sizeof(wchar_t));
    return d;
}

// CoSetProxyBlanket / CoQueryProxyBlanket on our "proxies": accepted, nothing to change.
template <class Base>
struct Blanket : public IClientSecurity {
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** out) override { return Self()->QueryInterface(iid, out); }
    ULONG STDMETHODCALLTYPE AddRef() override { return Self()->AddRef(); }
    ULONG STDMETHODCALLTYPE Release() override { return Self()->Release(); }
    HRESULT STDMETHODCALLTYPE QueryBlanket(IUnknown*, DWORD* authn, DWORD* authz, OLECHAR** principal, DWORD* level,
                                           DWORD* imp, void** info, DWORD* caps) override
    {
        if (authn) *authn = RPC_C_AUTHN_WINNT;
        if (authz) *authz = RPC_C_AUTHZ_NONE;
        if (principal) *principal = nullptr;
        if (level) *level = RPC_C_AUTHN_LEVEL_CALL;
        if (imp) *imp = RPC_C_IMP_LEVEL_IMPERSONATE;
        if (info) *info = nullptr;
        if (caps) *caps = EOAC_NONE;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE SetBlanket(IUnknown*, DWORD, DWORD, OLECHAR*, DWORD, DWORD, void*, DWORD) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE CopyProxy(IUnknown* proxy, IUnknown** copy) override
    {
        if (!copy)
            return E_POINTER;
        *copy = proxy;
        if (proxy)
            proxy->AddRef();
        return S_OK;
    }
    Base* Self() { return static_cast<Base*>(this); }
};

// IID_IAgileObject: "may be called from any apartment" (true: the objects are free-threaded)
const GUID kIidAgile = {0x94ea2b94, 0xe9cc, 0x49e0, {0xc0, 0xff, 0xee, 0x64, 0xca, 0x8f, 0x5b, 0x90}};

const HRESULT kNotFound = (HRESULT)0x80041002;      // WBEM_E_NOT_FOUND
const HRESULT kInvalidQuery = (HRESULT)0x80041017;  // WBEM_E_INVALID_QUERY
const HRESULT kNotSupported = (HRESULT)0x8004100C;  // WBEM_E_NOT_SUPPORTED
const HRESULT kInvalidParam = (HRESULT)0x80041008;  // WBEM_E_INVALID_PARAMETER
const HRESULT kTimedOut = (HRESULT)0x00040004;      // WBEM_S_TIMEDOUT

// ===================================================================== qualifier sets
// Read-only sets: "key" / "CIMTYPE" on properties, "Static" on class methods (PowerShell only
// shows a class's static methods), nothing on classes. Put / Delete are accepted and ignored.
class Quals final : public IWbemQualifierSet {
public:
    static void* operator new(size_t n) { return Alloc(n); }
    static void  operator delete(void* p) { Free(p); }

    LONG    refs = 1;
    wchar_t names[4][24] = {};
    wchar_t text[4][24] = {};  // empty: boolean true
    int     count = 0, cursor = -1;

    Quals& Add(const wchar_t* name, const wchar_t* value = nullptr)
    {
        if (count < 4) {
            wcsncpy_s(names[count], name, _TRUNCATE);
            wcsncpy_s(text[count], value ? value : L"", _TRUNCATE);
            ++count;
        }
        return *this;
    }
    HRESULT Value(int i, VARIANT* v)
    {
        memset(v, 0, sizeof(*v));
        if (!text[i][0]) {
            v->vt = VT_BOOL;
            v->boolVal = VARIANT_TRUE;
            return S_OK;
        }
        if (!OleReady())
            return E_OUTOFMEMORY;
        v->vt = VT_BSTR;
        v->bstrVal = g_ole.SysAllocString(text[i]);
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** out) override
    {
        if (!out)
            return E_POINTER;
        if (iid == __uuidof(IUnknown) || iid == __uuidof(IWbemQualifierSet)) {
            *out = static_cast<IWbemQualifierSet*>(this);
            AddRef();
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return (ULONG)InterlockedIncrement(&refs); }
    ULONG STDMETHODCALLTYPE Release() override
    {
        const LONG r = InterlockedDecrement(&refs);
        if (!r)
            delete this;
        return (ULONG)r;
    }
    HRESULT STDMETHODCALLTYPE Get(LPCWSTR name, long, VARIANT* v, long* flavor) override
    {
        for (int i = 0; name && i < count; ++i)
            if (_wcsicmp(names[i], name) == 0) {
                if (flavor)
                    *flavor = 0;
                return v ? Value(i, v) : S_OK;
            }
        return (HRESULT)0x80041002;  // WBEM_E_NOT_FOUND
    }
    HRESULT STDMETHODCALLTYPE Put(LPCWSTR, VARIANT*, long) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE Delete(LPCWSTR) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE GetNames(long, SAFEARRAY** out) override
    {
        if (!out || !OleReady())
            return E_INVALIDARG;
        SAFEARRAY* sa = g_ole.SafeArrayCreateVector(VT_BSTR, 0, (ULONG)count);
        if (!sa)
            return E_OUTOFMEMORY;
        for (LONG i = 0; i < count; ++i) {
            BSTR b = g_ole.SysAllocString(names[i]);
            g_ole.SafeArrayPutElement(sa, &i, b);
            g_ole.SysFreeString(b);
        }
        *out = sa;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE BeginEnumeration(long) override
    {
        cursor = 0;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Next(long, BSTR* name, VARIANT* v, long* flavor) override
    {
        if (cursor < 0 || cursor >= count)
            return WBEM_S_NO_MORE_DATA;
        const int i = cursor++;
        if (name) {
            if (!OleReady())
                return E_OUTOFMEMORY;
            *name = g_ole.SysAllocString(names[i]);
        }
        if (flavor)
            *flavor = 0;
        return v ? Value(i, v) : S_OK;
    }
    HRESULT STDMETHODCALLTYPE EndEnumeration() override
    {
        cursor = -1;
        return S_OK;
    }
};

const wchar_t* CimTypeName(CIMTYPE t)
{
    switch (t & ~CIM_FLAG_ARRAY) {
    case CIM_BOOLEAN: return L"boolean";
    case CIM_UINT8: return L"uint8";
    case CIM_UINT16: return L"uint16";
    case CIM_SINT16: return L"sint16";
    case CIM_UINT32: return L"uint32";
    case CIM_SINT32: return L"sint32";
    case CIM_UINT64: return L"uint64";
    case CIM_SINT64: return L"sint64";
    case CIM_DATETIME: return L"datetime";
    case CIM_OBJECT: return L"object";
    default: return L"string";
    }
}

// The methods a class object lists (BeginMethodEnumeration / NextMethod).
const wchar_t* const kProcessMethods[] = {L"Create", L"Terminate", L"GetOwner", L"GetOwnerSid"};

// ===================================================================== the object model

const int kMaxProps = 48;
struct Prop {
    wchar_t  name[48];
    CIMTYPE  type;        // CIM_STRING, CIM_UINT32, ... ; CIM_FLAG_ARRAY | CIM_STRING for lists
    bool     null;
    ULONGLONG num;        // integers and booleans
    wchar_t* str;         // strings, 64-bit integers, datetimes; lists are '\n'-separated
};

class Obj final : public IWbemClassObject, public Blanket<Obj> {
public:
    static void* operator new(size_t n) { return Alloc(n); }
    static void  operator delete(void* p) { Free(p); }

    LONG    refs = 1;
    wchar_t cls[64] = L"";
    wchar_t ns[64] = L"ROOT\\CIMV2";
    wchar_t key[48] = L"";   // key property, for __RELPATH
    long    genus = 2;       // 1 class, 2 instance
    Prop    props[kMaxProps] = {};
    int     count = 0;
    int     cursor = -1;     // BeginEnumeration / Next
    long    enumFlags = 0;

    Ftm     ftm;

    Obj(const wchar_t* c, const wchar_t* n) { Set(c, n); }
    ~Obj()
    {
        ftm.Release();
        for (int i = 0; i < count; ++i)
            Free(props[i].str);
    }
    void Set(const wchar_t* c, const wchar_t* n)
    {
        wcsncpy_s(cls, c ? c : L"", _TRUNCATE);
        if (n)
            wcsncpy_s(ns, n, _TRUNCATE);
    }

    Prop* Find(const wchar_t* name)
    {
        for (int i = 0; i < count; ++i)
            if (_wcsicmp(props[i].name, name) == 0)
                return &props[i];
        return nullptr;
    }
    Prop* Slot(const wchar_t* name)
    {
        if (Prop* p = Find(name)) {
            Free(p->str);
            p->str = nullptr;
            return p;
        }
        if (count >= kMaxProps)
            return nullptr;
        Prop* p = &props[count++];
        memset(p, 0, sizeof(*p));
        wcsncpy_s(p->name, name, _TRUNCATE);
        return p;
    }
    Obj& S(const wchar_t* name, const wchar_t* v, CIMTYPE t = CIM_STRING)
    {
        if (Prop* p = Slot(name)) {
            p->type = t;
            p->null = v == nullptr;
            p->str = Dup(v);
        }
        return *this;
    }
    Obj& N(const wchar_t* name, ULONGLONG v, CIMTYPE t = CIM_UINT32)
    {
        if (t == CIM_UINT64 || t == CIM_SINT64) {
            wchar_t b[32];
            swprintf_s(b, L"%llu", v);
            return S(name, b, t);
        }
        if (Prop* p = Slot(name)) {
            p->type = t;
            p->num = v;
        }
        return *this;
    }
    Obj& B(const wchar_t* name, bool v) { return N(name, v ? 1 : 0, CIM_BOOLEAN); }
    Obj& Null(const wchar_t* name, CIMTYPE t = CIM_STRING)
    {
        if (Prop* p = Slot(name)) {
            p->type = t;
            p->null = true;
        }
        return *this;
    }
    Obj& K(const wchar_t* name)
    {
        wcsncpy_s(key, name, _TRUNCATE);
        return *this;
    }

    // value as text (for WHERE and __RELPATH); false when null
    bool Text(const Prop* p, wchar_t* out, size_t cch) const
    {
        out[0] = 0;
        if (!p || p->null)
            return false;
        if (p->str)
            wcsncpy_s(out, cch, p->str, _TRUNCATE);
        else if (p->type == CIM_BOOLEAN)
            wcsncpy_s(out, cch, p->num ? L"TRUE" : L"FALSE", _TRUNCATE);
        else
            swprintf_s(out, cch, L"%llu", p->num);
        return true;
    }

    void RelPath(wchar_t* out, size_t cch)
    {
        wchar_t v[260];
        const Prop* p = key[0] ? Find(key) : nullptr;
        if (genus == 1 || !p)
            wcsncpy_s(out, cch, cls, _TRUNCATE);
        else if (p->type == CIM_STRING && Text(p, v, _countof(v))) {
            wchar_t esc[520];  // object paths escape \ and " inside quoted key values
            size_t n = 0;
            for (const wchar_t* c = v; *c && n + 2 < _countof(esc); ++c) {
                if (*c == L'\\' || *c == L'"')
                    esc[n++] = L'\\';
                esc[n++] = *c;
            }
            esc[n] = 0;
            swprintf_s(out, cch, L"%ls.%ls=\"%ls\"", cls, key, esc);
        }
        else if (Text(p, v, _countof(v)))
            swprintf_s(out, cch, L"%ls.%ls=%ls", cls, key, v);
        else
            wcsncpy_s(out, cch, cls, _TRUNCATE);
    }

    Obj* Copy(long newGenus)
    {
        Obj* o = new Obj(cls, ns);
        if (!o)
            return nullptr;
        wcsncpy_s(o->key, key, _TRUNCATE);
        o->genus = newGenus;
        for (int i = 0; i < count; ++i) {
            o->props[i] = props[i];
            o->props[i].str = Dup(props[i].str);
        }
        o->count = count;
        return o;
    }

    // ---- VARIANT conversions
    HRESULT ToVariant(const Prop* p, VARIANT* v)
    {
        memset(v, 0, sizeof(*v));
        if (p->null) {
            v->vt = VT_NULL;
            return S_OK;
        }
        if (!OleReady())
            return E_OUTOFMEMORY;
        if (p->type & CIM_FLAG_ARRAY) {
            ULONG n = 0;
            for (const wchar_t* s = p->str; s && *s;) {
                ++n;
                const wchar_t* nl = wcschr(s, L'\n');
                s = nl ? nl + 1 : nullptr;
            }
            SAFEARRAY* sa = g_ole.SafeArrayCreateVector(VT_BSTR, 0, n);
            if (!sa)
                return E_OUTOFMEMORY;
            LONG i = 0;
            for (const wchar_t* s = p->str; s && *s; ++i) {
                const wchar_t* nl = wcschr(s, L'\n');
                wchar_t item[260];
                wcsncpy_s(item, s, nl ? (size_t)(nl - s) : _TRUNCATE);
                BSTR b = g_ole.SysAllocString(item);
                g_ole.SafeArrayPutElement(sa, &i, b);  // copies the BSTR
                g_ole.SysFreeString(b);
                s = nl ? nl + 1 : nullptr;
            }
            v->vt = VT_ARRAY | VT_BSTR;
            v->parray = sa;
            return S_OK;
        }
        switch (p->type) {
        case CIM_BOOLEAN:
            v->vt = VT_BOOL;
            v->boolVal = p->num ? VARIANT_TRUE : VARIANT_FALSE;
            return S_OK;
        case CIM_UINT8:
            v->vt = VT_UI1;
            v->bVal = (BYTE)p->num;
            return S_OK;
        case CIM_SINT32:
        case CIM_UINT32:
        case CIM_UINT16:
        case CIM_SINT16:
            v->vt = VT_I4;
            v->lVal = (LONG)p->num;
            return S_OK;
        default:  // strings, 64-bit integers and datetimes are BSTRs in WMI
            v->vt = VT_BSTR;
            v->bstrVal = g_ole.SysAllocString(p->str ? p->str : L"");
            return v->bstrVal ? S_OK : E_OUTOFMEMORY;
        }
    }

    HRESULT System(const wchar_t* name, VARIANT* v, CIMTYPE* t)
    {
        wchar_t buf[400];
        CIMTYPE type = CIM_STRING;
        bool isNum = false;
        long num = 0;
        if (_wcsicmp(name, L"__CLASS") == 0 || _wcsicmp(name, L"__DYNASTY") == 0)
            wcsncpy_s(buf, cls, _TRUNCATE);
        else if (_wcsicmp(name, L"__RELPATH") == 0)
            RelPath(buf, _countof(buf));
        else if (_wcsicmp(name, L"__NAMESPACE") == 0)
            wcsncpy_s(buf, ns, _TRUNCATE);
        else if (_wcsicmp(name, L"__SERVER") == 0)
            wcsncpy_s(buf, WbIdComputerName(), _TRUNCATE);
        else if (_wcsicmp(name, L"__PATH") == 0) {
            wchar_t rel[300];
            RelPath(rel, _countof(rel));
            swprintf_s(buf, L"\\\\%ls\\%ls:%ls", WbIdComputerName(), ns, rel);
        } else if (_wcsicmp(name, L"__GENUS") == 0) {
            isNum = true, num = genus, type = CIM_SINT32;
        } else if (_wcsicmp(name, L"__PROPERTY_COUNT") == 0) {
            isNum = true, num = count, type = CIM_SINT32;
        } else if (_wcsicmp(name, L"__SUPERCLASS") == 0 || _wcsicmp(name, L"__DERIVATION") == 0) {
            if (t)
                *t = _wcsicmp(name, L"__DERIVATION") == 0 ? (CIM_FLAG_ARRAY | CIM_STRING) : CIM_STRING;
            if (v) {
                memset(v, 0, sizeof(*v));
                v->vt = VT_NULL;
            }
            return S_OK;
        } else {
            return kNotFound;
        }
        if (t)
            *t = type;
        if (!v)
            return S_OK;
        memset(v, 0, sizeof(*v));
        if (isNum) {
            v->vt = VT_I4;
            v->lVal = num;
            return S_OK;
        }
        if (!OleReady())
            return E_OUTOFMEMORY;
        v->vt = VT_BSTR;
        v->bstrVal = g_ole.SysAllocString(buf);
        return S_OK;
    }

    // ---- IUnknown
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** out) override
    {
        if (!out)
            return E_POINTER;
        if (iid == __uuidof(IUnknown) || iid == __uuidof(IWbemClassObject) || iid == kIidAgile) {
            *out = static_cast<IWbemClassObject*>(this);
            AddRef();
            return S_OK;
        }
        if (iid == __uuidof(IClientSecurity)) {
            *out = static_cast<IClientSecurity*>(this);
            AddRef();
            return S_OK;
        }
        if (iid == __uuidof(IMarshal))
            return ftm.Query(static_cast<IWbemClassObject*>(this), iid, out);
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return (ULONG)InterlockedIncrement(&refs); }
    ULONG STDMETHODCALLTYPE Release() override
    {
        const LONG r = InterlockedDecrement(&refs);
        if (!r)
            delete this;
        return (ULONG)r;
    }

    // ---- IWbemClassObject
    HRESULT STDMETHODCALLTYPE GetQualifierSet(IWbemQualifierSet** q) override
    {
        if (!q)
            return kInvalidParam;
        Quals* s = new Quals();
        if (s && genus == 1)
            s->Add(L"dynamic").Add(L"provider", L"CIMWin32");
        *q = s;
        return s ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT STDMETHODCALLTYPE Get(LPCWSTR name, long, VARIANT* v, CIMTYPE* t, long* flavor) override
    {
        if (!name)
            return kInvalidParam;
        if (flavor)
            *flavor = name[0] == L'_' && name[1] == L'_' ? WBEM_FLAVOR_ORIGIN_SYSTEM : WBEM_FLAVOR_ORIGIN_LOCAL;
        if (name[0] == L'_' && name[1] == L'_')
            return System(name, v, t);
        const Prop* p = Find(name);
        if (!p)
            return kNotFound;
        if (t)
            *t = p->type;
        return v ? ToVariant(p, v) : S_OK;
    }
    HRESULT STDMETHODCALLTYPE Put(LPCWSTR name, long, VARIANT* v, CIMTYPE t) override
    {
        if (!name || (name[0] == L'_' && name[1] == L'_'))
            return kInvalidParam;
        VARIANT x{};
        if (v)
            WbSafeRead(v, x);
        switch (x.vt) {
        case VT_EMPTY:
        case VT_NULL:
            Null(name, t ? t : CIM_STRING);
            break;
        case VT_BSTR: {
            wchar_t* s = (wchar_t*)Alloc(1040 * sizeof(wchar_t));
            if (!s)
                return E_OUTOFMEMORY;
            WbSafeCopyWide(x.bstrVal, 1039, s, 1040);
            S(name, s, t ? t : CIM_STRING);
            Free(s);
            break;
        }
        case VT_BOOL:
            B(name, x.boolVal != VARIANT_FALSE);
            break;
        case VT_I1: case VT_UI1:
            N(name, x.bVal, t ? t : CIM_UINT8);
            break;
        case VT_I2: case VT_UI2:
            N(name, (USHORT)x.iVal, t ? t : CIM_UINT16);
            break;
        case VT_I4: case VT_UI4: case VT_INT: case VT_UINT:
            N(name, (ULONG)x.lVal, t ? t : CIM_UINT32);
            break;
        case VT_I8: case VT_UI8:
            N(name, (ULONGLONG)x.llVal, CIM_UINT64);
            break;
        default:
            Null(name, t ? t : CIM_STRING);  // objects, arrays: kept as present but empty
            break;
        }
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Delete(LPCWSTR name) override
    {
        if (Prop* p = name ? Find(name) : nullptr) {
            Free(p->str);
            p->str = nullptr;
            p->null = true;
            return S_OK;
        }
        return kNotFound;
    }
    HRESULT STDMETHODCALLTYPE GetNames(LPCWSTR, long flags, VARIANT*, SAFEARRAY** names) override
    {
        if (!names)
            return kInvalidParam;
        *names = nullptr;
        if (!OleReady())
            return E_OUTOFMEMORY;
        static const wchar_t* const kSys[] = {L"__GENUS", L"__CLASS", L"__SUPERCLASS", L"__DYNASTY", L"__RELPATH",
                                              L"__PROPERTY_COUNT", L"__DERIVATION", L"__SERVER", L"__NAMESPACE", L"__PATH"};
        const long origin = flags & 0x70;  // WBEM_FLAG_SYSTEM_ONLY 0x30, NONSYSTEM_ONLY 0x40, LOCAL_ONLY 0x10, PROPAGATED_ONLY 0x20
        const bool sys = origin == 0 || origin == WBEM_FLAG_SYSTEM_ONLY;
        const bool own = origin != WBEM_FLAG_SYSTEM_ONLY;
        const ULONG n = (sys ? (ULONG)_countof(kSys) : 0) + (own ? (ULONG)count : 0);
        SAFEARRAY* sa = g_ole.SafeArrayCreateVector(VT_BSTR, 0, n);
        if (!sa)
            return E_OUTOFMEMORY;
        LONG i = 0;
        auto put = [&](const wchar_t* s) {
            BSTR b = g_ole.SysAllocString(s);
            g_ole.SafeArrayPutElement(sa, &i, b);
            g_ole.SysFreeString(b);
            ++i;
        };
        if (sys)
            for (const wchar_t* s : kSys)
                put(s);
        if (own)
            for (int k = 0; k < count; ++k)
                put(props[k].name);
        *names = sa;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE BeginEnumeration(long flags) override
    {
        cursor = 0;
        enumFlags = flags;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Next(long, BSTR* name, VARIANT* v, CIMTYPE* t, long* flavor) override
    {
        if (cursor < 0)
            return (HRESULT)0x80041029;  // WBEM_E_UNEXPECTED
        if (enumFlags == WBEM_FLAG_SYSTEM_ONLY || cursor >= count)
            return WBEM_S_NO_MORE_DATA;
        const Prop* p = &props[cursor++];
        if (name) {
            if (!OleReady())
                return E_OUTOFMEMORY;
            *name = g_ole.SysAllocString(p->name);
        }
        if (t)
            *t = p->type;
        if (flavor)
            *flavor = WBEM_FLAVOR_ORIGIN_LOCAL;
        return v ? ToVariant(p, v) : S_OK;
    }
    HRESULT STDMETHODCALLTYPE EndEnumeration() override
    {
        cursor = -1;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetPropertyQualifierSet(LPCWSTR name, IWbemQualifierSet** q) override
    {
        if (!q)
            return kInvalidParam;
        *q = nullptr;
        const Prop* p = name ? Find(name) : nullptr;
        if (!p)
            return kNotFound;
        Quals* s = new Quals();
        if (!s)
            return E_OUTOFMEMORY;
        s->Add(L"CIMTYPE", CimTypeName(p->type));
        if (key[0] && _wcsicmp(name, key) == 0)
            s->Add(L"key");
        *q = s;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Clone(IWbemClassObject** out) override
    {
        if (!out)
            return kInvalidParam;
        *out = Copy(genus);
        return *out ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT STDMETHODCALLTYPE GetObjectText(long, BSTR* text) override
    {
        if (!text || !OleReady())
            return kInvalidParam;
        auto* buf = (wchar_t*)Alloc(16384 * sizeof(wchar_t));
        if (!buf)
            return E_OUTOFMEMORY;
        size_t n = (size_t)swprintf_s(buf, 16384, L"\ninstance of %ls\n{\n", cls);
        for (int i = 0; i < count && n < 16000; ++i) {
            wchar_t v[260];
            if (!Text(&props[i], v, _countof(v)))
                continue;
            const bool quote = props[i].str && props[i].type != CIM_UINT64 && props[i].type != CIM_SINT64;
            const int w = swprintf_s(buf + n, 16384 - n, quote ? L"\t%ls = \"%ls\";\n" : L"\t%ls = %ls;\n", props[i].name, v);
            if (w > 0)
                n += (size_t)w;
        }
        wcscat_s(buf, 16384, L"};\n");
        *text = g_ole.SysAllocString(buf);
        Free(buf);
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE SpawnDerivedClass(long, IWbemClassObject** out) override
    {
        if (!out)
            return kInvalidParam;
        *out = Copy(1);
        return *out ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT STDMETHODCALLTYPE SpawnInstance(long, IWbemClassObject** out) override
    {
        if (!out)
            return kInvalidParam;
        Obj* o = Copy(2);
        if (o)  // a new instance starts with its properties unset
            for (int i = 0; i < o->count; ++i) {
                Free(o->props[i].str);
                o->props[i].str = nullptr;
                o->props[i].null = true;
            }
        *out = o;
        return o ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT STDMETHODCALLTYPE CompareTo(long, IWbemClassObject* other) override
    {
        return other == this ? WBEM_S_SAME : WBEM_S_DIFFERENT;
    }
    HRESULT STDMETHODCALLTYPE GetPropertyOrigin(LPCWSTR name, BSTR* cl) override
    {
        if (!name || !cl || !Find(name) || !OleReady())
            return kNotFound;
        *cl = g_ole.SysAllocString(cls);
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE InheritsFrom(LPCWSTR ancestor) override
    {
        if (!ancestor)
            return kInvalidParam;
        // Win32_X derives from CIM_X-like bases; the common checks are the class itself and CIM_*
        if (_wcsicmp(ancestor, cls) == 0)
            return WBEM_S_NO_ERROR;
        if (_wcsnicmp(ancestor, L"CIM_", 4) == 0 && WbContainsI(cls, ancestor + 4))
            return WBEM_S_NO_ERROR;
        return WBEM_S_FALSE;
    }
    HRESULT STDMETHODCALLTYPE GetMethod(LPCWSTR name, long, IWbemClassObject** in, IWbemClassObject** out) override;
    HRESULT STDMETHODCALLTYPE PutMethod(LPCWSTR, long, IWbemClassObject*, IWbemClassObject*) override { return kNotSupported; }
    HRESULT STDMETHODCALLTYPE DeleteMethod(LPCWSTR) override { return kNotSupported; }
    int methodCursor = -1;
    HRESULT STDMETHODCALLTYPE BeginMethodEnumeration(long) override
    {
        methodCursor = 0;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE NextMethod(long, BSTR* name, IWbemClassObject** in, IWbemClassObject** out) override
    {
        const bool process = _wcsicmp(cls, L"Win32_Process") == 0;
        if (methodCursor < 0 || !process || methodCursor >= (int)_countof(kProcessMethods))
            return WBEM_S_NO_MORE_DATA;
        const wchar_t* m = kProcessMethods[methodCursor++];
        if (name) {
            if (!OleReady())
                return E_OUTOFMEMORY;
            *name = g_ole.SysAllocString(m);
        }
        return GetMethod(m, 0, in, out);
    }
    HRESULT STDMETHODCALLTYPE EndMethodEnumeration() override
    {
        methodCursor = -1;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetMethodQualifierSet(LPCWSTR name, IWbemQualifierSet** q) override
    {
        if (!q)
            return kInvalidParam;
        Quals* s = new Quals();
        if (s && name && _wcsicmp(name, L"Create") == 0)  // a static method of the class: [wmiclass]'Win32_Process' shows it
            s->Add(L"Static").Add(L"Constructor").Add(L"Implemented");
        else if (s)
            s->Add(L"Implemented");
        *q = s;
        return s ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT STDMETHODCALLTYPE GetMethodOrigin(LPCWSTR, BSTR* cl) override
    {
        if (!cl || !OleReady())
            return kInvalidParam;
        *cl = g_ole.SysAllocString(cls);
        return S_OK;
    }
};

HRESULT STDMETHODCALLTYPE Obj::GetMethod(LPCWSTR name, long, IWbemClassObject** in, IWbemClassObject** out)
{
    if (!name)
        return kInvalidParam;
    const bool process = _wcsicmp(cls, L"Win32_Process") == 0;
    if (in) {
        Obj* o = new Obj(L"__PARAMETERS", ns);
        o->genus = 1;
        if (process && _wcsicmp(name, L"Create") == 0)
            o->Null(L"CommandLine").Null(L"CurrentDirectory").Null(L"ProcessStartupInformation", CIM_OBJECT);
        else if (process && _wcsicmp(name, L"Terminate") == 0)
            o->Null(L"Reason", CIM_UINT32);
        *in = o;
    }
    if (out) {
        Obj* o = new Obj(L"__PARAMETERS", ns);
        o->genus = 1;
        if (process && _wcsicmp(name, L"Create") == 0)
            o->Null(L"ProcessId", CIM_UINT32);
        else if (process && _wcsicmp(name, L"GetOwner") == 0)
            o->Null(L"Domain").Null(L"User");
        else if (process && _wcsicmp(name, L"GetOwnerSid") == 0)
            o->Null(L"Sid");
        o->Null(L"ReturnValue", CIM_UINT32);
        *out = o;
    }
    return S_OK;
}

// ===================================================================== result sets

struct List {
    Obj* items[384];
    int  count = 0;
    void Add(Obj* o)
    {
        if (!o)
            return;
        if (count < (int)_countof(items))
            items[count++] = o;
        else
            o->Release();
    }
};

class Enum final : public IEnumWbemClassObject, public Blanket<Enum> {
public:
    static void* operator new(size_t n) { return Alloc(n); }
    static void  operator delete(void* p) { Free(p); }

    LONG  refs = 1;
    Obj*  items[384];
    ULONG count = 0, pos = 0;
    bool  events = false;  // an event query: nothing ever arrives
    Ftm   ftm;

    ~Enum()
    {
        ftm.Release();
        for (ULONG i = 0; i < count; ++i)
            items[i]->Release();
    }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** out) override
    {
        if (!out)
            return E_POINTER;
        if (iid == __uuidof(IUnknown) || iid == __uuidof(IEnumWbemClassObject) || iid == kIidAgile) {
            *out = static_cast<IEnumWbemClassObject*>(this);
            AddRef();
            return S_OK;
        }
        if (iid == __uuidof(IClientSecurity)) {
            *out = static_cast<IClientSecurity*>(this);
            AddRef();
            return S_OK;
        }
        if (iid == __uuidof(IMarshal))
            return ftm.Query(static_cast<IEnumWbemClassObject*>(this), iid, out);
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return (ULONG)InterlockedIncrement(&refs); }
    ULONG STDMETHODCALLTYPE Release() override
    {
        const LONG r = InterlockedDecrement(&refs);
        if (!r)
            delete this;
        return (ULONG)r;
    }
    HRESULT STDMETHODCALLTYPE Reset() override
    {
        pos = 0;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Next(long timeout, ULONG n, IWbemClassObject** out, ULONG* returned) override
    {
        if (!out || !returned)
            return kInvalidParam;
        *returned = 0;
        if (events) {
            // no process starts, no logons, no USB sticks: wait like an idle machine would
            static HANDLE never = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            WaitForSingleObject(never, timeout < 0 ? INFINITE : (DWORD)timeout);
            return kTimedOut;
        }
        while (*returned < n && pos < count) {
            items[pos]->AddRef();
            out[(*returned)++] = items[pos++];
        }
        return *returned == n ? WBEM_S_NO_ERROR : WBEM_S_FALSE;
    }
    HRESULT STDMETHODCALLTYPE NextAsync(ULONG n, IWbemObjectSink* sink) override
    {
        if (!sink)
            return kInvalidParam;
        ULONG k = 0;
        while (k < n && pos < count) {
            IWbemClassObject* o = items[pos++];
            sink->Indicate(1, &o);
            ++k;
        }
        sink->SetStatus(WBEM_STATUS_COMPLETE, k == n ? WBEM_S_NO_ERROR : WBEM_S_FALSE, nullptr, nullptr);
        return k == n ? WBEM_S_NO_ERROR : WBEM_S_FALSE;
    }
    HRESULT STDMETHODCALLTYPE Clone(IEnumWbemClassObject** out) override
    {
        if (!out)
            return kInvalidParam;
        Enum* e = new Enum();
        if (!e)
            return E_OUTOFMEMORY;
        for (ULONG i = 0; i < count; ++i) {
            items[i]->AddRef();
            e->items[e->count++] = items[i];
        }
        e->pos = pos;
        e->events = events;
        *out = e;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Skip(long, ULONG n) override
    {
        pos = pos + n > count ? count : pos + n;
        return pos < count ? WBEM_S_NO_ERROR : WBEM_S_FALSE;
    }
};

// ===================================================================== the machine

struct Machine {
    wchar_t  name[64];
    wchar_t  user[128];
    ULONG    cores;         // logical processors
    ULONGLONG ramBytes, diskBytes, diskFree;
    ULONGLONG bootTime;     // FILETIME (UTC)
    wchar_t  cpuName[64], cpuVendor[16], cpuId[20];
    ULONG    build;
    wchar_t  serial[8];     // service tag
    wchar_t  uuid[40];
    BYTE     mac[6];
};
Machine       g_m;
INIT_ONCE     g_mOnce = INIT_ONCE_STATIC_INIT;

uint32_t R(uint32_t salt) { return WbIdValue(salt); }

BOOL CALLBACK InitMachine(PINIT_ONCE, PVOID, PVOID*)
{
    WbGuard g;  // the broker's own lookups are not the program's activity
    wcsncpy_s(g_m.name, WbIdComputerName(), _TRUNCATE);
    if (!GetEnvironmentVariableW(L"USERNAME", g_m.user, _countof(g_m.user)))
        wcscpy_s(g_m.user, L"user");

    SYSTEM_INFO si{};
    GetNativeSystemInfo(&si);
    g_m.cores = si.dwNumberOfProcessors;
    if (g_m.cores < g_cfg.hwCores)
        g_m.cores = g_cfg.hwCores;
    MEMORYSTATUSEX ms{sizeof(ms)};
    GlobalMemoryStatusEx(&ms);
    g_m.ramBytes = ms.ullTotalPhys;
    if (g_m.ramBytes < (ULONGLONG)g_cfg.hwRamMB << 20)
        g_m.ramBytes = (ULONGLONG)g_cfg.hwRamMB << 20;
    ULARGE_INTEGER freeB{}, total{}, totalFree{};
    GetDiskFreeSpaceExW(L"C:\\", &freeB, &total, &totalFree);
    g_m.diskBytes = total.QuadPart;
    g_m.diskFree = totalFree.QuadPart;
    if (g_m.diskBytes < (ULONGLONG)g_cfg.hwDiskGB << 30) {
        g_m.diskBytes = (ULONGLONG)g_cfg.hwDiskGB << 30;
        g_m.diskFree = g_m.diskBytes / 5 * 3;
    }
    const LONGLONG now = WbTimeVirtualNow();
    const ULONGLONG uptime = GetTickCount64() * 10000ULL;  // hooked: includes the uptime boost
    g_m.bootTime = (ULONGLONG)now - uptime;

    int r[4];
    char brand[49] = {};
    __cpuid(r, 0x80000000);
    if ((unsigned)r[0] >= 0x80000004) {
        __cpuid((int*)brand, 0x80000002);
        __cpuid((int*)(brand + 16), 0x80000003);
        __cpuid((int*)(brand + 32), 0x80000004);
    }
    const char* b = brand;
    while (*b == ' ')
        ++b;
    swprintf_s(g_m.cpuName, L"%hs", *b ? b : "Intel(R) Core(TM) i7-10700 CPU @ 2.90GHz");
    char vendor[13] = {};
    __cpuid(r, 0);
    memcpy(vendor, &r[1], 4), memcpy(vendor + 4, &r[3], 4), memcpy(vendor + 8, &r[2], 4);
    swprintf_s(g_m.cpuVendor, L"%hs", vendor);
    __cpuid(r, 1);
    swprintf_s(g_m.cpuId, L"%08X%08X", (unsigned)r[3], (unsigned)r[0]);

    typedef LONG(NTAPI * RtlGetVersion_t)(PRTL_OSVERSIONINFOW);
    RTL_OSVERSIONINFOW v{sizeof(v)};
    if (auto f = (RtlGetVersion_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion"))
        f(&v);
    g_m.build = v.dwBuildNumber;

    const wchar_t* alnum = L"0123456789BCDFGHJKLMNPQRSTVWXYZ";
    for (int i = 0; i < 7; ++i)
        g_m.serial[i] = alnum[R(300 + i) % 31];
    g_m.serial[7] = 0;
    swprintf_s(g_m.uuid, L"4C4C4544-%04X-%04X-%04X-%04X%08X", R(310) & 0xFFFF, R(311) & 0xFFFF, (R(312) & 0x0FFF) | 0x8000,
               R(313) & 0xFFFF, R(314));
    g_m.mac[0] = 0xD4, g_m.mac[1] = 0x81, g_m.mac[2] = 0xD7;  // a Dell OUI
    const uint32_t m = R(320);
    g_m.mac[3] = (BYTE)m, g_m.mac[4] = (BYTE)(m >> 8), g_m.mac[5] = (BYTE)(m >> 16);
    return TRUE;
}

const Machine& M()
{
    InitOnceExecuteOnce(&g_mOnce, InitMachine, nullptr, nullptr);
    return g_m;
}

// CIM datetime: yyyymmddHHMMSS.mmmmmm+UUU (UTC)
void CimTime(ULONGLONG ft, wchar_t* out, size_t cch)
{
    FILETIME f{(DWORD)ft, (DWORD)(ft >> 32)};
    SYSTEMTIME s{};
    FileTimeToSystemTime(&f, &s);
    swprintf_s(out, cch, L"%04u%02u%02u%02u%02u%02u.%06u+000", s.wYear, s.wMonth, s.wDay, s.wHour, s.wMinute, s.wSecond,
               (unsigned)s.wMilliseconds * 1000);
}

void MacText(wchar_t* out, size_t cch)
{
    const BYTE* a = M().mac;
    swprintf_s(out, cch, L"%02X:%02X:%02X:%02X:%02X:%02X", a[0], a[1], a[2], a[3], a[4], a[5]);
}

Obj* New(const wchar_t* cls, const wchar_t* ns) { return new Obj(cls, ns); }

// ---- ROOT\CIMV2

void ComputerSystem(List& l)
{
    const Machine& m = M();
    wchar_t un[200];
    swprintf_s(un, L"%ls\\%ls", m.name, m.user);
    Obj* o = New(L"Win32_ComputerSystem", nullptr);
    o->K(L"Name").S(L"Name", m.name).S(L"Caption", m.name).S(L"DNSHostName", m.name).S(L"Domain", L"WORKGROUP")
        .S(L"Workgroup", L"WORKGROUP").S(L"Manufacturer", L"Dell Inc.").S(L"Model", L"OptiPlex 7090")
        .S(L"SystemFamily", L"OptiPlex").S(L"SystemSKUNumber", L"0A5C").S(L"SystemType", L"x64-based PC")
        .N(L"NumberOfProcessors", 1).N(L"NumberOfLogicalProcessors", m.cores).N(L"TotalPhysicalMemory", m.ramBytes, CIM_UINT64)
        .B(L"PartOfDomain", false).B(L"HypervisorPresent", false).S(L"UserName", un).S(L"PrimaryOwnerName", m.user)
        .S(L"Status", L"OK").N(L"PCSystemType", 1, CIM_UINT16).N(L"DomainRole", 0, CIM_UINT16)
        .S(L"BootupState", L"Normal boot").B(L"AutomaticManagedPagefile", true).S(L"Description", L"AT/AT COMPATIBLE");
    l.Add(o);
}

void ComputerSystemProduct(List& l)
{
    const Machine& m = M();
    Obj* o = New(L"Win32_ComputerSystemProduct", nullptr);
    o->K(L"IdentifyingNumber").S(L"IdentifyingNumber", m.serial).S(L"Name", L"OptiPlex 7090").S(L"Vendor", L"Dell Inc.")
        .S(L"Version", L"").S(L"UUID", m.uuid).S(L"Caption", L"Computer System Product").S(L"SKUNumber", L"0A5C");
    l.Add(o);
}

void Bios(List& l)
{
    const Machine& m = M();
    Obj* o = New(L"Win32_BIOS", nullptr);
    o->K(L"Name").S(L"Name", L"2.18.0").S(L"Manufacturer", L"Dell Inc.").S(L"SMBIOSBIOSVersion", L"2.18.0")
        .S(L"Version", L"DELL   - 1072009").S(L"SerialNumber", m.serial).S(L"ReleaseDate", L"20230815000000.000000+000", CIM_DATETIME)
        .N(L"SMBIOSMajorVersion", 3, CIM_UINT16).N(L"SMBIOSMinorVersion", 3, CIM_UINT16).B(L"SMBIOSPresent", true)
        .B(L"PrimaryBIOS", true).S(L"Status", L"OK").S(L"Caption", L"2.18.0").S(L"Description", L"2.18.0")
        .S(L"BIOSVersion", L"DELL   - 1072009\n2.18.0\nDell Inc. - 10000", CIM_FLAG_ARRAY | CIM_STRING)
        .N(L"SystemBiosMajorVersion", 2, CIM_UINT8).N(L"SystemBiosMinorVersion", 18, CIM_UINT8);
    l.Add(o);
}

void BaseBoard(List& l)
{
    const Machine& m = M();
    wchar_t sn[40];
    swprintf_s(sn, L"/%ls/CNFCW00%04u00Q2/", m.serial, R(330) % 10000);
    Obj* o = New(L"Win32_BaseBoard", nullptr);
    o->K(L"Tag").S(L"Tag", L"Base Board").S(L"Manufacturer", L"Dell Inc.").S(L"Product", L"0K6CP7").S(L"Version", L"A00")
        .S(L"SerialNumber", sn).B(L"HostingBoard", true).B(L"PoweredOn", true).S(L"Status", L"OK").S(L"Caption", L"Base Board");
    l.Add(o);
}

void Processor(List& l)
{
    const Machine& m = M();
    const bool intel = wcscmp(m.cpuVendor, L"GenuineIntel") == 0;
    Obj* o = New(L"Win32_Processor", nullptr);
    o->K(L"DeviceID").S(L"DeviceID", L"CPU0").S(L"Name", m.cpuName).S(L"Manufacturer", m.cpuVendor).S(L"ProcessorId", m.cpuId)
        .N(L"NumberOfCores", m.cores > 2 ? m.cores / 2 : m.cores).N(L"NumberOfLogicalProcessors", m.cores)
        .N(L"NumberOfEnabledCore", m.cores > 2 ? m.cores / 2 : m.cores).N(L"ThreadCount", m.cores).N(L"MaxClockSpeed", 2904)
        .N(L"CurrentClockSpeed", 2904).N(L"ExtClock", 100).N(L"L2CacheSize", 2048).N(L"L3CacheSize", 16384)
        .N(L"Architecture", 9, CIM_UINT16).N(L"AddressWidth", 64, CIM_UINT16).N(L"DataWidth", 64, CIM_UINT16)
        .N(L"Family", intel ? 198 : 107, CIM_UINT16).S(L"SocketDesignation", L"LGA1200").S(L"Status", L"OK")
        .S(L"Caption", intel ? L"Intel64 Family 6 Model 165 Stepping 5" : L"AMD64 Family 25 Model 33 Stepping 0")
        .B(L"VirtualizationFirmwareEnabled", false).B(L"VMMonitorModeExtensions", false).S(L"Role", L"CPU");
    l.Add(o);
}

void OperatingSystem(List& l)
{
    const Machine& m = M();
    wchar_t ver[32], boot[32], install[32], local[32], serial[32], sysdir[MAX_PATH], windir[MAX_PATH];
    swprintf_s(ver, L"10.0.%lu", m.build);
    CimTime(m.bootTime, boot, _countof(boot));
    CimTime(m.bootTime - (ULONGLONG)(120 + R(340) % 400) * 864000000000ULL, install, _countof(install));
    CimTime((ULONGLONG)WbTimeVirtualNow(), local, _countof(local));
    swprintf_s(serial, L"00330-%05u-%05u-AAOEM", R(341) % 100000, R(342) % 100000);
    GetSystemDirectoryW(sysdir, MAX_PATH);
    GetWindowsDirectoryW(windir, MAX_PATH);
    wchar_t build[16];
    swprintf_s(build, L"%lu", m.build);
    Obj* o = New(L"Win32_OperatingSystem", nullptr);
    o->K(L"Name").S(L"Name", m.build >= 22000 ? L"Microsoft Windows 11 Pro|C:\\WINDOWS|\\Device\\Harddisk0\\Partition3"
                                              : L"Microsoft Windows 10 Pro|C:\\WINDOWS|\\Device\\Harddisk0\\Partition3")
        .S(L"Caption", m.build >= 22000 ? L"Microsoft Windows 11 Pro" : L"Microsoft Windows 10 Pro").S(L"Version", ver)
        .S(L"BuildNumber", build).S(L"OSArchitecture", L"64-bit").S(L"Manufacturer", L"Microsoft Corporation")
        .S(L"CSName", m.name).S(L"RegisteredUser", m.user).S(L"Organization", L"").S(L"SerialNumber", serial)
        .S(L"SystemDirectory", sysdir).S(L"WindowsDirectory", windir).S(L"SystemDrive", L"C:").S(L"BootDevice", L"\\Device\\HarddiskVolume1")
        .N(L"TotalVisibleMemorySize", m.ramBytes / 1024, CIM_UINT64).N(L"FreePhysicalMemory", m.ramBytes / 1024 / 100 * 55, CIM_UINT64)
        .N(L"TotalVirtualMemorySize", m.ramBytes / 1024 / 100 * 115, CIM_UINT64).N(L"FreeVirtualMemory", m.ramBytes / 1024 / 100 * 60, CIM_UINT64)
        .S(L"LastBootUpTime", boot, CIM_DATETIME).S(L"InstallDate", install, CIM_DATETIME).S(L"LocalDateTime", local, CIM_DATETIME)
        .N(L"OSLanguage", 1033).S(L"CountryCode", L"1").N(L"ProductType", 1).N(L"OSType", 18, CIM_UINT16)
        .N(L"NumberOfUsers", 1).B(L"Primary", true).S(L"Status", L"OK").S(L"Locale", L"0409").N(L"CurrentTimeZone", 0, CIM_SINT16);
    l.Add(o);
}

void DiskDrive(List& l)
{
    const Machine& m = M();
    wchar_t model[64], sn[48];
    const ULONGLONG gb = m.diskBytes >> 30;
    swprintf_s(model, L"SAMSUNG MZVLB%lsHBJQ-000L7", gb > 900 ? L"1T0" : gb > 400 ? L"512" : L"256");
    swprintf_s(sn, L"0025_3881_91B2_%04X.", R(350) & 0xFFFF);
    Obj* o = New(L"Win32_DiskDrive", nullptr);
    o->K(L"DeviceID").S(L"DeviceID", L"\\\\.\\PHYSICALDRIVE0").S(L"Model", model).S(L"Caption", model).S(L"Name", L"\\\\.\\PHYSICALDRIVE0")
        .S(L"Manufacturer", L"(Standard disk drives)").S(L"InterfaceType", L"SCSI").S(L"MediaType", L"Fixed hard disk media")
        .N(L"Size", m.diskBytes, CIM_UINT64).S(L"SerialNumber", sn).S(L"FirmwareRevision", L"5M2QEXF7").N(L"Partitions", 3)
        .N(L"Index", 0).N(L"BytesPerSector", 512).S(L"Status", L"OK").B(L"MediaLoaded", true)
        .S(L"PNPDeviceID", L"SCSI\\DISK&VEN_NVME&PROD_SAMSUNG_MZVLB512\\5&2A9D1C0&0&000000");
    l.Add(o);
}

void LogicalDisk(List& l)
{
    const Machine& m = M();
    wchar_t vsn[16];
    swprintf_s(vsn, L"%08X", R(355));
    Obj* o = New(L"Win32_LogicalDisk", nullptr);
    o->K(L"DeviceID").S(L"DeviceID", L"C:").S(L"Caption", L"C:").S(L"Name", L"C:").N(L"DriveType", 3).N(L"MediaType", 12)
        .S(L"FileSystem", L"NTFS").N(L"Size", m.diskBytes, CIM_UINT64).N(L"FreeSpace", m.diskFree, CIM_UINT64)
        .S(L"VolumeName", L"").S(L"VolumeSerialNumber", vsn).S(L"Description", L"Local Fixed Disk");
    l.Add(o);
}

void VideoController(List& l)
{
    Obj* o = New(L"Win32_VideoController", nullptr);
    o->K(L"DeviceID").S(L"DeviceID", L"VideoController1").S(L"Name", L"Intel(R) UHD Graphics 630").S(L"Caption", L"Intel(R) UHD Graphics 630")
        .S(L"AdapterCompatibility", L"Intel Corporation").N(L"AdapterRAM", 1073741824).S(L"VideoProcessor", L"Intel(R) UHD Graphics Family")
        .S(L"DriverVersion", L"31.0.101.2111").S(L"AdapterDACType", L"Internal").N(L"CurrentHorizontalResolution", 1920)
        .N(L"CurrentVerticalResolution", 1080).N(L"CurrentRefreshRate", 60).N(L"CurrentBitsPerPixel", 32).S(L"Status", L"OK")
        .S(L"VideoModeDescription", L"1920 x 1080 x 4294967296 colors").S(L"PNPDeviceID", L"PCI\\VEN_8086&DEV_9BC5&SUBSYS_09A41028&REV_05\\3&11583659&0&10");
    l.Add(o);
}

void PhysicalMemory(List& l)
{
    const ULONGLONG half = M().ramBytes / 2;
    for (int i = 0; i < 2; ++i) {
        wchar_t bank[16], loc[16], sn[16];
        swprintf_s(bank, L"BANK %d", i);
        swprintf_s(loc, L"DIMM%d", i + 1);
        swprintf_s(sn, L"%08X", R(360 + i));
        Obj* o = New(L"Win32_PhysicalMemory", nullptr);
        o->K(L"Tag").S(L"Tag", i ? L"Physical Memory 1" : L"Physical Memory 0").N(L"Capacity", half, CIM_UINT64)
            .S(L"Manufacturer", L"Samsung").S(L"PartNumber", L"M378A1K43EB2-CWE    ").S(L"SerialNumber", sn).N(L"Speed", 3200)
            .N(L"ConfiguredClockSpeed", 3200).S(L"BankLabel", bank).S(L"DeviceLocator", loc).N(L"FormFactor", 8, CIM_UINT16)
            .N(L"SMBIOSMemoryType", 26).N(L"MemoryType", 0, CIM_UINT16).N(L"DataWidth", 64, CIM_UINT16).S(L"Caption", L"Physical Memory");
        l.Add(o);
    }
}

void Fan(List& l)
{
    Obj* o = New(L"Win32_Fan", nullptr);
    o->K(L"DeviceID").S(L"DeviceID", L"root\\cimv2 0").S(L"Name", L"Cooling Device").S(L"Caption", L"Cooling Device")
        .S(L"Description", L"Cooling Device").B(L"ActiveCooling", true).S(L"Status", L"OK").N(L"StatusInfo", 3, CIM_UINT16);
    l.Add(o);
}

void CacheMemory(List& l)
{
    static const wchar_t* const kPurpose[] = {L"L1 Cache", L"L2 Cache", L"L3 Cache"};
    static const ULONG kKb[] = {512, 2048, 16384};
    for (int i = 0; i < 3; ++i) {
        wchar_t id[24];
        swprintf_s(id, L"Cache Memory %d", i);
        Obj* o = New(L"Win32_CacheMemory", nullptr);
        o->K(L"DeviceID").S(L"DeviceID", id).S(L"Purpose", kPurpose[i]).N(L"InstalledSize", kKb[i]).N(L"MaxCacheSize", kKb[i])
            .N(L"Level", 3 + i, CIM_UINT16).S(L"Status", L"OK").S(L"Caption", L"Cache Memory");
        l.Add(o);
    }
}

void PortConnector(List& l)
{
    static const wchar_t* const kPorts[] = {L"USB 1", L"USB 2", L"USB 3", L"Audio Jack", L"Network", L"DisplayPort"};
    for (int i = 0; i < (int)_countof(kPorts); ++i) {
        wchar_t tag[32];
        swprintf_s(tag, L"Port Connector %d", i);
        Obj* o = New(L"Win32_PortConnector", nullptr);
        o->K(L"Tag").S(L"Tag", tag).S(L"ExternalReferenceDesignator", kPorts[i]).S(L"InternalReferenceDesignator", L"")
            .S(L"Caption", L"Port Connector").N(L"ConnectorType", 0, CIM_UINT16);
        l.Add(o);
    }
}

void PnpEntities(List& l)
{
    struct Dev { const wchar_t *name, *cls, *maker, *id; };
    static const Dev kDevs[] = {
        {L"Intel(R) Ethernet Connection (11) I219-LM", L"Net", L"Intel", L"PCI\\VEN_8086&DEV_0D4C&SUBSYS_09A41028&REV_00\\3&11583659&0&FE"},
        {L"Intel(R) UHD Graphics 630", L"Display", L"Intel Corporation", L"PCI\\VEN_8086&DEV_9BC5&SUBSYS_09A41028&REV_05\\3&11583659&0&10"},
        {L"Realtek High Definition Audio", L"MEDIA", L"Realtek", L"HDAUDIO\\FUNC_01&VEN_10EC&DEV_0255&SUBSYS_102809A4&REV_1000\\4&1A5B7E1B&0&0001"},
        {L"HID Keyboard Device", L"Keyboard", L"(Standard keyboards)", L"HID\\VID_413C&PID_2113&MI_00\\7&2D8C4F3&0&0000"},
        {L"HID-compliant mouse", L"Mouse", L"Microsoft", L"HID\\VID_046D&PID_C077\\7&3A1E8F2&0&0000"},
        {L"Samsung SSD 970 EVO Plus", L"DiskDrive", L"(Standard disk drives)", L"SCSI\\DISK&VEN_NVME&PROD_SAMSUNG_MZVLB512\\5&2A9D1C0&0&000000"},
        {L"Intel(R) USB 3.1 eXtensible Host Controller - 1.10 (Microsoft)", L"USB", L"Generic USB xHCI Host Controller", L"PCI\\VEN_8086&DEV_43ED&SUBSYS_09A41028&REV_11\\3&11583659&0&A0"},
        {L"Generic PnP Monitor", L"Monitor", L"(Standard monitor types)", L"DISPLAY\\DELA0E8\\5&2B7B8C67&0&UID4352"},
    };
    for (const Dev& d : kDevs) {
        Obj* o = New(L"Win32_PnPEntity", nullptr);
        o->K(L"DeviceID").S(L"DeviceID", d.id).S(L"PNPDeviceID", d.id).S(L"Name", d.name).S(L"Caption", d.name).S(L"Description", d.name)
            .S(L"PNPClass", d.cls).S(L"Manufacturer", d.maker).S(L"Status", L"OK").B(L"Present", true).N(L"ConfigManagerErrorCode", 0);
        l.Add(o);
    }
}

void NetworkAdapter(List& l, bool config)
{
    const Machine& m = M();
    wchar_t mac[24];
    MacText(mac, _countof(mac));
    const wchar_t* desc = L"Intel(R) Ethernet Connection (11) I219-LM";
    Obj* o = New(config ? L"Win32_NetworkAdapterConfiguration" : L"Win32_NetworkAdapter", nullptr);
    if (config) {
        wchar_t ip[64];
        swprintf_s(ip, L"192.168.1.%u\nfe80::%x:%x:%x:%x", 20 + R(370) % 200, R(371) & 0xFFFF, R(372) & 0xFFFF, R(373) & 0xFFFF,
                   R(374) & 0xFFFF);
        o->K(L"Index").N(L"Index", 1).S(L"Description", desc).S(L"Caption", L"[00000001] Intel(R) Ethernet Connection (11) I219-LM")
            .S(L"MACAddress", mac).B(L"IPEnabled", true).B(L"DHCPEnabled", true).S(L"DHCPServer", L"192.168.1.1")
            .S(L"IPAddress", ip, CIM_FLAG_ARRAY | CIM_STRING).S(L"IPSubnet", L"255.255.255.0\n64", CIM_FLAG_ARRAY | CIM_STRING)
            .S(L"DefaultIPGateway", L"192.168.1.1", CIM_FLAG_ARRAY | CIM_STRING).S(L"DNSHostName", m.name)
            .S(L"DNSServerSearchOrder", L"192.168.1.1", CIM_FLAG_ARRAY | CIM_STRING).S(L"ServiceName", L"e1dexpress")
            .N(L"InterfaceIndex", 12).S(L"SettingID", L"{6B2E2C1A-6C41-4E7B-9D31-1E2E7C5A9F10}");
    } else {
        o->K(L"DeviceID").S(L"DeviceID", L"1").N(L"Index", 1).S(L"Name", desc).S(L"Description", desc).S(L"ProductName", desc)
            .S(L"Manufacturer", L"Intel Corporation").S(L"MACAddress", mac).S(L"AdapterType", L"Ethernet 802.3")
            .B(L"PhysicalAdapter", true).B(L"NetEnabled", true).S(L"NetConnectionID", L"Ethernet").N(L"NetConnectionStatus", 2, CIM_UINT16)
            .N(L"Speed", 1000000000ULL, CIM_UINT64).S(L"ServiceName", L"e1dexpress").N(L"InterfaceIndex", 12)
            .S(L"PNPDeviceID", L"PCI\\VEN_8086&DEV_0D4C&SUBSYS_09A41028&REV_00\\3&11583659&0&FE")
            .S(L"GUID", L"{6B2E2C1A-6C41-4E7B-9D31-1E2E7C5A9F10}");
    }
    l.Add(o);
}

void DesktopMonitor(List& l)
{
    Obj* o = New(L"Win32_DesktopMonitor", nullptr);
    o->K(L"DeviceID").S(L"DeviceID", L"DesktopMonitor1").S(L"Name", L"Generic PnP Monitor").S(L"Caption", L"Generic PnP Monitor")
        .S(L"MonitorManufacturer", L"(Standard monitor types)").N(L"ScreenWidth", 1920).N(L"ScreenHeight", 1080).S(L"Status", L"OK")
        .S(L"PNPDeviceID", L"DISPLAY\\DELA0E8\\5&2B7B8C67&0&UID4352");
    l.Add(o);
}

void SoundDevice(List& l)
{
    Obj* o = New(L"Win32_SoundDevice", nullptr);
    o->K(L"DeviceID").S(L"DeviceID", L"HDAUDIO\\FUNC_01&VEN_10EC&DEV_0255&SUBSYS_102809A4&REV_1000\\4&1A5B7E1B&0&0001")
        .S(L"Name", L"Realtek High Definition Audio").S(L"Caption", L"Realtek High Definition Audio").S(L"Manufacturer", L"Realtek")
        .S(L"ProductName", L"Realtek High Definition Audio").S(L"Status", L"OK").N(L"StatusInfo", 3, CIM_UINT16);
    l.Add(o);
}

void Hotfixes(List& l)
{
    static const wchar_t* const kKbs[] = {L"KB5031988", L"KB5032007", L"KB5033375", L"KB5034123"};
    for (int i = 0; i < (int)_countof(kKbs); ++i) {
        wchar_t date[16];
        swprintf_s(date, L"%d/%d/2026", 1 + i * 3, 10 + i);
        Obj* o = New(L"Win32_QuickFixEngineering", nullptr);
        o->K(L"HotFixID").S(L"HotFixID", kKbs[i]).S(L"Description", i ? L"Security Update" : L"Update").S(L"InstalledOn", date)
            .S(L"InstalledBy", L"NT AUTHORITY\\SYSTEM").S(L"CSName", M().name).S(L"Caption", L"http://support.microsoft.com/?kbid=5031988");
        l.Add(o);
    }
}

void UserAccount(List& l)
{
    const Machine& m = M();
    struct Acc { const wchar_t* name; bool disabled; ULONG rid; };
    const Acc kAcc[] = {{L"Administrator", true, 500}, {L"DefaultAccount", true, 503}, {L"Guest", true, 501}, {m.user, false, 1001}};
    for (const Acc& a : kAcc) {
        wchar_t caption[200], sid[96];
        swprintf_s(caption, L"%ls\\%ls", m.name, a.name);
        swprintf_s(sid, L"S-1-5-21-%lu-%lu-%lu-%lu", 1000000000 + R(380) % 1000000000, 1000000000 + R(381) % 1000000000,
                   1000000000 + R(382) % 1000000000, a.rid);
        Obj* o = New(L"Win32_UserAccount", nullptr);
        o->K(L"Name").S(L"Name", a.name).S(L"Caption", caption).S(L"Domain", m.name).S(L"FullName", L"").S(L"SID", sid)
            .B(L"Disabled", a.disabled).B(L"LocalAccount", true).B(L"Lockout", false).N(L"AccountType", 512)
            .S(L"Status", a.disabled ? L"Degraded" : L"OK").N(L"SIDType", 1, CIM_UINT8);
        l.Add(o);
    }
}

// The real process list, as the program sees it (sandbox helpers and VM tools already removed
// by the NtQuerySystemInformation detour).
void Processes(List& l)
{
    typedef LONG(NTAPI * Nqsi_t)(ULONG, PVOID, ULONG, PULONG);
    static Nqsi_t nqsi = (Nqsi_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
    ULONG size = 512 * 1024;
    BYTE* buf = nullptr;
    for (int tries = 0; tries < 4; ++tries) {
        buf = (BYTE*)VirtualAlloc(nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!buf)
            return;
        ULONG need = 0;
        const LONG st = nqsi(5, buf, size, &need);
        if (st >= 0)
            break;
        VirtualFree(buf, 0, MEM_RELEASE);
        buf = nullptr;
        size = need > size ? need + 65536 : size * 2;
    }
    if (!buf)
        return;
    const Machine& m = M();
    const DWORD self = GetCurrentProcessId();
    for (BYTE* p = buf;;) {
        auto* spi = (SYSTEM_PROCESS_INFORMATION*)p;
        const DWORD pid = (DWORD)(ULONG_PTR)spi->UniqueProcessId;
        // InheritedFromUniqueProcessId follows UniqueProcessId in the (documented-as-reserved) layout
        // InheritedFromUniqueProcessId directly follows UniqueProcessId (undocumented in winternl.h)
        const DWORD ppid = (DWORD)(ULONG_PTR)((HANDLE*)&spi->UniqueProcessId)[1];
        wchar_t name[MAX_PATH] = L"System Idle Process";
        if (pid == 4)
            wcscpy_s(name, L"System");
        else if (spi->ImageName.Buffer && spi->ImageName.Length)
            WbSafeCopyUS(&spi->ImageName, name, _countof(name));
        wchar_t handle[16], path[MAX_PATH] = L"", created[32];
        swprintf_s(handle, L"%lu", pid);
        Obj* o = New(L"Win32_Process", nullptr);
        o->K(L"Handle").S(L"Handle", handle).S(L"Name", name).S(L"Caption", name).S(L"Description", name)
            .N(L"ProcessId", pid).N(L"ParentProcessId", ppid).N(L"ThreadCount", spi->NumberOfThreads)
            .N(L"HandleCount", spi->HandleCount).N(L"SessionId", (ULONG)(ULONG_PTR)spi->SessionId)
            .N(L"WorkingSetSize", (ULONGLONG)spi->WorkingSetSize, CIM_UINT64).S(L"CSName", m.name).S(L"OSName", L"Microsoft Windows");
        // like WMI for a standard user: path and command line only for processes we may open
        if (HANDLE h = pid ? OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) : nullptr) {
            DWORD n = MAX_PATH;
            if (QueryFullProcessImageNameW(h, 0, path, &n))
                o->S(L"ExecutablePath", path);
            FILETIME c, e, k, u;
            if (GetProcessTimes(h, &c, &e, &k, &u)) {
                CimTime(((ULONGLONG)c.dwHighDateTime << 32 | c.dwLowDateTime) + (ULONGLONG)(WbTimeVirtualNow() - WbRealNow()), created,
                        _countof(created));
                o->S(L"CreationDate", created, CIM_DATETIME);
            }
            CloseHandle(h);
        }
        if (!o->Find(L"ExecutablePath"))
            o->Null(L"ExecutablePath");
        if (pid == self)
            o->S(L"CommandLine", GetCommandLineW());
        else
            o->Null(L"CommandLine");
        l.Add(o);
        if (!spi->NextEntryOffset)
            break;
        p += spi->NextEntryOffset;
    }
    VirtualFree(buf, 0, MEM_RELEASE);
}

// ---- other namespaces

void AntiVirus(List& l, bool spyware)
{
    wchar_t ts[48];
    SYSTEMTIME s;
    GetSystemTime(&s);
    static const wchar_t* const kDay[] = {L"Sun", L"Mon", L"Tue", L"Wed", L"Thu", L"Fri", L"Sat"};
    static const wchar_t* const kMon[] = {L"Jan", L"Feb", L"Mar", L"Apr", L"May", L"Jun", L"Jul", L"Aug", L"Sep", L"Oct", L"Nov", L"Dec"};
    swprintf_s(ts, L"%ls, %02u %ls %04u %02u:%02u:%02u GMT", kDay[s.wDayOfWeek % 7], s.wDay, kMon[(s.wMonth + 11) % 12], s.wYear,
               s.wHour, s.wMinute, s.wSecond);
    Obj* o = New(spyware ? L"AntiSpywareProduct" : L"AntiVirusProduct", L"ROOT\\SecurityCenter2");
    o->K(L"instanceGuid").S(L"displayName", L"Windows Defender")
        .S(L"instanceGuid", spyware ? L"{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}" : L"{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}")
        .S(L"pathToSignedProductExe", L"windowsdefender://").S(L"pathToSignedReportingExe", L"%ProgramFiles%\\Windows Defender\\MsMpeng.exe")
        .N(L"productState", 397568).S(L"timestamp", ts);
    l.Add(o);
}

void DefenderStatus(List& l)
{
    Obj* o = New(L"MSFT_MpComputerStatus", L"ROOT\\Microsoft\\Windows\\Defender");
    o->K(L"ComputerID").S(L"ComputerID", M().uuid).B(L"AMServiceEnabled", true).B(L"AntispywareEnabled", true)
        .B(L"AntivirusEnabled", true).B(L"BehaviorMonitorEnabled", true).B(L"IoavProtectionEnabled", true)
        .B(L"NISEnabled", true).B(L"OnAccessProtectionEnabled", true).B(L"RealTimeProtectionEnabled", true)
        .B(L"IsTamperProtected", true).B(L"IsVirtualMachine", false).S(L"AMProductVersion", L"4.18.25100.9")
        .S(L"AMEngineVersion", L"1.1.25100.3").S(L"AntivirusSignatureVersion", L"1.443.512.0")
        .S(L"AMRunningMode", L"Normal").N(L"ComputerState", 0);
    l.Add(o);
}

void ThermalZone(List& l)
{
    Obj* o = New(L"MSAcpi_ThermalZoneTemperature", L"ROOT\\WMI");
    o->K(L"InstanceName").S(L"InstanceName", L"ACPI\\ThermalZone\\TZ00_0").B(L"Active", true).N(L"CurrentTemperature", 3010 + R(390) % 150)
        .N(L"CriticalTripPoint", 3782).N(L"PassiveTripPoint", 3632).N(L"ThermalStamp", 0);
    l.Add(o);
}

// Fills l with every instance of cls (namespace ns). Classes the model does not know - and
// classes that are legitimately empty on a desktop (Win32_ShadowCopy, Win32_TemperatureProbe,
// ...) - give no instances, which is what a real query returns for them too.
void Instances(const wchar_t* ns, const wchar_t* cls, List& l)
{
    auto is = [&](const wchar_t* c) { return _wcsicmp(cls, c) == 0; };
    auto inNs = [&](const wchar_t* n) { return WbContainsI(ns, n); };
    if (inNs(L"SecurityCenter")) {
        if (is(L"AntiVirusProduct"))
            AntiVirus(l, false);
        else if (is(L"AntiSpywareProduct"))
            AntiVirus(l, true);
        return;  // FirewallProduct: Windows' own firewall is not listed
    }
    if (inNs(L"Defender")) {
        if (is(L"MSFT_MpComputerStatus"))
            DefenderStatus(l);
        return;
    }
    if (inNs(L"ROOT\\WMI") && !inNs(L"CIMV2")) {
        if (is(L"MSAcpi_ThermalZoneTemperature"))
            ThermalZone(l);
        return;
    }
    if (is(L"Win32_ComputerSystem") || is(L"CIM_ComputerSystem")) ComputerSystem(l);
    else if (is(L"Win32_ComputerSystemProduct")) ComputerSystemProduct(l);
    else if (is(L"Win32_BIOS") || is(L"CIM_BIOSElement")) Bios(l);
    else if (is(L"Win32_BaseBoard")) BaseBoard(l);
    else if (is(L"Win32_Processor") || is(L"CIM_Processor")) Processor(l);
    else if (is(L"Win32_OperatingSystem") || is(L"CIM_OperatingSystem")) OperatingSystem(l);
    else if (is(L"Win32_DiskDrive") || is(L"CIM_DiskDrive")) DiskDrive(l);
    else if (is(L"Win32_LogicalDisk") || is(L"CIM_LogicalDisk")) LogicalDisk(l);
    else if (is(L"Win32_VideoController") || is(L"CIM_VideoController")) VideoController(l);
    else if (is(L"Win32_PhysicalMemory") || is(L"CIM_Memory") || is(L"CIM_PhysicalMemory")) PhysicalMemory(l);
    else if (is(L"Win32_Fan") || is(L"CIM_Fan")) Fan(l);
    else if (is(L"Win32_CacheMemory")) CacheMemory(l);
    else if (is(L"Win32_PortConnector")) PortConnector(l);
    else if (is(L"Win32_PnPEntity")) PnpEntities(l);
    else if (is(L"Win32_NetworkAdapter")) NetworkAdapter(l, false);
    else if (is(L"Win32_NetworkAdapterConfiguration")) NetworkAdapter(l, true);
    else if (is(L"Win32_DesktopMonitor")) DesktopMonitor(l);
    else if (is(L"Win32_SoundDevice")) SoundDevice(l);
    else if (is(L"Win32_QuickFixEngineering")) Hotfixes(l);
    else if (is(L"Win32_UserAccount")) UserAccount(l);
    else if (is(L"Win32_Process") || is(L"CIM_Process")) Processes(l);
}

// ===================================================================== WQL

struct Lexer {
    const wchar_t* p;
    wchar_t tok[260];
    enum Kind { End, Ident, Str, Num, Op, LParen, RParen, Comma, Star, Bad } kind = End;

    explicit Lexer(const wchar_t* s) : p(s) { Next(); }
    bool Is(const wchar_t* word) const { return kind == Ident && _wcsicmp(tok, word) == 0; }
    void Next()
    {
        while (*p == L' ' || *p == L'\t' || *p == L'\r' || *p == L'\n')
            ++p;
        tok[0] = 0;
        if (!*p) {
            kind = End;
            return;
        }
        size_t n = 0;
        if (*p == L'\'' || *p == L'"') {
            const wchar_t q = *p++;
            while (*p && *p != q) {
                if (*p == L'\\' && p[1])
                    ++p;
                if (n < _countof(tok) - 1)
                    tok[n++] = *p;
                ++p;
            }
            if (*p != q) {
                kind = Bad;
                return;
            }
            ++p;
            tok[n] = 0;
            kind = Str;
            return;
        }
        if (iswdigit(*p) || (*p == L'-' && iswdigit(p[1]))) {
            while ((iswalnum(*p) || *p == L'.' || *p == L'-') && n < _countof(tok) - 1)
                tok[n++] = *p++;
            tok[n] = 0;
            kind = Num;
            return;
        }
        if (iswalpha(*p) || *p == L'_') {
            while ((iswalnum(*p) || *p == L'_' || *p == L'.') && n < _countof(tok) - 1)
                tok[n++] = *p++;
            tok[n] = 0;
            kind = Ident;
            return;
        }
        switch (*p) {
        case L'(': kind = LParen; break;
        case L')': kind = RParen; break;
        case L',': kind = Comma; break;
        case L'*': kind = Star; break;
        case L'=': kind = Op; tok[0] = L'='; tok[1] = 0; break;
        case L'<':
        case L'>':
        case L'!':
            tok[0] = *p;
            if (p[1] == L'=' || (p[0] == L'<' && p[1] == L'>'))
                tok[1] = *++p, tok[2] = 0;
            else
                tok[1] = 0;
            kind = Op;
            break;
        default: kind = Bad; break;
        }
        ++p;
    }
};

// LIKE: % any run, _ one character, case-insensitive
bool Like(const wchar_t* s, const wchar_t* pat)
{
    if (!*pat)
        return !*s;
    if (*pat == L'%') {
        for (;; ++s) {
            if (Like(s, pat + 1))
                return true;
            if (!*s)
                return false;
        }
    }
    if (!*s)
        return false;
    if (*pat == L'_' || towlower(*pat) == towlower(*s))
        return Like(s + 1, pat + 1);
    return false;
}

struct Where {
    Lexer& lx;
    Obj*   o;
    bool   error = false;

    bool Expr()
    {
        bool v = Term();
        while (!error && lx.Is(L"OR")) {
            lx.Next();
            const bool r = Term();
            v = v || r;
        }
        return v;
    }
    bool Term()
    {
        bool v = Factor();
        while (!error && lx.Is(L"AND")) {
            lx.Next();
            const bool r = Factor();
            v = v && r;
        }
        return v;
    }
    bool Factor()
    {
        if (lx.Is(L"NOT")) {
            lx.Next();
            return !Factor();
        }
        if (lx.kind == Lexer::LParen) {
            lx.Next();
            const bool v = Expr();
            if (lx.kind != Lexer::RParen)
                error = true;
            lx.Next();
            return v;
        }
        return Compare();
    }
    bool Compare()
    {
        if (lx.kind != Lexer::Ident) {
            error = true;
            return false;
        }
        wchar_t name[64];
        wcsncpy_s(name, lx.tok, _TRUNCATE);
        lx.Next();
        const Prop* p = o->Find(name);
        wchar_t have[1040];
        const bool present = p && o->Text(p, have, _countof(have));
        if (lx.Is(L"IS")) {
            lx.Next();
            bool neg = false;
            if (lx.Is(L"NOT")) {
                neg = true;
                lx.Next();
            }
            if (!lx.Is(L"NULL")) {
                error = true;
                return false;
            }
            lx.Next();
            return neg ? present : !present;
        }
        bool like = false, notLike = false;
        wchar_t op[4] = L"";
        if (lx.Is(L"NOT")) {
            lx.Next();
            notLike = true;
        }
        if (lx.Is(L"LIKE")) {
            like = true;
        } else if (lx.kind == Lexer::Op && !notLike) {
            wcsncpy_s(op, lx.tok, _TRUNCATE);
        } else {
            error = true;
            return false;
        }
        lx.Next();
        if (lx.kind != Lexer::Str && lx.kind != Lexer::Num && !lx.Is(L"TRUE") && !lx.Is(L"FALSE") && !lx.Is(L"NULL")) {
            error = true;
            return false;
        }
        wchar_t want[260];
        wcsncpy_s(want, lx.tok, _TRUNCATE);
        const bool wantNum = lx.kind == Lexer::Num;
        lx.Next();
        if (!present)
            return false;  // comparisons with NULL are false
        if (like) {
            const bool m = Like(have, want);
            return notLike ? !m : m;
        }
        int c;
        if (wantNum && iswdigit(have[0])) {
            const ULONGLONG a = wcstoull(have, nullptr, 10), b = wcstoull(want, nullptr, 10);
            c = a < b ? -1 : a > b ? 1 : 0;
        } else {
            c = _wcsicmp(have, want);
        }
        if (!wcscmp(op, L"=")) return c == 0;
        if (!wcscmp(op, L"<>") || !wcscmp(op, L"!=")) return c != 0;
        if (!wcscmp(op, L"<")) return c < 0;
        if (!wcscmp(op, L">")) return c > 0;
        if (!wcscmp(op, L"<=")) return c <= 0;
        if (!wcscmp(op, L">=")) return c >= 0;
        error = true;
        return false;
    }
};

// Runs a WQL data query. Returns WBEM_E_INVALID_QUERY for what it cannot parse.
HRESULT Query(const wchar_t* ns, const wchar_t* wql, Enum* out)
{
    Lexer lx(wql);
    if (lx.Is(L"ASSOCIATORS") || lx.Is(L"REFERENCES"))
        return S_OK;  // no associations in the model
    if (!lx.Is(L"SELECT"))
        return kInvalidQuery;
    lx.Next();
    wchar_t cols[16][64];
    int ncols = 0;
    bool star = false;
    for (;;) {
        if (lx.kind == Lexer::Star) {
            star = true;
        } else if (lx.kind == Lexer::Ident && !lx.Is(L"FROM")) {
            if (ncols < 16)
                wcsncpy_s(cols[ncols++], lx.tok, _TRUNCATE);
        } else {
            return kInvalidQuery;
        }
        lx.Next();
        if (lx.kind != Lexer::Comma)
            break;
        lx.Next();
    }
    if (!lx.Is(L"FROM"))
        return kInvalidQuery;
    lx.Next();
    if (lx.kind != Lexer::Ident)
        return kInvalidQuery;
    wchar_t cls[64];
    wcsncpy_s(cls, lx.tok, _TRUNCATE);
    lx.Next();
    const wchar_t* whereAt = nullptr;
    if (lx.Is(L"WHERE"))
        whereAt = lx.p;
    else if (lx.kind != Lexer::End)
        return kInvalidQuery;

    List* all = (List*)Alloc(sizeof(List));
    if (!all)
        return E_OUTOFMEMORY;
    Instances(ns, cls, *all);
    HRESULT hr = S_OK;
    for (int i = 0; i < all->count; ++i) {
        Obj* o = all->items[i];
        bool keep = true;
        if (whereAt) {
            Lexer w(whereAt);
            Where ev{w, o};
            keep = ev.Expr();
            if (ev.error || w.kind != Lexer::End) {
                hr = kInvalidQuery;
                keep = false;
            }
        }
        if (keep && !star && ncols) {  // only the selected properties (and the key) are returned
            int k = 0;
            for (int j = 0; j < o->count; ++j) {
                bool sel = _wcsicmp(o->props[j].name, o->key) == 0;
                for (int c = 0; c < ncols && !sel; ++c)
                    sel = _wcsicmp(o->props[j].name, cols[c]) == 0;
                if (sel)
                    o->props[k++] = o->props[j];
                else
                    Free(o->props[j].str);
            }
            o->count = k;
        }
        if (keep && hr == S_OK && out->count < _countof(out->items))
            out->items[out->count++] = o;
        else
            o->Release();
    }
    Free(all);
    if (FAILED(hr)) {
        for (ULONG i = 0; i < out->count; ++i)
            out->items[i]->Release();
        out->count = 0;
    }
    return hr;
}

// ===================================================================== IWbemServices

// A string property of an object the program built (ours or not): SEH-protected, no unwinding here.
void GetString(IWbemClassObject* o, const wchar_t* name, wchar_t* out, size_t cch)
{
    out[0] = 0;
    VARIANT v;
    memset(&v, 0, sizeof(v));
    __try {
        if (SUCCEEDED(o->Get(name, 0, &v, nullptr, nullptr)) && v.vt == VT_BSTR && v.bstrVal)
            WbSafeCopyWide(v.bstrVal, cch - 1, out, cch);
        if (OleReady())
            g_ole.VariantClear(&v);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

wchar_t* ClassFromPath(const wchar_t* path, wchar_t* out, size_t cch)
{
    out[0] = 0;
    if (!path)
        return out;
    const wchar_t* s = wcschr(path, L':');  // \\server\ns:Class.Key="v"
    s = s ? s + 1 : path;
    size_t n = 0;
    while (s[n] && s[n] != L'.' && s[n] != L'=' && n + 1 < cch)
        out[n] = s[n], ++n;
    out[n] = 0;
    return out;
}

class Svc final : public IWbemServices, public Blanket<Svc> {
public:
    static void* operator new(size_t n) { return Alloc(n); }
    static void  operator delete(void* p) { Free(p); }

    LONG    refs = 1;
    wchar_t ns[128] = L"ROOT\\CIMV2";
    Ftm     ftm;

    ~Svc() { ftm.Release(); }

    explicit Svc(const wchar_t* n)
    {
        // "\\.\root\cimv2", "//./root/cimv2", "root\cimv2" -> "ROOT\CIMV2"-like, as given
        const wchar_t* s = n && *n ? n : L"ROOT\\CIMV2";
        if ((s[0] == L'\\' || s[0] == L'/') && (s[1] == L'\\' || s[1] == L'/')) {
            const wchar_t* slash = wcspbrk(s + 2, L"\\/");
            s = slash ? slash + 1 : s;
        }
        wcsncpy_s(ns, s, _TRUNCATE);
        for (wchar_t* c = ns; *c; ++c)
            if (*c == L'/')
                *c = L'\\';
    }

    // ---- IUnknown
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** out) override
    {
        if (!out)
            return E_POINTER;
        if (iid == __uuidof(IUnknown) || iid == __uuidof(IWbemServices) || iid == kIidAgile)
            *out = static_cast<IWbemServices*>(this);
        else if (iid == __uuidof(IClientSecurity))
            *out = static_cast<IClientSecurity*>(this);
        else if (iid == __uuidof(IMarshal))
            return ftm.Query(static_cast<IWbemServices*>(this), iid, out);
        else {
            *out = nullptr;
            return E_NOINTERFACE;
        }
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return (ULONG)InterlockedIncrement(&refs); }
    ULONG STDMETHODCALLTYPE Release() override
    {
        const LONG r = InterlockedDecrement(&refs);
        if (!r)
            delete this;
        return (ULONG)r;
    }

    // ---- IWbemServices
    HRESULT STDMETHODCALLTYPE OpenNamespace(const BSTR name, long, IWbemContext*, IWbemServices** out, IWbemCallResult** res) override
    {
        if (res)
            *res = nullptr;
        if (!out)
            return kInvalidParam;
        wchar_t full[256];
        swprintf_s(full, L"%ls\\%ls", ns, name ? name : L"");
        *out = new Svc(full);
        return *out ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT STDMETHODCALLTYPE CancelAsyncCall(IWbemObjectSink*) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE QueryObjectSink(long, IWbemObjectSink** s) override
    {
        if (s)
            *s = nullptr;
        return kNotSupported;
    }

    HRESULT Lookup(const BSTR path, IWbemClassObject** out)
    {
        if (!out)
            return kInvalidParam;
        *out = nullptr;
        wchar_t cls[64];
        ClassFromPath(path, cls, _countof(cls));
        if (!cls[0]) {
            Obj* o = new Obj(L"", ns);
            o->genus = 1;
            *out = o;
            return o ? S_OK : E_OUTOFMEMORY;
        }
        List* l = (List*)Alloc(sizeof(List));
        if (!l)
            return E_OUTOFMEMORY;
        WbGuard g;
        Instances(ns, cls, *l);
        const bool instance = path && (wcschr(path, L'=') || wcschr(path, L'@'));
        Obj* found = nullptr;
        for (int i = 0; i < l->count; ++i) {
            Obj* o = l->items[i];
            if (!found) {
                if (!instance) {
                    found = o->Copy(1);  // the class: the instances' properties
                } else {
                    wchar_t rel[400];
                    o->RelPath(rel, _countof(rel));
                    const wchar_t* asked = wcschr(path, L':');
                    asked = asked ? asked + 1 : path;
                    if (_wcsicmp(rel, asked) == 0 || wcschr(path, L'@')) {
                        found = o;
                        o->AddRef();
                    }
                }
            }
            o->Release();
        }
        Free(l);
        if (!found && !instance) {  // a class with no instances here still exists
            found = new Obj(cls, ns);
            if (found)
                found->genus = 1;
        }
        *out = found;
        return found ? S_OK : kNotFound;
    }

    HRESULT STDMETHODCALLTYPE GetObject(const BSTR path, long, IWbemContext*, IWbemClassObject** out, IWbemCallResult** res) override
    {
        if (res)
            *res = nullptr;
        return Lookup(path, out);
    }
    HRESULT STDMETHODCALLTYPE GetObjectAsync(const BSTR path, long, IWbemContext*, IWbemObjectSink* sink) override
    {
        if (!sink)
            return kInvalidParam;
        IWbemClassObject* o = nullptr;
        const HRESULT hr = Lookup(path, &o);
        if (o) {
            sink->Indicate(1, &o);
            o->Release();
        }
        sink->SetStatus(WBEM_STATUS_COMPLETE, hr, nullptr, nullptr);
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE PutClass(IWbemClassObject*, long, IWbemContext*, IWbemCallResult** res) override
    {
        if (res)
            *res = nullptr;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE PutClassAsync(IWbemClassObject*, long, IWbemContext*, IWbemObjectSink* sink) override
    {
        if (sink)
            sink->SetStatus(WBEM_STATUS_COMPLETE, S_OK, nullptr, nullptr);
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE DeleteClass(const BSTR, long, IWbemContext*, IWbemCallResult** res) override
    {
        if (res)
            *res = nullptr;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE DeleteClassAsync(const BSTR, long, IWbemContext*, IWbemObjectSink* sink) override
    {
        if (sink)
            sink->SetStatus(WBEM_STATUS_COMPLETE, S_OK, nullptr, nullptr);
        return S_OK;
    }

    HRESULT Run(const wchar_t* wql, Enum** out)
    {
        Enum* e = new Enum();
        if (!e)
            return E_OUTOFMEMORY;
        HRESULT hr;
        {
            WbGuard g;
            hr = Query(ns, wql, e);
        }
        if (FAILED(hr)) {
            e->Release();
            *out = nullptr;
            return hr;
        }
        *out = e;
        return S_OK;
    }
    void Deliver(Enum* e, IWbemObjectSink* sink, HRESULT hr)
    {
        if (e && e->count)
            sink->Indicate((long)e->count, (IWbemClassObject**)e->items);
        sink->SetStatus(WBEM_STATUS_COMPLETE, hr, nullptr, nullptr);
    }
    HRESULT ClassQuery(const BSTR cls, wchar_t* wql, size_t cch)
    {
        wchar_t c[64];
        WbSafeCopyWide(cls ? cls : L"", 63, c, _countof(c));
        swprintf_s(wql, cch, L"SELECT * FROM %ls", c);
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE CreateClassEnum(const BSTR, long, IWbemContext*, IEnumWbemClassObject** out) override
    {
        if (!out)
            return kInvalidParam;
        *out = new Enum();
        return *out ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT STDMETHODCALLTYPE CreateClassEnumAsync(const BSTR, long, IWbemContext*, IWbemObjectSink* sink) override
    {
        if (sink)
            sink->SetStatus(WBEM_STATUS_COMPLETE, S_OK, nullptr, nullptr);
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE PutInstance(IWbemClassObject* inst, long, IWbemContext*, IWbemCallResult** res) override
    {
        if (res)
            *res = nullptr;
        WbWmiLogPut(inst, S_OK, _ReturnAddress());
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE PutInstanceAsync(IWbemClassObject* inst, long, IWbemContext*, IWbemObjectSink* sink) override
    {
        WbWmiLogPut(inst, S_OK, _ReturnAddress());
        if (sink)
            sink->SetStatus(WBEM_STATUS_COMPLETE, S_OK, nullptr, nullptr);
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE DeleteInstance(const BSTR path, long, IWbemContext*, IWbemCallResult** res) override
    {
        if (res)
            *res = nullptr;
        WbWmiLogMethod(path, L"Delete", S_OK, _ReturnAddress());
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE DeleteInstanceAsync(const BSTR path, long, IWbemContext*, IWbemObjectSink* sink) override
    {
        WbWmiLogMethod(path, L"Delete", S_OK, _ReturnAddress());
        if (sink)
            sink->SetStatus(WBEM_STATUS_COMPLETE, S_OK, nullptr, nullptr);
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE CreateInstanceEnum(const BSTR cls, long, IWbemContext*, IEnumWbemClassObject** out) override
    {
        if (!out)
            return kInvalidParam;
        wchar_t wql[128];
        ClassQuery(cls, wql, _countof(wql));
        Enum* e = nullptr;
        const HRESULT hr = Run(wql, &e);
        WbWmiLogQuery("WMI.CreateInstanceEnum", L"WQL", wql, hr, _ReturnAddress());
        *out = e;
        return hr;
    }
    HRESULT STDMETHODCALLTYPE CreateInstanceEnumAsync(const BSTR cls, long, IWbemContext*, IWbemObjectSink* sink) override
    {
        if (!sink)
            return kInvalidParam;
        wchar_t wql[128];
        ClassQuery(cls, wql, _countof(wql));
        Enum* e = nullptr;
        const HRESULT hr = Run(wql, &e);
        WbWmiLogQuery("WMI.CreateInstanceEnumAsync", L"WQL", wql, hr, _ReturnAddress());
        Deliver(e, sink, hr);
        if (e)
            e->Release();
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE ExecQuery(const BSTR lang, const BSTR wql, long, IWbemContext*, IEnumWbemClassObject** out) override
    {
        if (!out || !wql)
            return kInvalidParam;
        Enum* e = nullptr;
        const HRESULT hr = Run(wql, &e);
        WbWmiLogQuery("WMI.ExecQuery", lang, wql, hr, _ReturnAddress());
        *out = e;
        return hr;
    }
    HRESULT STDMETHODCALLTYPE ExecQueryAsync(const BSTR lang, const BSTR wql, long, IWbemContext*, IWbemObjectSink* sink) override
    {
        if (!sink || !wql)
            return kInvalidParam;
        Enum* e = nullptr;
        const HRESULT hr = Run(wql, &e);
        WbWmiLogQuery("WMI.ExecQueryAsync", lang, wql, hr, _ReturnAddress());
        Deliver(e, sink, hr);
        if (e)
            e->Release();
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE ExecNotificationQuery(const BSTR lang, const BSTR wql, long, IWbemContext*,
                                                    IEnumWbemClassObject** out) override
    {
        if (!out)
            return kInvalidParam;
        Enum* e = new Enum();
        if (e)
            e->events = true;
        WbWmiLogQuery("WMI.ExecNotificationQuery", lang, wql, S_OK, _ReturnAddress());
        *out = e;
        return e ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT STDMETHODCALLTYPE ExecNotificationQueryAsync(const BSTR lang, const BSTR wql, long, IWbemContext*, IWbemObjectSink*) override
    {
        WbWmiLogQuery("WMI.ExecNotificationQueryAsync", lang, wql, S_OK, _ReturnAddress());
        return S_OK;  // subscribed; no event ever fires
    }

    // Win32_Process.Create runs the command in the sandbox; other methods report success.
    HRESULT Method(const BSTR path, const BSTR method, IWbemClassObject* in, IWbemClassObject** out)
    {
        wchar_t cls[64];
        ClassFromPath(path, cls, _countof(cls));
        Obj* res = new Obj(L"__PARAMETERS", ns);
        if (!res)
            return E_OUTOFMEMORY;
        ULONG rv = 0;
        if (_wcsicmp(cls, L"Win32_Process") == 0 && method && _wcsicmp(method, L"Create") == 0) {
            wchar_t* line = (wchar_t*)Alloc(4096 * sizeof(wchar_t));
            wchar_t cwd[MAX_PATH] = L"";
            if (in && line) {
                GetString(in, L"CommandLine", line, 4096);
                GetString(in, L"CurrentDirectory", cwd, MAX_PATH);
            }
            if (line && line[0]) {
                // not under a guard: the child is created, followed and instrumented like any other
                STARTUPINFOW si{sizeof(si)};
                si.dwFlags = STARTF_USESHOWWINDOW;
                si.wShowWindow = SW_HIDE;
                PROCESS_INFORMATION pi{};
                if (CreateProcessW(nullptr, line, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, cwd[0] ? cwd : nullptr, &si, &pi)) {
                    res->N(L"ProcessId", pi.dwProcessId);
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                } else {
                    rv = GetLastError() == ERROR_ACCESS_DENIED ? 2 : GetLastError() == ERROR_FILE_NOT_FOUND ? 9 : 8;
                    res->Null(L"ProcessId", CIM_UINT32);
                }
            } else {
                rv = 21;  // invalid parameter
            }
            Free(line);
        } else if (_wcsicmp(cls, L"Win32_Process") == 0 && method && _wcsicmp(method, L"Terminate") == 0) {
            rv = 2;  // access denied, as for a standard user
        } else if (_wcsicmp(cls, L"Win32_Process") == 0 && method && _wcsicmp(method, L"GetOwner") == 0) {
            res->S(L"User", M().user).S(L"Domain", M().name);
        }
        res->N(L"ReturnValue", rv);
        if (out)
            *out = res;
        else
            res->Release();
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE ExecMethod(const BSTR path, const BSTR method, long, IWbemContext*, IWbemClassObject* in,
                                         IWbemClassObject** out, IWbemCallResult** res) override
    {
        if (res)
            *res = nullptr;
        if (out)
            *out = nullptr;
        const HRESULT hr = Method(path, method, in, out);
        WbWmiLogMethod(path, method, hr, _ReturnAddress());
        return hr;
    }
    HRESULT STDMETHODCALLTYPE ExecMethodAsync(const BSTR path, const BSTR method, long, IWbemContext*, IWbemClassObject* in,
                                              IWbemObjectSink* sink) override
    {
        IWbemClassObject* o = nullptr;
        const HRESULT hr = Method(path, method, in, &o);
        WbWmiLogMethod(path, method, hr, _ReturnAddress());
        if (sink) {
            if (o)
                sink->Indicate(1, &o);
            sink->SetStatus(WBEM_STATUS_COMPLETE, hr, nullptr, nullptr);
        }
        if (o)
            o->Release();
        return S_OK;
    }
};

}  // namespace

// A local namespace the program may not connect to: hand out the emulated machine instead.
// Remote namespaces are left failing (no network in the sandbox).
HRESULT WbWmiBrokerConnect(const wchar_t* ns, void** out)
{
    if (!out || !OleReady())
        return E_FAIL;
    if (ns && (ns[0] == L'\\' || ns[0] == L'/') && (ns[1] == L'\\' || ns[1] == L'/')) {
        const wchar_t* host = ns + 2;
        if (!(host[0] == L'.' && (host[1] == L'\\' || host[1] == L'/')) && _wcsnicmp(host, L"localhost", 9) != 0 &&
            _wcsnicmp(host, WbIdComputerName(), wcslen(WbIdComputerName())) != 0)
            return E_FAIL;
    }
    Svc* s = new Svc(ns);
    if (!s)
        return E_OUTOFMEMORY;
    *out = static_cast<IWbemServices*>(s);
    return S_OK;
}
