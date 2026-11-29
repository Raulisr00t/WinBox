// dns.cpp - visibility and policy for name resolution.
//
// Lookups are performed by the DNS Client service, so they never show up as AFD traffic in the
// program. We hook the resolver entry points instead. They are ordinary exports (not syscall
// stubs), so we redirect them through the export table (EAT) of ws2_32 / dnsapi - via a jump
// stub allocated just above the module, because EAT entries are 32-bit RVAs - and patch the
// import tables (IAT) of modules that bound to them before we got here. Modules that import
// later, and GetProcAddress, resolve through the patched EAT automatically.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windns.h>
#include "sensor.h"
#include "../common/wb_fakeip.h"
#include <wchar.h>
#include <intrin.h>

#pragma intrinsic(_ReturnAddress)

namespace {

// ===================================================================== export / import patching

struct StubPool {
    uintptr_t moduleBase = 0;
    BYTE*     mem = nullptr;
    size_t    used = 0;
};
StubPool g_pools[4];

// A 4 KB page above the module (within 4 GB of its base, so it can be expressed as an RVA).
BYTE* AllocStub(uintptr_t base, size_t imageSize, const void* target)
{
    StubPool* pool = nullptr;
    for (StubPool& p : g_pools)
        if (p.moduleBase == base || !p.moduleBase) {
            pool = &p;
            break;
        }
    if (!pool)
        return nullptr;
    if (!pool->mem) {
        SYSTEM_INFO si;
        GetSystemInfo(&si);
        const uintptr_t gran = si.dwAllocationGranularity;
        for (uintptr_t a = (base + imageSize + gran - 1) & ~(gran - 1); a < base + 0xF0000000ull; a += gran) {
            pool->mem = (BYTE*)VirtualAlloc((void*)a, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (pool->mem)
                break;
        }
        if (!pool->mem)
            return nullptr;
        pool->moduleBase = base;
    }
    if (pool->used + 16 > 4096)
        return nullptr;
    BYTE* stub = pool->mem + pool->used;
    pool->used += 16;
    DWORD old;
    VirtualProtect(pool->mem, 4096, PAGE_READWRITE, &old);
    stub[0] = 0xFF;  // jmp qword ptr [rip+0]
    stub[1] = 0x25;
    *(UINT32*)(stub + 2) = 0;
    *(UINT64*)(stub + 6) = (UINT64)target;
    VirtualProtect(pool->mem, 4096, PAGE_EXECUTE_READ, &old);
    FlushInstructionCache(GetCurrentProcess(), stub, 16);
    return stub;
}

IMAGE_NT_HEADERS64* NtHeaders(uintptr_t base)
{
    auto* dos = (IMAGE_DOS_HEADER*)base;
    return (IMAGE_NT_HEADERS64*)(base + dos->e_lfanew);
}

bool PatchExport(HMODULE module, const char* name, void* detour, void** original)
{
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
            return false;  // forwarder
        BYTE* stub = AllocStub(base, nt->OptionalHeader.SizeOfImage, detour);
        if (!stub)
            return false;
        *original = (void*)(base + rva);
        DWORD old;
        if (!VirtualProtect(slot, sizeof(DWORD), PAGE_READWRITE, &old))
            return false;
        *slot = (DWORD)((uintptr_t)stub - base);
        VirtualProtect(slot, sizeof(DWORD), old, &old);
        return true;
    }
    return false;
}

// Rewrites IAT slots holding `original` in every loaded module.
void PatchImports(void* original, void* detour)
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
        for (auto* d = (IMAGE_IMPORT_DESCRIPTOR*)(base + imp.VirtualAddress); d->Name; ++d) {
            for (auto* t = (IMAGE_THUNK_DATA64*)(base + d->FirstThunk); t->u1.Function; ++t) {
                if ((void*)t->u1.Function != original)
                    continue;
                DWORD old;
                if (VirtualProtect(&t->u1.Function, sizeof(ULONGLONG), PAGE_READWRITE, &old)) {
                    t->u1.Function = (ULONGLONG)detour;
                    VirtualProtect(&t->u1.Function, sizeof(ULONGLONG), old, &old);
                }
            }
        }
    }
}

// ===================================================================== policy + logging

bool IsLiteral(const wchar_t* name)
{
    if (!name || !*name || _wcsicmp(name, L"localhost") == 0)
        return true;
    bool digitsDots = true;
    for (const wchar_t* p = name; *p; ++p) {
        if (*p == L':')
            return true;  // IPv6 literal
        if (!(iswdigit(*p) || *p == L'.'))
            digitsDots = false;
    }
    return digitsDots;
}

enum class Verdict { Pass, Sinkhole, Block, Fake, Nested };

// Resolver calls made *inside* one of our hooks (ws2_32 implementing getaddrinfo with
// DnsQueryEx, or resolving the literal we substituted) belong to the outer lookup:
// no policy, no event.
thread_local int t_dnsDepth = 0;
struct DnsScope {
    bool counted;
    DnsScope() : counted(WbTlsReady()) { if (counted) ++t_dnsDepth; }
    ~DnsScope() { if (counted) --t_dnsDepth; }
};

Verdict Decide(const wchar_t* name)
{
    if (WbTlsReady() && t_dnsDepth > 0)
        return Verdict::Nested;
    if (!g_active || IsLiteral(name))
        return Verdict::Pass;
    switch (g_cfg.dnsPolicy) {
    case WB_DNS_BLOCK:    return Verdict::Block;
    case WB_DNS_SINKHOLE: return Verdict::Sinkhole;
    case WB_DNS_FAKE:     return Verdict::Fake;
    default:              return Verdict::Pass;
    }
}

// ---- fake address <-> name (so connections can be labelled with the name they came from)
struct FakeEntry {
    uint8_t ip[4];
    wchar_t name[128];
};
FakeEntry g_fake[512];
int       g_fakeNext = 0;
SRWLOCK   g_fakeLock = SRWLOCK_INIT;

void FakeAddress(const wchar_t* name, uint8_t ip[4])
{
    WbFakeIpForName(name, ip);
    AcquireSRWLockExclusive(&g_fakeLock);
    bool known = false;
    for (const FakeEntry& e : g_fake)
        if (memcmp(e.ip, ip, 4) == 0 && _wcsicmp(e.name, name) == 0)
            known = true;
    if (!known) {
        FakeEntry& e = g_fake[g_fakeNext++ % _countof(g_fake)];
        memcpy(e.ip, ip, 4);
        wcsncpy_s(e.name, name, _TRUNCATE);
    }
    ReleaseSRWLockExclusive(&g_fakeLock);
}

// Numeric form of the fake address, resolved locally by getaddrinfo (no DNS traffic).
void FakeLiteral(const wchar_t* name, bool v6, wchar_t* out, size_t cch)
{
    uint8_t ip[4];
    FakeAddress(name, ip);
    _snwprintf_s(out, cch, _TRUNCATE, v6 ? L"::ffff:%u.%u.%u.%u" : L"%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
}

void Widen(const char* s, wchar_t* out, size_t cch)
{
    size_t n = 0;
    if (s)
        __try {
            for (; s[n] && n + 1 < cch; ++n)
                out[n] = (wchar_t)(unsigned char)s[n];
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
    out[n] = 0;
}

void Narrow(const wchar_t* s, char* out, size_t cch)
{
    size_t n = 0;
    for (; s[n] && n + 1 < cch; ++n)
        out[n] = (char)s[n];
    out[n] = 0;
}

void AddSockaddr(WbEv& ev, const sockaddr* sa)
{
    sockaddr_storage local{};
    if (!WbSafeCopy(&local, sa, sizeof(sockaddr_in)))
        return;
    if (local.ss_family == AF_INET) {
        const BYTE* a = (const BYTE*)&((sockaddr_in*)&local)->sin_addr;
        ev.Add(L" %u.%u.%u.%u", a[0], a[1], a[2], a[3]);
    } else if (local.ss_family == AF_INET6 && WbSafeCopy(&local, sa, sizeof(sockaddr_in6))) {
        const BYTE* a = (const BYTE*)&((sockaddr_in6*)&local)->sin6_addr;
        ev.Add(L" [");
        for (int i = 0; i < 16; i += 2)
            ev.Add(i ? L":%x" : L"%x", (a[i] << 8) | a[i + 1]);
        ev.Add(L"]");
    }
}

void Tag(WbEv& ev, Verdict v)
{
    if (v == Verdict::Sinkhole)
        ev.Flag(WB_F_MODIFIED, L"sinkholed to localhost");
    else if (v == Verdict::Fake)
        ev.Flag(WB_F_MODIFIED, L"fake answer");
    else if (v == Verdict::Block)
        ev.Flag(WB_F_BLOCKED | WB_F_MODIFIED, L"blocked by DNS policy");
}

void Log(const char* api, const wchar_t* name, Verdict v, int status, void* ret, const void* results, bool ex)
{
    if (v == Verdict::Nested)
        return;
    WbGuard g;
    if (!g)
        return;
    WbEv ev;
    ev.Begin(api, WB_CAT_NET, status, ret);
    ev.Add(L"%ls", name ? name : L"(null)");
    if (results && status == 0) {
        ev.Add(L" ->");
        int n = 0;
        if (ex) {
            for (auto* ai = (const ADDRINFOEXW*)results; ai && n < 8; ai = ai->ai_next, ++n)
                AddSockaddr(ev, ai->ai_addr);
        } else {
            for (auto* ai = (const ADDRINFOW*)results; ai && n < 8; ai = ai->ai_next, ++n)
                AddSockaddr(ev, ai->ai_addr);
        }
    }
    Tag(ev, v);
    ev.Send();
}

// ===================================================================== hooks

typedef INT(WSAAPI* GetAddrInfoW_t)(PCWSTR, PCWSTR, const ADDRINFOW*, PADDRINFOW*);
typedef INT(WSAAPI* getaddrinfo_t)(PCSTR, PCSTR, const ADDRINFOA*, PADDRINFOA*);
typedef INT(WSAAPI* GetAddrInfoExW_t)(PCWSTR, PCWSTR, DWORD, LPGUID, const ADDRINFOEXW*, PADDRINFOEXW*, timeval*,
                                      LPOVERLAPPED, LPLOOKUPSERVICE_COMPLETION_ROUTINE, LPHANDLE);
typedef hostent*(WSAAPI* gethostbyname_t)(const char*);
typedef DNS_STATUS(WINAPI* DnsQuery_W_t)(PCWSTR, WORD, DWORD, PVOID, PDNS_RECORD*, PVOID*);
typedef DNS_STATUS(WINAPI* DnsQuery_A_t)(PCSTR, WORD, DWORD, PVOID, PDNS_RECORD*, PVOID*);
typedef DNS_STATUS(WINAPI* DnsQueryEx_t)(PDNS_QUERY_REQUEST, PDNS_QUERY_RESULT, PDNS_QUERY_CANCEL);
typedef PDNS_RECORD(WINAPI* DnsRecordCopyEx_t)(PDNS_RECORD, DNS_CHARSET, DNS_CHARSET);

GetAddrInfoW_t    O_GetAddrInfoW = nullptr;
getaddrinfo_t     O_getaddrinfo = nullptr;
GetAddrInfoExW_t  O_GetAddrInfoExW = nullptr;
gethostbyname_t   O_gethostbyname = nullptr;
DnsQuery_W_t      O_DnsQuery_W = nullptr;
DnsQuery_A_t      O_DnsQuery_A = nullptr;
DnsQuery_A_t      O_DnsQuery_UTF8 = nullptr;
DnsQueryEx_t      O_DnsQueryEx = nullptr;
DnsRecordCopyEx_t g_DnsRecordCopyEx = nullptr;

// An A record allocated by dnsapi itself, so the caller can free it with DnsRecordListFree.
PDNS_RECORD MakeARecord(const wchar_t* name, DNS_CHARSET outCharset)
{
    if (!g_DnsRecordCopyEx)
        return nullptr;
    uint8_t ip[4];
    FakeAddress(name, ip);
    DNS_RECORDW rec{};
    rec.pName = (PWSTR)name;
    rec.wType = DNS_TYPE_A;
    rec.wDataLength = sizeof(DNS_A_DATA);
    rec.Flags.S.Section = DnsSectionAnswer;
    rec.Flags.S.CharSet = DnsCharSetUnicode;
    rec.dwTtl = 300;
    memcpy(&rec.Data.A.IpAddress, ip, 4);
    return g_DnsRecordCopyEx((PDNS_RECORD)&rec, DnsCharSetUnicode, outCharset);
}

INT WSAAPI H_GetAddrInfoW(PCWSTR node, PCWSTR service, const ADDRINFOW* hints, PADDRINFOW* result)
{
    wchar_t name[256], literal[64];
    WbSafeCopyWide(node, 255, name, _countof(name));
    const Verdict v = Decide(node ? name : nullptr);
    ADDRINFOW h{};
    const bool v6 = hints && WbSafeRead(hints, h) && h.ai_family == AF_INET6;
    INT rc;
    if (v == Verdict::Block) {
        rc = WSAHOST_NOT_FOUND;
        SetLastError(rc);
    } else {
        PCWSTR use = node;
        if (v == Verdict::Sinkhole)
            use = L"localhost";
        else if (v == Verdict::Fake)
            FakeLiteral(name, v6, literal, _countof(literal)), use = literal;
        DnsScope scope;
        rc = O_GetAddrInfoW(use, service, hints, result);
    }
    Log("DNS.GetAddrInfoW", node ? name : nullptr, v, rc, _ReturnAddress(), (rc == 0 && result) ? *result : nullptr, false);
    return rc;
}

INT WSAAPI H_getaddrinfo(PCSTR node, PCSTR service, const ADDRINFOA* hints, PADDRINFOA* result)
{
    wchar_t name[256], literal[64];
    char literalA[64];
    Widen(node, name, _countof(name));
    const Verdict v = Decide(node ? name : nullptr);
    ADDRINFOA h{};
    const bool v6 = hints && WbSafeRead(hints, h) && h.ai_family == AF_INET6;
    INT rc;
    if (v == Verdict::Block) {
        rc = WSAHOST_NOT_FOUND;
        SetLastError(rc);
    } else {
        PCSTR use = node;
        if (v == Verdict::Sinkhole)
            use = "localhost";
        else if (v == Verdict::Fake) {
            FakeLiteral(name, v6, literal, _countof(literal));
            Narrow(literal, literalA, sizeof(literalA));
            use = literalA;
        }
        DnsScope scope;
        rc = O_getaddrinfo(use, service, hints, result);
    }
    // ADDRINFOA and ADDRINFOW share the layout of every field we read (ai_addr, ai_next).
    Log("DNS.getaddrinfo", node ? name : nullptr, v, rc, _ReturnAddress(), (rc == 0 && result) ? *result : nullptr, false);
    return rc;
}

INT WSAAPI H_GetAddrInfoExW(PCWSTR node, PCWSTR service, DWORD ns, LPGUID nspId, const ADDRINFOEXW* hints,
                            PADDRINFOEXW* result, timeval* timeout, LPOVERLAPPED overlapped,
                            LPLOOKUPSERVICE_COMPLETION_ROUTINE completion, LPHANDLE nameHandle)
{
    wchar_t name[256], literal[64];
    WbSafeCopyWide(node, 255, name, _countof(name));
    const Verdict v = Decide(node ? name : nullptr);
    ADDRINFOEXW h{};
    const bool v6 = hints && WbSafeRead(hints, h) && h.ai_family == AF_INET6;
    INT rc;
    if (v == Verdict::Block) {
        rc = WSAHOST_NOT_FOUND;  // synchronous failure, also valid for overlapped requests
        SetLastError(rc);
    } else {
        PCWSTR use = node;
        if (v == Verdict::Sinkhole)
            use = L"localhost";
        else if (v == Verdict::Fake)
            FakeLiteral(name, v6, literal, _countof(literal)), use = literal;
        DnsScope scope;
        rc = O_GetAddrInfoExW(use, service, ns, nspId, hints, result, timeout, overlapped, completion, nameHandle);
    }
    const bool sync = !overlapped && rc == 0 && result;
    Log("DNS.GetAddrInfoExW", node ? name : nullptr, v, rc, _ReturnAddress(), sync ? *result : nullptr, true);
    return rc;
}

hostent* WSAAPI H_gethostbyname(const char* node)
{
    wchar_t name[256], literal[64];
    char literalA[64];
    Widen(node, name, _countof(name));
    const Verdict v = Decide(node ? name : nullptr);
    hostent* h = nullptr;
    if (v == Verdict::Block) {
        SetLastError(WSAHOST_NOT_FOUND);
    } else {
        const char* use = node;
        if (v == Verdict::Sinkhole)
            use = "localhost";
        else if (v == Verdict::Fake) {
            FakeLiteral(name, false, literal, _countof(literal));
            Narrow(literal, literalA, sizeof(literalA));
            use = literalA;
        }
        DnsScope scope;
        h = O_gethostbyname(use);
    }
    Log("DNS.gethostbyname", node ? name : nullptr, v, h ? 0 : WSAHOST_NOT_FOUND, _ReturnAddress(), nullptr, false);
    return h;
}

// Shared by DnsQuery_W / _A / _UTF8.
template <class Fn, class Str>
DNS_STATUS DnsQueryCommon(const char* api, Fn original, Str rawName, const wchar_t* name, WORD type, DWORD options,
                          PVOID extra, PDNS_RECORD* results, PVOID* reserved, DNS_CHARSET charset, void* ret)
{
    const Verdict v = Decide(name);
    DNS_STATUS st;
    if (v == Verdict::Fake) {
        // A records get the fake address; other types simply have no records.
        PDNS_RECORD rec = type == DNS_TYPE_A ? MakeARecord(name, charset) : nullptr;
        st = rec ? ERROR_SUCCESS : DNS_INFO_NO_RECORDS;
        if (results)
            *results = rec;
    } else if (v == Verdict::Sinkhole || v == Verdict::Block) {
        st = DNS_ERROR_RCODE_NAME_ERROR;  // DnsQuery has no "localhost" shortcut
    } else {
        DnsScope scope;
        st = original(rawName, type, options, extra, results, reserved);
    }
    WbGuard g;
    if (g && v != Verdict::Nested) {
        WbEv ev;
        ev.Begin(api, WB_CAT_NET, (int)st, ret);
        ev.Add(L"%ls type=%u", name ? name : L"(null)", type);
        if (v == Verdict::Fake && st == ERROR_SUCCESS) {
            uint8_t ip[4];
            WbFakeIpForName(name, ip);
            ev.Add(L" -> %u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
        }
        Tag(ev, v);
        ev.Send();
    }
    return st;
}

DNS_STATUS WINAPI H_DnsQuery_W(PCWSTR name, WORD type, DWORD options, PVOID extra, PDNS_RECORD* results, PVOID* reserved)
{
    wchar_t w[256];
    WbSafeCopyWide(name, 255, w, _countof(w));
    return DnsQueryCommon("DNS.DnsQuery_W", O_DnsQuery_W, name, name ? w : nullptr, type, options, extra, results,
                          reserved, DnsCharSetUnicode, _ReturnAddress());
}

DNS_STATUS WINAPI H_DnsQuery_A(PCSTR name, WORD type, DWORD options, PVOID extra, PDNS_RECORD* results, PVOID* reserved)
{
    wchar_t w[256];
    Widen(name, w, _countof(w));
    return DnsQueryCommon("DNS.DnsQuery_A", O_DnsQuery_A, name, name ? w : nullptr, type, options, extra, results,
                          reserved, DnsCharSetAnsi, _ReturnAddress());
}

DNS_STATUS WINAPI H_DnsQuery_UTF8(PCSTR name, WORD type, DWORD options, PVOID extra, PDNS_RECORD* results, PVOID* reserved)
{
    wchar_t w[256];
    Widen(name, w, _countof(w));
    return DnsQueryCommon("DNS.DnsQuery_UTF8", O_DnsQuery_UTF8, name, name ? w : nullptr, type, options, extra,
                          results, reserved, DnsCharSetUtf8, _ReturnAddress());
}

DNS_STATUS WINAPI H_DnsQueryEx(PDNS_QUERY_REQUEST request, PDNS_QUERY_RESULT result, PDNS_QUERY_CANCEL cancel)
{
    DNS_QUERY_REQUEST req{};
    WbSafeRead(request, req);
    wchar_t w[256];
    WbSafeCopyWide(req.QueryName, 255, w, _countof(w));
    const Verdict v = Decide(req.QueryName ? w : nullptr);
    DNS_STATUS st;
    if (v == Verdict::Fake) {
        // Answered synchronously (allowed even when a completion callback was supplied).
        PDNS_RECORD rec = req.QueryType == DNS_TYPE_A ? MakeARecord(w, DnsCharSetUnicode) : nullptr;
        st = rec ? ERROR_SUCCESS : DNS_INFO_NO_RECORDS;
        if (result) {
            result->QueryStatus = st;
            result->pQueryRecords = rec;
        }
    } else if (v == Verdict::Sinkhole || v == Verdict::Block) {
        st = DNS_ERROR_RCODE_NAME_ERROR;
    } else {
        DnsScope scope;
        st = O_DnsQueryEx(request, result, cancel);
    }
    WbGuard g;
    if (g && v != Verdict::Nested) {
        WbEv ev;
        ev.Begin("DNS.DnsQueryEx", WB_CAT_NET, (int)st, _ReturnAddress());
        ev.Add(L"%ls type=%u%ls", req.QueryName ? w : L"(null)", req.QueryType,
               req.pQueryCompletionCallback ? L" async" : L"");
        Tag(ev, v);
        ev.Send();
    }
    return st;
}

struct Hook {
    const wchar_t* module;
    const char*    name;
    void*          detour;
    void**         original;
};
const Hook kHooks[] = {
    {L"ws2_32.dll", "GetAddrInfoW", (void*)H_GetAddrInfoW, (void**)&O_GetAddrInfoW},
    {L"ws2_32.dll", "getaddrinfo", (void*)H_getaddrinfo, (void**)&O_getaddrinfo},
    {L"ws2_32.dll", "GetAddrInfoExW", (void*)H_GetAddrInfoExW, (void**)&O_GetAddrInfoExW},
    {L"ws2_32.dll", "gethostbyname", (void*)H_gethostbyname, (void**)&O_gethostbyname},
    {L"dnsapi.dll", "DnsQuery_W", (void*)H_DnsQuery_W, (void**)&O_DnsQuery_W},
    {L"dnsapi.dll", "DnsQuery_A", (void*)H_DnsQuery_A, (void**)&O_DnsQuery_A},
    {L"dnsapi.dll", "DnsQuery_UTF8", (void*)H_DnsQuery_UTF8, (void**)&O_DnsQuery_UTF8},
    {L"dnsapi.dll", "DnsQueryEx", (void*)H_DnsQueryEx, (void**)&O_DnsQueryEx},
};

void InstallFor(HMODULE module, const wchar_t* baseName)
{
    if (_wcsicmp(baseName, L"ws2_32.dll") == 0 && !g_getsockopt)
        g_getsockopt = (WbGetSockOpt_t)GetProcAddress(module, "getsockopt");
    if (_wcsicmp(baseName, L"dnsapi.dll") == 0 && !g_DnsRecordCopyEx)
        g_DnsRecordCopyEx = (DnsRecordCopyEx_t)GetProcAddress(module, "DnsRecordCopyEx");
    int installed = 0;
    for (const Hook& h : kHooks) {
        if (_wcsicmp(h.module, baseName) != 0 || *h.original)
            continue;
        if (PatchExport(module, h.name, h.detour, h.original)) {
            PatchImports(*h.original, h.detour);
            ++installed;
        }
    }
    if (installed)
        WbInfo(L"DNS hooks: %d resolver functions hooked in %ls", installed, baseName);
}

}  // namespace

bool WbFakeNameForIp(const uint8_t ip[4], wchar_t* out, size_t cch)
{
    bool found = false;
    AcquireSRWLockShared(&g_fakeLock);
    for (const FakeEntry& e : g_fake)
        if (e.name[0] && memcmp(e.ip, ip, 4) == 0) {
            wcsncpy_s(out, cch, e.name, _TRUNCATE);
            found = true;
            break;
        }
    ReleaseSRWLockShared(&g_fakeLock);
    return found;
}

// Called once at start-up (for modules already loaded) and from the DLL load notification.
void WbDnsOnModule(HMODULE module, const wchar_t* baseName)
{
    for (const Hook& h : kHooks)
        if (_wcsicmp(h.module, baseName) == 0) {
            InstallFor(module, baseName);
            return;
        }
}

void WbDnsInit()
{
    static const wchar_t* const kModules[] = {L"ws2_32.dll", L"dnsapi.dll"};
    for (const wchar_t* m : kModules)
        if (HMODULE h = GetModuleHandleW(m))
            InstallFor(h, m);
}
