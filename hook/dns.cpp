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

enum class Verdict { Pass, Sinkhole, Block, Fake, NxRandom, Nested };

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
    // A real resolver answers NXDOMAIN for machine-generated names. Answering them is the
    // classic tell ("does a random name resolve?") and also trips malware kill switches.
    if (g_cfg.dnsPolicy == WB_DNS_FAKE && (g_cfg.flags & WB_CFG_DNS_NX_RANDOM) && WbLooksRandomName(name))
        return Verdict::NxRandom;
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
    else if (v == Verdict::NxRandom)
        ev.Flag(WB_F_SUSPICIOUS | WB_F_MODIFIED, L"random-looking name: NXDOMAIN (DGA / kill switch / sandbox check?)", "T1568.002");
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
    if (v == Verdict::Block || v == Verdict::NxRandom) {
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
    if (v == Verdict::Block || v == Verdict::NxRandom) {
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
    if (v == Verdict::Block || v == Verdict::NxRandom) {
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
    if (v == Verdict::Block || v == Verdict::NxRandom) {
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
    } else if (v == Verdict::Sinkhole || v == Verdict::Block || v == Verdict::NxRandom) {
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
    } else if (v == Verdict::Sinkhole || v == Verdict::Block || v == Verdict::NxRandom) {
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


// ===================================================================== getpeername

// Socket -> original destination of a connection that was rewritten to fakenet, so that
// getpeername reports the address the program connected to instead of loopback.
struct Peer {
    uintptr_t sock;
    uint16_t  family;
    uint16_t  port;    // host order
    uint8_t   addr[16];
};
Peer    g_peers[512];
int     g_peerNext = 0;
SRWLOCK g_peerLock = SRWLOCK_INIT;

typedef int(WSAAPI* getpeername_t)(SOCKET, sockaddr*, int*);
getpeername_t O_getpeername = nullptr;

int WSAAPI H_getpeername(SOCKET s, sockaddr* name, int* namelen)
{
    const int rc = O_getpeername(s, name, namelen);
    if (rc != 0 || !name || !namelen)
        return rc;
    Peer p{};
    bool found = false;
    AcquireSRWLockShared(&g_peerLock);
    for (const Peer& e : g_peers)
        if (e.sock == (uintptr_t)s && e.family) {
            p = e;
            found = true;
            break;
        }
    ReleaseSRWLockShared(&g_peerLock);
    if (!found)
        return rc;
    __try {
        if (p.family == AF_INET && name->sa_family == AF_INET && *namelen >= (int)sizeof(sockaddr_in)) {
            auto* sin = (sockaddr_in*)name;
            memcpy(&sin->sin_addr, p.addr, 4);
            sin->sin_port = (USHORT)((p.port >> 8) | (p.port << 8));  // no ws2_32 import in the sensor
        } else if (name->sa_family == AF_INET6 && *namelen >= (int)sizeof(sockaddr_in6)) {
            auto* sin6 = (sockaddr_in6*)name;
            if (p.family == AF_INET6) {
                memcpy(&sin6->sin6_addr, p.addr, 16);
            } else {  // IPv4 destination on a dual-stack socket: v4-mapped
                static const uint8_t prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
                memcpy(&sin6->sin6_addr, prefix, 12);
                memcpy((uint8_t*)&sin6->sin6_addr + 12, p.addr, 4);
            }
            sin6->sin6_port = (USHORT)((p.port >> 8) | (p.port << 8));
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    return rc;
}

// ===================================================================== installation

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
    {L"ws2_32.dll", "getpeername", (void*)H_getpeername, (void**)&O_getpeername},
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
    for (const Hook& h : kHooks)
        if (_wcsicmp(h.module, baseName) == 0 && WbHookExport(module, h.name, h.detour, h.original))
            ++installed;
    if (installed)
        WbInfo(L"network hooks: %d resolver/socket functions hooked in %ls", installed, baseName);
}

}  // namespace

void WbNetRememberPeer(uintptr_t sock, uint16_t family, const uint8_t* addr, uint16_t port)
{
    AcquireSRWLockExclusive(&g_peerLock);
    Peer* slot = nullptr;
    for (Peer& e : g_peers)
        if (e.sock == sock) {
            slot = &e;
            break;
        }
    if (!slot)
        slot = &g_peers[g_peerNext++ % _countof(g_peers)];
    slot->sock = sock;
    slot->family = family;
    slot->port = port;
    memcpy(slot->addr, addr, family == AF_INET ? 4 : 16);
    ReleaseSRWLockExclusive(&g_peerLock);
}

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
    if (_wcsicmp(baseName, L"ws2_32.dll") == 0 || _wcsicmp(baseName, L"dnsapi.dll") == 0)
        InstallFor(module, baseName);
}

void WbDnsInit()
{
    static const wchar_t* const kModules[] = {L"ws2_32.dll", L"dnsapi.dll"};
    for (const wchar_t* m : kModules)
        if (HMODULE h = GetModuleHandleW(m))
            InstallFor(h, m);
}
