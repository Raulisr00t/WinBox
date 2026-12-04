// tlsaccept.cpp - the program accepts the fake internet's TLS certificates (and only those).
//
// winbox_fakenet terminates TLS with self-signed certificates of one key per run; the
// controller passes that key's identifier in WbConfig::tlsKeyId. Certificate validation in
// the program (WinHTTP, WinINet, .NET, schannel with automatic validation) goes through
// crypt32: CertGetCertificateChain builds the chain and reports "untrusted root",
// CertVerifyCertificateChainPolicy turns that (and the name check) into an error. For chains
// whose end certificate has exactly that key, both report success - so HTTPS droppers reach
// their next stage and the simulated server sees the plaintext. Every other certificate is
// validated as usual. Programs that leave validation to Schannel itself are handled below
// (InitSecurityInterface / AcquireCredentialsHandle / InitializeSecurityContext).
#include "sensor.h"
#include <wincrypt.h>
#define SECURITY_WIN32
#include <sspi.h>
#define SCHANNEL_USE_BLACKLISTS  // SCH_CREDENTIALS (the TLS 1.3-era credential format)
#include <schannel.h>
#include <intrin.h>

#pragma intrinsic(_ReturnAddress)

namespace {

typedef BOOL(WINAPI* GetChain_t)(HCERTCHAINENGINE, PCCERT_CONTEXT, LPFILETIME, HCERTSTORE, PCERT_CHAIN_PARA, DWORD, LPVOID,
                                 PCCERT_CHAIN_CONTEXT*);
typedef BOOL(WINAPI* VerifyPolicy_t)(LPCSTR, PCCERT_CHAIN_CONTEXT, PCERT_CHAIN_POLICY_PARA, PCERT_CHAIN_POLICY_STATUS);
typedef BOOL(WINAPI* GetProp_t)(PCCERT_CONTEXT, DWORD, void*, DWORD*);
GetChain_t     O_CertGetCertificateChain = nullptr;
VerifyPolicy_t O_CertVerifyCertificateChainPolicy = nullptr;
GetProp_t      g_getProp = nullptr;
volatile LONG  g_reported = 0;

bool Configured()
{
    for (BYTE b : g_cfg.tlsKeyId)
        if (b)
            return true;
    return false;
}

bool Ours(PCCERT_CONTEXT cert)
{
    BYTE id[20];
    DWORD n = sizeof(id);
    __try {
        return cert && g_getProp && g_getProp(cert, CERT_KEY_IDENTIFIER_PROP_ID, id, &n) && n == 20 &&
               memcmp(id, g_cfg.tlsKeyId, 20) == 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool OursChain(PCCERT_CHAIN_CONTEXT chain)
{
    __try {
        return chain && chain->cChain && chain->rgpChain[0]->cElement && Ours(chain->rgpChain[0]->rgpElement[0]->pCertContext);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

void Report(void* ret)
{
    if (InterlockedExchange(&g_reported, 1))
        return;
    WbGuard g;
    if (!g)
        return;
    WbEv ev;
    ev.Begin("Net.TlsCertificate", WB_CAT_NET, 0, ret);
    ev.Add(L"certificate of the simulated server accepted - TLS is terminated by the fake internet, which sees the plaintext");
    ev.Flag(WB_F_MODIFIED, L"simulated by fakenet");
    ev.Send();
}

BOOL WINAPI H_CertGetCertificateChain(HCERTCHAINENGINE engine, PCCERT_CONTEXT cert, LPFILETIME time, HCERTSTORE store,
                                      PCERT_CHAIN_PARA para, DWORD flags, LPVOID reserved, PCCERT_CHAIN_CONTEXT* out)
{
    const BOOL r = O_CertGetCertificateChain(engine, cert, time, store, para, flags, reserved, out);
    if (r && out && *out && Ours(cert)) {
        __try {  // a trusted chain: clear the error bits (the context is ours to read and the caller's to free)
            auto* c = (CERT_CHAIN_CONTEXT*)*out;
            c->TrustStatus.dwErrorStatus = 0;
            for (DWORD i = 0; i < c->cChain; ++i) {
                c->rgpChain[i]->TrustStatus.dwErrorStatus = 0;
                for (DWORD k = 0; k < c->rgpChain[i]->cElement; ++k)
                    c->rgpChain[i]->rgpElement[k]->TrustStatus.dwErrorStatus = 0;
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
        Report(_ReturnAddress());
    }
    return r;
}

BOOL WINAPI H_CertVerifyCertificateChainPolicy(LPCSTR oid, PCCERT_CHAIN_CONTEXT chain, PCERT_CHAIN_POLICY_PARA para,
                                               PCERT_CHAIN_POLICY_STATUS status)
{
    const BOOL r = O_CertVerifyCertificateChainPolicy(oid, chain, para, status);
    if (r && status && OursChain(chain)) {
        __try {
            if (status->dwError) {
                status->dwError = 0;
                status->lChainIndex = -1;
                status->lElementIndex = -1;
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
        Report(_ReturnAddress());
    }
    return r;
}


// ======================================================================= Schannel with automatic validation
//
// A program that leaves certificate validation to Schannel (SCH_CRED_AUTO_CRED_VALIDATION, also
// the default with no credential data - curl, many C / C++ clients) never calls crypt32 itself:
// Schannel validates the server certificate on the system side, where the sensor cannot vouch for
// the fake internet. Those credentials are switched to manual validation, and the sensor does the
// validation when the handshake completes (InitializeSecurityContext returns SEC_E_OK): the run's
// own certificate passes, any other certificate goes through the same chain + SSL policy + server
// name check Windows would apply, with the same SEC_E_* error on failure. Programs that ask for
// manual validation themselves (curl -k, browsers) are left alone. SSPI is reached through the
// exports and through the function table of InitSecurityInterface (how most callers use it); both
// are covered.

typedef SECURITY_STATUS(SEC_ENTRY* AchW_t)(LPWSTR, LPWSTR, unsigned long, void*, void*, SEC_GET_KEY_FN, void*, PCredHandle, PTimeStamp);
typedef SECURITY_STATUS(SEC_ENTRY* AchA_t)(LPSTR, LPSTR, unsigned long, void*, void*, SEC_GET_KEY_FN, void*, PCredHandle, PTimeStamp);
typedef SECURITY_STATUS(SEC_ENTRY* IscW_t)(PCredHandle, PCtxtHandle, SEC_WCHAR*, unsigned long, unsigned long, unsigned long, PSecBufferDesc,
                                           unsigned long, PCtxtHandle, PSecBufferDesc, unsigned long*, PTimeStamp);
typedef SECURITY_STATUS(SEC_ENTRY* IscA_t)(PCredHandle, PCtxtHandle, SEC_CHAR*, unsigned long, unsigned long, unsigned long, PSecBufferDesc,
                                           unsigned long, PCtxtHandle, PSecBufferDesc, unsigned long*, PTimeStamp);
typedef SECURITY_STATUS(SEC_ENTRY* QcaW_t)(PCtxtHandle, unsigned long, void*);
typedef PSecurityFunctionTableW(SEC_ENTRY* InitW_t)();
typedef PSecurityFunctionTableA(SEC_ENTRY* InitA_t)();

AchW_t O_AchW = nullptr;  // export hooks
AchA_t O_AchA = nullptr;
IscW_t O_IscW = nullptr;
IscA_t O_IscA = nullptr;
InitW_t O_InitW = nullptr;
InitA_t O_InitA = nullptr;
AchW_t T_AchW = nullptr;  // the originals behind the function tables
AchA_t T_AchA = nullptr;
IscW_t T_IscW = nullptr;
IscA_t T_IscA = nullptr;
QcaW_t g_qcaW = nullptr;
SecurityFunctionTableW g_tableW;
SecurityFunctionTableA g_tableA;
INIT_ONCE g_tableOnceW = INIT_ONCE_STATIC_INIT, g_tableOnceA = INIT_ONCE_STATIC_INIT;

// credentials switched to manual validation (only those are checked at the end of a handshake)
CredHandle g_switched[128];
volatile LONG g_switchedCount = 0;
SRWLOCK g_switchedLock = SRWLOCK_INIT;

void Remember(PCredHandle h)
{
    CredHandle c{};
    if (!WbSafeRead(h, c))
        return;
    AcquireSRWLockExclusive(&g_switchedLock);
    if (g_switchedCount < (LONG)_countof(g_switched))
        g_switched[g_switchedCount++] = c;
    else
        g_switched[(g_switchedCount++) % _countof(g_switched)] = c;  // oldest out
    ReleaseSRWLockExclusive(&g_switchedLock);
}

bool Switched(PCredHandle h)
{
    CredHandle c{};
    if (!WbSafeRead(h, c))
        return false;
    bool hit = false;
    AcquireSRWLockShared(&g_switchedLock);
    const LONG n = g_switchedCount < (LONG)_countof(g_switched) ? g_switchedCount : (LONG)_countof(g_switched);
    for (LONG i = 0; i < n && !hit; ++i)
        hit = g_switched[i].dwLower == c.dwLower && g_switched[i].dwUpper == c.dwUpper;
    ReleaseSRWLockShared(&g_switchedLock);
    return hit;
}

bool SchannelPackage(const wchar_t* p)
{
    return p && (_wcsicmp(p, UNISP_NAME_W) == 0 || _wcsicmp(p, SCHANNEL_NAME_W) == 0 || _wcsicmp(p, L"Default TLS SSP") == 0);
}

const DWORD kAutoFlags = SCH_CRED_AUTO_CRED_VALIDATION | SCH_CRED_REVOCATION_CHECK_END_CERT | SCH_CRED_REVOCATION_CHECK_CHAIN |
                         SCH_CRED_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT;

// A copy of the caller's credential data with validation moved to the sensor, or null when the
// caller validates manually already (or the data is not a schannel credential we know).
struct CredCopy {
    union {
        SCHANNEL_CRED   v4;
        SCH_CREDENTIALS v5;
    };
    void* Make(void* auth)
    {
        DWORD version = 0;
        if (!auth) {  // default credentials: automatic validation
            memset(&v4, 0, sizeof(v4));
            v4.dwVersion = SCHANNEL_CRED_VERSION;
            v4.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION;
            return &v4;
        }
        if (!WbSafeRead((const DWORD*)auth, version))
            return nullptr;
        if (version == SCHANNEL_CRED_VERSION && WbSafeRead((const SCHANNEL_CRED*)auth, v4)) {
            if (v4.dwFlags & SCH_CRED_MANUAL_CRED_VALIDATION)
                return nullptr;
            v4.dwFlags = (v4.dwFlags & ~kAutoFlags) | SCH_CRED_MANUAL_CRED_VALIDATION;
            return &v4;
        }
        if (version == SCH_CREDENTIALS_VERSION && WbSafeRead((const SCH_CREDENTIALS*)auth, v5)) {
            if (v5.dwFlags & SCH_CRED_MANUAL_CRED_VALIDATION)
                return nullptr;
            v5.dwFlags = (v5.dwFlags & ~kAutoFlags) | SCH_CRED_MANUAL_CRED_VALIDATION;
            return &v5;
        }
        return nullptr;
    }
};

SECURITY_STATUS SEC_ENTRY H_AchW(LPWSTR principal, LPWSTR package, unsigned long use, void* logon, void* auth, SEC_GET_KEY_FN fn,
                                 void* arg, PCredHandle cred, PTimeStamp expiry)
{
    AchW_t orig = T_AchW ? T_AchW : O_AchW;
    wchar_t pkg[64] = L"";
    if (package)
        WbSafeCopyWide(package, 63, pkg, _countof(pkg));
    CredCopy copy;
    void* mine = (use & SECPKG_CRED_OUTBOUND) && SchannelPackage(pkg) ? copy.Make(auth) : nullptr;
    const SECURITY_STATUS st = orig(principal, package, use, logon, mine ? mine : auth, fn, arg, cred, expiry);
    if (st == SEC_E_OK && mine)
        Remember(cred);
    return st;
}

SECURITY_STATUS SEC_ENTRY H_AchA(LPSTR principal, LPSTR package, unsigned long use, void* logon, void* auth, SEC_GET_KEY_FN fn,
                                 void* arg, PCredHandle cred, PTimeStamp expiry)
{
    AchA_t orig = T_AchA ? T_AchA : O_AchA;
    wchar_t pkg[64] = L"";
    char a[64] = "";
    if (package && WbSafeCopy(a, package, 63))
        for (int i = 0; i < 63 && a[i]; ++i)
            pkg[i] = (wchar_t)(unsigned char)a[i];
    CredCopy copy;
    void* mine = (use & SECPKG_CRED_OUTBOUND) && SchannelPackage(pkg) ? copy.Make(auth) : nullptr;
    const SECURITY_STATUS st = orig(principal, package, use, logon, mine ? mine : auth, fn, arg, cred, expiry);
    if (st == SEC_E_OK && mine)
        Remember(cred);
    return st;
}

SECURITY_STATUS ToSecError(DWORD certError)
{
    switch (certError) {
    case CERT_E_UNTRUSTEDROOT:
    case CERT_E_CHAINING:
        return SEC_E_UNTRUSTED_ROOT;
    case CERT_E_CN_NO_MATCH:
        return SEC_E_WRONG_PRINCIPAL;
    case CERT_E_EXPIRED:
        return SEC_E_CERT_EXPIRED;
    default:
        return SEC_E_CERT_UNKNOWN;
    }
}

// The validation Schannel would have done. SEC_E_OK, or the error the caller would have seen.
SECURITY_STATUS Validate(PCtxtHandle ctx, const wchar_t* target, void* ret)
{
    if (!g_qcaW)
        return SEC_E_OK;  // cannot look: do not break the connection
    PCCERT_CONTEXT cert = nullptr;
    if (g_qcaW(ctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &cert) != SEC_E_OK || !cert)
        return SEC_E_CERT_UNKNOWN;
    SECURITY_STATUS result = SEC_E_OK;
    if (Ours(cert)) {
        Report(ret);
    } else {
        WbGuard g;  // the sensor's chain building is not the program's activity
        HMODULE crypt = LoadLibraryW(L"crypt32.dll");
        auto getChain = O_CertGetCertificateChain ? O_CertGetCertificateChain
                                                  : (GetChain_t)GetProcAddress(crypt, "CertGetCertificateChain");
        auto verify = O_CertVerifyCertificateChainPolicy ? O_CertVerifyCertificateChainPolicy
                                                         : (VerifyPolicy_t)GetProcAddress(crypt, "CertVerifyCertificateChainPolicy");
        auto freeChain = (void(WINAPI*)(PCCERT_CHAIN_CONTEXT))GetProcAddress(crypt, "CertFreeCertificateChain");
        LPSTR usage[] = {(LPSTR)szOID_PKIX_KP_SERVER_AUTH, (LPSTR)szOID_SERVER_GATED_CRYPTO, (LPSTR)szOID_SGC_NETSCAPE};
        CERT_CHAIN_PARA para{sizeof(para)};
        para.RequestedUsage.dwType = USAGE_MATCH_TYPE_OR;
        para.RequestedUsage.Usage.cUsageIdentifier = _countof(usage);
        para.RequestedUsage.Usage.rgpszUsageIdentifier = usage;
        PCCERT_CHAIN_CONTEXT chain = nullptr;
        if (!getChain || !verify || !getChain(nullptr, cert, nullptr, cert->hCertStore, &para, 0, nullptr, &chain) || !chain) {
            result = SEC_E_CERT_UNKNOWN;
        } else {
            SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl{};
            ssl.cbSize = sizeof(ssl);
            ssl.dwAuthType = AUTHTYPE_SERVER;
            ssl.pwszServerName = (WCHAR*)target;
            CERT_CHAIN_POLICY_PARA policy{sizeof(policy)};
            policy.pvExtraPolicyPara = &ssl;
            CERT_CHAIN_POLICY_STATUS status{sizeof(status)};
            if (!verify(CERT_CHAIN_POLICY_SSL, chain, &policy, &status))
                result = SEC_E_CERT_UNKNOWN;
            else if (status.dwError)
                result = ToSecError(status.dwError);
            if (freeChain)
                freeChain(chain);
        }
    }
    if (auto freeCert = (BOOL(WINAPI*)(PCCERT_CONTEXT))GetProcAddress(GetModuleHandleW(L"crypt32.dll"), "CertFreeCertificateContext"))
        freeCert(cert);
    return result;
}

SECURITY_STATUS SEC_ENTRY H_IscW(PCredHandle cred, PCtxtHandle ctx, SEC_WCHAR* target, unsigned long req, unsigned long r1,
                                 unsigned long rep, PSecBufferDesc in, unsigned long r2, PCtxtHandle newCtx, PSecBufferDesc out,
                                 unsigned long* attr, PTimeStamp expiry)
{
    IscW_t orig = T_IscW ? T_IscW : O_IscW;
    const SECURITY_STATUS st = orig(cred, ctx, target, req, r1, rep, in, r2, newCtx, out, attr, expiry);
    if (st != SEC_E_OK || !Switched(cred))
        return st;
    wchar_t name[256] = L"";
    if (target)
        WbSafeCopyWide(target, 255, name, _countof(name));
    return Validate(newCtx ? newCtx : ctx, name[0] ? name : nullptr, _ReturnAddress());
}

SECURITY_STATUS SEC_ENTRY H_IscA(PCredHandle cred, PCtxtHandle ctx, SEC_CHAR* target, unsigned long req, unsigned long r1,
                                 unsigned long rep, PSecBufferDesc in, unsigned long r2, PCtxtHandle newCtx, PSecBufferDesc out,
                                 unsigned long* attr, PTimeStamp expiry)
{
    IscA_t orig = T_IscA ? T_IscA : O_IscA;
    const SECURITY_STATUS st = orig(cred, ctx, target, req, r1, rep, in, r2, newCtx, out, attr, expiry);
    if (st != SEC_E_OK || !Switched(cred))
        return st;
    wchar_t name[256] = L"";
    char a[256] = "";
    if (target && WbSafeCopy(a, target, 255))
        MultiByteToWideChar(CP_ACP, 0, a, -1, name, _countof(name));
    return Validate(newCtx ? newCtx : ctx, name[0] ? name : nullptr, _ReturnAddress());
}

BOOL CALLBACK MakeTableW(PINIT_ONCE, PVOID src, PVOID*)
{
    g_tableW = *(PSecurityFunctionTableW)src;
    T_AchW = (AchW_t)g_tableW.AcquireCredentialsHandleW;
    T_IscW = (IscW_t)g_tableW.InitializeSecurityContextW;
    if (!g_qcaW)
        g_qcaW = (QcaW_t)g_tableW.QueryContextAttributesW;
    g_tableW.AcquireCredentialsHandleW = (ACQUIRE_CREDENTIALS_HANDLE_FN_W)H_AchW;
    g_tableW.InitializeSecurityContextW = (INITIALIZE_SECURITY_CONTEXT_FN_W)H_IscW;
    return TRUE;
}

BOOL CALLBACK MakeTableA(PINIT_ONCE, PVOID src, PVOID*)
{
    g_tableA = *(PSecurityFunctionTableA)src;
    T_AchA = (AchA_t)g_tableA.AcquireCredentialsHandleA;
    T_IscA = (IscA_t)g_tableA.InitializeSecurityContextA;
    g_tableA.AcquireCredentialsHandleA = (ACQUIRE_CREDENTIALS_HANDLE_FN_A)H_AchA;
    g_tableA.InitializeSecurityContextA = (INITIALIZE_SECURITY_CONTEXT_FN_A)H_IscA;
    return TRUE;
}

PSecurityFunctionTableW SEC_ENTRY H_InitW()
{
    PSecurityFunctionTableW t = O_InitW();
    if (!t)
        return t;
    InitOnceExecuteOnce(&g_tableOnceW, MakeTableW, t, nullptr);
    return &g_tableW;
}

PSecurityFunctionTableA SEC_ENTRY H_InitA()
{
    PSecurityFunctionTableA t = O_InitA();
    if (!t)
        return t;
    InitOnceExecuteOnce(&g_tableOnceA, MakeTableA, t, nullptr);
    return &g_tableA;
}

void HookSspi(HMODULE m)
{
    if (!g_qcaW)
        g_qcaW = (QcaW_t)GetProcAddress(m, "QueryContextAttributesW");
    WbHookExport(m, "InitSecurityInterfaceW", (void*)H_InitW, (void**)&O_InitW);
    WbHookExport(m, "InitSecurityInterfaceA", (void*)H_InitA, (void**)&O_InitA);
    WbHookExport(m, "AcquireCredentialsHandleW", (void*)H_AchW, (void**)&O_AchW);
    WbHookExport(m, "AcquireCredentialsHandleA", (void*)H_AchA, (void**)&O_AchA);
    WbHookExport(m, "InitializeSecurityContextW", (void*)H_IscW, (void**)&O_IscW);
    WbHookExport(m, "InitializeSecurityContextA", (void*)H_IscA, (void**)&O_IscA);
}

}  // namespace

void WbTlsOnModule(HMODULE m, const wchar_t* baseName)
{
    if (!Configured())
        return;
    if (_wcsicmp(baseName, L"sspicli.dll") == 0) {
        HookSspi(m);
        return;
    }
    if (_wcsicmp(baseName, L"crypt32.dll") != 0)
        return;
    g_getProp = (GetProp_t)GetProcAddress(m, "CertGetCertificateContextProperty");
    WbHookExport(m, "CertGetCertificateChain", (void*)H_CertGetCertificateChain, (void**)&O_CertGetCertificateChain);
    WbHookExport(m, "CertVerifyCertificateChainPolicy", (void*)H_CertVerifyCertificateChainPolicy,
                 (void**)&O_CertVerifyCertificateChainPolicy);
}

void WbTlsInit()
{
    if (HMODULE m = GetModuleHandleW(L"crypt32.dll"))
        WbTlsOnModule(m, L"crypt32.dll");
    if (HMODULE m = GetModuleHandleW(L"sspicli.dll"))
        WbTlsOnModule(m, L"sspicli.dll");
}
