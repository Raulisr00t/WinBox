// tlsaccept.cpp - the program accepts the fake internet's TLS certificates (and only those).
//
// winbox_fakenet terminates TLS with self-signed certificates of one key per run; the
// controller passes that key's identifier in WbConfig::tlsKeyId. Certificate validation in
// the program (WinHTTP, WinINet, .NET, schannel with automatic validation) goes through
// crypt32: CertGetCertificateChain builds the chain and reports "untrusted root",
// CertVerifyCertificateChainPolicy turns that (and the name check) into an error. For chains
// whose end certificate has exactly that key, both report success - so HTTPS droppers reach
// their next stage and the simulated server sees the plaintext. Every other certificate is
// validated as usual.
#include "sensor.h"
#include <wincrypt.h>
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

}  // namespace

void WbTlsOnModule(HMODULE m, const wchar_t* baseName)
{
    if (_wcsicmp(baseName, L"crypt32.dll") != 0 || !Configured())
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
}
