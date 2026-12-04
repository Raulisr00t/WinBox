// tls.cpp - see tls.h.
#include "tls.h"
#include <wincrypt.h>
#include <map>
#include <mutex>

#pragma comment(lib, "bcrypt.lib")

#pragma comment(lib, "crypt32.lib")

namespace {

BCRYPT_KEY_HANDLE g_key = nullptr;  // the run's RSA key: in this process only (no key storage, no lsass)
BCRYPT_ALG_HANDLE g_sha256 = nullptr, g_hmac = nullptr, g_aes = nullptr, g_rsa = nullptr;
std::mutex                          g_certMu;
std::map<std::wstring, std::string> g_certs;  // server name -> DER certificate

std::string Sha256(const std::string& d)
{
    BYTE h[32] = {};
    BCryptHash(g_sha256, nullptr, 0, (PUCHAR)d.data(), (ULONG)d.size(), h, sizeof(h));
    return std::string((const char*)h, sizeof(h));
}

std::string Hmac(const std::string& key, const std::string& d)
{
    BYTE h[32] = {};
    BCryptHash(g_hmac, (PUCHAR)key.data(), (ULONG)key.size(), (PUCHAR)d.data(), (ULONG)d.size(), h, sizeof(h));
    return std::string((const char*)h, sizeof(h));
}

// TLS 1.2 PRF with SHA-256 (RFC 5246 section 5)
std::string Prf(const std::string& secret, const char* label, const std::string& seed, size_t n)
{
    const std::string s = std::string(label) + seed;
    std::string a = s, out;
    while (out.size() < n) {
        a = Hmac(secret, a);
        out += Hmac(secret, a + s);
    }
    return out.substr(0, n);
}

void Put16(std::string& s, size_t v)
{
    s += (char)(v >> 8);
    s += (char)v;
}
void Put24(std::string& s, size_t v)
{
    s += (char)(v >> 16);
    s += (char)(v >> 8);
    s += (char)v;
}
size_t U16(const std::string& s, size_t at) { return at + 1 < s.size() ? ((size_t)(BYTE)s[at] << 8) | (BYTE)s[at + 1] : 0; }
size_t U24(const std::string& s, size_t at) { return at + 2 < s.size() ? ((size_t)(BYTE)s[at] << 16) | U16(s, at + 1) : 0; }

std::string Hs(BYTE type, const std::string& body)
{
    std::string m(1, (char)type);
    Put24(m, body.size());
    return m + body;
}

std::string Seq(unsigned long long v)
{
    std::string s(8, '\0');
    for (int i = 7; i >= 0; --i, v >>= 8)
        s[i] = (char)v;
    return s;
}

// A self-signed certificate for `name` with the run's key (cached per name): the to-be-signed
// part encoded by crypt32, signed with the BCrypt key (sha256RSA).
std::string CertFor(const std::wstring& name)
{
    const std::wstring cn = name.empty() ? L"localhost" : name;
    std::lock_guard<std::mutex> lock(g_certMu);
    auto it = g_certs.find(cn);
    if (it != g_certs.end())
        return it->second;
    const std::wstring x500 = L"CN=\"" + cn + L"\"";
    BYTE subject[1024];
    DWORD subjectLen = sizeof(subject);
    if (!CertStrToNameW(X509_ASN_ENCODING, x500.c_str(), CERT_X500_NAME_STR, nullptr, subject, &subjectLen, nullptr))
        return {};
    PCERT_PUBLIC_KEY_INFO pub = nullptr;
    DWORD pubLen = 0;
    if (!CryptExportPublicKeyInfoFromBCryptKeyHandle(g_key, X509_ASN_ENCODING, nullptr, 0, nullptr, nullptr, &pubLen))
        return {};
    std::vector<BYTE> pubBuf(pubLen);
    pub = (PCERT_PUBLIC_KEY_INFO)pubBuf.data();
    if (!CryptExportPublicKeyInfoFromBCryptKeyHandle(g_key, X509_ASN_ENCODING, nullptr, 0, nullptr, pub, &pubLen))
        return {};

    BYTE serial[16];
    BCryptGenRandom(nullptr, serial, sizeof(serial), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    serial[15] &= 0x7F;  // little-endian INTEGER: keep it positive
    FILETIME now;
    GetSystemTimeAsFileTime(&now);
    const ULONGLONG t = ((ULONGLONG)now.dwHighDateTime << 32) | now.dwLowDateTime, day = 864000000000ull;
    const ULONGLONG a = t - 40 * day, b = t + 330 * day;
    CERT_INFO info{};
    info.dwVersion = CERT_V3;
    info.SerialNumber = {sizeof(serial), serial};
    info.SignatureAlgorithm.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
    info.Issuer = {subjectLen, subject};
    info.Subject = {subjectLen, subject};
    info.NotBefore = {(DWORD)a, (DWORD)(a >> 32)};
    info.NotAfter = {(DWORD)b, (DWORD)(b >> 32)};
    info.SubjectPublicKeyInfo = *pub;
    BYTE* tbs = nullptr;
    DWORD tbsLen = 0;
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED, &info, CRYPT_ENCODE_ALLOC_FLAG, nullptr, &tbs, &tbsLen))
        return {};
    BYTE hash[32];
    BCryptHash(g_sha256, nullptr, 0, tbs, tbsLen, hash, sizeof(hash));
    BCRYPT_PKCS1_PADDING_INFO pad{BCRYPT_SHA256_ALGORITHM};
    BYTE sig[512];
    ULONG sigLen = 0;
    if (BCryptSignHash(g_key, &pad, hash, sizeof(hash), sig, sizeof(sig), &sigLen, BCRYPT_PAD_PKCS1) < 0) {
        LocalFree(tbs);
        return {};
    }
    // CERT_SIGNED_CONTENT_INFO wants the signature little-endian (crypt32 reverses BIT STRINGs)
    for (ULONG i = 0; i < sigLen / 2; ++i)
        std::swap(sig[i], sig[sigLen - 1 - i]);
    CERT_SIGNED_CONTENT_INFO signedInfo{};
    signedInfo.ToBeSigned = {tbsLen, tbs};
    signedInfo.SignatureAlgorithm.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
    signedInfo.Signature = {sigLen, sig, 0};
    BYTE* der = nullptr;
    DWORD derLen = 0;
    const BOOL ok = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_CERT, &signedInfo, CRYPT_ENCODE_ALLOC_FLAG, nullptr, &der, &derLen);
    LocalFree(tbs);
    if (!ok)
        return {};
    std::string out((const char*)der, derLen);
    LocalFree(der);
    g_certs[cn] = out;
    return out;
}

}  // namespace

bool TlsServer::Init(BYTE keyId[20])
{
    if (BCryptOpenAlgorithmProvider(&g_sha256, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0 ||
        BCryptOpenAlgorithmProvider(&g_hmac, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) < 0 ||
        BCryptOpenAlgorithmProvider(&g_aes, BCRYPT_AES_ALGORITHM, nullptr, 0) < 0 ||
        BCryptSetProperty(g_aes, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM, sizeof(BCRYPT_CHAIN_MODE_GCM), 0) < 0)
        return false;
    if (BCryptOpenAlgorithmProvider(&g_rsa, BCRYPT_RSA_ALGORITHM, nullptr, 0) < 0 ||
        BCryptGenerateKeyPair(g_rsa, &g_key, 2048, 0) < 0 || BCryptFinalizeKeyPair(g_key, 0) < 0)
        return false;
    const std::string der = CertFor(L"localhost");
    PCCERT_CONTEXT c = der.empty() ? nullptr : CertCreateCertificateContext(X509_ASN_ENCODING, (const BYTE*)der.data(), (DWORD)der.size());
    if (!c)
        return false;
    DWORD n = 20;
    const BOOL idOk = CertGetCertificateContextProperty(c, CERT_KEY_IDENTIFIER_PROP_ID, keyId, &n) && n == 20;
    CertFreeCertificateContext(c);
    return idOk != FALSE;
}

TlsServer::~TlsServer()
{
    if (cKey_)
        BCryptDestroyKey(cKey_);
    if (sKey_)
        BCryptDestroyKey(sKey_);
}

bool TlsServer::Seal(BYTE type, const std::string& plain, std::string* record)
{
    const std::string explicitNonce = Seq(sSeq_);
    BYTE nonce[12];
    memcpy(nonce, sIv_, 4);
    memcpy(nonce + 4, explicitNonce.data(), 8);
    std::string aad = Seq(sSeq_);
    aad += (char)type;
    aad += "\x03\x03";
    Put16(aad, plain.size());
    BYTE tag[16];
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = nonce;
    info.cbNonce = sizeof(nonce);
    info.pbAuthData = (PUCHAR)aad.data();
    info.cbAuthData = (ULONG)aad.size();
    info.pbTag = tag;
    info.cbTag = sizeof(tag);
    std::string ct(plain.size(), '\0');
    ULONG n = 0;
    if (BCryptEncrypt(sKey_, (PUCHAR)plain.data(), (ULONG)plain.size(), &info, nullptr, 0, (PUCHAR)ct.data(), (ULONG)ct.size(), &n, 0) < 0)
        return false;
    *record = explicitNonce + ct + std::string((const char*)tag, sizeof(tag));
    ++sSeq_;
    return true;
}

bool TlsServer::Open(BYTE type, const std::string& record, std::string* plain)
{
    if (record.size() < 8 + 16)
        return false;
    BYTE nonce[12];
    memcpy(nonce, cIv_, 4);
    memcpy(nonce + 4, record.data(), 8);
    const size_t ctLen = record.size() - 8 - 16;
    std::string aad = Seq(cSeq_);
    aad += (char)type;
    aad += "\x03\x03";
    Put16(aad, ctLen);
    BYTE tag[16];
    memcpy(tag, record.data() + 8 + ctLen, 16);
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = nonce;
    info.cbNonce = sizeof(nonce);
    info.pbAuthData = (PUCHAR)aad.data();
    info.cbAuthData = (ULONG)aad.size();
    info.pbTag = tag;
    info.cbTag = sizeof(tag);
    plain->assign(ctLen, '\0');
    ULONG n = 0;
    if (BCryptDecrypt(cKey_, (PUCHAR)record.data() + 8, (ULONG)ctLen, &info, nullptr, 0, (PUCHAR)plain->data(), (ULONG)ctLen, &n, 0) < 0)
        return false;
    ++cSeq_;
    return true;
}

bool TlsServer::ReadRecord(BYTE* type, std::string* payload)
{
    for (;;) {
        if (raw_.size() >= 5) {
            const size_t len = U16(raw_, 3);
            if (len > 18432)
                return false;
            if (raw_.size() >= 5 + len)
                break;
        }
        char buf[16384];
        const int n = rawRecv(buf, sizeof(buf));
        if (n <= 0)
            return false;
        raw_.append(buf, (size_t)n);
    }
    *type = (BYTE)raw_[0];
    const size_t len = U16(raw_, 3);
    const std::string rec = raw_.substr(5, len);
    raw_.erase(0, 5 + len);
    if (encryptedIn_)
        return Open(*type, rec, payload);
    *payload = rec;
    return true;
}

bool TlsServer::ReadHandshake(BYTE want, std::string* msg)
{
    while (hsBuf_.size() < 4 || hsBuf_.size() < 4 + U24(hsBuf_, 1)) {
        BYTE type = 0;
        std::string payload;
        if (!ReadRecord(&type, &payload) || type != 22)
            return false;  // alert, unexpected record or closed
        hsBuf_ += payload;
    }
    const size_t len = 4 + U24(hsBuf_, 1);
    *msg = hsBuf_.substr(0, len);
    hsBuf_.erase(0, len);
    return (BYTE)(*msg)[0] == want;
}

void TlsServer::SendRecord(BYTE type, const std::string& payload)
{
    std::string body = payload;
    if (encryptedOut_ && !Seal(type, payload, &body))
        return;
    std::string rec(1, (char)type);
    rec += "\x03\x03";
    Put16(rec, body.size());
    rawSend(rec + body);
}

bool TlsServer::Handshake(const std::string& first, std::wstring* sni, std::wstring* problem)
{
    raw_ = first;
    std::string ch;
    if (!g_key || !ReadHandshake(1, &ch) || ch.size() < 4 + 2 + 32 + 1) {
        *problem = L"no complete ClientHello";
        return false;
    }
    memcpy(clientRandom_, ch.data() + 6, 32);
    size_t p = 38;
    p += 1 + (BYTE)ch[p];  // session id
    const size_t cipherLen = U16(ch, p);
    bool rsaGcm = false, renegScsv = false;
    for (size_t i = p + 2; i + 1 < p + 2 + cipherLen && i + 1 < ch.size(); i += 2) {
        const size_t cs = U16(ch, i);
        rsaGcm |= cs == 0x009C;
        renegScsv |= cs == 0x00FF;
    }
    p += 2 + cipherLen;
    if (p < ch.size())
        p += 1 + (BYTE)ch[p];  // compression methods
    bool ems = false, reneg = renegScsv;
    if (p + 2 <= ch.size()) {
        const size_t end = p + 2 + U16(ch, p);
        for (size_t e = p + 2; e + 4 <= end && e + 4 <= ch.size();) {
            const size_t type = U16(ch, e), len = U16(ch, e + 2);
            if (type == 0 && e + 9 <= ch.size()) {  // server_name: list(2) type(1) len(2) name
                const size_t nameLen = U16(ch, e + 7);
                if (e + 9 + nameLen <= ch.size()) {
                    const std::string name = ch.substr(e + 9, nameLen);
                    sni->assign(name.begin(), name.end());
                }
            }
            ems |= type == 0x0017;
            reneg |= type == 0xFF01;
            e += 4 + len;
        }
    }
    if (!rsaGcm) {
        *problem = L"the client offers no cipher suite this fake server speaks";
        return false;
    }
    transcript_ = ch;

    // ServerHello, Certificate, ServerHelloDone
    BCryptGenRandom(nullptr, serverRandom_, sizeof(serverRandom_), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    std::string sh = "\x03\x03";
    sh.append((const char*)serverRandom_, 32);
    sh += '\0';  // no session id: no resumption
    sh += std::string("\x00\x9C\x00", 3);
    std::string ext;
    if (reneg)
        ext += std::string("\xFF\x01\x00\x01\x00", 5);
    if (ems)
        ext += std::string("\x00\x17\x00\x00", 4);
    if (!ext.empty()) {
        Put16(sh, ext.size());
        sh += ext;
    }
    const std::string der = CertFor(*sni);
    if (der.empty()) {
        *problem = L"certificate could not be created";
        return false;
    }
    std::string certs;
    Put24(certs, der.size() + 3);
    Put24(certs, der.size());
    certs += der;
    const std::string flight = Hs(2, sh) + Hs(11, certs) + Hs(14, "");
    transcript_ += flight;
    SendRecord(22, flight);

    // ClientKeyExchange: the RSA-encrypted pre-master secret
    std::string cke;
    if (!ReadHandshake(16, &cke) || cke.size() < 6 || 6 + U16(cke, 4) > cke.size()) {
        *problem = L"no ClientKeyExchange";
        return false;
    }
    transcript_ += cke;
    BYTE pre[48];
    ULONG gotLen = 0;
    if (BCryptDecrypt(g_key, (PUCHAR)cke.data() + 6, (ULONG)U16(cke, 4), nullptr, nullptr, 0, pre, sizeof(pre), &gotLen,
                      BCRYPT_PAD_PKCS1) < 0 ||
        gotLen != 48) {
        *problem = L"pre-master secret could not be decrypted";
        return false;
    }
    const std::string premaster((const char*)pre, 48);
    const std::string cr((const char*)clientRandom_, 32), sr((const char*)serverRandom_, 32);
    const std::string master = ems ? Prf(premaster, "extended master secret", Sha256(transcript_), 48)
                                   : Prf(premaster, "master secret", cr + sr, 48);
    memcpy(master_, master.data(), 48);
    const std::string kb = Prf(master, "key expansion", sr + cr, 40);  // keys 16+16, implicit IVs 4+4
    if (BCryptGenerateSymmetricKey(g_aes, &cKey_, nullptr, 0, (PUCHAR)kb.data(), 16, 0) < 0 ||
        BCryptGenerateSymmetricKey(g_aes, &sKey_, nullptr, 0, (PUCHAR)kb.data() + 16, 16, 0) < 0) {
        *problem = L"keys";
        return false;
    }
    memcpy(cIv_, kb.data() + 32, 4);
    memcpy(sIv_, kb.data() + 36, 4);

    // client ChangeCipherSpec + Finished
    BYTE type = 0;
    std::string ccs;
    if (!ReadRecord(&type, &ccs) || type != 20) {
        *problem = L"no ChangeCipherSpec (the client rejected the certificate?)";
        return false;
    }
    encryptedIn_ = true;
    std::string fin;
    if (!ReadHandshake(20, &fin) || fin.substr(4) != Prf(master, "client finished", Sha256(transcript_), 12)) {
        *problem = L"client Finished does not verify";
        return false;
    }
    transcript_ += fin;
    const std::string sfin = Hs(20, Prf(master, "server finished", Sha256(transcript_), 12));
    SendRecord(20, "\x01");
    encryptedOut_ = true;
    SendRecord(22, sfin);
    return true;
}

int TlsServer::Read(char* buf, int len)
{
    while (plain_.empty() && !closed_) {
        BYTE type = 0;
        std::string payload;
        if (!ReadRecord(&type, &payload) || type == 21) {
            closed_ = true;
            break;
        }
        if (type == 23)
            plain_ += payload;
    }
    const int n = (int)(plain_.size() < (size_t)len ? plain_.size() : (size_t)len);
    memcpy(buf, plain_.data(), (size_t)n);
    plain_.erase(0, (size_t)n);
    return n;
}

void TlsServer::Write(const std::string& data)
{
    for (size_t off = 0; off < data.size(); off += 16384)
        SendRecord(23, data.substr(off, 16384));
}
