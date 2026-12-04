// tls.cpp - see tls.h.
#include "tls.h"
#include <wincrypt.h>
#include <algorithm>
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


// ---- TLS 1.3 key schedule (RFC 8446 section 7.1), SHA-256
std::string HkdfExtract(const std::string& salt, const std::string& ikm)
{
    return Hmac(salt.empty() ? std::string(32, '\0') : salt, ikm);
}

std::string HkdfExpand(const std::string& prk, const std::string& info, size_t n)
{
    std::string out, t;
    for (BYTE i = 1; out.size() < n; ++i) {
        t = Hmac(prk, t + info + (char)i);
        out += t;
    }
    return out.substr(0, n);
}

std::string ExpandLabel(const std::string& secret, const std::string& label, const std::string& context, size_t n)
{
    const std::string full = "tls13 " + label;
    std::string info;
    Put16(info, n);
    info += (char)full.size();
    info += full;
    info += (char)context.size();
    info += context;
    return HkdfExpand(secret, info, n);
}

std::string DeriveSecret(const std::string& secret, const std::string& label, const std::string& transcriptHash)
{
    return ExpandLabel(secret, label, transcriptHash, 32);
}

// ---- ephemeral ECDH: x25519 (29) and secp256r1 (23), wire formats of RFC 8446 section 4.2.8.2
const uint16_t kX25519 = 29, kP256 = 23;
BCRYPT_ALG_HANDLE g_x25519 = nullptr, g_p256 = nullptr;

std::string Reverse(std::string s)
{
    std::reverse(s.begin(), s.end());
    return s;
}

struct Ecdh {
    BCRYPT_KEY_HANDLE key = nullptr;
    uint16_t          group = 0;
    std::string       pub;  // as sent on the wire
    ~Ecdh()
    {
        if (key)
            BCryptDestroyKey(key);
    }
};

bool EcdhNew(uint16_t group, Ecdh* e)
{
    BCRYPT_ALG_HANDLE alg = group == kX25519 ? g_x25519 : group == kP256 ? g_p256 : nullptr;
    if (!alg || BCryptGenerateKeyPair(alg, &e->key, group == kX25519 ? 255 : 256, 0) < 0 || BCryptFinalizeKeyPair(e->key, 0) < 0)
        return false;
    e->group = group;
    BYTE blob[sizeof(BCRYPT_ECCKEY_BLOB) + 64];
    ULONG n = 0;
    if (BCryptExportKey(e->key, nullptr, BCRYPT_ECCPUBLIC_BLOB, blob, sizeof(blob), &n, 0) < 0)
        return false;
    const auto* h = (const BCRYPT_ECCKEY_BLOB*)blob;
    const std::string x((const char*)blob + sizeof(*h), h->cbKey), y((const char*)blob + sizeof(*h) + h->cbKey, h->cbKey);
    // P-256: uncompressed point. X25519: BCrypt already keeps the u-coordinate in wire order
    // (RFC 7748, little-endian) - verified against OpenSSL with tests\tls_selftest.cpp
    e->pub = group == kX25519 ? x : std::string("\x04", 1) + x + y;
    return true;
}

bool EcdhShared(Ecdh& e, const std::string& peer, std::string* secret)
{
    BYTE blob[sizeof(BCRYPT_ECCKEY_BLOB) + 64] = {};
    auto* h = (BCRYPT_ECCKEY_BLOB*)blob;
    ULONG blobLen;
    if (e.group == kX25519) {
        if (peer.size() != 32)
            return false;
        h->dwMagic = BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC;
        h->cbKey = 32;
        memcpy(blob + sizeof(*h), peer.data(), 32);  // Y unused for Montgomery curves: zeros
        blobLen = sizeof(*h) + 64;
    } else {
        if (peer.size() != 65 || peer[0] != 4)
            return false;
        h->dwMagic = BCRYPT_ECDH_PUBLIC_P256_MAGIC;
        h->cbKey = 32;
        memcpy(blob + sizeof(*h), peer.data() + 1, 64);
        blobLen = sizeof(*h) + 64;
    }
    BCRYPT_KEY_HANDLE pk = nullptr;
    BCRYPT_SECRET_HANDLE s = nullptr;
    bool ok = BCryptImportKeyPair(e.group == kX25519 ? g_x25519 : g_p256, nullptr, BCRYPT_ECCPUBLIC_BLOB, &pk, blob, blobLen, 0) >= 0 &&
              BCryptSecretAgreement(e.key, pk, &s, 0) >= 0;
    BYTE raw[64];
    ULONG n = 0;
    ok = ok && BCryptDeriveKey(s, BCRYPT_KDF_RAW_SECRET, nullptr, raw, sizeof(raw), &n, 0) >= 0 && n == 32;
    if (s)
        BCryptDestroySecret(s);
    if (pk)
        BCryptDestroyKey(pk);
    if (!ok)
        return false;
    // BCRYPT_KDF_RAW_SECRET comes back byte-reversed for both curves
    *secret = Reverse(std::string((const char*)raw, 32));
    return true;
}

const wchar_t* GroupName(uint16_t g) { return g == kX25519 ? L"x25519" : g == kP256 ? L"secp256r1" : L""; }

// rsa_pkcs1_sha256 (0x0401) or rsa_pss_rsae_sha256 (0x0804) over SHA-256(data)
bool RsaSign(uint16_t alg, const std::string& data, std::string* sig)
{
    const std::string h = Sha256(data);
    BYTE out[512];
    ULONG n = 0;
    NTSTATUS st;
    if (alg == 0x0804) {
        BCRYPT_PSS_PADDING_INFO pss{BCRYPT_SHA256_ALGORITHM, 32};
        st = BCryptSignHash(g_key, &pss, (PUCHAR)h.data(), (ULONG)h.size(), out, sizeof(out), &n, BCRYPT_PAD_PSS);
    } else {
        BCRYPT_PKCS1_PADDING_INFO pad{BCRYPT_SHA256_ALGORITHM};
        st = BCryptSignHash(g_key, &pad, (PUCHAR)h.data(), (ULONG)h.size(), out, sizeof(out), &n, BCRYPT_PAD_PKCS1);
    }
    if (st < 0)
        return false;
    sig->assign((const char*)out, n);
    return true;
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
    // ephemeral key agreement (optional: without it only RSA key exchange is offered)
    if (BCryptOpenAlgorithmProvider(&g_p256, BCRYPT_ECDH_P256_ALGORITHM, nullptr, 0) < 0)
        g_p256 = nullptr;
    if (BCryptOpenAlgorithmProvider(&g_x25519, BCRYPT_ECDH_ALGORITHM, nullptr, 0) < 0 ||
        BCryptSetProperty(g_x25519, BCRYPT_ECC_CURVE_NAME, (PUCHAR)BCRYPT_ECC_CURVE_25519, sizeof(BCRYPT_ECC_CURVE_25519), 0) < 0)
        g_x25519 = nullptr;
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

// Record protection. TLS 1.2 (RFC 5288): explicit 8-byte nonce in the record, AAD = seq, type,
// version, length. TLS 1.3 (RFC 8446 section 5.2): nonce = iv XOR seq, the real content type
// inside the encryption, AAD = the record header.
bool TlsServer::Seal(BYTE type, const std::string& plain, std::string* record)
{
    BYTE nonce[12];
    std::string aad, body = plain;
    if (v13_) {
        body += (char)type;
        memcpy(nonce, sIv_, 12);
        for (int i = 0; i < 8; ++i)
            nonce[11 - i] ^= (BYTE)(sSeq_ >> (8 * i));
        aad = "\x17\x03\x03";
        Put16(aad, body.size() + 16);
    } else {
        const std::string explicitNonce = Seq(sSeq_);
        memcpy(nonce, sIv_, 4);
        memcpy(nonce + 4, explicitNonce.data(), 8);
        aad = Seq(sSeq_);
        aad += (char)type;
        aad += "\x03\x03";
        Put16(aad, plain.size());
    }
    BYTE tag[16];
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = nonce;
    info.cbNonce = sizeof(nonce);
    info.pbAuthData = (PUCHAR)aad.data();
    info.cbAuthData = (ULONG)aad.size();
    info.pbTag = tag;
    info.cbTag = sizeof(tag);
    std::string ct(body.size(), '\0');
    ULONG n = 0;
    if (BCryptEncrypt(sKey_, (PUCHAR)body.data(), (ULONG)body.size(), &info, nullptr, 0, (PUCHAR)ct.data(), (ULONG)ct.size(), &n, 0) < 0)
        return false;
    *record = (v13_ ? std::string() : Seq(sSeq_)) + ct + std::string((const char*)tag, sizeof(tag));
    ++sSeq_;
    return true;
}

bool TlsServer::Open(BYTE type, const std::string& record, std::string* plain)
{
    const size_t explicitLen = v13_ ? 0 : 8;
    if (record.size() < explicitLen + 16)
        return false;
    BYTE nonce[12];
    const size_t ctLen = record.size() - explicitLen - 16;
    std::string aad;
    if (v13_) {
        memcpy(nonce, cIv_, 12);
        for (int i = 0; i < 8; ++i)
            nonce[11 - i] ^= (BYTE)(cSeq_ >> (8 * i));
        aad += (char)type;
        aad += "\x03\x03";
        Put16(aad, record.size());
    } else {
        memcpy(nonce, cIv_, 4);
        memcpy(nonce + 4, record.data(), 8);
        aad = Seq(cSeq_);
        aad += (char)type;
        aad += "\x03\x03";
        Put16(aad, ctLen);
    }
    BYTE tag[16];
    memcpy(tag, record.data() + explicitLen + ctLen, 16);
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
    if (BCryptDecrypt(cKey_, (PUCHAR)record.data() + explicitLen, (ULONG)ctLen, &info, nullptr, 0, (PUCHAR)plain->data(), (ULONG)ctLen,
                      &n, 0) < 0)
        return false;
    ++cSeq_;
    return true;
}

bool TlsServer::SetKeys13(const std::string& secret, bool server)
{
    const std::string key = ExpandLabel(secret, "key", "", 16), iv = ExpandLabel(secret, "iv", "", 12);
    BCRYPT_KEY_HANDLE& k = server ? sKey_ : cKey_;
    if (k)
        BCryptDestroyKey(k);
    k = nullptr;
    if (BCryptGenerateSymmetricKey(g_aes, &k, nullptr, 0, (PUCHAR)key.data(), 16, 0) < 0)
        return false;
    memcpy(server ? sIv_ : cIv_, iv.data(), 12);
    (server ? sSeq_ : cSeq_) = 0;
    return true;
}

bool TlsServer::ReadRecord(BYTE* type, std::string* payload)
{
    for (;;) {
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
        if (v13_ && *type == 20)
            continue;  // TLS 1.3: the client's compatibility ChangeCipherSpec carries nothing
        if (!encryptedIn_) {
            *payload = rec;
            return true;
        }
        if (!Open(*type, rec, payload))
            return false;
        if (v13_) {  // TLSInnerPlaintext: content, type, zero padding
            size_t end = payload->size();
            while (end && (*payload)[end - 1] == 0)
                --end;
            if (!end)
                return false;
            *type = (BYTE)(*payload)[end - 1];
            payload->resize(end - 1);
        }
        return true;
    }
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
    std::string rec(1, (char)(encryptedOut_ && v13_ ? 23 : type));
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
    const std::string sessionId = ch.substr(p + 1, (BYTE)ch[p]);
    p += 1 + (BYTE)ch[p];
    const size_t cipherLen = U16(ch, p);
    bool rsaGcm = false, ecdheGcm = false, tls13Aes = false, renegScsv = false;
    for (size_t i = p + 2; i + 1 < p + 2 + cipherLen && i + 1 < ch.size(); i += 2) {
        const size_t cs = U16(ch, i);
        rsaGcm |= cs == 0x009C;
        ecdheGcm |= cs == 0xC02F;
        tls13Aes |= cs == 0x1301;
        renegScsv |= cs == 0x00FF;
    }
    p += 2 + cipherLen;
    if (p < ch.size())
        p += 1 + (BYTE)ch[p];  // compression methods
    bool ems = false, reneg = renegScsv, offers13 = false, groupsSent = false, pkcs1 = false, pss = false, sigAlgsSent = false;
    std::vector<uint16_t> groups;                          // supported_groups, in the client's order
    std::vector<std::pair<uint16_t, std::string>> shares;  // TLS 1.3 key_share entries
    if (p + 2 <= ch.size()) {
        const size_t end = p + 2 + U16(ch, p);
        for (size_t e = p + 2; e + 4 <= end && e + 4 <= ch.size();) {
            const size_t type = U16(ch, e), len = U16(ch, e + 2), body = e + 4;
            if (body + len > ch.size())
                break;
            if (type == 0 && len >= 5) {  // server_name: list(2) type(1) len(2) name
                const size_t nameLen = U16(ch, body + 3);
                if (body + 5 + nameLen <= body + len) {
                    const std::string name = ch.substr(body + 5, nameLen);
                    sni->assign(name.begin(), name.end());
                }
            } else if (type == 10 && len >= 2) {  // supported_groups
                groupsSent = true;
                for (size_t i = body + 2; i + 1 < body + 2 + U16(ch, body) && i + 1 < body + len; i += 2)
                    groups.push_back((uint16_t)U16(ch, i));
            } else if (type == 13 && len >= 2) {  // signature_algorithms
                sigAlgsSent = true;
                for (size_t i = body + 2; i + 1 < body + 2 + U16(ch, body) && i + 1 < body + len; i += 2) {
                    pkcs1 |= U16(ch, i) == 0x0401;
                    pss |= U16(ch, i) == 0x0804;
                }
            } else if (type == 43 && len >= 1) {  // supported_versions
                for (size_t i = body + 1; i + 1 < body + 1 + (BYTE)ch[body] && i + 1 < body + len; i += 2)
                    offers13 |= U16(ch, i) == 0x0304;
            } else if (type == 51 && len >= 2) {  // key_share: list of group(2) len(2) key
                for (size_t i = body + 2; i + 4 <= body + len;) {
                    const size_t kl = U16(ch, i + 2);
                    if (i + 4 + kl > body + len)
                        break;
                    shares.push_back({(uint16_t)U16(ch, i), ch.substr(i + 4, kl)});
                    i += 4 + kl;
                }
            }
            ems |= type == 0x0017;
            reneg |= type == 0xFF01;
            e = body + len;
        }
    }
    auto have = [](uint16_t g) { return (g == kX25519 && g_x25519) || (g == kP256 && g_p256); };
    transcript_ = ch;

    // TLS 1.3 when the client sent a key share we can answer (x25519 preferred)
    if (offers13 && tls13Aes && pss) {
        for (uint16_t want : {kX25519, kP256})
            for (const auto& s : shares)
                if (s.first == want && have(want))
                    return Handshake13(ch, sessionId, want, s.second, *sni, problem);
    }
    // TLS 1.2 with an ephemeral key, then plain RSA key exchange
    if (ecdheGcm && (pkcs1 || pss || !sigAlgsSent)) {
        uint16_t group = 0;
        for (uint16_t g : groups)
            if (!group && have(g))
                group = g;
        if (!groupsSent && have(kP256))
            group = kP256;  // RFC 4492: no extension means any NIST curve
        if (group)
            return Handshake12(ch, true, group, ems, reneg, pkcs1 || !sigAlgsSent ? 0x0401 : 0x0804, *sni, problem);
    }
    if (rsaGcm)
        return Handshake12(ch, false, 0, ems, reneg, 0, *sni, problem);
    *problem = L"the client offers no cipher suite this fake server speaks";
    return false;
}

bool TlsServer::Handshake12(const std::string& ch, bool ecdhe, uint16_t group, bool ems, bool reneg, uint16_t sigAlg,
                            const std::wstring& sni, std::wstring* problem)
{
    (void)ch;
    // ServerHello, Certificate, [ServerKeyExchange], ServerHelloDone
    BCryptGenRandom(nullptr, serverRandom_, sizeof(serverRandom_), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    std::string sh = "\x03\x03";
    sh.append((const char*)serverRandom_, 32);
    sh += '\0';  // no session id: no resumption
    sh += ecdhe ? std::string("\xC0\x2F\x00", 3) : std::string("\x00\x9C\x00", 3);
    std::string ext;
    if (reneg)
        ext += std::string("\xFF\x01\x00\x01\x00", 5);
    if (ems)
        ext += std::string("\x00\x17\x00\x00", 4);
    if (ecdhe)
        ext += std::string("\x00\x0B\x00\x02\x01\x00", 6);  // ec_point_formats: uncompressed
    if (!ext.empty()) {
        Put16(sh, ext.size());
        sh += ext;
    }
    const std::string der = CertFor(sni);
    if (der.empty()) {
        *problem = L"certificate could not be created";
        return false;
    }
    std::string certs;
    Put24(certs, der.size() + 3);
    Put24(certs, der.size());
    certs += der;
    std::string flight = Hs(2, sh) + Hs(11, certs);
    Ecdh eph;
    if (ecdhe) {
        if (!EcdhNew(group, &eph)) {
            *problem = L"ephemeral key";
            return false;
        }
        std::string params = "\x03";  // named_curve
        Put16(params, group);
        params += (char)eph.pub.size();
        params += eph.pub;
        std::string sig;
        const std::string cr((const char*)clientRandom_, 32), sr((const char*)serverRandom_, 32);
        if (!RsaSign(sigAlg, cr + sr + params, &sig)) {
            *problem = L"ServerKeyExchange signature";
            return false;
        }
        std::string ske = params;
        Put16(ske, sigAlg);
        Put16(ske, sig.size());
        ske += sig;
        flight += Hs(12, ske);
    }
    flight += Hs(14, "");
    transcript_ += flight;
    SendRecord(22, flight);

    // ClientKeyExchange: the RSA-encrypted pre-master secret, or the client's ephemeral key
    std::string cke, premaster;
    if (!ReadHandshake(16, &cke) || cke.size() < 5) {
        *problem = L"no ClientKeyExchange";
        return false;
    }
    transcript_ += cke;
    if (ecdhe) {
        const size_t n = (BYTE)cke[4];
        if (5 + n > cke.size() || !EcdhShared(eph, cke.substr(5, n), &premaster)) {
            *problem = L"client key share could not be used";
            return false;
        }
    } else {
        BYTE pre[48];
        ULONG gotLen = 0;
        if (cke.size() < 6 || 6 + U16(cke, 4) > cke.size() ||
            BCryptDecrypt(g_key, (PUCHAR)cke.data() + 6, (ULONG)U16(cke, 4), nullptr, nullptr, 0, pre, sizeof(pre), &gotLen,
                          BCRYPT_PAD_PKCS1) < 0 ||
            gotLen != 48) {
            *problem = L"pre-master secret could not be decrypted";
            return false;
        }
        premaster.assign((const char*)pre, 48);
    }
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
    negotiated_ = ecdhe ? std::wstring(L"TLS 1.2 ECDHE_RSA_WITH_AES_128_GCM_SHA256 ") + GroupName(group)
                        : L"TLS 1.2 RSA_WITH_AES_128_GCM_SHA256";
    return true;
}

bool TlsServer::Handshake13(const std::string& ch, const std::string& sessionId, uint16_t group, const std::string& peerShare,
                            const std::wstring& sni, std::wstring* problem)
{
    (void)ch;
    Ecdh eph;
    std::string shared;
    if (!EcdhNew(group, &eph) || !EcdhShared(eph, peerShare, &shared)) {
        *problem = L"key share could not be used";
        return false;
    }
    // ServerHello (plaintext)
    BCryptGenRandom(nullptr, serverRandom_, sizeof(serverRandom_), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    std::string sh = "\x03\x03";
    sh.append((const char*)serverRandom_, 32);
    sh += (char)sessionId.size();  // legacy_session_id_echo
    sh += sessionId;
    sh += std::string("\x13\x01\x00", 3);
    std::string ext = std::string("\x00\x2B\x00\x02\x03\x04", 6);  // supported_versions: TLS 1.3
    std::string share;
    Put16(share, group);
    Put16(share, eph.pub.size());
    share += eph.pub;
    ext += std::string("\x00\x33", 2);
    Put16(ext, share.size());
    ext += share;
    Put16(sh, ext.size());
    sh += ext;
    const std::string shMsg = Hs(2, sh);
    transcript_ += shMsg;
    SendRecord(22, shMsg);
    if (!sessionId.empty())
        SendRecord(20, "\x01");  // middlebox compatibility mode (RFC 8446 appendix D.4)

    // key schedule up to the handshake traffic secrets
    const std::string zeros(32, '\0'), emptyHash = Sha256("");
    const std::string early = HkdfExtract(zeros, zeros);
    const std::string hs = HkdfExtract(DeriveSecret(early, "derived", emptyHash), shared);
    const std::string thHello = Sha256(transcript_);
    const std::string cHs = DeriveSecret(hs, "c hs traffic", thHello), sHs = DeriveSecret(hs, "s hs traffic", thHello);
    v13_ = true;
    if (!SetKeys13(sHs, true) || !SetKeys13(cHs, false)) {
        *problem = L"keys";
        return false;
    }
    encryptedIn_ = encryptedOut_ = true;

    // EncryptedExtensions, Certificate, CertificateVerify, Finished
    const std::string der = CertFor(sni);
    if (der.empty()) {
        *problem = L"certificate could not be created";
        return false;
    }
    std::string entry;
    Put24(entry, der.size());
    entry += der;
    entry += std::string("\x00\x00", 2);  // no per-certificate extensions
    std::string certBody(1, '\0');        // empty certificate_request_context
    Put24(certBody, entry.size());
    certBody += entry;
    std::string flight = Hs(8, std::string("\x00\x00", 2)) + Hs(11, certBody);
    transcript_ += flight;
    std::string sig;
    if (!RsaSign(0x0804, std::string(64, ' ') + "TLS 1.3, server CertificateVerify" + '\0' + Sha256(transcript_), &sig)) {
        *problem = L"CertificateVerify signature";
        return false;
    }
    std::string cv = "\x08\x04";
    Put16(cv, sig.size());
    cv += sig;
    const std::string cvMsg = Hs(15, cv);
    transcript_ += cvMsg;
    const std::string sfin = Hs(20, Hmac(ExpandLabel(sHs, "finished", "", 32), Sha256(transcript_)));
    transcript_ += sfin;
    SendRecord(22, flight + cvMsg + sfin);

    // application traffic secrets (transcript through the server Finished)
    const std::string master = HkdfExtract(DeriveSecret(hs, "derived", emptyHash), zeros);
    const std::string thServerFin = Sha256(transcript_);
    const std::string cAp = DeriveSecret(master, "c ap traffic", thServerFin), sAp = DeriveSecret(master, "s ap traffic", thServerFin);
    if (!SetKeys13(sAp, true)) {
        *problem = L"keys";
        return false;
    }

    // client Finished, under the client handshake key
    std::string fin;
    if (!ReadHandshake(20, &fin) || fin.substr(4) != Hmac(ExpandLabel(cHs, "finished", "", 32), thServerFin)) {
        *problem = L"client Finished does not verify (the client rejected the certificate?)";
        return false;
    }
    if (!SetKeys13(cAp, false)) {
        *problem = L"keys";
        return false;
    }
    negotiated_ = std::wstring(L"TLS 1.3 AES_128_GCM_SHA256 ") + GroupName(group);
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
        // TLS 1.3 post-handshake messages (KeyUpdate, ...) are not acted on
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
