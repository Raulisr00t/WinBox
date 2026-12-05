// tls.h - a minimal TLS server for the fake internet.
//
// Enough of TLS to terminate the HTTPS (and other TLS) connections of the program under
// analysis, so the simulated servers see - and answer - the plaintext. In order of preference:
//   * TLS 1.3, TLS_AES_128_GCM_SHA256 (0x1301) or TLS_CHACHA20_POLY1305_SHA256 (0x1303), x25519 or
//     secp256r1 key share - a HelloRetryRequest when the client sent none we can use - RSA-PSS
//     CertificateVerify (rsa_pss_rsae_sha256), middlebox-compatibility ChangeCipherSpec
//   * TLS 1.2, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xC02F) or ..._CHACHA20_POLY1305_SHA256 (0xCCA8),
//     x25519 or secp256r1, the
//     ServerKeyExchange signed rsa_pkcs1_sha256 or rsa_pss_rsae_sha256 (what the client allows)
//   * TLS 1.2, TLS_RSA_WITH_AES_128_GCM_SHA256 (0x009C), RSA key exchange
//   with extended master secret (RFC 7627) and secure renegotiation indication when offered
//   (TLS 1.2). No downgrade sentinel is set when TLS 1.2 is chosen.
// One RSA-2048 key per run (BCrypt, in this process only), a self-signed certificate per server
// name (SNI). The certificate is not trusted by the client. The sensor accepts it - and only
// it, recognised by the run's key identifier - in CertVerifyCertificateChainPolicy
// (hook/tlsaccept.cpp). Not a general-purpose TLS implementation: it only ever talks to the
// sandboxed program, inside the sandbox (and to the loopback self-test, tests/tls_selftest.cpp).
#pragma once
#include <windows.h>
#include <bcrypt.h>
#include <string>
#include <vector>
#include <functional>

class TlsServer {
public:
    // Creates the run's key. keyId receives its key identifier (SHA-1 of the public key), which
    // the controller hands to the sensors.
    static bool Init(BYTE keyId[20]);

    // raw transport (counts what crosses the wire for the pcap)
    std::function<int(char*, int)>             rawRecv;
    std::function<void(const std::string&)>    rawSend;

    // Completes the handshake; `first` is what was already received (the ClientHello).
    bool Handshake(const std::string& first, std::wstring* sni, std::wstring* problem);
    int  Read(char* buf, int len);        // plaintext; 0 = closed
    void Write(const std::string& data);  // plaintext
    // What was negotiated: "TLS 1.3 TLS_AES_128_GCM_SHA256 x25519" (after Handshake)
    std::wstring Negotiated() const { return negotiated_; }
    ~TlsServer();

private:
    bool ReadRecord(BYTE* type, std::string* payload);
    bool ReadHandshake(BYTE want, std::string* msg);  // a whole handshake message (header included)
    void SendRecord(BYTE type, const std::string& payload);
    bool Seal(BYTE type, const std::string& plain, std::string* record);
    bool Open(BYTE type, const std::string& record, std::string* plain);
    bool SetKeys13(const std::string& secret, bool server);  // TLS 1.3 traffic keys from a traffic secret
    bool Handshake12(uint16_t suite, uint16_t group, bool ems, bool reneg, uint16_t sigAlg, const std::wstring& sni,
                     std::wstring* problem);
    bool Handshake13(const std::string& sessionId, uint16_t suite, uint16_t group, const std::string& peerShare,
                     const std::wstring& sni, std::wstring* problem);
    bool Retry13(const std::string& ch1, const std::string& sessionId, uint16_t suite, uint16_t group, const std::wstring& sni,
                 std::wstring* problem);  // HelloRetryRequest

    std::string       raw_;        // received, not yet parsed
    std::string       hsBuf_;      // handshake bytes not yet split into messages
    std::string       transcript_; // every handshake message so far
    std::string       plain_;      // decrypted application data not yet read
    BYTE              clientRandom_[32] = {}, serverRandom_[32] = {}, master_[48] = {};
    BCRYPT_KEY_HANDLE cKey_ = nullptr, sKey_ = nullptr;
    BYTE              cIv_[12] = {}, sIv_[12] = {};  // TLS 1.2: the first 4 bytes (implicit nonce)
    unsigned long long cSeq_ = 0, sSeq_ = 0;
    bool              encryptedIn_ = false, encryptedOut_ = false, closed_ = false, v13_ = false;
    bool              chacha_ = false;    // ChaCha20-Poly1305 (else AES-128-GCM)
    bool              ccsSent_ = false;   // TLS 1.3 compatibility ChangeCipherSpec already sent (after a HelloRetryRequest)
    bool              retried_ = false;
    std::wstring      negotiated_;
};
