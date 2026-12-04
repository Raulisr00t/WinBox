// tls.h - a minimal TLS 1.2 server for the fake internet.
//
// Enough of TLS 1.2 to terminate the HTTPS (and other TLS) connections of the program under
// analysis, so the simulated servers see - and answer - the plaintext:
//   * cipher suite TLS_RSA_WITH_AES_128_GCM_SHA256 (0x009C), which every Windows TLS client
//     still offers; RSA key exchange, so there is no ephemeral key agreement to implement
//   * extended master secret (RFC 7627) and secure renegotiation indication when offered
//   * one RSA-2048 key per run (BCrypt, in this process only), a self-signed certificate per
//     server name (SNI)
// The certificate is not trusted by the client. The sensor accepts it - and only it, recognised
// by the run's key identifier - in CertVerifyCertificateChainPolicy (hook/tlsaccept.cpp).
// Nothing here is meant to be a general-purpose TLS implementation: it only ever talks to the
// sandboxed program, inside the sandbox.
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
    ~TlsServer();

private:
    bool ReadRecord(BYTE* type, std::string* payload);
    bool ReadHandshake(BYTE want, std::string* msg);  // a whole handshake message (header included)
    void SendRecord(BYTE type, const std::string& payload);
    bool Seal(BYTE type, const std::string& plain, std::string* record);
    bool Open(BYTE type, const std::string& record, std::string* plain);

    std::string       raw_;        // received, not yet parsed
    std::string       hsBuf_;      // handshake bytes not yet split into messages
    std::string       transcript_; // every handshake message so far
    std::string       plain_;      // decrypted application data not yet read
    BYTE              clientRandom_[32] = {}, serverRandom_[32] = {}, master_[48] = {};
    BCRYPT_KEY_HANDLE cKey_ = nullptr, sKey_ = nullptr;
    BYTE              cIv_[4] = {}, sIv_[4] = {};
    unsigned long long cSeq_ = 0, sSeq_ = 0;
    bool              encryptedIn_ = false, encryptedOut_ = false, closed_ = false;
};
