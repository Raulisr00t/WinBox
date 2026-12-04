// gateway.h - the MikroTik CHR (RouterOS v7) gateway in front of the analysis VMs.
//
// The analysis VM's only network is an internal Hyper-V switch whose other end is a MikroTik
// Cloud Hosted Router. Per analysis, over the RouterOS REST API (HTTPS, the router's certificate
// pinned by its SHA-256 fingerprint):
//   * the policy for the VM's address is (re)written - rules tagged "winbox:run", placed first:
//       isolated   nothing leaves the lab switch
//       downloads  DNS to the router, TCP 80 / 443 to public addresses only (the default: what
//                  WinBox's own real downloads need inside the guest)
//       full       everything to public addresses
//     in every policy the VM never reaches private ranges (the host's LAN, the router itself
//     except DNS): no lateral movement out of the lab
//   * the packet sniffer streams the VM's traffic to the host (TZSP, UDP 37008), written as
//     <session>\net\gateway.pcap - what really crossed the wire, next to fakenet's traffic.pcap
//   * afterwards: sniffer stopped, the VM's connections dropped, its rules removed
#pragma once
#include <windows.h>
#include <atomic>
#include <string>
#include <thread>
#include <vector>

struct GatewayConfig {
    std::wstring url;           // https://10.66.0.1  (REST: <url>/rest/...)
    std::wstring user, password;
    std::wstring fingerprint;   // SHA-256 of the router's certificate, hex (required for https)
    std::wstring guestIp;       // the analysis VM's address on the lab switch
    std::wstring hostIp;        // this host's address as the router sees it (capture stream target)
    std::wstring policy = L"downloads";
    bool         capture = true;
};

// RouterOS REST client (WinHTTP).
class RouterOs {
public:
    explicit RouterOs(const GatewayConfig& c) : c_(c) {}
    // method GET / PUT / PATCH / POST / DELETE, path below /rest, JSON body; returns the HTTP status
    // (0: no connection / certificate not the pinned one - see LastError)
    int Call(const wchar_t* method, const std::wstring& path, const std::string& body, std::string* response);
    const std::wstring& LastError() const { return error_; }
    std::wstring SeenFingerprint() const { return seen_; }

private:
    GatewayConfig c_;
    std::wstring  error_, seen_;
};

class Gateway {
public:
    explicit Gateway(const GatewayConfig& c) : c_(c), api_(c) {}
    ~Gateway() { Finish(); }
    // Policy + capture for one analysis. False (with *error) when the router cannot be reached or
    // refuses: the analysis must not run with an unknown network policy.
    bool Prepare(const std::wstring& pcapPath, std::wstring* error);
    void Finish();  // idempotent
    uint64_t CapturedPackets() const { return packets_.load(); }

private:
    bool Ensure(std::wstring* error);       // address list of private ranges
    bool RemoveRunRules();
    bool AddRule(const std::string& json, std::wstring* error);
    void Receive();                         // TZSP -> pcap

    GatewayConfig         c_;
    RouterOs              api_;
    bool                  prepared_ = false;
    uintptr_t             sock_ = ~(uintptr_t)0;  // SOCKET (winsock2.h stays out of this header)
    HANDLE                pcap_ = INVALID_HANDLE_VALUE;
    std::thread           rx_;
    std::atomic<bool>     stop_{false};
    std::atomic<uint64_t> packets_{0};
    std::string           firstRuleId_;
};

// TZSP (TaZmen Sniffer Protocol) datagram -> the encapsulated Ethernet frame. False when it is not
// a TZSP "received/transmitted packet" carrying Ethernet. (Exposed for the self-test.)
bool TzspFrame(const BYTE* d, size_t n, const BYTE** frame, size_t* frameLen);
std::string PcapHeader();                                  // libpcap global header, Ethernet
std::string PcapRecord(const BYTE* frame, size_t len);    // one record, timestamped now
