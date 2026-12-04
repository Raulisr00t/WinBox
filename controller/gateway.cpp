// gateway.cpp - see gateway.h.
#include <winsock2.h>
#include <ws2tcpip.h>
#include "gateway.h"
#include "util.h"
#include <winhttp.h>
#include <wincrypt.h>
#include <bcrypt.h>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "bcrypt.lib")

namespace {

struct Inet {
    HINTERNET h = nullptr;
    ~Inet()
    {
        if (h)
            WinHttpCloseHandle(h);
    }
};

std::string A(const std::wstring& w)
{
    std::string s;
    for (wchar_t c : w)
        s += (char)(c < 128 ? c : '?');
    return s;
}

std::wstring Lower(std::wstring s)
{
    for (wchar_t& c : s)
        c = (wchar_t)towlower(c);
    return s;
}

std::wstring HexSha256(const BYTE* d, DWORD n)
{
    BYTE h[32];
    if (BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, (PUCHAR)d, n, h, sizeof(h)) < 0)
        return L"";
    wchar_t out[65];
    for (int i = 0; i < 32; ++i)
        swprintf_s(out + i * 2, 3, L"%02x", h[i]);
    return out;
}

std::wstring NormalizeFingerprint(const std::wstring& f)
{
    std::wstring s;
    for (wchar_t c : f)
        if (iswxdigit(c))
            s += (wchar_t)towlower(c);
    return s;
}

// all ".id" values in a RouterOS JSON array whose "comment" equals comment
std::vector<std::string> IdsWithComment(const std::string& json, const std::string& comment)
{
    std::vector<std::string> ids;
    for (size_t p = 0; (p = json.find('{', p)) != std::string::npos;) {
        const size_t e = json.find('}', p);
        if (e == std::string::npos)
            break;
        const std::string obj = json.substr(p, e - p);
        const size_t id = obj.find("\".id\":\"");
        if (id != std::string::npos && obj.find("\"comment\":\"" + comment + "\"") != std::string::npos)
            ids.push_back(obj.substr(id + 7, obj.find('"', id + 7) - id - 7));
        p = e + 1;
    }
    return ids;
}

std::string FirstId(const std::string& json)
{
    const size_t id = json.find("\".id\":\"");
    return id == std::string::npos ? "" : json.substr(id + 7, json.find('"', id + 7) - id - 7);
}

}  // namespace

// ======================================================================= RouterOS REST

int RouterOs::Call(const wchar_t* method, const std::wstring& path, const std::string& body, std::string* response)
{
    error_.clear();
    URL_COMPONENTS uc{sizeof(uc)};
    wchar_t host[256] = L"";
    uc.lpszHostName = host;
    uc.dwHostNameLength = _countof(host);
    uc.dwSchemeLength = uc.dwUrlPathLength = uc.dwExtraInfoLength = (DWORD)-1;
    if (!WinHttpCrackUrl(c_.url.c_str(), 0, 0, &uc)) {
        error_ = L"bad router URL " + c_.url;
        return 0;
    }
    const bool https = uc.nScheme == INTERNET_SCHEME_HTTPS;
    const std::wstring pin = NormalizeFingerprint(c_.fingerprint);
    if (https && pin.size() != 64) {
        error_ = L"the router's certificate fingerprint (SHA-256) is not configured";
        return 0;
    }
    Inet s, conn, req;
    s.h = WinHttpOpen(L"WinBox", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!s.h)
        return 0;
    WinHttpSetTimeouts(s.h, 5000, 5000, 15000, 30000);
    conn.h = WinHttpConnect(s.h, host, uc.nPort, 0);
    if (conn.h)
        req.h = WinHttpOpenRequest(conn.h, method, (L"/rest" + path).c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                   https ? WINHTTP_FLAG_SECURE : 0);
    if (!req.h) {
        error_ = L"cannot reach the router";
        return 0;
    }
    if (https) {  // RouterOS certificates are self-signed: trust exactly the pinned one
        DWORD f = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID |
                  SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
        WinHttpSetOption(req.h, WINHTTP_OPTION_SECURITY_FLAGS, &f, sizeof(f));
    }
    WinHttpSetCredentials(req.h, WINHTTP_AUTH_TARGET_SERVER, WINHTTP_AUTH_SCHEME_BASIC, c_.user.c_str(), c_.password.c_str(), nullptr);
    const wchar_t* hdr = L"Content-Type: application/json\r\n";
    if (!WinHttpSendRequest(req.h, hdr, (DWORD)-1L, (LPVOID)(body.empty() ? nullptr : body.data()), (DWORD)body.size(), (DWORD)body.size(), 0) ||
        !WinHttpReceiveResponse(req.h, nullptr)) {
        error_ = L"router request failed (" + std::to_wstring(GetLastError()) + L")";
        return 0;
    }
    if (https) {
        PCCERT_CONTEXT cert = nullptr;
        DWORD size = sizeof(cert);
        if (!WinHttpQueryOption(req.h, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &cert, &size) || !cert) {
            error_ = L"the router presented no certificate";
            return 0;
        }
        seen_ = HexSha256(cert->pbCertEncoded, cert->cbCertEncoded);
        CertFreeCertificateContext(cert);
        if (seen_ != pin) {
            error_ = L"the router's certificate is not the pinned one (it has SHA-256 " + seen_ + L")";
            return 0;
        }
    }
    DWORD status = 0, size = sizeof(status);
    WinHttpQueryHeaders(req.h, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &status, &size,
                        WINHTTP_NO_HEADER_INDEX);
    if (response) {
        response->clear();
        for (DWORD avail = 0; WinHttpQueryDataAvailable(req.h, &avail) && avail && response->size() < (8u << 20);) {
            const size_t at = response->size();
            response->resize(at + avail);
            DWORD got = 0;
            WinHttpReadData(req.h, response->data() + at, avail, &got);
            response->resize(at + got);
        }
    }
    if (status == 401)
        error_ = L"the router refused the credentials";
    else if (status >= 400)
        error_ = L"the router answered HTTP " + std::to_wstring(status) + L" for " + path;
    return (int)status;
}

// ======================================================================= policy

bool Gateway::Ensure(std::wstring* error)
{
    // private destinations the VM may never reach (lab, host LAN, CGNAT, link-local, multicast)
    std::string list;
    if (!api_.Call(L"GET", L"/ip/firewall/address-list?list=winbox-private", "", &list)) {
        *error = api_.LastError();
        return false;
    }
    static const char* const kRanges[] = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/4"};
    for (const char* r : kRanges)
        if (list.find(std::string("\"address\":\"") + r + "\"") == std::string::npos &&
            api_.Call(L"PUT", L"/ip/firewall/address-list", std::string("{\"list\":\"winbox-private\",\"address\":\"") + r + "\"}", nullptr) >= 400) {
            *error = api_.LastError();
            return false;
        }
    return true;
}

bool Gateway::RemoveRunRules()
{
    bool ok = true;
    for (const wchar_t* chain : {L"/ip/firewall/filter"}) {
        std::string json;
        if (!api_.Call(L"GET", chain, "", &json))
            return false;
        for (const auto& id : IdsWithComment(json, "winbox:run"))
            ok &= api_.Call(L"DELETE", std::wstring(chain) + L"/" + Widen(id.c_str()), "", nullptr) < 400;
    }
    return ok;
}

bool Gateway::AddRule(const std::string& json, std::wstring* error)
{
    std::string body = json.substr(0, json.size() - 1) + ",\"comment\":\"winbox:run\"";
    if (!firstRuleId_.empty())
        body += ",\"place-before\":\"" + firstRuleId_ + "\"";
    body += "}";
    if (api_.Call(L"PUT", L"/ip/firewall/filter", body, nullptr) >= 400 || !api_.LastError().empty()) {
        *error = api_.LastError();
        return false;
    }
    return true;
}

bool Gateway::Prepare(const std::wstring& pcapPath, std::wstring* error)
{
    std::string res;
    if (api_.Call(L"GET", L"/system/resource", "", &res) != 200) {
        *error = L"gateway: " + api_.LastError();
        return false;
    }
    if (!Ensure(error) || !RemoveRunRules()) {
        *error = L"gateway: " + (error->empty() ? api_.LastError() : *error);
        return false;
    }
    std::string rules;
    api_.Call(L"GET", L"/ip/firewall/filter", "", &rules);
    firstRuleId_ = FirstId(rules);
    const std::string ip = A(c_.guestIp), pol = A(Lower(c_.policy));
    // Rules are inserted at the top in this order, so they end up in the same order.
    std::vector<std::string> add;
    if (pol == "downloads") {  // DNS from the router itself
        add.push_back("{\"chain\":\"input\",\"src-address\":\"" + ip + "\",\"protocol\":\"udp\",\"dst-port\":\"53\",\"action\":\"accept\"}");
        add.push_back("{\"chain\":\"input\",\"src-address\":\"" + ip + "\",\"protocol\":\"tcp\",\"dst-port\":\"53\",\"action\":\"accept\"}");
    }
    add.push_back("{\"chain\":\"input\",\"src-address\":\"" + ip + "\",\"action\":\"drop\"}");  // nothing else to the router
    add.push_back("{\"chain\":\"forward\",\"src-address\":\"" + ip + "\",\"dst-address-list\":\"winbox-private\",\"action\":\"drop\"}");
    if (pol == "downloads")
        add.push_back("{\"chain\":\"forward\",\"src-address\":\"" + ip + "\",\"protocol\":\"tcp\",\"dst-port\":\"80,443\",\"action\":\"accept\"}");
    else if (pol == "full")
        add.push_back("{\"chain\":\"forward\",\"src-address\":\"" + ip + "\",\"action\":\"accept\"}");
    else if (pol != "isolated") {
        *error = L"gateway: unknown policy '" + c_.policy + L"' (isolated | downloads | full)";
        return false;
    }
    add.push_back("{\"chain\":\"forward\",\"src-address\":\"" + ip + "\",\"action\":\"drop\"}");
    add.push_back("{\"chain\":\"forward\",\"dst-address\":\"" + ip + "\",\"connection-state\":\"new\",\"action\":\"drop\"}");  // nothing in
    for (const auto& r : add)
        if (!AddRule(r, error)) {
            *error = L"gateway: cannot install the policy: " + *error;
            RemoveRunRules();
            return false;
        }
    prepared_ = true;

    if (c_.capture && !c_.hostIp.empty()) {
        sock_ = (uintptr_t)socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(37008);
        a.sin_addr.s_addr = INADDR_ANY;
        DWORD timeout = 500;
        setsockopt((SOCKET)sock_, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));
        pcap_ = CreateFileW(pcapPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, 0, nullptr);
        if ((SOCKET)sock_ == INVALID_SOCKET || bind((SOCKET)sock_, (sockaddr*)&a, sizeof(a)) != 0 || pcap_ == INVALID_HANDLE_VALUE) {
            *error = L"gateway: cannot receive the capture on UDP 37008 (in use, or blocked by the firewall)";
            return false;
        }
        const std::string h = PcapHeader();
        DWORD w;
        WriteFile(pcap_, h.data(), (DWORD)h.size(), &w, nullptr);
        rx_ = std::thread(&Gateway::Receive, this);
        const std::string set = "{\"filter-ip-address\":\"" + ip + "/32\",\"streaming-enabled\":\"yes\",\"streaming-server\":\"" +
                                A(c_.hostIp) + "\",\"file-name\":\"\"}";
        std::string ignored;
        if (api_.Call(L"POST", L"/tool/sniffer/set", set, &ignored) >= 400 || api_.Call(L"POST", L"/tool/sniffer/start", "{}", &ignored) >= 400) {
            *error = L"gateway: cannot start the sniffer: " + api_.LastError();
            return false;
        }
    }
    return true;
}

void Gateway::Receive()
{
    std::vector<BYTE> buf(65536);
    in_addr router{};
    {
        URL_COMPONENTS uc{sizeof(uc)};
        wchar_t host[256] = L"";
        uc.lpszHostName = host;
        uc.dwHostNameLength = _countof(host);
        if (WinHttpCrackUrl(c_.url.c_str(), 0, 0, &uc))
            InetPtonW(AF_INET, host, &router);
    }
    while (!stop_) {
        sockaddr_in from{};
        int fromLen = sizeof(from);
        const int n = recvfrom((SOCKET)sock_, (char*)buf.data(), (int)buf.size(), 0, (sockaddr*)&from, &fromLen);
        if (n <= 0)
            continue;
        if (router.s_addr && from.sin_addr.s_addr != router.s_addr)
            continue;  // only the router's stream
        const BYTE* frame = nullptr;
        size_t len = 0;
        if (!TzspFrame(buf.data(), (size_t)n, &frame, &len))
            continue;
        const std::string rec = PcapRecord(frame, len);
        DWORD w;
        WriteFile(pcap_, rec.data(), (DWORD)rec.size(), &w, nullptr);
        ++packets_;
    }
}

void Gateway::Finish()
{
    if (prepared_) {
        std::string ignored;
        if (c_.capture)
            api_.Call(L"POST", L"/tool/sniffer/stop", "{}", &ignored);
        // the VM's open connections go with its rules
        std::string conns;
        if (api_.Call(L"GET", L"/ip/firewall/connection", "", &conns) == 200) {
            const std::string ip = A(c_.guestIp);
            for (size_t p = 0; (p = conns.find('{', p)) != std::string::npos;) {
                const size_t e = conns.find('}', p);
                if (e == std::string::npos)
                    break;
                const std::string obj = conns.substr(p, e - p);
                if (obj.find("\"src-address\":\"" + ip + ":") != std::string::npos ||
                    obj.find("\"dst-address\":\"" + ip + ":") != std::string::npos) {
                    const std::string id = FirstId(obj);
                    if (!id.empty())
                        api_.Call(L"DELETE", L"/ip/firewall/connection/" + Widen(id.c_str()), "", nullptr);
                }
                p = e + 1;
            }
        }
        RemoveRunRules();
        prepared_ = false;
    }
    stop_ = true;
    if (rx_.joinable())
        rx_.join();
    if ((SOCKET)sock_ != INVALID_SOCKET)
        closesocket((SOCKET)sock_);
    sock_ = (uintptr_t)INVALID_SOCKET;
    if (pcap_ != INVALID_HANDLE_VALUE)
        CloseHandle(pcap_);
    pcap_ = INVALID_HANDLE_VALUE;
}

// ======================================================================= TZSP / pcap

bool TzspFrame(const BYTE* d, size_t n, const BYTE** frame, size_t* frameLen)
{
    // version 1, type 0 (received tag list) / 1 (packet for transmit) ..., encapsulation 1 = Ethernet
    if (n < 5 || d[0] != 1 || d[1] > 1 || ((d[2] << 8) | d[3]) != 1)
        return false;
    size_t p = 4;
    for (;;) {  // tagged fields: 0 padding, 1 end, others: tag, length, value
        if (p >= n)
            return false;
        const BYTE tag = d[p++];
        if (tag == 1)
            break;
        if (tag == 0)
            continue;
        if (p >= n)
            return false;
        p += 1 + d[p];
    }
    if (p >= n || n - p < 14)
        return false;
    *frame = d + p;
    *frameLen = n - p;
    return true;
}

std::string PcapHeader()
{
    std::string h(24, '\0');
    const uint32_t magic = 0xA1B2C3D4, snap = 262144, link = 1;
    const uint16_t major = 2, minor = 4;
    memcpy(&h[0], &magic, 4);
    memcpy(&h[4], &major, 2);
    memcpy(&h[6], &minor, 2);
    memcpy(&h[16], &snap, 4);
    memcpy(&h[20], &link, 4);
    return h;
}

std::string PcapRecord(const BYTE* frame, size_t len)
{
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    const uint64_t t = (((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime) - 116444736000000000ull;
    const uint32_t sec = (uint32_t)(t / 10000000), usec = (uint32_t)(t % 10000000 / 10), l = (uint32_t)len;
    std::string r(16, '\0');
    memcpy(&r[0], &sec, 4);
    memcpy(&r[4], &usec, 4);
    memcpy(&r[8], &l, 4);
    memcpy(&r[12], &l, 4);
    return r + std::string((const char*)frame, len);
}
