// fetch.cpp - real downloads for the fake internet (see fetch.h).
#include "fetch.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "ws2_32.lib")

namespace {

struct Handle {
    HINTERNET h = nullptr;
    ~Handle()
    {
        if (h)
            WinHttpCloseHandle(h);
    }
};

bool Ipv4Public(const BYTE b[4])
{
    const uint32_t a = (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3];
    struct Range { uint32_t net, mask; };
    static const Range kBlocked[] = {
        {0x00000000, 0xFF000000},  // 0.0.0.0/8      this network
        {0x0A000000, 0xFF000000},  // 10/8           private
        {0x64400000, 0xFFC00000},  // 100.64/10      carrier-grade NAT
        {0x7F000000, 0xFF000000},  // 127/8          loopback
        {0xA9FE0000, 0xFFFF0000},  // 169.254/16     link-local, cloud instance metadata
        {0xAC100000, 0xFFF00000},  // 172.16/12      private
        {0xC0000000, 0xFFFFFF00},  // 192.0.0/24     IETF protocol assignments
        {0xC0000200, 0xFFFFFF00},  // 192.0.2/24     documentation
        {0xC0A80000, 0xFFFF0000},  // 192.168/16     private
        {0xC6120000, 0xFFFE0000},  // 198.18/15      benchmarking
        {0xC6336400, 0xFFFFFF00},  // 198.51.100/24  documentation
        {0xCB007100, 0xFFFFFF00},  // 203.0.113/24   documentation
        {0xE0000000, 0xF0000000},  // 224/4          multicast
        {0xF0000000, 0xF0000000},  // 240/4          reserved, broadcast
    };
    for (const auto& r : kBlocked)
        if ((a & r.mask) == r.net)
            return false;
    return true;
}

bool Ipv6Public(const BYTE b[16])
{
    static const BYTE zero[16] = {};
    if (!memcmp(b, zero, 15) && (b[15] == 0 || b[15] == 1))
        return false;                                  // :: and ::1
    if (!memcmp(b, zero, 10) && b[10] == 0xFF && b[11] == 0xFF)
        return Ipv4Public(b + 12);                     // ::ffff:a.b.c.d
    if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B)
        return Ipv4Public(b + 12);                     // 64:ff9b::/96 NAT64
    if ((b[0] & 0xFE) == 0xFC) return false;           // fc00::/7  unique local
    if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return false;  // fe80::/10 link-local
    if (b[0] == 0xFE && (b[1] & 0xC0) == 0xC0) return false;  // fec0::/10 site-local
    if (b[0] == 0xFF) return false;                    // multicast
    if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8) return false;  // 2001:db8::/32 documentation
    if (b[0] == 0x20 && b[1] == 0x02)                  // 2002::/16 6to4: the embedded IPv4
        return Ipv4Public(b + 2);
    return true;
}

bool SockaddrPublic(const sockaddr* sa)
{
    if (sa->sa_family == AF_INET)
        return Ipv4Public((const BYTE*)&((const sockaddr_in*)sa)->sin_addr);
    if (sa->sa_family == AF_INET6)
        return Ipv6Public(((const sockaddr_in6*)sa)->sin6_addr.u.Byte);
    return false;
}

struct Wsa {
    Wsa() { WSADATA w; WSAStartup(MAKEWORD(2, 2), &w); }
    ~Wsa() { WSACleanup(); }
};

std::wstring HostOf(const std::wstring& url, INTERNET_SCHEME* scheme, INTERNET_PORT* port)
{
    URL_COMPONENTS uc{sizeof(uc)};
    wchar_t host[256] = L"";
    uc.lpszHostName = host;
    uc.dwHostNameLength = _countof(host);
    uc.dwSchemeLength = uc.dwUrlPathLength = uc.dwExtraInfoLength = (DWORD)-1;
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc))
        return {};
    if (scheme) *scheme = uc.nScheme;
    if (port) *port = uc.nPort;
    return host;
}

// Is a proxy between WinBox and the internet? (Then the connection's peer is the proxy.)
bool ProxyConfigured()
{
    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG ie{};
    bool proxy = false;
    if (WinHttpGetIEProxyConfigForCurrentUser(&ie)) {
        proxy = ie.lpszProxy || ie.lpszAutoConfigUrl || ie.fAutoDetect;
        if (ie.lpszProxy) GlobalFree(ie.lpszProxy);
        if (ie.lpszProxyBypass) GlobalFree(ie.lpszProxyBypass);
        if (ie.lpszAutoConfigUrl) GlobalFree(ie.lpszAutoConfigUrl);
    }
    WINHTTP_PROXY_INFO pi{};
    if (WinHttpGetDefaultProxyConfiguration(&pi)) {
        proxy = proxy || pi.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY;
        if (pi.lpszProxy) GlobalFree(pi.lpszProxy);
        if (pi.lpszProxyBypass) GlobalFree(pi.lpszProxyBypass);
    }
    return proxy;
}

std::wstring AddressText(const sockaddr* sa)
{
    wchar_t b[64] = L"";
    DWORD n = _countof(b);
    WSAAddressToStringW((LPSOCKADDR)sa, sa->sa_family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in), nullptr, b, &n);
    return b;
}

}  // namespace

bool IsPublicAddress(const std::wstring& ip)
{
    Wsa wsa;
    sockaddr_storage ss{};
    INT len = sizeof(ss);
    std::wstring copy = ip;
    if (WSAStringToAddressW(copy.data(), AF_INET, nullptr, (LPSOCKADDR)&ss, &len) != 0) {
        len = sizeof(ss);
        if (WSAStringToAddressW(copy.data(), AF_INET6, nullptr, (LPSOCKADDR)&ss, &len) != 0)
            return false;
    }
    return SockaddrPublic((const sockaddr*)&ss);
}

std::wstring FetchRefusal(const std::wstring& url, const std::wstring& method)
{
    if (method != L"GET" && method != L"HEAD")
        return L"only GET / HEAD downloads are fetched for real (" + method + L" stays simulated)";
    INTERNET_SCHEME scheme{};
    std::wstring host = HostOf(url, &scheme, nullptr);
    if (host.empty())
        return L"bad URL";
    if (scheme != INTERNET_SCHEME_HTTP && scheme != INTERNET_SCHEME_HTTPS)
        return L"only http / https";
    if (host.front() == L'[' && host.back() == L']')
        host = host.substr(1, host.size() - 2);
    for (auto& c : host)
        c = (wchar_t)towlower(c);
    const bool literal = host.find_first_not_of(L"0123456789.") == std::wstring::npos || host.find(L':') != std::wstring::npos;
    if (!literal) {
        if (host == L"localhost" || host.size() > 10 && host.compare(host.size() - 10, 10, L".localhost") == 0)
            return L"refused: " + host + L" is this machine";
        if (host.find(L'.') == std::wstring::npos)
            return L"refused: " + host + L" is an intranet name";
        for (const wchar_t* t : {L".local", L".lan", L".internal", L".intranet", L".corp", L".home.arpa"})
            if (host.size() > wcslen(t) && host.compare(host.size() - wcslen(t), wcslen(t), t) == 0)
                return L"refused: " + host + L" is a local-network name";
    }
    Wsa wsa;
    ADDRINFOW hints{};
    hints.ai_socktype = SOCK_STREAM;
    if (literal)
        hints.ai_flags = AI_NUMERICHOST;
    ADDRINFOW* res = nullptr;
    if (GetAddrInfoW(host.c_str(), nullptr, &hints, &res) != 0 || !res)
        return L"name does not resolve";
    std::wstring refusal;
    for (ADDRINFOW* a = res; a && refusal.empty(); a = a->ai_next)
        if (!SockaddrPublic(a->ai_addr))
            refusal = L"refused: " + host + (literal ? L"" : L" -> " + AddressText(a->ai_addr)) + L" is not a public internet address";
    FreeAddrInfoW(res);
    return refusal;
}

// Inside WinBox's micro-VM there is no network: the guest agent relays the download to the host
// (WINBOX_FETCH_RELAY names its pipe). Request: "METHOD\nURL\nUser-Agent\nAccept" (UTF-8). Reply:
// i32 status, u32 type length, content type, then the body (or the error text when status is 0).
static FetchResult FetchViaRelay(const wchar_t* pipe, const std::wstring& url, const std::wstring& method, const std::wstring& userAgent,
                                 const std::wstring& accept, size_t maxBytes)
{
    FetchResult r;
    HANDLE p = CreateFileW(pipe, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (p == INVALID_HANDLE_VALUE) {
        r.error = L"the micro-VM's download relay is not reachable";
        return r;
    }
    DWORD mode = PIPE_READMODE_MESSAGE;
    SetNamedPipeHandleState(p, &mode, nullptr, nullptr);
    auto utf8 = [](const std::wstring& w) {
        std::string s(WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr), '\0');
        WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), (int)s.size(), nullptr, nullptr);
        return s;
    };
    const std::string req = utf8(method) + "\n" + utf8(url) + "\n" + utf8(userAgent) + "\n" + utf8(accept);
    DWORD n = 0;
    std::string reply;
    if (WriteFile(p, req.data(), (DWORD)req.size(), &n, nullptr)) {
        std::vector<char> buf(1 << 20);
        for (;;) {
            if (ReadFile(p, buf.data(), (DWORD)buf.size(), &n, nullptr) || GetLastError() == ERROR_MORE_DATA) {
                reply.append(buf.data(), n);
                if (reply.size() > maxBytes + 4096)
                    break;
                continue;
            }
            break;  // the agent closed the pipe: the reply is complete
        }
    }
    CloseHandle(p);
    if (reply.size() < 8) {
        r.error = L"no reply from the micro-VM's download relay";
        return r;
    }
    int32_t status = 0;
    uint32_t ctLen = 0;
    memcpy(&status, reply.data(), 4);
    memcpy(&ctLen, reply.data() + 4, 4);
    if (8 + (size_t)ctLen > reply.size())
        return r;
    r.contentType = reply.substr(8, ctLen);
    const std::string body = reply.substr(8 + ctLen);
    if (!status) {
        r.error = std::wstring(body.begin(), body.end());
        return r;
    }
    r.status = status;
    r.body.assign(body.begin(), body.end());
    return r;
}

static FetchResult FetchOnce(const std::wstring& url, const std::wstring& method, const std::wstring& userAgent,
                             const std::wstring& accept, size_t maxBytes, DWORD timeoutMs, std::wstring* location);

FetchResult FetchUrl(const std::wstring& url, const std::wstring& method, const std::wstring& userAgent, const std::wstring& accept,
                     size_t maxBytes, DWORD timeoutMs)
{
    wchar_t relay[128];
    if (GetEnvironmentVariableW(L"WINBOX_FETCH_RELAY", relay, _countof(relay)))
        return FetchViaRelay(relay, url, method, userAgent, accept, maxBytes);
    // redirects are followed here, each target checked like the first
    std::wstring current = url;
    for (int hop = 0;; ++hop) {
        FetchResult r;
        const std::wstring refusal = FetchRefusal(current, method);
        if (!refusal.empty()) {
            r.error = hop ? L"redirect to " + current + L": " + refusal : refusal;
            return r;
        }
        std::wstring location;
        r = FetchOnce(current, method, userAgent, accept, maxBytes, timeoutMs, &location);
        if (location.empty() || r.status < 300 || r.status > 399) {
            if (hop)
                r.finalUrl = current;
            return r;
        }
        if (hop == 5) {
            r = FetchResult{};
            r.error = L"too many redirects";
            return r;
        }
        if (location.find(L"://") == std::wstring::npos) {  // relative: same scheme, host and port
            const size_t afterScheme = current.find(L"://") + 3;
            const size_t pathStart = current.find(L'/', afterScheme);
            const std::wstring origin = pathStart == std::wstring::npos ? current : current.substr(0, pathStart);
            location = location[0] == L'/' ? origin + location
                                           : current.substr(0, current.find_last_of(L'/') + 1) + location;
        }
        current = location;
    }
}

static FetchResult FetchOnce(const std::wstring& url, const std::wstring& method, const std::wstring& userAgent,
                             const std::wstring& accept, size_t maxBytes, DWORD timeoutMs, std::wstring* location)
{
    FetchResult r;
    URL_COMPONENTS uc{sizeof(uc)};
    wchar_t host[256] = L"", path[2048] = L"";
    uc.lpszHostName = host;
    uc.dwHostNameLength = _countof(host);
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = _countof(path);
    uc.dwSchemeLength = (DWORD)-1;
    uc.dwExtraInfoLength = (DWORD)-1;
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc)) {
        r.error = L"bad URL";
        return r;
    }
    std::wstring object = path;
    if (uc.lpszExtraInfo && uc.dwExtraInfoLength)
        object.append(uc.lpszExtraInfo, uc.dwExtraInfoLength);
    Handle session, connect, request;
    session.h = WinHttpOpen(userAgent.empty() ? L"Mozilla/5.0 (Windows NT 10.0; Win64; x64)" : userAgent.c_str(),
                            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session.h)  // before Windows 8.1
        session.h = WinHttpOpen(userAgent.c_str(), WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session.h) {
        r.error = L"WinHttpOpen failed";
        return r;
    }
    WinHttpSetTimeouts(session.h, (int)timeoutMs, (int)timeoutMs, (int)timeoutMs, (int)timeoutMs);
    connect.h = WinHttpConnect(session.h, host, uc.nPort, 0);
    const bool https = uc.nScheme == INTERNET_SCHEME_HTTPS;
    if (connect.h)
        request.h = WinHttpOpenRequest(connect.h, method.c_str(), object.c_str(), nullptr, WINHTTP_NO_REFERER,
                                       WINHTTP_DEFAULT_ACCEPT_TYPES, https ? WINHTTP_FLAG_SECURE : 0);
    if (!request.h) {
        r.error = L"cannot open a request (" + std::to_wstring(GetLastError()) + L")";
        return r;
    }
    // redirects are checked by FetchUrl; no cookies; never the analyst's Windows credentials
    DWORD v = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
    WinHttpSetOption(request.h, WINHTTP_OPTION_DISABLE_FEATURE, &v, sizeof(v));
    v = WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH;
    WinHttpSetOption(request.h, WINHTTP_OPTION_AUTOLOGON_POLICY, &v, sizeof(v));
    std::wstring headers;
    if (!accept.empty())
        headers = L"Accept: " + accept + L"\r\n";
    const ULONGLONG start = GetTickCount64();
    if (!WinHttpSendRequest(request.h, headers.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : headers.c_str(), (DWORD)-1L,
                            WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !WinHttpReceiveResponse(request.h, nullptr)) {
        const DWORD e = GetLastError();
        r.error = e == ERROR_WINHTTP_NAME_NOT_RESOLVED ? L"name does not resolve"
                : e == ERROR_WINHTTP_TIMEOUT          ? L"timed out"
                : e == ERROR_WINHTTP_SECURE_FAILURE   ? L"the real server's certificate is not valid"
                : e == ERROR_WINHTTP_CANNOT_CONNECT   ? L"cannot connect"
                                                      : L"request failed (" + std::to_wstring(e) + L")";
        return r;
    }
    // the address actually connected to: a name that resolved to a public address for the check
    // and to a private one now (DNS rebinding) is caught here. Behind a proxy the peer is the proxy.
    {
        WINHTTP_CONNECTION_INFO ci{sizeof(ci)};
        DWORD cis = sizeof(ci);
        if (WinHttpQueryOption(request.h, WINHTTP_OPTION_CONNECTION_INFO, &ci, &cis) &&
            !SockaddrPublic((const sockaddr*)&ci.RemoteAddress) && !ProxyConfigured()) {
            r.error = L"refused: connected to " + AddressText((const sockaddr*)&ci.RemoteAddress) + L", not a public internet address";
            return r;
        }
    }
    DWORD status = 0, size = sizeof(status);
    WinHttpQueryHeaders(request.h, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &status, &size,
                        WINHTTP_NO_HEADER_INDEX);
    if (status >= 300 && status <= 399 && location) {
        wchar_t loc[2048] = L"";
        DWORD ls = sizeof(loc);
        if (WinHttpQueryHeaders(request.h, WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX, loc, &ls, WINHTTP_NO_HEADER_INDEX))
            *location = loc;
        r.status = (int)status;
        return r;
    }
    wchar_t ctype[128] = L"";
    size = sizeof(ctype);
    WinHttpQueryHeaders(request.h, WINHTTP_QUERY_CONTENT_TYPE, WINHTTP_HEADER_NAME_BY_INDEX, ctype, &size, WINHTTP_NO_HEADER_INDEX);
    wchar_t finalUrl[2048] = L"";
    size = sizeof(finalUrl);
    if (WinHttpQueryOption(request.h, WINHTTP_OPTION_URL, finalUrl, &size))
        r.finalUrl = finalUrl;
    for (const wchar_t* c = ctype; *c; ++c)
        r.contentType += (char)(*c < 128 ? *c : '?');
    if (method != L"HEAD") {
        for (;;) {
            DWORD avail = 0;
            if (!WinHttpQueryDataAvailable(request.h, &avail)) {
                r.error = L"connection lost while downloading";
                return r;
            }
            if (!avail)
                break;
            if (r.body.size() + avail > maxBytes) {
                r.error = L"larger than " + std::to_wstring(maxBytes >> 20) + L" MB";
                r.body.clear();
                return r;
            }
            const size_t at = r.body.size();
            r.body.resize(at + avail);
            DWORD got = 0;
            if (!WinHttpReadData(request.h, r.body.data() + at, avail, &got)) {
                r.error = L"connection lost while downloading";
                r.body.clear();
                return r;
            }
            r.body.resize(at + got);
            if (GetTickCount64() - start > (ULONGLONG)timeoutMs * 4) {
                r.error = L"download too slow";
                r.body.clear();
                return r;
            }
        }
    }
    r.status = (int)status;
    return r;
}
