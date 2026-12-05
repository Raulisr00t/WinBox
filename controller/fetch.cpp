// fetch.cpp - real downloads for the fake internet (see fetch.h).
#include "fetch.h"
#include <windows.h>
#include <winhttp.h>

#pragma comment(lib, "winhttp.lib")

namespace {

struct Handle {
    HINTERNET h = nullptr;
    ~Handle()
    {
        if (h)
            WinHttpCloseHandle(h);
    }
};

}  // namespace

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

FetchResult FetchUrl(const std::wstring& url, const std::wstring& method, const std::wstring& userAgent, const std::wstring& accept,
                     size_t maxBytes, DWORD timeoutMs)
{
    wchar_t relay[128];
    if (GetEnvironmentVariableW(L"WINBOX_FETCH_RELAY", relay, _countof(relay)))
        return FetchViaRelay(relay, url, method, userAgent, accept, maxBytes);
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
    DWORD status = 0, size = sizeof(status);
    WinHttpQueryHeaders(request.h, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &status, &size,
                        WINHTTP_NO_HEADER_INDEX);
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
