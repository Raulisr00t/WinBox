// fetch.h - real file downloads on behalf of the fake internet.
//
// The sandboxed program never reaches the internet. When it downloads a file (a GET for a path
// with a file extension, or from a known file-hosting site - decided by winbox_fakenet), the fake
// internet asks the controller to fetch it: the controller downloads it here, outside the
// sandbox, through the analyst's connection (system proxy honoured, the real server's certificate
// validated), saves it as evidence (evidence\downloads, hashed, YARA-scanned) and hands the bytes
// back over the pipe. Everything else - check-ins, POSTs, raw sockets, mail, IRC - stays simulated.
#pragma once
#include <windows.h>
#include <string>
#include <vector>

struct FetchResult {
    int               status = 0;  // HTTP status; 0 = failed (error says why)
    std::wstring      error;
    std::string       contentType;
    std::wstring      finalUrl;    // after redirects
    std::vector<BYTE> body;
};

FetchResult FetchUrl(const std::wstring& url, const std::wstring& method, const std::wstring& userAgent, const std::wstring& accept,
                     size_t maxBytes, DWORD timeoutMs);

// What may be fetched for real - the analyst's connection must never become the sample's way into
// the analyst's own network. "" = allowed, else why not. Checked for the URL and again for every
// redirect; the address actually connected to is checked as well (DNS rebinding):
//   - GET / HEAD only (nothing is ever sent to a server), http / https only
//   - internet names only: no localhost, no single-label intranet names
//   - every address the name resolves to is public: no loopback, private (10/8, 172.16/12,
//     192.168/16), carrier-grade NAT, link-local / cloud metadata (169.254/16), documentation,
//     benchmark, multicast or reserved ranges; IPv6: no ::1, ULA, link-local, mapped private IPv4
std::wstring FetchRefusal(const std::wstring& url, const std::wstring& method);
// The address classification (exposed for the self-test): text form of an IPv4 / IPv6 address.
bool IsPublicAddress(const std::wstring& ip);
