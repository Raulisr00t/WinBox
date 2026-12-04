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
