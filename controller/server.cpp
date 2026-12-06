// server.cpp - WinBox as a local service:  winbox --serve [port] [--out dir] [options...]
//
// A small HTTP/JSON API on 127.0.0.1 for automation (pipelines, triage scripts, a web UI):
//   POST /analyze?path=<file>[&timeout=<s>]   start an analysis -> {"id": ..., "status": "running"}
//   GET  /status/<id>                         {"status": "running" | "done", "score": n, "verdict": ...}
//   GET  /report/<id>  /stix/<id>  /misp/<id> report.json / report.stix.json / report.misp.json
//   GET  /sessions                            every analysis this server knows
//   GET  /lookup?q=<md5|sha1|sha256|ioc>      what the analysis database knows about it
// Every request needs "Authorization: Bearer <token>"; the token is random per start and
// printed once. Only the loopback interface is bound. Each analysis is a separate winbox.exe
// (its own sandbox), started with the options given to --serve.
#include "server.h"
#include "util.h"
#include "db.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <map>
#include <mutex>
#include <stdio.h>

#pragma comment(lib, "ws2_32.lib")

namespace {

struct Job {
    std::wstring sample, dir;
    HANDLE       process = nullptr;
};

std::map<std::string, Job> g_jobs;
std::mutex                 g_mu;

std::string UrlDecode(const std::string& s)
{
    std::string o;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '+')
            o += ' ';
        else if (s[i] == '%' && i + 2 < s.size()) {
            o += (char)strtol(s.substr(i + 1, 2).c_str(), nullptr, 16);
            i += 2;
        } else
            o += s[i];
    }
    return o;
}

std::string Param(const std::string& query, const char* name)
{
    const std::string key = std::string(name) + "=";
    for (size_t p = 0; p < query.size();) {
        const size_t e = query.find('&', p);
        const std::string kv = query.substr(p, e == std::string::npos ? std::string::npos : e - p);
        if (kv.rfind(key, 0) == 0)
            return UrlDecode(kv.substr(key.size()));
        if (e == std::string::npos)
            break;
        p = e + 1;
    }
    return {};
}

void Reply(SOCKET s, int code, const std::string& body, const char* type = "application/json")
{
    const char* text = code == 200 ? "OK" : code == 202 ? "Accepted" : code == 401 ? "Unauthorized" : code == 404 ? "Not Found" : "Bad Request";
    const std::string head = "HTTP/1.1 " + std::to_string(code) + " " + text + "\r\nContent-Type: " + type +
                             "\r\nContent-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n";
    send(s, head.data(), (int)head.size(), 0);
    send(s, body.data(), (int)body.size(), 0);
}

std::string Status(const std::string& id, const Job& j)
{
    DWORD code = STILL_ACTIVE;
    if (j.process)
        GetExitCodeProcess(j.process, &code);
    if (code == STILL_ACTIVE && j.process)
        return "{\"id\":\"" + id + "\",\"status\":\"running\"}";
    std::string r;
    int score = -1;
    std::string verdict;
    if (ReadWholeFile(j.dir + L"\\report.json", &r)) {
        const size_t v = r.find("\"verdict\":{\"score\":");
        if (v != std::string::npos) {
            score = atoi(r.c_str() + v + 19);
            const size_t l = r.find("\"label\":\"", v);
            if (l != std::string::npos)
                verdict = r.substr(l + 9, r.find('"', l + 9) - l - 9);
        }
    }
    return "{\"id\":\"" + id + "\",\"status\":\"done\",\"score\":" + std::to_string(score) + ",\"verdict\":" + JsonStrA(verdict.c_str()) +
           ",\"sample\":" + JsonStr(j.sample) + ",\"session\":" + JsonStr(j.dir) + "}";
}

void Handle(SOCKET s, const std::string& token, const std::wstring& outDir, const std::vector<std::wstring>& pass, const std::wstring& exe)
{
    std::string req;
    char buf[8192];
    while (req.find("\r\n\r\n") == std::string::npos && req.size() < 64 * 1024) {
        const int n = recv(s, buf, sizeof(buf), 0);
        if (n <= 0)
            return;
        req.append(buf, (size_t)n);
    }
    const size_t sp1 = req.find(' '), sp2 = req.find(' ', sp1 + 1);
    if (sp1 == std::string::npos || sp2 == std::string::npos)
        return Reply(s, 400, "{\"error\":\"bad request\"}");
    const std::string method = req.substr(0, sp1), target = req.substr(sp1 + 1, sp2 - sp1 - 1);
    // authorisation (constant-time compare)
    std::string auth;
    for (size_t p = req.find("\r\n"); p != std::string::npos && p + 2 < req.size(); p = req.find("\r\n", p + 2)) {
        const std::string line = req.substr(p + 2, req.find("\r\n", p + 2) - p - 2);
        if (_strnicmp(line.c_str(), "Authorization: Bearer ", 22) == 0)
            auth = line.substr(22);
    }
    unsigned diff = (unsigned)(auth.size() ^ token.size());
    for (size_t i = 0; i < token.size(); ++i)
        diff |= (unsigned)(i < auth.size() ? auth[i] : 0) ^ (unsigned)token[i];
    if (diff)
        return Reply(s, 401, "{\"error\":\"missing or wrong bearer token\"}");

    const std::string path = target.substr(0, target.find('?'));
    const std::string query = target.find('?') == std::string::npos ? "" : target.substr(target.find('?') + 1);
    std::lock_guard<std::mutex> lock(g_mu);
    if (method == "POST" && path == "/analyze") {
        const std::wstring sample = FullPath(WideFromUtf8(Param(query, "path")));
        if (sample.empty() || GetFileAttributesW(sample.c_str()) == INVALID_FILE_ATTRIBUTES)
            return Reply(s, 400, "{\"error\":\"path: no such file\"}");
        const std::string id = Utf8(RandomHex(8));
        Job j;
        j.sample = sample;
        j.dir = outDir + L"\\" + Widen(id.c_str()) + L"_" + BaseName(sample);
        std::wstring cmd = L"\"" + exe + L"\" --same-console --plain-console -q --session-dir \"" + j.dir + L"\"";
        const std::string t = Param(query, "timeout");
        cmd += L" --timeout " + (t.empty() ? std::wstring(L"120") : Widen(t.c_str()));
        for (const auto& a : pass)
            cmd += L" \"" + a + L"\"";
        cmd += L" \"" + sample + L"\"";
        CreateDirs(outDir);
        STARTUPINFOW si{sizeof(si)};
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
            return Reply(s, 400, "{\"error\":\"could not start the analysis\"}");
        CloseHandle(pi.hThread);
        j.process = pi.hProcess;
        g_jobs[id] = j;
        wprintf(L"[serve] %hs: %ls\n", id.c_str(), sample.c_str());
        return Reply(s, 202, "{\"id\":\"" + id + "\",\"status\":\"running\"}");
    }
    if (method == "GET" && path == "/lookup")  // the analysis database: hash or indicator
        return Reply(s, 200, DbQueryJson(WideFromUtf8(Param(query, "q"))));
    if (method == "GET" && path == "/sessions") {
        std::string list;
        for (const auto& [id, j] : g_jobs)
            list += (list.empty() ? "" : ",") + Status(id, j);
        return Reply(s, 200, "[" + list + "]");
    }
    if (method == "GET") {
        const size_t slash = path.find('/', 1);
        const std::string what = path.substr(1, slash == std::string::npos ? std::string::npos : slash - 1);
        const std::string id = slash == std::string::npos ? "" : path.substr(slash + 1);
        auto it = g_jobs.find(id);
        if (it == g_jobs.end())
            return Reply(s, 404, "{\"error\":\"unknown id\"}");
        if (what == "status")
            return Reply(s, 200, Status(id, it->second));
        const wchar_t* file = what == "report" ? L"report.json" : what == "stix" ? L"report.stix.json" : what == "misp" ? L"report.misp.json" : nullptr;
        std::string body;
        if (file && ReadWholeFile(it->second.dir + L"\\" + file, &body))
            return Reply(s, 200, body);
        return Reply(s, 404, "{\"error\":\"not available (yet)\"}");
    }
    Reply(s, 404, "{\"error\":\"unknown endpoint\"}");
}

}  // namespace

int RunServer(int port, const std::wstring& outDir, const std::vector<std::wstring>& passArgs, const std::wstring& winboxExe)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa))
        return 1;
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons((u_short)port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);  // never reachable from the network
    if (ls == INVALID_SOCKET || bind(ls, (sockaddr*)&a, sizeof(a)) || listen(ls, 16)) {
        fwprintf(stderr, L"winbox: cannot listen on 127.0.0.1:%d\n", port);
        return 1;
    }
    const std::string token = Utf8(RandomHex(16));
    CreateDirs(outDir);
    // the token, for clients started later (readable by this user only - it sits in their profile)
    WriteWholeFile(outDir + L"\\serve.token", token.data(), token.size());
    wprintf(L"WinBox API on http://127.0.0.1:%d   token: %hs\n  (also in %ls\\serve.token)\n"
            L"  POST /analyze?path=...  GET /status/<id> /report/<id> /stix/<id> /misp/<id> /sessions /lookup?q=<hash|ioc>\n",
            port, token.c_str(), outDir.c_str());
    for (;;) {
        SOCKET c = accept(ls, nullptr, nullptr);
        if (c == INVALID_SOCKET)
            break;
        DWORD timeout = 5000;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));
        Handle(c, token, outDir, passArgs, winboxExe);
        closesocket(c);
    }
    return 0;
}
