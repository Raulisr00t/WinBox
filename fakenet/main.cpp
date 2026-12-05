// winbox_fakenet.exe - the simulated internet of a WinBox session.
//
//   winbox_fakenet --pipe \\.\pipe\<name> --net-dir <session>\net
//
// Runs inside the sample's own AppContainer (loopback between processes of the same container
// is allowed without exemptions or capabilities). It keeps pools of loopback listeners; the
// sensor rewrites every outbound connection / datagram to one of them, and the controller tells
// us (MAP messages) which original destination each listener stands for. We then play the
// server: HTTP, DNS, mail/FTP/IRC greetings, TLS ClientHello capture, raw capture.
//
// Every conversation is also written to <net-dir>\traffic.pcap as if it had happened on the
// wire between the sandbox (10.0.2.15 / 2001:db8::15) and the original destination, so the
// traffic can be inspected with Wireshark or fed to Zeek / Suricata.
#define FD_SETSIZE 512
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <string>
#include <vector>
#include <mutex>
#include <thread>
#include <memory>
#include <algorithm>
#include "../common/wb_protocol.h"
#include "../common/wb_fakeip.h"
#include "tls.h"

#pragma comment(lib, "ws2_32.lib")

namespace {

struct Mapping {
    bool         valid = false;
    uint32_t     requesterPid = 0;
    uint16_t     family = 0;
    uint16_t     port = 0;
    uint8_t      addr[16] = {};
    std::wstring host;
};

std::wstring          g_pipeName;
std::wstring          g_netDir;
bool                  g_resolveAll = false;  // --resolve-all: answer random-looking names too
SOCKET                g_socks[WB_FN_KINDS][WB_FAKENET_POOL];
Mapping               g_map[WB_FN_KINDS][WB_FAKENET_POOL];
std::mutex            g_mapMu, g_logMu;
HANDLE                g_logPipe = INVALID_HANDLE_VALUE;
std::vector<char>     g_payload;  // harmless stand-in for downloaded executables

// ===================================================================== pcap

class Pcap {
public:
    void Open(const std::wstring& path)
    {
        if (_wfopen_s(&f_, path.c_str(), L"wb") != 0 || !f_) {
            f_ = nullptr;
            return;
        }
        struct {
            uint32_t magic = 0xA1B2C3D4;
            uint16_t major = 2, minor = 4;
            int32_t  zone = 0;
            uint32_t sigfigs = 0, snaplen = 262144, linktype = 101;  // LINKTYPE_RAW: packets start with the IP header
        } hdr;
        fwrite(&hdr, sizeof(hdr), 1, f_);
        fflush(f_);
    }

    // One IP packet carrying a TCP segment or UDP datagram.
    void Packet(bool v6, const uint8_t* src, const uint8_t* dst, uint16_t sport, uint16_t dport, bool tcp, uint32_t seq,
                uint32_t ack, uint8_t tcpFlags, const char* data, size_t len)
    {
        if (!f_)
            return;
        if (len > 60000)
            len = 60000;
        std::vector<uint8_t> p;
        const size_t l4 = tcp ? 20 : 8;
        const size_t ipLen = (v6 ? 40 : 20);
        p.resize(ipLen + l4 + len);
        uint8_t* ip = p.data();
        uint8_t* t = ip + ipLen;
        if (v6) {
            ip[0] = 0x60;
            Put16(ip + 4, (uint16_t)(l4 + len));
            ip[6] = tcp ? 6 : 17;
            ip[7] = 64;
            memcpy(ip + 8, src, 16);
            memcpy(ip + 24, dst, 16);
        } else {
            ip[0] = 0x45;
            Put16(ip + 2, (uint16_t)(ipLen + l4 + len));
            Put16(ip + 4, (uint16_t)(id_++));
            ip[6] = 0x40;  // don't fragment
            ip[8] = 64;
            ip[9] = tcp ? 6 : 17;
            memcpy(ip + 12, src, 4);
            memcpy(ip + 16, dst, 4);
            Put16(ip + 10, Checksum(ip, 20, 0));
        }
        Put16(t, sport);
        Put16(t + 2, dport);
        if (tcp) {
            Put32(t + 4, seq);
            Put32(t + 8, ack);
            t[12] = 5 << 4;
            t[13] = tcpFlags;
            Put16(t + 14, 65535);
        } else {
            Put16(t + 4, (uint16_t)(8 + len));
        }
        if (len)
            memcpy(t + l4, data, len);
        // transport checksum over the pseudo header
        uint32_t sum = 0;
        const size_t alen = v6 ? 16 : 4;
        for (size_t i = 0; i < alen; i += 2)
            sum += (src[i] << 8 | src[i + 1]) + (dst[i] << 8 | dst[i + 1]);
        sum += (uint32_t)(tcp ? 6 : 17) + (uint32_t)(l4 + len);
        Put16(t + (tcp ? 16 : 6), Checksum(t, l4 + len, sum));

        FILETIME ft;
        GetSystemTimePreciseAsFileTime(&ft);
        const uint64_t us = ((((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime) - 116444736000000000ull) / 10;
        struct {
            uint32_t sec, usec, incl, orig;
        } rec{(uint32_t)(us / 1000000), (uint32_t)(us % 1000000), (uint32_t)p.size(), (uint32_t)p.size()};
        std::lock_guard<std::mutex> lock(mu_);
        fwrite(&rec, sizeof(rec), 1, f_);
        fwrite(p.data(), 1, p.size(), f_);
        fflush(f_);
    }

private:
    static void Put16(uint8_t* p, uint16_t v) { p[0] = (uint8_t)(v >> 8), p[1] = (uint8_t)v; }
    static void Put32(uint8_t* p, uint32_t v) { p[0] = (uint8_t)(v >> 24), p[1] = (uint8_t)(v >> 16), p[2] = (uint8_t)(v >> 8), p[3] = (uint8_t)v; }
    static uint16_t Checksum(const uint8_t* d, size_t n, uint32_t sum)
    {
        for (size_t i = 0; i + 1 < n; i += 2)
            sum += (d[i] << 8) | d[i + 1];
        if (n & 1)
            sum += d[n - 1] << 8;
        while (sum >> 16)
            sum = (sum & 0xFFFF) + (sum >> 16);
        const uint16_t r = (uint16_t)~sum;
        return r ? r : 0xFFFF;
    }
    FILE*      f_ = nullptr;
    std::mutex mu_;
    uint16_t   id_ = 1;
};
Pcap g_pcap;

const uint8_t kClient4[4] = {10, 0, 2, 15};
const uint8_t kClient6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x15};

// A TCP conversation as seen on the wire.
class TcpTrace {
public:
    TcpTrace(const Mapping& m, uint16_t clientPort) : m_(m), cport_(clientPort)
    {
        v6_ = m.family == AF_INET6 && memcmp(m.addr, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12) != 0;
        if (v6_) {
            memcpy(server_, m.addr, 16);
        } else {
            memcpy(server_, m.family == AF_INET ? m.addr : m.addr + 12, 4);
        }
        cseq_ = 0x1000 + GetTickCount() * 7;
        sseq_ = 0x8000 + GetTickCount() * 13;
        Pkt(true, 0x02, nullptr, 0);   // SYN
        ++cseq_;
        Pkt(false, 0x12, nullptr, 0);  // SYN-ACK
        ++sseq_;
        Pkt(true, 0x10, nullptr, 0);   // ACK
    }
    ~TcpTrace()
    {
        Pkt(true, 0x11, nullptr, 0);  // FIN-ACK
        ++cseq_;
        Pkt(false, 0x11, nullptr, 0);
        ++sseq_;
        Pkt(true, 0x10, nullptr, 0);
    }
    void Client(const char* d, size_t n) { Data(true, d, n); }
    void Server(const char* d, size_t n) { Data(false, d, n); }

private:
    void Data(bool fromClient, const char* d, size_t n)
    {
        for (size_t off = 0; off < n; off += 1400) {
            const size_t chunk = n - off < 1400 ? n - off : 1400;
            Pkt(fromClient, 0x18, d + off, chunk);  // PSH-ACK
            (fromClient ? cseq_ : sseq_) += (uint32_t)chunk;
        }
    }
    void Pkt(bool fromClient, uint8_t flags, const char* d, size_t n)
    {
        const uint8_t* client = v6_ ? kClient6 : kClient4;
        if (fromClient)
            g_pcap.Packet(v6_, client, server_, cport_, m_.port, true, cseq_, flags == 0x02 ? 0 : sseq_, flags, d, n);
        else
            g_pcap.Packet(v6_, server_, client, m_.port, cport_, true, sseq_, cseq_, flags, d, n);
    }
    Mapping  m_;
    uint16_t cport_;
    bool     v6_ = false;
    uint8_t  server_[16] = {};
    uint32_t cseq_ = 0, sseq_ = 0;
};

// A server-side socket that records everything it sends and receives (the pcap gets the
// bytes as they cross the wire; with TLS terminated, Recv / Send carry the plaintext).
struct Conn {
    SOCKET     s;
    TcpTrace*  trace;
    TlsServer* tls = nullptr;
    int Recv(char* buf, int len)
    {
        if (tls)
            return tls->Read(buf, len);
        return RawRecv(buf, len);
    }
    int RawRecv(char* buf, int len)
    {
        int n = recv(s, buf, len, 0);
        if (n > 0)
            trace->Client(buf, (size_t)n);
        return n;
    }
    void Send(const std::string& data)
    {
        if (tls)
            return tls->Write(data);
        RawSend(data);
    }
    void RawSend(const std::string& data)
    {
        size_t off = 0;
        while (off < data.size()) {
            int n = send(s, data.data() + off, (int)(data.size() - off), 0);
            if (n <= 0)
                break;
            trace->Server(data.data() + off, (size_t)n);
            off += (size_t)n;
        }
    }
};

// ===================================================================== controller link

HANDLE ConnectPipe()
{
    for (int i = 0; i < 50; ++i) {
        HANDLE h = CreateFileW(g_pipeName.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD mode = PIPE_READMODE_MESSAGE;
            SetNamedPipeHandleState(h, &mode, nullptr, nullptr);
            return h;
        }
        if (GetLastError() != ERROR_PIPE_BUSY)
            return INVALID_HANDLE_VALUE;
        WaitNamedPipeW(g_pipeName.c_str(), 200);
    }
    return INVALID_HANDLE_VALUE;
}

std::wstring Endpoint(const Mapping& m)
{
    wchar_t b[96];
    if (m.family == AF_INET)
        swprintf_s(b, L"%u.%u.%u.%u:%u", m.addr[0], m.addr[1], m.addr[2], m.addr[3], m.port);
    else
        swprintf_s(b, L"[%x:%x:%x:%x:%x:%x:%x:%x]:%u", (m.addr[0] << 8) | m.addr[1], (m.addr[2] << 8) | m.addr[3],
                   (m.addr[4] << 8) | m.addr[5], (m.addr[6] << 8) | m.addr[7], (m.addr[8] << 8) | m.addr[9],
                   (m.addr[10] << 8) | m.addr[11], (m.addr[12] << 8) | m.addr[13], (m.addr[14] << 8) | m.addr[15], m.port);
    std::wstring s = b;
    if (!m.host.empty())
        s = m.host + L" (" + s + L")";
    return s;
}

void Log(const Mapping& m, const char* api, const std::wstring& text, uint32_t flags = WB_F_MODIFIED)
{
    WbFakeNetLog msg{};
    msg.h = {sizeof(msg), WB_MSG_FAKENET_LOG, WB_PROTOCOL_VERSION};
    msg.requesterPid = m.requesterPid;
    msg.flags = flags;
    strncpy_s(msg.api, api, _TRUNCATE);
    wcsncpy_s(msg.text, (Endpoint(m) + L"  " + text).c_str(), _TRUNCATE);
    std::lock_guard<std::mutex> lock(g_logMu);
    DWORD w;
    WriteFile(g_logPipe, &msg, sizeof(msg), &w, nullptr);
}

std::wstring Printable(const char* p, size_t n, size_t max = 200)
{
    std::wstring s;
    for (size_t i = 0; i < n && i < max; ++i) {
        unsigned char c = (unsigned char)p[i];
        if (c == '\r')
            s += L"\\r";
        else if (c == '\n')
            s += L"\\n";
        else
            s += (c >= 0x20 && c < 0x7F) ? (wchar_t)c : L'.';
    }
    if (n > max)
        s += L"...";
    return s;
}

std::wstring Widen(const std::string& s) { return std::wstring(s.begin(), s.end()); }

Mapping WaitMapping(int kind, int index)
{
    for (int i = 0; i < 40; ++i) {
        {
            std::lock_guard<std::mutex> lock(g_mapMu);
            if (g_map[kind][index].valid)
                return g_map[kind][index];
        }
        Sleep(50);
    }
    return Mapping{};
}

// ===================================================================== HTTP

std::string HeaderValue(const std::string& headers, const char* name)
{
    std::string lower = headers;
    for (char& c : lower)
        c = (char)tolower((unsigned char)c);
    std::string key = std::string("\r\n") + name + ":";
    size_t p = lower.find(key);
    if (p == std::string::npos)
        return {};
    p += key.size();
    size_t e = headers.find("\r\n", p);
    std::string v = headers.substr(p, e == std::string::npos ? std::string::npos : e - p);
    while (!v.empty() && v[0] == ' ')
        v.erase(0, 1);
    return v;
}

bool EndsWithI(const std::string& s, const char* suffix)
{
    size_t n = strlen(suffix);
    return s.size() >= n && _stricmp(s.c_str() + s.size() - n, suffix) == 0;
}

bool g_tlsReady = false;  // the TLS key and certificate could be created

// ===================================================================== real downloads
//
// File downloads are fetched for real by the controller (outside the sandbox) and served as they
// are; everything else stays simulated. A download is a GET / HEAD without a query string for a
// path whose last segment has a file extension that is not a server script, or any GET from a
// file-hosting site. (controller/fetch.h)

bool IsFileDownload(const std::string& method, const std::string& host, const std::string& path)
{
    if (method != "GET" && method != "HEAD")
        return false;
    static const char* const kHosting[] = {"pastebin.com", "raw.githubusercontent.com", "github.com", "gist.githubusercontent.com",
                                           "cdn.discordapp.com", "media.discordapp.net", "filebin.net", "transfer.sh",
                                           "dropbox.com", "dropboxusercontent.com", "drive.google.com", "docs.google.com",
                                           "onedrive.live.com", "1drv.ms", "mediafire.com", "anonfiles.com", "gofile.io",
                                           "bitbucket.org", "gitlab.com", "paste.ee", "hastebin.com", "rentry.co", "catbox.moe",
                                           "files.catbox.moe", "temp.sh", "file.io", "sendspace.com", "mega.nz"};
    std::string h = host.substr(0, host.find(':'));
    for (char& ch : h)
        ch = (char)tolower((unsigned char)ch);
    for (const char* k : kHosting) {
        const size_t n = strlen(k);
        if (h == k || (h.size() > n && h.compare(h.size() - n - 1, n + 1, std::string(".") + k) == 0))
            return true;
    }
    if (path.find('?') != std::string::npos)
        return false;  // a query string: an API / check-in, not a file
    const std::string last = path.substr(path.find_last_of('/') + 1);
    const size_t dot = last.find_last_of('.');
    if (dot == std::string::npos || dot + 1 == last.size() || last.size() - dot > 8)
        return false;
    std::string ext = last.substr(dot + 1);
    for (char& ch : ext)
        ch = (char)tolower((unsigned char)ch);
    static const char* const kScripts[] = {"php", "asp", "aspx", "jsp", "cgi", "pl", "py", "do", "action", "ashx", "asmx", "html", "htm"};
    for (const char* s : kScripts)
        if (ext == s)
            return false;
    return true;
}

// Asks the controller to download url. True with the real response, false when it could not.
bool FetchReal(const Mapping& m, const std::string& method, const std::wstring& url, const std::string& agent,
               const std::string& accept, WbFetchReply* reply, std::string* body)
{
    HANDLE p = ConnectPipe();
    if (p == INVALID_HANDLE_VALUE)
        return false;
    WbFetchRequest req{};
    req.h = {sizeof(req), WB_MSG_FETCH, WB_PROTOCOL_VERSION};
    req.requesterPid = m.requesterPid;
    strncpy_s(req.method, method.c_str(), _TRUNCATE);
    wcsncpy_s(req.url, url.c_str(), _TRUNCATE);
    wcsncpy_s(req.userAgent, Widen(agent).c_str(), _TRUNCATE);
    wcsncpy_s(req.accept, Widen(accept).c_str(), _TRUNCATE);
    DWORD n = 0;
    bool ok = WriteFile(p, &req, sizeof(req), &n, nullptr) && ReadFile(p, reply, sizeof(*reply), &n, nullptr) &&
              n == sizeof(*reply) && reply->h.kind == WB_MSG_FETCH_REPLY;
    if (ok && reply->status) {
        std::vector<char> chunk(sizeof(WbHeader) + WB_FETCH_CHUNK);
        while (body->size() < reply->length) {
            if (!ReadFile(p, chunk.data(), (DWORD)chunk.size(), &n, nullptr) || n < sizeof(WbHeader) ||
                ((WbHeader*)chunk.data())->kind != WB_MSG_FETCH_DATA) {
                ok = false;
                break;
            }
            body->append(chunk.data() + sizeof(WbHeader), n - sizeof(WbHeader));
        }
    }
    CloseHandle(p);
    reply->error[_countof(reply->error) - 1] = 0;
    reply->sha256[_countof(reply->sha256) - 1] = 0;
    reply->evidence[_countof(reply->evidence) - 1] = 0;
    reply->contentType[sizeof(reply->contentType) - 1] = 0;
    return ok;
}

const char* Reason(int status)
{
    switch (status) {
    case 200: return "OK";
    case 204: return "No Content";
    case 206: return "Partial Content";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 304: return "Not Modified";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 410: return "Gone";
    case 429: return "Too Many Requests";
    case 500: return "Internal Server Error";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    default: return "Status";
    }
}

void ServeHttp(Conn& c, const Mapping& m, std::string data, bool https = false)
{
    // read until end of headers
    while (data.find("\r\n\r\n") == std::string::npos && data.size() < 64 * 1024) {
        char buf[4096];
        int n = c.Recv(buf, sizeof(buf));
        if (n <= 0)
            break;
        data.append(buf, n);
    }
    const size_t hdrEnd = data.find("\r\n\r\n");
    const std::string head = data.substr(0, hdrEnd == std::string::npos ? data.size() : hdrEnd);
    std::string body = hdrEnd == std::string::npos ? std::string() : data.substr(hdrEnd + 4);
    const size_t contentLength = (size_t)atoll(HeaderValue(head, "content-length").c_str());
    while (body.size() < contentLength && body.size() < 1024 * 1024) {
        char buf[8192];
        int n = c.Recv(buf, sizeof(buf));
        if (n <= 0)
            break;
        body.append(buf, n);
    }

    const size_t sp1 = head.find(' '), sp2 = head.find(' ', sp1 + 1);
    const std::string method = head.substr(0, sp1);
    std::string path = sp2 == std::string::npos ? "/" : head.substr(sp1 + 1, sp2 - sp1 - 1);
    std::string pathOnly = path.substr(0, path.find('?'));
    const std::string host = HeaderValue(head, "host");
    const std::string agent = HeaderValue(head, "user-agent");

    std::wstring text = Widen(method) + (https ? L" https://" : L" http://") + Widen(host.empty() ? "?" : host) + Widen(path);
    if (!agent.empty())
        text += L"  UA=\"" + Widen(agent) + L"\"";
    if (!body.empty())
        text += L"  body(" + std::to_wstring(body.size()) + L")=\"" + Printable(body.data(), body.size(), 160) + L"\"";

    // A file download: the real file, fetched by the controller.
    std::wstring fetchNote;
    if (IsFileDownload(method, host, path) && !host.empty()) {
        const std::wstring url = (https ? L"https://" : L"http://") + Widen(host) + Widen(path);
        WbFetchReply fr{};
        std::string real;
        if (FetchReal(m, method, url, agent, HeaderValue(head, "accept"), &fr, &real) && fr.status) {
            std::string reply = "HTTP/1.1 " + std::to_string(fr.status) + " " + Reason(fr.status) + "\r\nServer: nginx\r\n";
            if (fr.contentType[0])
                reply += std::string("Content-Type: ") + fr.contentType + "\r\n";
            reply += "Content-Length: " + std::to_string(method == "HEAD" ? fr.length : real.size()) + "\r\nConnection: close\r\n\r\n";
            c.Send(reply + (method == "HEAD" ? std::string() : real));
            text += L"  -> " + std::to_wstring(fr.status) + L" real download (" + std::to_wstring(real.size()) + L" bytes";
            if (fr.sha256[0])
                text += std::wstring(L", sha256 ") + fr.sha256 + L" -> " + fr.evidence;
            text += L", fetched by the controller outside the sandbox)";
            Log(m, "FakeNet.HTTP", text, WB_F_MODIFIED | WB_F_EVIDENCE);
            return;
        }
        fetchNote = std::wstring(L"  [real download failed: ") + (fr.error[0] ? fr.error : L"controller unreachable") +
                    L" - simulated instead]";
    }

    // Pick a plausible answer for what the client asked for.
    std::string type = "text/html", content;
    const char* served = "html page";
    if (EndsWithI(pathOnly, ".exe") || EndsWithI(pathOnly, ".dll") || EndsWithI(pathOnly, ".scr") ||
        EndsWithI(pathOnly, ".bin") || EndsWithI(pathOnly, ".dat") || EndsWithI(pathOnly, ".msi")) {
        type = "application/octet-stream";
        content.assign(g_payload.begin(), g_payload.end());
        served = "WinBox stand-in executable";
    } else if (EndsWithI(pathOnly, ".ps1") || EndsWithI(pathOnly, ".bat") || EndsWithI(pathOnly, ".cmd") ||
               EndsWithI(pathOnly, ".vbs") || EndsWithI(pathOnly, ".js")) {
        type = "text/plain";
        content = EndsWithI(pathOnly, ".vbs") ? "WScript.Echo \"WinBox stand-in script\"\r\n"
                  : EndsWithI(pathOnly, ".js") ? "WScript.Echo(\"WinBox stand-in script\");\r\n"
                                                 : "echo WinBox stand-in script\r\n";
        served = "stand-in script";
    } else if (EndsWithI(pathOnly, ".json") || HeaderValue(head, "accept").find("json") != std::string::npos) {
        type = "application/json";
        content = "{\"status\":\"ok\"}";
        served = "json";
    } else if (EndsWithI(pathOnly, ".txt")) {
        type = "text/plain";
        content = "ok\r\n";
        served = "text";
    } else {
        content = "<html><head><title>OK</title></head><body>OK</body></html>";
    }
    if (method == "HEAD")
        content.clear();

    std::string reply = "HTTP/1.1 200 OK\r\nServer: Apache\r\nContent-Type: " + type +
                        "\r\nContent-Length: " + std::to_string(method == "HEAD" ? 0 : content.size()) +
                        "\r\nConnection: close\r\n\r\n" + content;
    c.Send(reply);
    text += L"  -> 200 " + Widen(served) + L" (" + std::to_wstring(content.size()) + L" bytes)" + fetchNote;
    Log(m, "FakeNet.HTTP", text);
}

// ===================================================================== TLS

std::wstring TlsSni(const std::string& d)
{
    // record(5) handshake(4) version(2) random(32) session_id(1+n) ciphers(2+n) comp(1+n) ext(2+..)
    size_t p = 5 + 4 + 2 + 32;
    auto u8 = [&](size_t at) { return at < d.size() ? (unsigned char)d[at] : 0u; };
    auto u16 = [&](size_t at) { return (u8(at) << 8) | u8(at + 1); };
    if (p >= d.size()) return {};
    p += 1 + u8(p);
    p += 2 + u16(p);
    p += 1 + u8(p);
    const size_t extEnd = p + 2 + u16(p);
    p += 2;
    while (p + 4 <= extEnd && p + 4 <= d.size()) {
        const unsigned type = u16(p), len = u16(p + 2);
        if (type == 0 && p + 9 <= d.size()) {  // server_name: list(2) type(1) len(2) name
            const unsigned nameLen = u16(p + 7);
            if (p + 9 + nameLen <= d.size())
                return Widen(d.substr(p + 9, nameLen));
        }
        p += 4 + len;
    }
    return {};
}

// JA3 of a ClientHello (record included): MD5 of "version,ciphers,extensions,groups,point formats"
// with GREASE values left out - a fingerprint of the client's TLS library (and often of the family).
std::wstring Ja3(const std::string& d)
{
    auto u8 = [&](size_t at) { return at < d.size() ? (unsigned)(unsigned char)d[at] : 0u; };
    auto u16 = [&](size_t at) { return (u8(at) << 8) | u8(at + 1); };
    auto grease = [](unsigned v) { return (v & 0x0F0F) == 0x0A0A && (v >> 8) == (v & 0xFF); };
    if (d.size() < 5 + 4 + 2 + 32 + 1 || u8(5) != 1)
        return L"";
    size_t p = 9;
    std::string s = std::to_string(u16(p)) + ",";
    p += 2 + 32;
    p += 1 + u8(p);
    const size_t cEnd = p + 2 + u16(p);
    bool first = true;
    for (size_t i = p + 2; i + 1 < cEnd && i + 1 < d.size(); i += 2)
        if (!grease(u16(i)))
            s += (first ? "" : "-") + std::to_string(u16(i)), first = false;
    p = cEnd;
    p += 1 + u8(p);
    std::string ext, groups, formats;
    if (p + 2 <= d.size()) {
        const size_t end = p + 2 + u16(p);
        for (size_t e = p + 2; e + 4 <= end && e + 4 <= d.size();) {
            const unsigned type = u16(e), len = u16(e + 2);
            if (!grease(type))
                ext += (ext.empty() ? "" : "-") + std::to_string(type);
            if (type == 10)
                for (size_t i = e + 6; i + 1 < e + 6 + u16(e + 4) && i + 1 < d.size(); i += 2)
                    if (!grease(u16(i)))
                        groups += (groups.empty() ? "" : "-") + std::to_string(u16(i));
            if (type == 11)
                for (size_t i = e + 5; i < e + 5 + u8(e + 4) && i < d.size(); ++i)
                    formats += (formats.empty() ? "" : "-") + std::to_string(u8(i));
            e += 4 + len;
        }
    }
    s += "," + ext + "," + groups + "," + formats;
    BYTE md5[16];
    if (BCryptHash(BCRYPT_MD5_ALG_HANDLE, nullptr, 0, (PUCHAR)s.data(), (ULONG)s.size(), md5, sizeof(md5)) < 0)
        return L"";
    wchar_t hex[33];
    for (int i = 0; i < 16; ++i)
        swprintf_s(hex + i * 2, 3, L"%02x", md5[i]);
    return hex;
}

// ===================================================================== SMTP
//
// Stealers send what they took by mail, logging in to their operators' mailbox: a real SMTP
// dialogue lets them get that far - EHLO, STARTTLS (terminated here like any TLS), AUTH LOGIN /
// PLAIN, MAIL / RCPT / DATA - and the account they use (an IOC, often the operators' own) is
// recorded with the message's sender, recipients, subject and attachment names.

std::string B64Decode(const std::string& s)
{
    DWORD n = 0;
    if (!CryptStringToBinaryA(s.c_str(), (DWORD)s.size(), CRYPT_STRING_BASE64, nullptr, &n, nullptr, nullptr))
        return {};
    std::string out(n, '\0');
    CryptStringToBinaryA(s.c_str(), (DWORD)s.size(), CRYPT_STRING_BASE64, (BYTE*)out.data(), &n, nullptr, nullptr);
    out.resize(n);
    return out;
}

std::string Upper(std::string s)
{
    for (char& ch : s)
        ch = (char)toupper((unsigned char)ch);
    return s;
}

// One line (CRLF removed) from the connection; false at the end of the connection.
bool ReadLine(Conn& c, std::string& pending, std::string* line)
{
    for (;;) {
        const size_t nl = pending.find('\n');
        if (nl != std::string::npos) {
            *line = pending.substr(0, nl);
            if (!line->empty() && line->back() == '\r')
                line->pop_back();
            pending.erase(0, nl + 1);
            return true;
        }
        if (pending.size() > 1024 * 1024)
            return false;
        char buf[8192];
        const int n = c.Recv(buf, sizeof(buf));
        if (n <= 0)
            return false;
        pending.append(buf, (size_t)n);
    }
}

void ServeSmtp(Conn& c, const Mapping& m, std::string pending, bool greeted)
{
    if (!greeted)
        c.Send("220 mail.example.com ESMTP ready\r\n");
    std::wstring account, password, from, subject;
    std::vector<std::wstring> to, attachments;
    size_t messageBytes = 0, messages = 0;
    bool starttls = false;
    std::unique_ptr<TlsServer> tls;
    std::string line;
    auto quoted = [](const std::string& s) { return Widen(s.substr(0, 200)); };
    while (ReadLine(c, pending, &line)) {
        const std::string up = Upper(line);
        if (up.rfind("EHLO", 0) == 0) {
            c.Send(std::string("250-mail.example.com Hello\r\n250-SIZE 52428800\r\n250-8BITMIME\r\n") +
                   (c.tls ? "" : "250-STARTTLS\r\n") + "250 AUTH LOGIN PLAIN\r\n");
        } else if (up.rfind("HELO", 0) == 0) {
            c.Send("250 mail.example.com\r\n");
        } else if (up == "STARTTLS" && !c.tls && g_tlsReady) {
            c.Send("220 2.0.0 Ready to start TLS\r\n");
            tls = std::make_unique<TlsServer>();
            tls->rawRecv = [&c](char* b, int l) { return c.RawRecv(b, l); };
            tls->rawSend = [&c](const std::string& d) { c.RawSend(d); };
            std::wstring sni, problem;
            if (!tls->Handshake(pending, &sni, &problem)) {
                Log(m, "FakeNet.SMTP", L"STARTTLS failed: " + problem);
                return;
            }
            pending.clear();
            c.tls = tls.get();
            starttls = true;
        } else if (up.rfind("AUTH LOGIN", 0) == 0) {
            std::string u = line.size() > 11 ? line.substr(11) : "";
            if (u.empty()) {
                c.Send("334 VXNlcm5hbWU6\r\n");  // "Username:"
                if (!ReadLine(c, pending, &u))
                    break;
            }
            std::string p;
            c.Send("334 UGFzc3dvcmQ6\r\n");  // "Password:"
            if (!ReadLine(c, pending, &p))
                break;
            account = quoted(B64Decode(u));
            password = quoted(B64Decode(p));
            c.Send("235 2.7.0 Authentication successful\r\n");
        } else if (up.rfind("AUTH PLAIN", 0) == 0) {
            std::string b = line.size() > 11 ? line.substr(11) : "";
            if (b.empty()) {
                c.Send("334 \r\n");
                if (!ReadLine(c, pending, &b))
                    break;
            }
            const std::string plain = B64Decode(b);  // authzid \0 user \0 password
            const size_t z1 = plain.find('\0'), z2 = z1 == std::string::npos ? std::string::npos : plain.find('\0', z1 + 1);
            if (z2 != std::string::npos) {
                account = quoted(plain.substr(z1 + 1, z2 - z1 - 1));
                password = quoted(plain.substr(z2 + 1));
            }
            c.Send("235 2.7.0 Authentication successful\r\n");
        } else if (up.rfind("MAIL FROM:", 0) == 0) {
            from = quoted(line.substr(10));
            c.Send("250 2.1.0 OK\r\n");
        } else if (up.rfind("RCPT TO:", 0) == 0) {
            if (to.size() < 20)
                to.push_back(quoted(line.substr(8)));
            c.Send("250 2.1.5 OK\r\n");
        } else if (up == "DATA") {
            c.Send("354 End data with <CR><LF>.<CR><LF>\r\n");
            std::string body;
            while (ReadLine(c, pending, &line) && line != ".") {
                body += line + "\n";
                if (body.size() > 64u << 20)
                    break;
            }
            ++messages;
            messageBytes += body.size();
            const std::string low = [&] {
                std::string s = body;
                for (char& ch : s)
                    ch = (char)tolower((unsigned char)ch);
                return s;
            }();
            const size_t sp = low.rfind("subject:", 0) == 0 ? 0 : low.find("\nsubject:");
            if (sp != std::string::npos && subject.empty()) {
                const size_t at = low.find(':', sp) + 1;
                std::string sub = body.substr(at, body.find('\n', at) - at);
                while (!sub.empty() && (sub.front() == ' ' || sub.front() == '\t'))
                    sub.erase(0, 1);
                subject = quoted(sub);
            }
            // attachment names: Content-Disposition filename= (most clients), Content-Type name= (.NET)
            for (const char* key : {"filename=", "; name="})
                for (size_t p = 0; (p = low.find(key, p)) != std::string::npos && attachments.size() < 20; p += strlen(key)) {
                    const size_t v = p + strlen(key);
                    std::string name = body.substr(v, body.find_first_of("\r\n;", v) - v);
                    if (!name.empty() && name.front() == '"')
                        name = name.substr(1, name.find('"', 1) == std::string::npos ? std::string::npos : name.find('"', 1) - 1);
                    const std::wstring w = quoted(name);
                    if (!w.empty() && std::find(attachments.begin(), attachments.end(), w) == attachments.end())
                        attachments.push_back(w);
                }
            c.Send("250 2.0.0 OK queued\r\n");
        } else if (up == "QUIT") {
            c.Send("221 2.0.0 Bye\r\n");
            break;
        } else {
            c.Send("250 OK\r\n");  // RSET, NOOP, anything else
        }
    }
    std::wstring text = starttls ? L"STARTTLS" : (c.tls ? L"TLS" : L"plaintext");
    if (!account.empty())
        text += L"  AUTH user=" + account + L" password=" + password;
    if (!from.empty())
        text += L"  FROM " + from;
    for (const auto& t : to)
        text += L"  TO " + t;
    if (messages)
        text += L"  " + std::to_wstring(messages) + L" message(s), " + std::to_wstring(messageBytes) + L" bytes";
    if (!subject.empty())
        text += L"  subject=\"" + subject + L"\"";
    for (const auto& a : attachments)
        text += L"  attachment=\"" + a + L"\"";
    Log(m, "FakeNet.SMTP", text, account.empty() && !messages ? WB_F_MODIFIED : WB_F_MODIFIED | WB_F_SUSPICIOUS);
}

// ===================================================================== TCP

void ServeTcp(SOCKET s, int kind, int index, uint16_t clientPort)
{
    const Mapping m = WaitMapping(kind, index);
    DWORD timeout = 4000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));
    TcpTrace trace(m, clientPort);
    Conn c{s, &trace};

    // Server-speaks-first protocols get a greeting.
    const char* banner = nullptr;
    switch (m.port) {
    case 21: banner = "220 FTP server ready\r\n"; break;
    case 25: case 587: case 2525:  // SMTP has its own dialogue
        ServeSmtp(c, m, std::string(), false);
        closesocket(s);
        return;
    case 110: banner = "+OK POP3 ready\r\n"; break;
    case 143: banner = "* OK IMAP4rev1 ready\r\n"; break;
    case 6667: banner = ":irc.example.com NOTICE * :*** Looking up your hostname\r\n"; break;
    }
    if (banner)
        c.Send(banner);

    char buf[8192];
    int n = c.Recv(buf, sizeof(buf));
    if (n <= 0) {
        Log(m, "FakeNet.TCP", L"connected, client sent nothing");
        closesocket(s);
        return;
    }
    std::string first(buf, n);
    static const char* const kMethods[] = {"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "};
    for (const char* meth : kMethods)
        if (first.rfind(meth, 0) == 0) {
            ServeHttp(c, m, first);
            closesocket(s);
            return;
        }
    if (n >= 6 && (unsigned char)first[0] == 0x16 && first[1] == 0x03) {
        // TLS: terminated here, so the simulated server sees (and answers) the plaintext
        TlsServer tls;
        tls.rawRecv = [&c](char* b, int l) { return c.RawRecv(b, l); };
        tls.rawSend = [&c](const std::string& d) { c.RawSend(d); };
        std::wstring sni = TlsSni(first), problem = L"TLS server unavailable";
        const std::wstring ja3 = Ja3(first), ja3Text = ja3.empty() ? std::wstring() : L" JA3=" + ja3;
        if (!g_tlsReady || !tls.Handshake(first, &sni, &problem)) {
            Log(m, "FakeNet.TLS", L"ClientHello SNI=" + (sni.empty() ? std::wstring(L"<none>") : sni) + ja3Text + L" - not terminated: " + problem);
            closesocket(s);
            return;
        }
        c.tls = &tls;
        Log(m, "FakeNet.TLS", L"SNI=" + (sni.empty() ? std::wstring(L"<none>") : sni) + ja3Text + L" - handshake completed (" + tls.Negotiated() +
                                  L"), TLS terminated");
        if (m.port == 465) {  // SMTP over implicit TLS: the server speaks first
            ServeSmtp(c, m, std::string(), false);
            closesocket(s);
            return;
        }
        char pbuf[8192];
        const int pn = c.Recv(pbuf, sizeof(pbuf));
        if (pn > 0) {
            const std::string plain(pbuf, (size_t)pn);
            bool http = false;
            for (const char* meth : kMethods)
                http |= plain.rfind(meth, 0) == 0;
            if (http)
                ServeHttp(c, m, plain, true);
            else
                Log(m, "FakeNet.TLS", L"inside TLS: " + std::to_wstring(pn) + L" bytes: \"" + Printable(plain.data(), plain.size(), 160) + L"\"");
        }
        closesocket(s);
        return;
    }

    // Line protocols (FTP, POP3, IMAP, IRC): acknowledge every line so clients keep talking; log all of it.
    std::string all = first;
    for (int rounds = 0; rounds < 64 && all.size() < 64 * 1024; ++rounds) {
        if (banner) {
            c.Send(m.port == 110 ? "+OK\r\n" : m.port == 21 ? "230 OK\r\n" : "OK\r\n");
        }
        n = c.Recv(buf, sizeof(buf));
        if (n <= 0)
            break;
        first.assign(buf, n);
        all.append(buf, n);
    }
    Log(m, "FakeNet.TCP", std::to_wstring(all.size()) + L" bytes: \"" + Printable(all.data(), all.size(), 300) + L"\"");
    closesocket(s);
}

// ===================================================================== UDP / DNS

std::string DnsAnswer(const char* q, int n, std::wstring* name)
{
    if (n < 12)
        return {};
    std::string qname;
    int p = 12;
    while (p < n && q[p]) {
        int len = (unsigned char)q[p];
        if (len > 63 || p + 1 + len > n)
            return {};
        if (!qname.empty())
            qname += '.';
        qname.append(q + p + 1, len);
        p += 1 + len;
    }
    if (p + 5 > n)
        return {};
    const int qend = p + 5;  // zero byte + type + class
    const unsigned qtype = ((unsigned char)q[p + 1] << 8) | (unsigned char)q[p + 2];
    *name = Widen(qname);

    std::string r(q, qend);
    r[4] = 0; r[5] = 1;                       // QDCOUNT
    r[8] = r[9] = r[10] = r[11] = 0;
    if (!g_resolveAll && WbLooksRandomName(name->c_str())) {  // same policy as the sensor's resolver hooks
        r[2] = '\x81';
        r[3] = '\x83';                    // RA, NXDOMAIN
        r[6] = r[7] = 0;
        return r;
    }
    r[2] = '\x81';  // QR, RD
    r[3] = '\x80';  // RA, NOERROR
    r[6] = 0; r[7] = qtype == 1 ? 1 : 0;      // ANCOUNT (A only)
    if (qtype == 1) {
        uint8_t ip[4];
        WbFakeIpForName(name->c_str(), ip);
        const char ans[] = {'\xC0', 0x0C, 0, 1, 0, 1, 0, 0, 1, 0x2C, 0, 4};  // ptr, A, IN, TTL 300, len 4
        r.append(ans, sizeof(ans));
        r.append((const char*)ip, 4);
    }
    return r;
}

void TraceUdp(const Mapping& m, uint16_t clientPort, bool fromClient, const char* d, size_t n)
{
    const bool v6 = m.family == AF_INET6 && memcmp(m.addr, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12) != 0;
    const uint8_t* server = v6 ? m.addr : (m.family == AF_INET ? m.addr : m.addr + 12);
    const uint8_t* client = v6 ? kClient6 : kClient4;
    if (fromClient)
        g_pcap.Packet(v6, client, server, clientPort, m.port, false, 0, 0, 0, d, n);
    else
        g_pcap.Packet(v6, server, client, m.port, clientPort, false, 0, 0, 0, d, n);
}

void ServeUdp(int kind, int index)
{
    char buf[2048];
    sockaddr_storage from{};
    int fromLen = sizeof(from);
    int n = recvfrom(g_socks[kind][index], buf, sizeof(buf), 0, (sockaddr*)&from, &fromLen);
    if (n <= 0)
        return;
    const Mapping m = WaitMapping(kind, index);
    const uint16_t cport = ntohs(from.ss_family == AF_INET6 ? ((sockaddr_in6*)&from)->sin6_port : ((sockaddr_in*)&from)->sin_port);
    TraceUdp(m, cport, true, buf, (size_t)n);
    if (m.port == 53) {
        std::wstring name;
        std::string reply = DnsAnswer(buf, n, &name);
        if (!reply.empty()) {
            sendto(g_socks[kind][index], reply.data(), (int)reply.size(), 0, (sockaddr*)&from, fromLen);
            TraceUdp(m, cport, false, reply.data(), reply.size());
            if ((unsigned char)reply[3] == 0x83) {
                Log(m, "FakeNet.DNS", L"query " + name + L" -> NXDOMAIN (random-looking name)");
            } else {
                uint8_t ip[4];
                WbFakeIpForName(name.c_str(), ip);
                wchar_t ipText[32];
                swprintf_s(ipText, L"%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
                Log(m, "FakeNet.DNS", L"query " + name + L" -> " + ipText);
            }
            return;
        }
    }
    Log(m, "FakeNet.UDP", std::to_wstring(n) + L" bytes: \"" + Printable(buf, (size_t)n) + L"\"");
}

// ===================================================================== control channel

void ControlLoop(HANDLE pipe)
{
    for (;;) {
        WbFakeNetMap msg{};
        DWORD n = 0;
        if (!ReadFile(pipe, &msg, sizeof(msg), &n, nullptr))
            break;
        if (n != sizeof(msg) || msg.h.kind != WB_MSG_FAKENET_MAP || msg.kind >= WB_FN_KINDS || msg.index >= WB_FAKENET_POOL)
            continue;
        msg.host[_countof(msg.host) - 1] = 0;
        Mapping m;
        m.valid = true;
        m.requesterPid = msg.requesterPid;
        m.family = msg.family;
        m.port = msg.port;
        memcpy(m.addr, msg.addr, sizeof(m.addr));
        m.host = msg.host;
        std::lock_guard<std::mutex> lock(g_mapMu);
        g_map[msg.kind][msg.index] = m;
    }
    ExitProcess(0);  // controller gone: the session is over
}

void LoadPayload()
{
    wchar_t path[MAX_PATH];
    GetModuleFileNameW(nullptr, path, MAX_PATH);
    std::wstring p = path;
    p = p.substr(0, p.find_last_of(L'\\')) + L"\\winbox_fakepayload.exe";
    FILE* f = nullptr;
    if (_wfopen_s(&f, p.c_str(), L"rb") == 0 && f) {
        char buf[65536];
        size_t n;
        while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
            g_payload.insert(g_payload.end(), buf, buf + n);
        fclose(f);
    }
    if (g_payload.empty()) {
        const char mz[] = "MZ WinBox stand-in payload";
        g_payload.assign(mz, mz + sizeof(mz) - 1);
    }
}

}  // namespace

int wmain(int argc, wchar_t** argv)
{
    for (int i = 1; i < argc; ++i) {
        if (wcscmp(argv[i], L"--resolve-all") == 0)
            g_resolveAll = true;
        else if (i + 1 >= argc)
            break;
        else if (wcscmp(argv[i], L"--pipe") == 0)
            g_pipeName = argv[++i];
        else if (wcscmp(argv[i], L"--net-dir") == 0)
            g_netDir = argv[++i];
    }
    if (g_pipeName.empty())
        return 2;

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        return 1;
    LoadPayload();
    if (!g_netDir.empty())
        g_pcap.Open(g_netDir + L"\\traffic.pcap");

    WbFakeNetHello hello{};
    hello.h = {sizeof(hello), WB_MSG_FAKENET_HELLO, WB_PROTOCOL_VERSION};
    hello.pid = GetCurrentProcessId();
    g_tlsReady = TlsServer::Init(hello.tlsKeyId);
    if (!g_tlsReady)
        memset(hello.tlsKeyId, 0, sizeof(hello.tlsKeyId));
    for (int kind = 0; kind < WB_FN_KINDS; ++kind) {
        const bool v6 = kind == WB_FN_TCP6 || kind == WB_FN_UDP6;
        const bool udp = kind == WB_FN_UDP4 || kind == WB_FN_UDP6;
        for (int i = 0; i < WB_FAKENET_POOL; ++i) {
            g_socks[kind][i] = INVALID_SOCKET;
            SOCKET s = socket(v6 ? AF_INET6 : AF_INET, udp ? SOCK_DGRAM : SOCK_STREAM, udp ? IPPROTO_UDP : IPPROTO_TCP);
            if (s == INVALID_SOCKET)
                continue;
            sockaddr_storage a{};
            int len;
            if (v6) {
                auto* a6 = (sockaddr_in6*)&a;
                a6->sin6_family = AF_INET6;
                a6->sin6_addr = in6addr_loopback;
                len = sizeof(*a6);
            } else {
                auto* a4 = (sockaddr_in*)&a;
                a4->sin_family = AF_INET;
                a4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                len = sizeof(*a4);
            }
            if (bind(s, (sockaddr*)&a, len) || (!udp && listen(s, SOMAXCONN))) {
                closesocket(s);
                continue;
            }
            getsockname(s, (sockaddr*)&a, &len);
            hello.ports[kind][i] = ntohs(v6 ? ((sockaddr_in6*)&a)->sin6_port : ((sockaddr_in*)&a)->sin_port);
            g_socks[kind][i] = s;
        }
    }

    g_logPipe = ConnectPipe();
    HANDLE ctrl = ConnectPipe();
    if (g_logPipe == INVALID_HANDLE_VALUE || ctrl == INVALID_HANDLE_VALUE)
        return 2;
    DWORD w;
    WbHeader ctrlHello{sizeof(WbHeader), WB_MSG_FAKENET_CTRL, WB_PROTOCOL_VERSION};
    WriteFile(ctrl, &ctrlHello, sizeof(ctrlHello), &w, nullptr);
    std::thread(ControlLoop, ctrl).detach();
    WriteFile(g_logPipe, &hello, sizeof(hello), &w, nullptr);

    for (;;) {
        fd_set readable;
        FD_ZERO(&readable);
        for (int kind = 0; kind < WB_FN_KINDS; ++kind)
            for (int i = 0; i < WB_FAKENET_POOL; ++i)
                if (g_socks[kind][i] != INVALID_SOCKET)
                    FD_SET(g_socks[kind][i], &readable);
        timeval tv{1, 0};
        if (select(0, &readable, nullptr, nullptr, &tv) <= 0)
            continue;
        for (int kind = 0; kind < WB_FN_KINDS; ++kind) {
            for (int i = 0; i < WB_FAKENET_POOL; ++i) {
                SOCKET s = g_socks[kind][i];
                if (s == INVALID_SOCKET || !FD_ISSET(s, &readable))
                    continue;
                if (kind == WB_FN_UDP4 || kind == WB_FN_UDP6) {
                    ServeUdp(kind, i);
                } else {
                    sockaddr_storage peer{};
                    int plen = sizeof(peer);
                    SOCKET c = accept(s, (sockaddr*)&peer, &plen);
                    const uint16_t cport = ntohs(peer.ss_family == AF_INET6 ? ((sockaddr_in6*)&peer)->sin6_port
                                                                            : ((sockaddr_in*)&peer)->sin_port);
                    if (c != INVALID_SOCKET)
                        std::thread(ServeTcp, c, kind, i, cport).detach();
                }
            }
        }
    }
}
