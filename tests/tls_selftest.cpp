// tls_selftest.cpp - the fake internet's TLS server against real TLS clients, on loopback.
//
//   tls_selftest <port> <connections>
//
// Listens on 127.0.0.1:<port>, terminates <connections> TLS connections with fakenet's
// TlsServer, answers each HTTP request with "tls-ok <what was negotiated>" and prints one line
// per connection: "conn N: <negotiated> | <problem>". run_tests.ps1 connects with Schannel
// (.NET, TLS 1.2 and 1.3) and, when present, OpenSSL (Python) with every suite / curve.
#include <winsock2.h>
#include <ws2tcpip.h>
#include "../fakenet/tls.h"
#include <stdio.h>
#include <stdlib.h>
#include <string>

#pragma comment(lib, "ws2_32.lib")

int main(int argc, char** argv)
{
    if (argc < 3)
        return 2;
    const int port = atoi(argv[1]), count = atoi(argv[2]);
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    BYTE keyId[20];
    if (!TlsServer::Init(keyId)) {
        printf("init failed\n");
        return 1;
    }
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons((u_short)port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(ls, (sockaddr*)&a, sizeof(a)) != 0 || listen(ls, 8) != 0) {
        printf("listen failed\n");
        return 1;
    }
    printf("listening\n");
    fflush(stdout);
    for (int i = 1; i <= count; ++i) {
        SOCKET s = accept(ls, nullptr, nullptr);
        if (s == INVALID_SOCKET)
            break;
        DWORD timeout = 10000;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));
        TlsServer tls;
        tls.rawRecv = [s](char* b, int n) { return recv(s, b, n, 0); };
        tls.rawSend = [s](const std::string& d) { send(s, d.data(), (int)d.size(), 0); };
        std::wstring sni, problem;
        if (tls.Handshake("", &sni, &problem)) {
            char req[4096];
            const int n = tls.Read(req, sizeof(req));
            const std::wstring w = tls.Negotiated();
            std::string what;
            for (wchar_t c : w)
                what += (char)c;  // ASCII
            const std::string body = "tls-ok " + what;
            tls.Write("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " + std::to_string(body.size()) +
                      "\r\nConnection: close\r\n\r\n" + body);
            printf("conn %d: %s | request %d bytes\n", i, what.c_str(), n);
        } else {
            printf("conn %d: failed | %ls\n", i, problem.c_str());
        }
        fflush(stdout);
        shutdown(s, SD_SEND);
        closesocket(s);
    }
    closesocket(ls);
    return 0;
}
