// behavior_sample.cpp - harmless program that performs the kinds of operations WinBox detects.
// Everything it creates is removed again. Run:  winbox --same-console behavior_sample.exe
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>

#pragma comment(lib, "ws2_32.lib")

static void Step(const char* s) { printf("[sample] %s\n", s); }

int main()
{
    Step("file: drop a file with a PE header, rename it, delete it");
    wchar_t dir[MAX_PATH], path[MAX_PATH], renamed[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    swprintf_s(path, L"%lswinbox_sample.bin", dir);
    swprintf_s(renamed, L"%lswinbox_sample_renamed.bin", dir);
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    if (f != INVALID_HANDLE_VALUE) {
        const char data[] = "MZ\x90\x00 fake PE header written by the WinBox sample";
        DWORD w;
        WriteFile(f, data, sizeof(data), &w, nullptr);
        CloseHandle(f);
    }
    MoveFileExW(path, renamed, MOVEFILE_REPLACE_EXISTING);
    DeleteFileW(renamed);

    Step("registry: create key, set values, delete it");
    HKEY key;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\WinBoxSample", 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &key, nullptr) == ERROR_SUCCESS) {
        const wchar_t text[] = L"C:\\fake\\payload.exe";
        RegSetValueExW(key, L"Payload", 0, REG_SZ, (const BYTE*)text, sizeof(text));
        DWORD v = 1337;
        RegSetValueExW(key, L"Counter", 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
        RegCloseKey(key);
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\WinBoxSample");
    }

    Step("vm checks: look for VirtualBox artifacts");
    GetFileAttributesW(L"C:\\Windows\\System32\\drivers\\VBoxGuest.sys");
    HKEY vm;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Oracle\\VirtualBox Guest Additions", 0, KEY_READ, &vm) == ERROR_SUCCESS)
        RegCloseKey(vm);

    Step("anti-debug: CheckRemoteDebuggerPresent");
    BOOL dbg = FALSE;
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &dbg);

    Step("mutex: named infection marker");
    HANDLE mtx = CreateMutexW(nullptr, FALSE, L"Local\\WinBoxSampleMarker");

    Step("memory: RWX allocation + shellcode that calls Sleep(600)");
    BYTE* code = (BYTE*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (code) {
        // sub rsp,28h ; mov ecx,600 ; mov rax,&Sleep ; call rax ; add rsp,28h ; ret
        BYTE stub[] = {0x48, 0x83, 0xEC, 0x28, 0xB9, 0x58, 0x02, 0x00, 0x00, 0x48, 0xB8,
                       0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD0, 0x48, 0x83, 0xC4, 0x28, 0xC3};
        void* sleepFn = (void*)&Sleep;
        memcpy(stub + 11, &sleepFn, sizeof(sleepFn));
        memcpy(code, stub, sizeof(stub));
        ((void (*)())code)();
        VirtualFree(code, 0, MEM_RELEASE);
    }

    Step("evasion: long sleep (try --sleep-cap 100)");
    Sleep(3000);

    Step("network: TCP connect to 127.0.0.1:9 (expected to be refused)");
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(9);
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        connect(s, (sockaddr*)&addr, sizeof(addr));
        closesocket(s);

        // Outbound: 192.0.2.1 is TEST-NET-1 (RFC 5737), never routed - nothing leaves the host.
        Step("network: TCP connect to 192.0.2.1:80 and UDP sendto 192.0.2.1:53 (try --net loopback)");
        sockaddr_in out{};
        out.sin_family = AF_INET;
        inet_pton(AF_INET, "192.0.2.1", &out.sin_addr);
        out.sin_port = htons(80);
        SOCKET t = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        u_long nonBlocking = 1;
        ioctlsocket(t, FIONBIO, &nonBlocking);
        int rc = connect(t, (sockaddr*)&out, sizeof(out));
        printf("[sample]   connect -> %d (WSA error %d)\n", rc, rc ? WSAGetLastError() : 0);
        closesocket(t);
        SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        out.sin_port = htons(53);
        const char query[] = "winbox-test";
        rc = sendto(u, query, sizeof(query), 0, (sockaddr*)&out, sizeof(out));
        printf("[sample]   sendto  -> %d (WSA error %d)\n", rc, rc < 0 ? WSAGetLastError() : 0);
        closesocket(u);
        WSACleanup();
    }

    Step("process: spawn a child (cmd /c echo) and open it");
    STARTUPINFOW si{sizeof(si)};
    PROCESS_INFORMATION pi{};
    wchar_t cmd[] = L"cmd.exe /c echo hello from the child";
    if (CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pi.dwProcessId);
        if (h)
            CloseHandle(h);
        WaitForSingleObject(pi.hProcess, 10000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    if (mtx)
        CloseHandle(mtx);
    Step("done");
    return 0;
}
