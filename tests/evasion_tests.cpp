// evasion_tests.cpp - harmless implementations of evasion and spyware techniques, one per test,
// so every WinBox detection can be checked end to end:
//
//   winbox --same-console --sleep-cap 100 build\bin\evasion_tests.exe
//
// Nothing here is harmful: syscalls use valid, side-effect-free services, patches are made
// writable and restored without changing a byte, hooks are removed immediately, network
// destinations are reserved names, and screen capture copies one pixel into memory.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <amsi.h>
#include <stdio.h>
#include <string.h>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "ntdll.lib")

static int g_tlsCallbackRan = 0;
static DWORD g_tlsThread = 0;

// ---- TLS callback: runs during process initialisation, before main (classic anti-analysis spot)
static void NTAPI TlsCallback(PVOID, DWORD reason, PVOID)
{
    if (reason != DLL_PROCESS_ATTACH)
        return;
    g_tlsCallbackRan = 1;
    g_tlsThread = GetCurrentThreadId();
    // a debugger check from the TLS callback: visible only if the sensor is already active
    DWORD_PTR port = 0;
    NtQueryInformationProcess(GetCurrentProcess(), (PROCESSINFOCLASS)7 /*ProcessDebugPort*/, &port, sizeof(port), nullptr);
}
#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:g_tlsCallbackPtr")
#pragma const_seg(".CRT$XLB")
extern "C" const PIMAGE_TLS_CALLBACK g_tlsCallbackPtr = TlsCallback;
#pragma const_seg()

static void Step(const char* s) { printf("[evasion] %s\n", s); }

typedef NTSTATUS(NTAPI* NtCompareObjects_t)(HANDLE, HANDLE);

int main()
{
    printf("[evasion] TLS callback ran: %s (thread %lu, main thread %lu)\n", g_tlsCallbackRan ? "yes" : "no", g_tlsThread,
           GetCurrentThreadId());
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");

    // ---------------------------------------------------------------- indirect syscall
    Step("indirect syscall: NtYieldExecution's service number through the syscall instruction of hooked NtClose");
    {
        BYTE* yield = (BYTE*)GetProcAddress(ntdll, "NtYieldExecution");
        BYTE* close = (BYTE*)GetProcAddress(ntdll, "NtClose");
        // The SSN is derived the way SysWhispers2 / FreshyCalls do it, which works even when every
        // stub is hooked: the service number is the index of the Zw* export when sorted by address.
        DWORD ssn = 0xFFFF;
        {
            auto* base = (BYTE*)ntdll;
            auto* nt = (IMAGE_NT_HEADERS64*)(base + ((IMAGE_DOS_HEADER*)base)->e_lfanew);
            auto* exp = (IMAGE_EXPORT_DIRECTORY*)(base + nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
            auto* names = (DWORD*)(base + exp->AddressOfNames);
            auto* ords = (WORD*)(base + exp->AddressOfNameOrdinals);
            auto* funcs = (DWORD*)(base + exp->AddressOfFunctions);
            DWORD target = 0;
            for (DWORD i = 0; i < exp->NumberOfNames; ++i)
                if (strcmp((const char*)(base + names[i]), "ZwYieldExecution") == 0)
                    target = funcs[ords[i]];
            DWORD below = 0;
            for (DWORD i = 0; target && i < exp->NumberOfNames; ++i) {
                const char* n = (const char*)(base + names[i]);
                if (n[0] == 'Z' && n[1] == 'w' && funcs[ords[i]] < target)
                    ++below;
            }
            if (target)
                ssn = below;
        }
        (void)yield;
        BYTE* page = (BYTE*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (page && ssn != 0xFFFF) {
            // mov r10, rcx ; mov eax, ssn ; mov r11, close+0x12 ; jmp r11
            BYTE code[] = {0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x49, 0xBB, 0, 0, 0, 0, 0, 0, 0, 0, 0x41, 0xFF, 0xE3};
            *(DWORD*)(code + 4) = ssn;
            BYTE* target = close + 0x12;
            memcpy(code + 10, &target, sizeof(target));
            memcpy(page, code, sizeof(code));
            DWORD old;
            VirtualProtect(page, 4096, PAGE_EXECUTE_READ, &old);
            LONG st = ((LONG(*)())page)();
            printf("[evasion]   status 0x%08lX\n", (unsigned long)st);
        }
        // page stays allocated on purpose: the exit scan collects it
    }

    // ---------------------------------------------------------------- fresh ntdll copies
    Step("unhooking: open \\KnownDlls\\ntdll.dll and map a clean copy (unmapped again)");
    {
        UNICODE_STRING name;
        RtlInitUnicodeString(&name, L"\\KnownDlls\\ntdll.dll");
        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
        typedef NTSTATUS(NTAPI * NtOpenSection_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
        auto open = (NtOpenSection_t)GetProcAddress(ntdll, "NtOpenSection");
        HANDLE sec = nullptr;
        if (open && open(&sec, SECTION_MAP_READ, &oa) >= 0) {
            void* view = MapViewOfFile(sec, FILE_MAP_READ, 0, 0, 0);
            if (view)
                UnmapViewOfFile(view);
            CloseHandle(sec);
        }
    }
    Step("unhooking: map System32\\ntdll.dll from disk as an image");
    {
        wchar_t path[MAX_PATH];
        GetSystemDirectoryW(path, MAX_PATH);
        wcscat_s(path, L"\\ntdll.dll");
        HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
        if (f != INVALID_HANDLE_VALUE) {
            HANDLE m = CreateFileMappingW(f, nullptr, PAGE_READONLY | SEC_IMAGE, 0, 0, nullptr);
            if (m)
                CloseHandle(m);
            CloseHandle(f);
        }
    }

    // ---------------------------------------------------------------- defence patching (no bytes change)
    Step("ETW patch pattern: make ntdll!EtwEventWrite writable, restore (nothing written)");
    if (void* etw = GetProcAddress(ntdll, "EtwEventWrite")) {
        DWORD old;
        if (VirtualProtect(etw, 1, PAGE_EXECUTE_READWRITE, &old))
            VirtualProtect(etw, 1, old, &old);
    }
    Step("AMSI: scan a test script (content capture), then the patch pattern on AmsiScanBuffer");
    if (HMODULE amsi = LoadLibraryW(L"amsi.dll")) {
        typedef HRESULT(WINAPI * Init_t)(LPCWSTR, HAMSICONTEXT*);
        typedef HRESULT(WINAPI * Scan_t)(HAMSICONTEXT, PVOID, ULONG, LPCWSTR, HAMSISESSION, AMSI_RESULT*);
        typedef void(WINAPI * Uninit_t)(HAMSICONTEXT);
        auto init = (Init_t)GetProcAddress(amsi, "AmsiInitialize");
        auto scan = (Scan_t)GetProcAddress(amsi, "AmsiScanBuffer");
        auto uninit = (Uninit_t)GetProcAddress(amsi, "AmsiUninitialize");
        HAMSICONTEXT ctx = nullptr;
        if (init && scan && SUCCEEDED(init(L"WinBoxEvasionTest", &ctx))) {
            const wchar_t script[] = L"Write-Host 'WinBox AMSI capture test'; $x = [Convert]::FromBase64String('V2luQm94');";
            AMSI_RESULT r{};
            HRESULT hr = scan(ctx, (PVOID)script, (ULONG)(wcslen(script) * sizeof(wchar_t)), L"test.ps1", nullptr, &r);
            printf("[evasion]   AmsiScanBuffer hr=0x%08lX result=%d\n", (unsigned long)hr, (int)r);
            if (uninit)
                uninit(ctx);
        } else {
            printf("[evasion]   AmsiInitialize failed (still continuing)\n");
        }
        if (scan) {
            DWORD old;
            if (VirtualProtect((void*)scan, 1, PAGE_EXECUTE_READWRITE, &old))
                VirtualProtect((void*)scan, 1, old, &old);
        }
    }

    // ---------------------------------------------------------------- sleeps / waits / clocks
    Step("time: wait 10 minutes on an event that is never signalled, and compare clocks (try --sleep-cap 100)");
    {
        HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        const ULONGLONG t0 = GetTickCount64();
        FILETIME f0, f1;
        GetSystemTimeAsFileTime(&f0);
        WaitForSingleObject(ev, 10 * 60 * 1000);
        const ULONGLONG t1 = GetTickCount64();
        GetSystemTimeAsFileTime(&f1);
        const ULONGLONG ft = ((((ULONGLONG)f1.dwHighDateTime << 32) | f1.dwLowDateTime) -
                              (((ULONGLONG)f0.dwHighDateTime << 32) | f0.dwLowDateTime)) / 10000;
        printf("[evasion]   GetTickCount64 says %llu ms passed, system time says %llu ms\n", t1 - t0, ft);
        CloseHandle(ev);
    }

    // ---------------------------------------------------------------- network fingerprints
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        Step("dns: a random-looking (DGA / kill-switch) name must NOT resolve");
        addrinfo* res = nullptr;
        int rc = getaddrinfo("xkqjzvbwplmtrgh7d3fq.com", "80", nullptr, &res);
        printf("[evasion]   getaddrinfo(random) -> %d %s\n", rc, rc ? "(NXDOMAIN, as on the real internet)" : "(resolved!)");
        if (res)
            freeaddrinfo(res);

        Step("network: getpeername must report the address that was connected to, not loopback");
        rc = getaddrinfo("update.example.com", "80", nullptr, &res);
        if (rc == 0 && res) {
            SOCKET s = socket(res->ai_family, SOCK_STREAM, IPPROTO_TCP);
            if (connect(s, res->ai_addr, (int)res->ai_addrlen) == 0) {
                sockaddr_storage peer{};
                int len = sizeof(peer);
                getpeername(s, (sockaddr*)&peer, &len);
                char text[64] = "?";
                inet_ntop(peer.ss_family, peer.ss_family == AF_INET ? (void*)&((sockaddr_in*)&peer)->sin_addr
                                                                    : (void*)&((sockaddr_in6*)&peer)->sin6_addr,
                          text, sizeof(text));
                printf("[evasion]   connected; getpeername -> %s\n", text);
            }
            closesocket(s);
            freeaddrinfo(res);
        }
        WSACleanup();
    }

    // ---------------------------------------------------------------- sandbox fingerprints
    Step("fingerprint: list processes (the fake internet must not be visible)");
    {
        typedef NTSTATUS(NTAPI * Nqsi_t)(ULONG, PVOID, ULONG, PULONG);
        auto nqsi = (Nqsi_t)GetProcAddress(ntdll, "NtQuerySystemInformation");
        ULONG len = 1 << 20;
        BYTE* buf = (BYTE*)VirtualAlloc(nullptr, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        int found = 0, total = 0;
        if (buf && nqsi && nqsi(5, buf, len, &len) >= 0) {
            for (BYTE* p = buf;; p += *(ULONG*)p) {
                ++total;
                UNICODE_STRING* n = (UNICODE_STRING*)(p + 0x38);
                if (n->Buffer && wcsstr(n->Buffer, L"fakenet"))
                    ++found;
                if (!*(ULONG*)p)
                    break;
            }
        }
        printf("[evasion]   %d processes listed, sandbox helpers visible: %d\n", total, found);
        if (buf)
            VirtualFree(buf, 0, MEM_RELEASE);
    }
    Step("fingerprint: the name of a file I write must be the path I asked for");
    {
        wchar_t tmp[MAX_PATH], file[MAX_PATH], final[MAX_PATH] = L"?";
        GetTempPathW(MAX_PATH, tmp);
        swprintf_s(file, L"%lswinbox_name_test.txt", tmp);
        HANDLE f = CreateFileW(file, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, nullptr);
        if (f != INVALID_HANDLE_VALUE) {
            // VOLUME_NAME_NT needs no mount-manager access (which an AppContainer does not have)
            if (!GetFinalPathNameByHandleW(f, final, MAX_PATH, FILE_NAME_NORMALIZED | VOLUME_NAME_NT))
                swprintf_s(final, L"(GetFinalPathNameByHandle failed, error %lu)", GetLastError());
            CloseHandle(f);
        }
        printf("[evasion]   asked for %ls\n[evasion]   handle says %ls\n", file, final);
    }

    // ---------------------------------------------------------------- spyware patterns (UI)
    Step("ui: poll the keyboard state of every key (keylogger pattern, nothing is recorded)");
    for (int round = 0; round < 3; ++round)
        for (int vk = 8; vk < 0xFF; ++vk)
            GetAsyncKeyState(vk);
    Step("ui: install a low-level keyboard hook and remove it immediately");
    if (HHOOK h = SetWindowsHookExW(WH_KEYBOARD_LL, [](int c, WPARAM w, LPARAM l) { return CallNextHookEx(nullptr, c, w, l); },
                                    GetModuleHandleW(nullptr), 0))
        UnhookWindowsHookEx(h);
    Step("ui: look for analysis tools by window class");
    FindWindowW(L"OLLYDBG", nullptr);
    FindWindowW(L"PROCMON_WINDOW_CLASS", nullptr);
    Step("ui: read the clipboard (the job object blocks the read; the attempt is recorded)");
    if (OpenClipboard(nullptr)) {
        GetClipboardData(CF_UNICODETEXT);
        CloseClipboard();
    }
    Step("ui: copy one pixel of the screen into memory");
    {
        HDC screen = GetDC(nullptr);
        HDC mem = CreateCompatibleDC(screen);
        HBITMAP bmp = CreateCompatibleBitmap(screen, 1, 1);
        HGDIOBJ old = SelectObject(mem, bmp);
        BitBlt(mem, 0, 0, 1, 1, screen, 0, 0, SRCCOPY);
        SelectObject(mem, old);
        DeleteObject(bmp);
        DeleteDC(mem);
        ReleaseDC(nullptr, screen);
    }

    // ---------------------------------------------------------------- RPC / COM
    Step("rpc: try to create a service (denied in the sandbox; the attempt is recorded)");
    if (SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE)) {
        SC_HANDLE svc = CreateServiceW(scm, L"WinBoxTestSvc", L"WinBox test", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                                       SERVICE_DEMAND_START, SERVICE_ERROR_IGNORE, L"C:\\Windows\\System32\\cmd.exe", nullptr,
                                       nullptr, nullptr, nullptr, nullptr);
        if (svc) {  // never expected inside the sandbox; clean up if it happened anyway
            DeleteService(svc);
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    } else {
        printf("[evasion]   OpenSCManager denied (error %lu) - expected in the sandbox\n", GetLastError());
    }
    Step("com: create the Task Scheduler object (scheduled-task persistence pattern)");
    if (SUCCEEDED(CoInitializeEx(nullptr, COINIT_MULTITHREADED))) {
        const CLSID clsid = {0x0f87369f, 0xa4e5, 0x4cfc, {0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd}};
        IUnknown* unk = nullptr;
        HRESULT hr = CoCreateInstance(clsid, nullptr, CLSCTX_INPROC_SERVER, IID_IUnknown, (void**)&unk);
        printf("[evasion]   CoCreateInstance(Schedule.Service) hr=0x%08lX\n", (unsigned long)hr);
        if (unk)
            unk->Release();
        CoUninitialize();
    }

    // ---------------------------------------------------------------- self-delete
    Step("self-delete: drop a file and delete it (its content must be preserved as evidence)");
    {
        wchar_t tmp[MAX_PATH], file[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        swprintf_s(file, L"%lswinbox_payload.dll", tmp);
        HANDLE f = CreateFileW(file, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
        if (f != INVALID_HANDLE_VALUE) {
            const char data[] = "MZ\x90\x00 WinBox preserved-payload test";
            DWORD w;
            WriteFile(f, data, sizeof(data), &w, nullptr);
            CloseHandle(f);
        }
        DeleteFileW(file);
        printf("[evasion]   after delete, the file %s\n",
               GetFileAttributesW(file) == INVALID_FILE_ATTRIBUTES ? "is gone for the program" : "is STILL VISIBLE");
    }

    Step("done");
    return 0;
}
