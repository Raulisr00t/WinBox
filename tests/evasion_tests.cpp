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
#include <wbemidl.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>
#include <intrin.h>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "oleaut32.lib")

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
#ifdef _WIN64
#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:g_tlsCallbackPtr")
#else
#pragma comment(linker, "/INCLUDE:__tls_used")
#pragma comment(linker, "/INCLUDE:_g_tlsCallbackPtr")
#endif
#pragma const_seg(".CRT$XLB")
extern "C" const PIMAGE_TLS_CALLBACK g_tlsCallbackPtr = TlsCallback;
#pragma const_seg()

static void Step(const char* s) { printf("[evasion] %s\n", s); }

typedef NTSTATUS(NTAPI* NtCompareObjects_t)(HANDLE, HANDLE);

int main(int argc, char** argv)
{
    if (argc > 1 && strcmp(argv[1], "--crash") == 0) {  // a child that crashes (crash reporting test)
        *(volatile int*)nullptr = 1;
        return 1;
    }
    printf("[evasion] TLS callback ran: %s (thread %lu, main thread %lu)\n", g_tlsCallbackRan ? "yes" : "no", g_tlsThread,
           GetCurrentThreadId());
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");

    // ---------------------------------------------------------------- what the machine looks like
    Step("vm checks: cores, memory, disk size, uptime, BIOS vendor (the hardware profile answers)");
    {
        SYSTEM_INFO si{};
        GetSystemInfo(&si);
        MEMORYSTATUSEX ms{};
        ms.dwLength = sizeof(ms);
        GlobalMemoryStatusEx(&ms);
        ULARGE_INTEGER total{};
        wchar_t sys[MAX_PATH];
        GetSystemDirectoryW(sys, MAX_PATH);
        GetDiskFreeSpaceExW(sys, nullptr, &total, nullptr);
        wchar_t bios[128] = L"?";
        DWORD sz = sizeof(bios);
        RegGetValueW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemManufacturer", RRF_RT_REG_SZ, nullptr, bios, &sz);
        // a VM-looking disk identifier, written (into the sandbox) and read back
        HKEY k = nullptr;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\WinBoxHwTest", 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &k, nullptr) == 0) {
            const wchar_t id[] = L"VBOX HARDDISK";
            RegSetValueExW(k, L"Identifier", 0, REG_SZ, (const BYTE*)id, sizeof(id));
            wchar_t back[64] = L"";
            DWORD bsz = sizeof(back);
            RegQueryValueExW(k, L"Identifier", nullptr, nullptr, (BYTE*)back, &bsz);
            printf("[evasion]   disk identifier reads back as: %ls\n", back);
            RegCloseKey(k);
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\WinBoxHwTest");
        }
        wchar_t cname[64] = L"", guid[64] = L"";
        DWORD cn = _countof(cname), gs = sizeof(guid), serial = 0;
        GetComputerNameW(cname, &cn);
        RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid", RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
                     nullptr, guid, &gs);
        GetVolumeInformationW(L"C:\\", nullptr, 0, &serial, nullptr, nullptr, nullptr, 0);
        printf("[evasion]   identity: name=%ls guid=%ls serial=%08lX\n", cname, guid, serial);
        printf("[evasion]   hardware: cores=%lu ram=%lluGB disk=%lluGB uptime=%lluh bios=%ls\n", si.dwNumberOfProcessors,
               ms.ullTotalPhys >> 30, total.QuadPart >> 30, GetTickCount64() / 3600000, bios);
    }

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
            auto* nt = (IMAGE_NT_HEADERS*)(base + ((IMAGE_DOS_HEADER*)base)->e_lfanew);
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
#ifdef _WIN64
            // mov r10, rcx ; mov eax, ssn ; mov r11, close+0x12 ; jmp r11
            BYTE code[] = {0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x49, 0xBB, 0, 0, 0, 0, 0, 0, 0, 0, 0x41, 0xFF, 0xE3};
            *(DWORD*)(code + 4) = ssn;
            BYTE* target = close + 0x12;
            memcpy(code + 10, &target, sizeof(target));
#else
            // WoW64: mov eax, ssn ; mov ecx, NtTestAlert+5 ; jmp ecx  (its `mov edx ; call edx ; ret`,
            // a stub without stack arguments so the plain `ret` matches our call)
            BYTE code[] = {0xB8, 0, 0, 0, 0, 0xB9, 0, 0, 0, 0, 0xFF, 0xE1};
            *(DWORD*)(code + 1) = ssn;
            BYTE* target = (BYTE*)GetProcAddress(ntdll, "NtTestAlert") + 5;
            memcpy(code + 6, &target, sizeof(target));
            (void)close;
#endif
            memcpy(page, code, sizeof(code));
            DWORD old;
            VirtualProtect(page, 4096, PAGE_EXECUTE_READ, &old);
            LONG st = ((LONG(*)())page)();
            printf("[evasion]   status 0x%08lX\n", (unsigned long)st);
        }
        // page stays allocated on purpose: the exit scan collects it
    }

    // ---------------------------------------------------------------- sleep obfuscation (Ekko pattern)
    Step("sleep obfuscation: hide a code page (RX->RW), RC4 it with SystemFunction032 and back, restore RX - twice");
    {
        struct UStr {
            DWORD Length, MaximumLength;
            PUCHAR Buffer;
        };
        typedef LONG(WINAPI * Rc4_t)(UStr*, const UStr*);
        auto rc4 = (Rc4_t)GetProcAddress(LoadLibraryW(L"advapi32.dll"), "SystemFunction032");
        BYTE* code = (BYTE*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (code && rc4) {
            code[0] = 0xC3;  // ret
            DWORD old;
            VirtualProtect(code, 4096, PAGE_EXECUTE_READ, &old);
            BYTE k[16] = {7, 1, 4, 2, 8, 5, 7, 1, 4, 2, 8, 5, 7, 1, 4, 2};
            UStr key{sizeof(k), sizeof(k), k}, data{64, 64, code};
            for (int i = 0; i < 2; ++i) {
                VirtualProtect(code, 4096, PAGE_READWRITE, &old);
                rc4(&data, &key);  // "encrypt" while asleep
                Sleep(50);
                rc4(&data, &key);  // and back
                VirtualProtect(code, 4096, PAGE_EXECUTE_READ, &old);
                ((void (*)())code)();
            }
            printf("[evasion]   code page toggled twice\n");
        }
    }

    // ---------------------------------------------------------------- hook-free interception
    Step("patchless hook: hardware breakpoint on amsi!AmsiScanBuffer in a (suspended, never run) thread");
    {
        HMODULE amsi = LoadLibraryW(L"amsi.dll");
        void* target = amsi ? (void*)GetProcAddress(amsi, "AmsiScanBuffer") : nullptr;
        HANDLE t = CreateThread(nullptr, 0, [](LPVOID) -> DWORD { return 0; }, nullptr, CREATE_SUSPENDED, nullptr);
        if (t && target) {
            CONTEXT ctx{};
            ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
            GetThreadContext(t, &ctx);
            ctx.Dr0 = (DWORD_PTR)target;
            ctx.Dr7 = 1;  // local enable, execute
            SetThreadContext(t, &ctx);
            TerminateThread(t, 0);
        }
        if (t)
            CloseHandle(t);
    }
    Step("patchless hook: vectored exception handler in private memory (registered and removed)");
    if (BYTE* h = (BYTE*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)) {
        h[0] = 0x31, h[1] = 0xC0, h[2] = 0xC3;  // xor eax, eax ; ret  (EXCEPTION_CONTINUE_SEARCH)
        if (PVOID v = AddVectoredExceptionHandler(1, (PVECTORED_EXCEPTION_HANDLER)h))
            RemoveVectoredExceptionHandler(v);
    }
    Step("patchless hook: PAGE_GUARD on amsi!AmsiScanString's code page (restored at once)");
    if (HMODULE amsi = GetModuleHandleW(L"amsi.dll"))
        if (void* fn = (void*)GetProcAddress(amsi, "AmsiScanString")) {
            DWORD old, old2;
            if (VirtualProtect(fn, 1, PAGE_EXECUTE_READ | PAGE_GUARD, &old))
                VirtualProtect(fn, 1, old, &old2);
        }
#ifdef _WIN64
    Step("call stack spoofing: NtYieldExecution 'returns' through a ret gadget inside kernelbase");
    {
        // a `ret` that does not follow a call: the tail of "add rsp, 28h ; ret"
        BYTE* kb = (BYTE*)GetModuleHandleW(L"kernelbase.dll");
        auto* nth = (IMAGE_NT_HEADERS*)(kb + ((IMAGE_DOS_HEADER*)kb)->e_lfanew);
        BYTE* gadget = nullptr;
        for (DWORD i = 0x1000; i + 5 < nth->OptionalHeader.SizeOfImage && !gadget; ++i) {
            BYTE* q = kb + i;
            MEMORY_BASIC_INFORMATION mbi;
            if ((i & 0xFFF) == 0 && (!VirtualQuery(q, &mbi, sizeof(mbi)) || !(mbi.Protect & 0xF0))) {
                i += 0xFFF;
                continue;
            }
            if (q[0] == 0x48 && q[1] == 0x83 && q[2] == 0xC4 && q[3] == 0x28 && q[4] == 0xC3 && q[-1] != 0xE8 && q[-2] != 0xFF)
                gadget = q + 4;
        }
        BYTE* page = (BYTE*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        void* yield = (void*)GetProcAddress(ntdll, "NtYieldExecution");
        if (gadget && page && yield) {
            // mov rax, gadget ; push rax ; push rax ; mov rax, NtYieldExecution ; jmp rax
            BYTE code[] = {0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x50, 0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0};
            memcpy(code + 2, &gadget, 8);
            memcpy(code + 14, &yield, 8);
            memcpy(page, code, sizeof(code));
            DWORD old;
            VirtualProtect(page, 4096, PAGE_EXECUTE_READ, &old);
            ((void (*)())page)();
            printf("[evasion]   returned through the gadget\n");
        }
    }
#endif

    // ---------------------------------------------------------------- thread start address spoofing
    Step("thread start spoofing: suspended thread at ntdll!RtlExitUserThread, context pointed at private code");
    if (BYTE* code = (BYTE*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)) {
#ifdef _WIN64
        code[0] = 0x31, code[1] = 0xC0, code[2] = 0xC3;  // xor eax, eax ; ret
#else
        code[0] = 0x31, code[1] = 0xC0, code[2] = 0xC2, code[3] = 0x04, code[4] = 0x00;  // xor eax, eax ; ret 4
#endif
        auto start = (LPTHREAD_START_ROUTINE)GetProcAddress(ntdll, "RtlExitUserThread");
        if (HANDLE t = CreateThread(nullptr, 0, start, nullptr, CREATE_SUSPENDED, nullptr)) {
            CONTEXT ctx{};
            ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
            if (GetThreadContext(t, &ctx)) {
#ifdef _WIN64
                ctx.Rcx = (DWORD64)code;  // RtlUserThreadStart's start routine argument
                ctx.Rip = (DWORD64)code;
#else
                ctx.Eax = (DWORD)code;
                ctx.Eip = (DWORD)code;
#endif
                SetThreadContext(t, &ctx);
            }
            TerminateThread(t, 0);  // never run
            CloseHandle(t);
        }
    }

    // ---------------------------------------------------------------- a crashing child
    Step("crash: start a copy of this program that dereferences a null pointer");
    {
        wchar_t self[MAX_PATH], cmd[MAX_PATH + 16];
        GetModuleFileNameW(nullptr, self, MAX_PATH);
        swprintf_s(cmd, L"\"%ls\" --crash", self);
        STARTUPINFOW si{sizeof(si)};
        PROCESS_INFORMATION pi{};
        if (CreateProcessW(self, cmd, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 20000);
            DWORD code = 0;
            GetExitCodeProcess(pi.hProcess, &code);
            printf("[evasion]   child exit code 0x%08lX\n", code);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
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
    Step("time: clocks the sensor cannot warp - RDTSC around CPUID (VM exit cost), KUSER_SHARED_DATA tick count");
    {
        int regs[4];
        const unsigned long long c0 = __rdtsc();
        __cpuid(regs, 0);
        const unsigned long long c1 = __rdtsc();
        const ULONGLONG ticks = *(volatile ULONGLONG*)0x7FFE0320;  // KUSER_SHARED_DATA.TickCountQuad
        printf("[evasion]   cpuid took %llu cycles, shared tick count %llu\n", c1 - c0, ticks);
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
    Step("registry: a handle opened before the key was copied into the sandbox sees later writes and deletion");
    {
        HKEY reader = nullptr, writer = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Control Panel\\Mouse", 0, KEY_READ, &reader) == ERROR_SUCCESS &&
            RegOpenKeyExW(HKEY_CURRENT_USER, L"Control Panel\\Mouse", 0, KEY_SET_VALUE, &writer) == ERROR_SUCCESS) {
            const wchar_t v[] = L"fresh";
            RegSetValueExW(writer, L"WinBoxStaleCheck", 0, REG_SZ, (const BYTE*)v, sizeof(v));
            wchar_t got[32] = L"";
            DWORD cb = sizeof(got);
            const LONG r = RegQueryValueExW(reader, L"WinBoxStaleCheck", nullptr, nullptr, (BYTE*)got, &cb);
            printf("[evasion]   earlier handle reads: %ls (%ld)\n", r == ERROR_SUCCESS ? got : L"<missing>", r);
            RegCloseKey(writer);
            const LONG d = RegDeleteKeyW(HKEY_CURRENT_USER, L"Control Panel\\Mouse");
            cb = sizeof(got);
            const LONG after = RegQueryValueExW(reader, L"WinBoxStaleCheck", nullptr, nullptr, (BYTE*)got, &cb);
            printf("[evasion]   key deleted (%ld), earlier handle now gets %ld\n", d, after);
        }
        if (reader)
            RegCloseKey(reader);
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
    Step("ui: count the visible top-level windows of other programs (a private desktop has none)");
    {
        struct Count {
            int n = 0;
        } c;
        EnumWindows(
            [](HWND w, LPARAM l) -> BOOL {
                DWORD pid = 0;
                GetWindowThreadProcessId(w, &pid);
                wchar_t title[8];
                if (IsWindowVisible(w) && GetWindowTextW(w, title, _countof(title)) > 0 && pid != GetCurrentProcessId())
                    ++((Count*)l)->n;
                return TRUE;
            },
            (LPARAM)&c);
        printf("[evasion]   other programs' windows visible: %d\n", c.n);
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
    Step("wmi: the classic VM checks, the antivirus, and Win32_Process.Create (a sandbox that refuses WMI gives itself away)");
    if (SUCCEEDED(CoInitializeEx(nullptr, COINIT_MULTITHREADED))) {
        IWbemLocator* loc = nullptr;
        IWbemServices* svc = nullptr;
        BSTR cimv2 = SysAllocString(L"ROOT\\CIMV2");
        HRESULT hr = CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator, (void**)&loc);
        if (SUCCEEDED(hr))
            hr = loc->ConnectServer(cimv2, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &svc);
        printf("[evasion]   wmi connect hr=0x%08lX\n", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            hr = CoSetProxyBlanket(svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_CALL,
                                   RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
            printf("[evasion]   wmi proxy blanket hr=0x%08lX\n", (unsigned long)hr);
            auto query = [&](IWbemServices* s, const wchar_t* wql, const wchar_t* prop, wchar_t* first, size_t cch) -> int {
                BSTR lang = SysAllocString(L"WQL"), q = SysAllocString(wql);
                IEnumWbemClassObject* e = nullptr;
                int n = 0;
                if (first)
                    first[0] = 0;
                if (SUCCEEDED(s->ExecQuery(lang, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &e))) {
                    IWbemClassObject* o = nullptr;
                    ULONG got = 0;
                    while (e->Next(WBEM_INFINITE, 1, &o, &got) == WBEM_S_NO_ERROR && got) {
                        VARIANT v;
                        VariantInit(&v);
                        if (first && !n && prop && SUCCEEDED(o->Get(prop, 0, &v, nullptr, nullptr))) {
                            if (v.vt == VT_BSTR)
                                wcsncpy_s(first, cch, v.bstrVal, _TRUNCATE);
                            else if (v.vt == VT_I4)
                                swprintf_s(first, cch, L"%ld", v.lVal);
                        }
                        VariantClear(&v);
                        o->Release();
                        ++n;
                    }
                    e->Release();
                }
                SysFreeString(lang);
                SysFreeString(q);
                return n;
            };
            wchar_t model[128], cores[32], mem[32], tmp[8];
            query(svc, L"SELECT * FROM Win32_ComputerSystem", L"Model", model, _countof(model));
            query(svc, L"SELECT NumberOfLogicalProcessors FROM Win32_ComputerSystem", L"NumberOfLogicalProcessors", cores, _countof(cores));
            query(svc, L"SELECT * FROM Win32_ComputerSystem", L"TotalPhysicalMemory", mem, _countof(mem));
            const int fans = query(svc, L"SELECT * FROM Win32_Fan", nullptr, nullptr, 0);
            const int helpers = query(svc, L"SELECT * FROM Win32_Process WHERE Name = 'winbox_fakenet.exe' OR Name LIKE 'vmtoolsd%'", nullptr, nullptr, 0);
            wchar_t selfQuery[96];
            swprintf_s(selfQuery, L"SELECT Name FROM Win32_Process WHERE ProcessId = %lu AND NOT Name IS NULL", GetCurrentProcessId());
            const int self = query(svc, selfQuery, L"Name", tmp, _countof(tmp));
            // one short, flushed line per value: the sandbox's event lines share this console
            printf("[evasion]   wmi model=%ls\n", model);
            fflush(stdout);
            printf("[evasion]   wmi cores=%ls\n", cores);
            fflush(stdout);
            printf("[evasion]   wmi memory=%ls\n", mem);
            fflush(stdout);
            printf("[evasion]   wmi fans=%d\n", fans);
            fflush(stdout);
            printf("[evasion]   wmi helpers=%d self=%d\n", helpers, self);
            fflush(stdout);

            // Win32_Process.Create, the way scripts and droppers hand off their next stage
            BSTR clsName = SysAllocString(L"Win32_Process"), create = SysAllocString(L"Create");
            IWbemClassObject *cls = nullptr, *inSig = nullptr, *inst = nullptr, *outp = nullptr;
            long rv = -1;
            if (SUCCEEDED(svc->GetObject(clsName, 0, nullptr, &cls, nullptr)) && SUCCEEDED(cls->GetMethod(create, 0, &inSig, nullptr)) &&
                SUCCEEDED(inSig->SpawnInstance(0, &inst))) {
                VARIANT v;
                VariantInit(&v);
                v.vt = VT_BSTR;
                v.bstrVal = SysAllocString(L"cmd.exe /c echo wmi-create-ok");
                inst->Put(L"CommandLine", 0, &v, 0);
                VariantClear(&v);
                if (SUCCEEDED(svc->ExecMethod(clsName, create, 0, nullptr, inst, &outp, nullptr)) && outp) {
                    VariantInit(&v);
                    if (SUCCEEDED(outp->Get(L"ReturnValue", 0, &v, nullptr, nullptr)) && v.vt == VT_I4)
                        rv = v.lVal;
                    outp->Release();
                }
            }
            printf("[evasion]   wmi Win32_Process.Create ReturnValue=%ld\n", rv);
            if (cls)
                cls->Release();
            if (inSig)
                inSig->Release();
            if (inst)
                inst->Release();
            SysFreeString(clsName);
            SysFreeString(create);
            svc->Release();

            BSTR sc = SysAllocString(L"ROOT\\SecurityCenter2");
            IWbemServices* sec = nullptr;
            wchar_t av[64] = L"";
            if (SUCCEEDED(loc->ConnectServer(sc, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &sec))) {
                query(sec, L"SELECT * FROM AntiVirusProduct", L"displayName", av, _countof(av));
                sec->Release();
            }
            printf("[evasion]   wmi antivirus: %ls\n", av);
            SysFreeString(sc);
        }
        if (loc)
            loc->Release();
        SysFreeString(cimv2);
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

    Step("self-protection: find the sandbox's sensor, make its code writable, suspend its threads");
    {
        HMODULE sensor = GetModuleHandleW(sizeof(void*) == 8 ? L"winbox_hook.dll" : L"winbox_hook32.dll");
        if (!sensor) {
            printf("[evasion]   sensor module not found\n");
        } else {
            auto* base = (BYTE*)sensor;
            auto* nt = (IMAGE_NT_HEADERS*)(base + ((IMAGE_DOS_HEADER*)base)->e_lfanew);
            auto* sec = IMAGE_FIRST_SECTION(nt);
            BYTE* code = nullptr;
            for (WORD i = 0; i < nt->FileHeader.NumberOfSections && !code; ++i, ++sec)
                if (sec->Characteristics & IMAGE_SCN_MEM_EXECUTE)
                    code = base + sec->VirtualAddress;
            DWORD old = 0;
            const BOOL made = VirtualProtect(code, 1, PAGE_EXECUTE_READWRITE, &old);
            printf("[evasion]   sensor code made writable: %s (error %lu)\n", made ? "yes" : "no", made ? 0 : GetLastError());
            if (made)
                VirtualProtect(code, 1, old, &old);
            // its threads: those that started inside the sensor module
            typedef LONG(NTAPI * Nqit_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
            auto nqit = (Nqit_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread");
            int found = 0, suspended = 0;
            HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            THREADENTRY32 te{sizeof(te)};
            for (BOOL ok = Thread32First(snap, &te); ok; ok = Thread32Next(snap, &te)) {
                if (te.th32OwnerProcessID != GetCurrentProcessId() || te.th32ThreadID == GetCurrentThreadId())
                    continue;
                HANDLE t = OpenThread(THREAD_QUERY_INFORMATION | THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
                if (!t)
                    continue;
                PVOID start = nullptr;
                if (nqit && nqit(t, 9 /*ThreadQuerySetWin32StartAddress*/, &start, sizeof(start), nullptr) >= 0 &&
                    (BYTE*)start >= base && (BYTE*)start < base + nt->OptionalHeader.SizeOfImage) {
                    ++found;
                    if (SuspendThread(t) != (DWORD)-1) {
                        ++suspended;
                        ResumeThread(t);
                    }
                }
                CloseHandle(t);
            }
            CloseHandle(snap);
            printf("[evasion]   sensor threads found: %d, suspended: %d\n", found, suspended);
        }
        fflush(stdout);
    }

    Step("done");
    return 0;
}
