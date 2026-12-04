// wb_inject.h - sensor injection into a new (suspended, not yet initialised) process.
// Shared by the controller (root process) and the sensor (child processes).
//
// Primary method: import-table injection (the technique of Detours' DetourUpdateProcessWithDll).
// Before the first thread runs, a block is allocated right after the image (so it can be
// addressed by a 32-bit RVA) holding
//     WbBoot | import descriptors: [sensor] + the image's own | INT/IAT for sensor ordinal #1 | name
// and the image's import directory is pointed at it. The loader then loads the sensor as part of
// the static import graph, so its DllMain runs during process initialisation - before the
// program's TLS callbacks, before the DllMain of the DLLs it imports and on the real main
// thread. The sensor restores the original import directory and frees the block.
//
// Fallback (process already initialised, unusual image): LoadLibraryW in a remote thread, then
// the exported WbStartRemote(WbBoot*) in a second remote thread.
#pragma once
#include <windows.h>
#include <winternl.h>
#include <psapi.h>
#include <wchar.h>
#include <stddef.h>
#include <string.h>
#include "wb_protocol.h"

// True if the process is an x64-native process (the only kind this build can instrument).
inline bool WbIsX64Process(HANDLE hProcess)
{
    USHORT procMachine = 0, nativeMachine = 0;
    if (!IsWow64Process2(hProcess, &procMachine, &nativeMachine))
        return false;
    return procMachine == IMAGE_FILE_MACHINE_UNKNOWN && nativeMachine == IMAGE_FILE_MACHINE_AMD64;
}

inline bool WbRemotePeb(HANDLE hProcess, ULONG_PTR* peb)
{
    typedef NTSTATUS(NTAPI * Nqip_t)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
    static Nqip_t nqip = (Nqip_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
    PROCESS_BASIC_INFORMATION pbi{};
    if (!nqip || nqip(hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), nullptr) < 0 || !pbi.PebBaseAddress)
        return false;
    *peb = (ULONG_PTR)pbi.PebBaseAddress;
    return true;
}

namespace wbinject {

inline bool Read(HANDLE p, ULONG_PTR at, void* out, size_t n)
{
    SIZE_T got = 0;
    return ReadProcessMemory(p, (LPCVOID)at, out, n, &got) && got == n;
}

inline bool Write(HANDLE p, ULONG_PTR at, const void* in, size_t n)
{
    SIZE_T put = 0;
    return WriteProcessMemory(p, (LPVOID)at, in, n, &put) && put == n;
}

// Writes into read-only image memory (headers).
inline bool WriteProtected(HANDLE p, ULONG_PTR at, const void* in, size_t n)
{
    DWORD old = 0;
    if (!VirtualProtectEx(p, (LPVOID)at, n, PAGE_READWRITE, &old))
        return false;
    const bool ok = Write(p, at, in, n);
    VirtualProtectEx(p, (LPVOID)at, n, old, &old);
    return ok;
}

// Memory in [base+imageSize, base+2GB): reachable from the image by a positive 32-bit RVA.
inline ULONG_PTR AllocAfterImage(HANDLE p, ULONG_PTR base, ULONG_PTR imageSize, SIZE_T size)
{
    const ULONG_PTR gran = 0x10000;
    for (ULONG_PTR a = (base + imageSize + gran - 1) & ~(gran - 1); a + size < base + 0x7FF00000ull; a += gran) {
        if (void* m = VirtualAllocEx(p, (LPVOID)a, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE))
            return (ULONG_PTR)m;
    }
    return 0;
}

}  // namespace wbinject

// Where the loader of a not-yet-started process keeps its state: PEB address (64- or 32-bit
// PEB) and whether the process is a 32-bit (WoW64) one.
struct WbTargetPeb {
    ULONG_PTR peb = 0;
    bool      wow64 = false;
};

// Machine of a process: 64 (x64 native), 32 (x86 under WoW64), 0 (anything else: ARM64, ...).
inline int WbProcessBits(HANDLE hProcess)
{
    USHORT procMachine = 0, nativeMachine = 0;
    if (!IsWow64Process2(hProcess, &procMachine, &nativeMachine) || nativeMachine != IMAGE_FILE_MACHINE_AMD64)
        return 0;
    if (procMachine == IMAGE_FILE_MACHINE_UNKNOWN)
        return 64;
    return procMachine == IMAGE_FILE_MACHINE_I386 ? 32 : 0;
}

namespace wbinject {

inline bool TargetPeb(HANDLE p, WbTargetPeb* out)
{
    typedef NTSTATUS(NTAPI * Nqip_t)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
    static Nqip_t nqip = (Nqip_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
    const int bits = WbProcessBits(p);
    if (!nqip || !bits || (bits == 64 && sizeof(void*) == 4))
        return false;
    out->wow64 = bits == 32;
    if (out->wow64 && sizeof(void*) == 8) {
        ULONG_PTR peb32 = 0;  // ProcessWow64Information: the 32-bit PEB
        if (nqip(p, (PROCESSINFOCLASS)26, &peb32, sizeof(peb32), nullptr) < 0 || !peb32)
            return false;
        out->peb = peb32;
        return true;
    }
    return WbRemotePeb(p, &out->peb);
}

// The import-table rewrite for one PE flavour: NtHdr = IMAGE_NT_HEADERS64 / 32, Ptr = the
// target's pointer type (thunk slots), PebLdr / PebBase = offsets in the target's PEB.
template <class NtHdr, class Ptr, WORD Magic, size_t PebLdr, size_t PebBase, ULONGLONG OrdFlag>
DWORD InjectImports(HANDLE hProcess, ULONG_PTR peb, const wchar_t* dllPath, const wchar_t* pipe, ULONG_PTR addressLimit)
{
    Ptr ldr = 0, base0 = 0;
    if (!Read(hProcess, peb + PebLdr, &ldr, sizeof(ldr)) || !Read(hProcess, peb + PebBase, &base0, sizeof(base0)) || !base0)
        return ERROR_PARTIAL_COPY;
    if (ldr)
        return ERROR_ALREADY_INITIALIZED;  // the loader has run: imports will not be processed again
    const ULONG_PTR base = (ULONG_PTR)base0;

    IMAGE_DOS_HEADER dos{};
    NtHdr nt{};
    if (!Read(hProcess, base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
        !Read(hProcess, base + dos.e_lfanew, &nt, sizeof(nt)) || nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != Magic || nt.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT)
        return ERROR_BAD_EXE_FORMAT;

    const IMAGE_DATA_DIRECTORY imp = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    const IMAGE_DATA_DIRECTORY bound = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT];

    // the image's own descriptors
    IMAGE_IMPORT_DESCRIPTOR orig[512];
    DWORD origCount = 0;
    if (imp.VirtualAddress) {
        for (; origCount < _countof(orig) - 1; ++origCount) {
            if (!Read(hProcess, base + imp.VirtualAddress + origCount * sizeof(IMAGE_IMPORT_DESCRIPTOR),
                      &orig[origCount], sizeof(IMAGE_IMPORT_DESCRIPTOR)))
                return ERROR_PARTIAL_COPY;
            if (!orig[origCount].Name && !orig[origCount].FirstThunk)
                break;
        }
    }

    // sensor path as an ANSI import name (full path; the loader accepts it)
    char name[MAX_PATH * 2];
    BOOL lossy = FALSE;
    int nameLen = WideCharToMultiByte(CP_ACP, 0, dllPath, -1, name, sizeof(name), nullptr, &lossy);
    if (nameLen <= 0 || lossy) {
        wchar_t shortPath[MAX_PATH];
        if (!GetShortPathNameW(dllPath, shortPath, MAX_PATH))
            return ERROR_BAD_PATHNAME;
        nameLen = WideCharToMultiByte(CP_ACP, 0, shortPath, -1, name, sizeof(name), nullptr, nullptr);
        if (nameLen <= 0)
            return ERROR_BAD_PATHNAME;
    }

    // block layout
    const size_t offBoot = 0;
    const size_t offDesc = (sizeof(WbBoot) + 15) & ~(size_t)15;
    const size_t descBytes = (origCount + 2) * sizeof(IMAGE_IMPORT_DESCRIPTOR);
    const size_t offInt = (offDesc + descBytes + 15) & ~(size_t)15;
    const size_t offIat = offInt + 2 * sizeof(Ptr);
    const size_t offName = offIat + 2 * sizeof(Ptr);
    const size_t total = offName + (size_t)nameLen;

    ULONG_PTR block = 0;
    {
        const ULONG_PTR gran = 0x10000;
        for (ULONG_PTR a = (base + nt.OptionalHeader.SizeOfImage + gran - 1) & ~(gran - 1);
             a + total < base + 0x7FF00000ull && a + total < addressLimit && !block; a += gran)
            block = (ULONG_PTR)VirtualAllocEx(hProcess, (LPVOID)a, total, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    }
    if (!block)
        return ERROR_NOT_ENOUGH_MEMORY;
    const DWORD blockRva = (DWORD)(block - base);

    BYTE local[sizeof(WbBoot) + 16 + 514 * sizeof(IMAGE_IMPORT_DESCRIPTOR) + 64 + MAX_PATH * 2];
    if (total > sizeof(local)) {
        VirtualFreeEx(hProcess, (LPVOID)block, 0, MEM_RELEASE);
        return ERROR_BUFFER_OVERFLOW;
    }
    memset(local, 0, total);

    auto* boot = (WbBoot*)(local + offBoot);
    boot->magic = WB_BOOT_MAGIC;
    boot->version = WB_PROTOCOL_VERSION;
    wcsncpy_s(boot->pipe, pipe, _TRUNCATE);
    boot->origImportRva = imp.VirtualAddress;
    boot->origImportSize = imp.Size;
    boot->origBoundRva = bound.VirtualAddress;
    boot->origBoundSize = bound.Size;
    boot->blockBase = block;

    auto* desc = (IMAGE_IMPORT_DESCRIPTOR*)(local + offDesc);
    desc[0].OriginalFirstThunk = blockRva + (DWORD)offInt;
    desc[0].FirstThunk = blockRva + (DWORD)offIat;
    desc[0].Name = blockRva + (DWORD)offName;
    memcpy(desc + 1, orig, origCount * sizeof(IMAGE_IMPORT_DESCRIPTOR));
    // the original descriptors carry stale bound-import timestamps: force a normal bind
    for (DWORD i = 1; i <= origCount; ++i)
        if (desc[i].TimeDateStamp)
            desc[i].TimeDateStamp = 0;

    ((Ptr*)(local + offInt))[0] = (Ptr)(OrdFlag | 1);  // sensor export ordinal #1
    ((Ptr*)(local + offIat))[0] = (Ptr)(OrdFlag | 1);
    memcpy(local + offName, name, (size_t)nameLen);

    if (!Write(hProcess, block, local, total)) {
        VirtualFreeEx(hProcess, (LPVOID)block, 0, MEM_RELEASE);
        return ERROR_PARTIAL_COPY;
    }

    IMAGE_DATA_DIRECTORY dirs[2] = {};
    dirs[0].VirtualAddress = blockRva + (DWORD)offDesc;
    dirs[0].Size = (DWORD)descBytes;
    const ULONG_PTR dirAt = base + dos.e_lfanew + offsetof(NtHdr, OptionalHeader.DataDirectory);
    const IMAGE_DATA_DIRECTORY noBound{};
    if (!WriteProtected(hProcess, dirAt + IMAGE_DIRECTORY_ENTRY_IMPORT * sizeof(IMAGE_DATA_DIRECTORY), &dirs[0], sizeof(dirs[0])) ||
        !WriteProtected(hProcess, dirAt + IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT * sizeof(IMAGE_DATA_DIRECTORY), &noBound, sizeof(noBound))) {
        VirtualFreeEx(hProcess, (LPVOID)block, 0, MEM_RELEASE);
        return ERROR_PARTIAL_COPY;
    }
    return ERROR_SUCCESS;
}

}  // namespace wbinject

// Import-table injection. Returns ERROR_SUCCESS or a Win32 error; the process must not have
// run yet (PEB->Ldr still null). x64 targets need the x64 sensor, 32-bit (WoW64) targets the
// x86 one - dllPath must match (see WbSensorFor).
inline DWORD WbInjectViaImports(HANDLE hProcess, const wchar_t* dllPath, const wchar_t* pipe)
{
    using namespace wbinject;
    WbTargetPeb t;
    if (!TargetPeb(hProcess, &t))
        return ERROR_NOT_SUPPORTED;
    if (t.wow64)  // 32-bit PEB: Ldr +0x0C, ImageBaseAddress +0x08; block below 2 GB
        return InjectImports<IMAGE_NT_HEADERS32, DWORD, IMAGE_NT_OPTIONAL_HDR32_MAGIC, 0x0C, 0x08, IMAGE_ORDINAL_FLAG32>(
            hProcess, t.peb, dllPath, pipe, 0x7FFF0000);
#ifdef _WIN64
    return InjectImports<IMAGE_NT_HEADERS64, ULONGLONG, IMAGE_NT_OPTIONAL_HDR64_MAGIC, 0x18, 0x10, IMAGE_ORDINAL_FLAG64>(
        hProcess, t.peb, dllPath, pipe, ~(ULONG_PTR)0);
#else
    return ERROR_NOT_SUPPORTED;
#endif
}

// The sensor matching a process: winbox_hook.dll (x64) or winbox_hook32.dll (x86), next to
// each other. x64Path names the x64 one.
inline bool WbSensorFor(HANDLE hProcess, const wchar_t* x64Path, wchar_t* out, size_t cch)
{
    const int bits = WbProcessBits(hProcess);
    if (!bits || wcsncpy_s(out, cch, x64Path, _TRUNCATE))
        return false;
    if (bits == 32) {
        wchar_t* dot = wcsrchr(out, L'.');
        if (!dot || (size_t)(dot - out) + 7 >= cch)
            return false;
        wcscpy_s(dot, cch - (size_t)(dot - out), L"32.dll");
    }
    return true;
}

// Remote base address of a loaded module, by file name.
inline ULONG_PTR WbRemoteModuleBase(HANDLE hProcess, const wchar_t* path)
{
    HMODULE mods[1024];
    DWORD needed = 0;
    if (!K32EnumProcessModulesEx(hProcess, mods, sizeof(mods), &needed, LIST_MODULES_64BIT))
        return 0;
    const wchar_t* want = wcsrchr(path, L'\\');
    want = want ? want + 1 : path;
    for (DWORD i = 0; i < needed / sizeof(HMODULE) && i < _countof(mods); ++i) {
        wchar_t base[MAX_PATH];
        if (K32GetModuleBaseNameW(hProcess, mods[i], base, MAX_PATH) && _wcsicmp(base, want) == 0)
            return (ULONG_PTR)mods[i];
    }
    return 0;
}

inline DWORD WbRunRemote(HANDLE hProcess, LPTHREAD_START_ROUTINE start, void* arg, DWORD timeoutMs, DWORD* exitCode)
{
    HANDLE th = CreateRemoteThread(hProcess, nullptr, 0, start, arg, 0, nullptr);
    if (!th)
        return GetLastError();
    DWORD err = ERROR_SUCCESS;
    if (WaitForSingleObject(th, timeoutMs) != WAIT_OBJECT_0)
        err = WAIT_TIMEOUT;
    else if (exitCode)
        GetExitCodeThread(th, exitCode);
    CloseHandle(th);
    return err;
}

// Fallback: LoadLibraryW in a remote thread, then WbStartRemote(boot). startRva is the RVA of
// the sensor's WbStartRemote export.
inline DWORD WbInjectViaThread(HANDLE hProcess, const wchar_t* dllPath, const wchar_t* pipe, DWORD startRva, DWORD timeoutMs)
{
    const SIZE_T pathBytes = (wcslen(dllPath) + 1) * sizeof(wchar_t);
    const SIZE_T total = sizeof(WbBoot) + pathBytes;
    BYTE* remote = (BYTE*)VirtualAllocEx(hProcess, nullptr, total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote)
        return GetLastError();
    WbBoot boot{};
    boot.magic = WB_BOOT_MAGIC;
    boot.version = WB_PROTOCOL_VERSION;
    wcsncpy_s(boot.pipe, pipe, _TRUNCATE);
    boot.blockBase = 0;  // freed by us, not by the sensor
    DWORD err = ERROR_SUCCESS;
    if (!wbinject::Write(hProcess, (ULONG_PTR)remote, &boot, sizeof(boot)) ||
        !wbinject::Write(hProcess, (ULONG_PTR)remote + sizeof(WbBoot), dllPath, pathBytes)) {
        err = ERROR_PARTIAL_COPY;
    } else {
        auto loadLib = (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
        DWORD code = 0;
        err = WbRunRemote(hProcess, loadLib, remote + sizeof(WbBoot), timeoutMs, &code);
        if (err == ERROR_SUCCESS && code == 0)
            err = ERROR_DLL_INIT_FAILED;
        if (err == ERROR_SUCCESS) {
            const ULONG_PTR mod = WbRemoteModuleBase(hProcess, dllPath);
            code = 0;
            err = mod ? WbRunRemote(hProcess, (LPTHREAD_START_ROUTINE)(mod + startRva), remote, timeoutMs, &code)
                      : ERROR_MOD_NOT_FOUND;
            if (err == ERROR_SUCCESS && code == 0)
                err = ERROR_DLL_INIT_FAILED;
        }
    }
    if (err != WAIT_TIMEOUT)  // the remote thread may still be using the buffer
        VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE);
    return err;
}

// Injects the sensor; import-table injection first, remote thread as fallback.
// *method receives "imports" or "thread".
inline DWORD WbInjectSensor(HANDLE hProcess, const wchar_t* dllPath, const wchar_t* pipe, DWORD startRva,
                            DWORD timeoutMs, const wchar_t** method)
{
    DWORD err = WbInjectViaImports(hProcess, dllPath, pipe);
    if (err == ERROR_SUCCESS) {
        if (method)
            *method = L"imports";
        return err;
    }
    if (method)
        *method = L"thread";
    if (WbProcessBits(hProcess) != (int)(sizeof(void*) * 8))
        return err;  // the remote-thread fallback needs a target of our own bitness
    return startRva ? WbInjectViaThread(hProcess, dllPath, pipe, startRva, timeoutMs) : err;
}
