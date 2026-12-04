// cryptbuf.cpp - plaintext of the program's own decryption and decompression (WB_CFG_BUFFERS).
//
// Packed stages, C2 configurations and stolen-data archives pass through a handful of APIs in
// plaintext. The buffers are saved by the controller (evidence\buffers) - usually the quickest
// way to a sample's configuration or its next stage:
//   bcrypt     BCryptDecrypt (output), BCryptEncrypt (input, before encryption)
//   cryptsp    CryptDecrypt (output), CryptEncrypt (input)       - advapi32 calls these too
//   crypt32    CryptUnprotectData (output): DPAPI - browser master keys, saved credentials
//   ntdll      RtlDecompressBuffer / RtlDecompressBufferEx (output)
//   cabinet    Decompress (output) - the Compression API
// Only calls made by the program's own code (or JIT code) are captured: Windows uses the same
// functions internally all the time (TLS, certificate checks). Each API is captured at most
// kMaxPerApi times per process; decrypted / decompressed PE images are flagged.
#include "sensor.h"
#include <bcrypt.h>
#include <wchar.h>
#include <intrin.h>

#pragma intrinsic(_ReturnAddress)

namespace {

constexpr LONG  kMaxPerApi = 48;
constexpr ULONG kMinBytes = 16;

typedef NTSTATUS(WINAPI* BCryptCrypt_t)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, VOID*, PUCHAR, ULONG, PUCHAR, ULONG, ULONG*, ULONG);
typedef BOOL(WINAPI* CryptDecrypt_t)(ULONG_PTR, ULONG_PTR, BOOL, DWORD, BYTE*, DWORD*);
typedef BOOL(WINAPI* CryptEncrypt_t)(ULONG_PTR, ULONG_PTR, BOOL, DWORD, BYTE*, DWORD*, DWORD);
struct Blob {
    DWORD cbData;
    BYTE* pbData;
};
typedef BOOL(WINAPI* CryptUnprotectData_t)(Blob*, LPWSTR*, Blob*, PVOID, PVOID, DWORD, Blob*);
typedef NTSTATUS(NTAPI* RtlDecompressBuffer_t)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG);
typedef NTSTATUS(NTAPI* RtlDecompressBufferEx_t)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG, PVOID);
typedef BOOL(WINAPI* Decompress_t)(PVOID, LPCVOID, SIZE_T, PVOID, SIZE_T, PSIZE_T);

BCryptCrypt_t           O_BCryptDecrypt = nullptr, O_BCryptEncrypt = nullptr;
CryptDecrypt_t          O_CryptDecrypt = nullptr;
CryptEncrypt_t          O_CryptEncrypt = nullptr;
CryptUnprotectData_t    O_CryptUnprotectData = nullptr;
RtlDecompressBuffer_t   O_RtlDecompressBuffer = nullptr;
RtlDecompressBufferEx_t O_RtlDecompressBufferEx = nullptr;
Decompress_t            O_Decompress = nullptr;
struct UString {
    DWORD  Length;
    DWORD  MaximumLength;
    PUCHAR Buffer;
};
typedef NTSTATUS(WINAPI* SystemFunction032_t)(UString*, const UString*);
SystemFunction032_t O_SystemFunction032 = nullptr;

enum Api { kBDec, kBEnc, kCDec, kCEnc, kDpapi, kRtl, kCab, kRc4, kApis };
const char* const kNames[kApis] = {"BCryptDecrypt", "BCryptEncrypt", "CryptDecrypt", "CryptEncrypt", "CryptUnprotectData",
                                   "RtlDecompressBuffer", "Decompress", "SystemFunction032"};
volatile LONG g_count[kApis];

bool Active() { return (g_cfg.flags & WB_CFG_BUFFERS) != 0; }

// Logs and saves `data` when the call came from the program. `what` says which side it is.
void Capture(Api api, const void* data, size_t size, NTSTATUS status, void* ret, const wchar_t* what)
{
    if (!Active() || !data || size < kMinBytes)
        return;
    WbGuard g;
    if (!g)
        return;
    WbEv ev;
    ev.Begin(kNames[api], WB_CAT_SYS, status, ret);
    if (ev.systemOrigin)
        return;  // Windows' own use (TLS, certificates, ...)
    if (InterlockedIncrement(&g_count[api]) > kMaxPerApi)
        return;
    ev.Add(L"%ls %llu bytes", what, (unsigned long long)size);
    BYTE head[48];
    const size_t n = size < sizeof(head) ? size : sizeof(head);
    if (WbSafeCopy(head, data, n)) {
        wchar_t preview[sizeof(head) + 1];
        for (size_t i = 0; i < n; ++i)
            preview[i] = head[i] >= 0x20 && head[i] < 0x7F && head[i] != '"' && head[i] != '[' && head[i] != ']' ? (wchar_t)head[i] : L'.';
        preview[n] = 0;
        ev.Add(L" \"%ls\"", preview);
        if (n >= 2 && head[0] == 'M' && head[1] == 'Z')
            ev.Flag(WB_F_SUSPICIOUS, api == kRtl || api == kCab ? L"decompressed PE image (next stage?)"
                                                                 : L"decrypted PE image (next stage?)", "T1140");
    }
    if (api == kDpapi)
        ev.Flag(WB_F_SUSPICIOUS, L"DPAPI decryption (browser master key / saved credentials?)", "T1555");
    if (api == kRc4) {
        // undocumented RC4 helper: favourite of sleep-obfuscation implants (encrypting their own code)
        MEMORY_BASIC_INFORMATION mbi;
        // an allocation created executable (PAGE_EXECUTE_*), now being encrypted in place
        const bool code = VirtualQuery(data, &mbi, sizeof(mbi)) && mbi.Type == MEM_PRIVATE && (mbi.AllocationProtect & 0xF0);
        ev.Flag(WB_F_SUSPICIOUS, code ? L"RC4 over code memory (sleep obfuscation?)" : L"RC4 via SystemFunction032",
                code ? "T1027,T1497.003" : "T1027");
    }
    WbCaptureReply reply{};
    if (WbIpcCapture(WB_CAP_BUFFER, data, size, kNames[api], L"", &reply) && reply.file[0])
        ev.Flag(WB_F_EVIDENCE, reply.file);
    ev.Send();
}

NTSTATUS WINAPI H_BCryptDecrypt(BCRYPT_KEY_HANDLE k, PUCHAR in, ULONG inLen, VOID* pad, PUCHAR iv, ULONG ivLen, PUCHAR out,
                                ULONG outLen, ULONG* result, ULONG flags)
{
    const NTSTATUS st = O_BCryptDecrypt(k, in, inLen, pad, iv, ivLen, out, outLen, result, flags);
    ULONG got = 0;
    if (st >= 0 && out && result && WbSafeRead(result, got))
        Capture(kBDec, out, got, st, _ReturnAddress(), L"plaintext");
    return st;
}

NTSTATUS WINAPI H_BCryptEncrypt(BCRYPT_KEY_HANDLE k, PUCHAR in, ULONG inLen, VOID* pad, PUCHAR iv, ULONG ivLen, PUCHAR out,
                                ULONG outLen, ULONG* result, ULONG flags)
{
    if (out)  // not the size query
        Capture(kBEnc, in, inLen, 0, _ReturnAddress(), L"plaintext before encryption,");
    return O_BCryptEncrypt(k, in, inLen, pad, iv, ivLen, out, outLen, result, flags);
}

BOOL WINAPI H_CryptDecrypt(ULONG_PTR key, ULONG_PTR hash, BOOL final, DWORD flags, BYTE* data, DWORD* len)
{
    const BOOL r = O_CryptDecrypt(key, hash, final, flags, data, len);
    DWORD got = 0;
    if (r && data && len && WbSafeRead(len, got))
        Capture(kCDec, data, got, 0, _ReturnAddress(), L"plaintext");
    return r;
}

BOOL WINAPI H_CryptEncrypt(ULONG_PTR key, ULONG_PTR hash, BOOL final, DWORD flags, BYTE* data, DWORD* len, DWORD bufLen)
{
    DWORD have = 0;
    if (data && len && WbSafeRead(len, have))
        Capture(kCEnc, data, have, 0, _ReturnAddress(), L"plaintext before encryption,");
    return O_CryptEncrypt(key, hash, final, flags, data, len, bufLen);
}

BOOL WINAPI H_CryptUnprotectData(Blob* in, LPWSTR* descr, Blob* entropy, PVOID reserved, PVOID prompt, DWORD flags, Blob* out)
{
    const BOOL r = O_CryptUnprotectData(in, descr, entropy, reserved, prompt, flags, out);
    Blob b{};
    if (r && out && WbSafeRead(out, b))
        Capture(kDpapi, b.pbData, b.cbData, 0, _ReturnAddress(), L"unprotected secret,");
    return r;
}

// RC4 in place: the plaintext is the input - captured before the call.
NTSTATUS WINAPI H_SystemFunction032(UString* data, const UString* key)
{
    UString d{};
    if (data && WbSafeRead(data, d))
        Capture(kRc4, d.Buffer, d.Length, 0, _ReturnAddress(), L"RC4 input");
    return O_SystemFunction032(data, key);
}

NTSTATUS NTAPI H_RtlDecompressBuffer(USHORT format, PUCHAR out, ULONG outLen, PUCHAR in, ULONG inLen, PULONG final)
{
    const NTSTATUS st = O_RtlDecompressBuffer(format, out, outLen, in, inLen, final);
    ULONG got = 0;
    if (st >= 0 && final && WbSafeRead(final, got))
        Capture(kRtl, out, got, st, _ReturnAddress(), L"decompressed");
    return st;
}

NTSTATUS NTAPI H_RtlDecompressBufferEx(USHORT format, PUCHAR out, ULONG outLen, PUCHAR in, ULONG inLen, PULONG final, PVOID ws)
{
    const NTSTATUS st = O_RtlDecompressBufferEx(format, out, outLen, in, inLen, final, ws);
    ULONG got = 0;
    if (st >= 0 && final && WbSafeRead(final, got))
        Capture(kRtl, out, got, st, _ReturnAddress(), L"decompressed");
    return st;
}

BOOL WINAPI H_Decompress(PVOID h, LPCVOID in, SIZE_T inLen, PVOID out, SIZE_T outLen, PSIZE_T got)
{
    const BOOL r = O_Decompress(h, in, inLen, out, outLen, got);
    SIZE_T n = 0;
    if (r && out && got && WbSafeRead(got, n))
        Capture(kCab, out, n, 0, _ReturnAddress(), L"decompressed");
    return r;
}

}  // namespace

void WbCryptOnModule(HMODULE m, const wchar_t* baseName)
{
    if (!Active())
        return;
    if (_wcsicmp(baseName, L"bcrypt.dll") == 0) {
        WbHookExport(m, "BCryptDecrypt", (void*)H_BCryptDecrypt, (void**)&O_BCryptDecrypt);
        WbHookExport(m, "BCryptEncrypt", (void*)H_BCryptEncrypt, (void**)&O_BCryptEncrypt);
    } else if (_wcsicmp(baseName, L"cryptsp.dll") == 0) {
        WbHookExport(m, "CryptDecrypt", (void*)H_CryptDecrypt, (void**)&O_CryptDecrypt);
        WbHookExport(m, "CryptEncrypt", (void*)H_CryptEncrypt, (void**)&O_CryptEncrypt);
        WbHookExport(m, "SystemFunction032", (void*)H_SystemFunction032, (void**)&O_SystemFunction032);
    } else if (_wcsicmp(baseName, L"crypt32.dll") == 0) {
        WbHookExport(m, "CryptUnprotectData", (void*)H_CryptUnprotectData, (void**)&O_CryptUnprotectData);
    } else if (_wcsicmp(baseName, L"cabinet.dll") == 0) {
        WbHookExport(m, "Decompress", (void*)H_Decompress, (void**)&O_Decompress);
    }
}

void WbCryptInit()
{
    if (!Active())
        return;
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    WbHookExport(ntdll, "RtlDecompressBuffer", (void*)H_RtlDecompressBuffer, (void**)&O_RtlDecompressBuffer);
    WbHookExport(ntdll, "RtlDecompressBufferEx", (void*)H_RtlDecompressBufferEx, (void**)&O_RtlDecompressBufferEx);
    static const wchar_t* const kModules[] = {L"bcrypt.dll", L"cryptsp.dll", L"crypt32.dll", L"cabinet.dll"};
    for (const wchar_t* m : kModules)
        if (HMODULE h = GetModuleHandleW(m))
            WbCryptOnModule(h, m);
}
