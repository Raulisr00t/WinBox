// amsi.cpp - content seen by the Antimalware Scan Interface.
//
// PowerShell, the Windows Script Host (JScript / VBScript), Office VBA, .NET (Assembly.Load of
// a byte array) and others hand every piece of code to AMSI right before running it - after
// all decoding and deobfuscation. Hooking amsi!AmsiScanBuffer / AmsiScanString therefore yields
// the real script / assembly the sample executes. The full content is saved by the controller
// (evidence\scripts) and a preview is logged.
//
// Attempts to disable AMSI by patching amsi.dll are reported by the code-patch detection in
// NtProtectVirtualMemory / NtWriteVirtualMemory (tagged "AMSI bypass").
#include "sensor.h"
#include <wchar.h>
#include <intrin.h>

#pragma intrinsic(_ReturnAddress)

namespace {

typedef HRESULT(WINAPI* AmsiScanBuffer_t)(void* ctx, PVOID buffer, ULONG length, LPCWSTR contentName, void* session, int* result);
typedef HRESULT(WINAPI* AmsiScanString_t)(void* ctx, LPCWSTR string, LPCWSTR contentName, void* session, int* result);
AmsiScanBuffer_t O_AmsiScanBuffer = nullptr;
AmsiScanString_t O_AmsiScanString = nullptr;

// HAMSICONTEXT: { DWORD Signature ('AMSI'); PWSTR AppName; IAntimalware*; ... } (undocumented)
void AppName(void* ctx, wchar_t* out, size_t cch)
{
    out[0] = 0;
    const wchar_t* name = nullptr;
    if (WbSafeRead((const wchar_t* const*)((const BYTE*)ctx + 8), name) && name)
        WbSafeCopyWide(name, 63, out, cch);
}

void Capture(void* ctx, const void* buffer, ULONG length, LPCWSTR contentName, void* ret, const char* api)
{
    if (!(g_cfg.flags & WB_CFG_AMSI) || !buffer || !length)
        return;
    WbGuard g;
    if (!g)
        return;
    wchar_t app[64], name[128];
    AppName(ctx, app, _countof(app));
    WbSafeCopyWide(contentName, 127, name, _countof(name));
    WbCaptureReply reply{};
    const bool saved = WbIpcCapture(WB_CAP_BLOB, buffer, length, "amsi", name[0] ? name : (app[0] ? app : L"content"), &reply);

    WbEv ev;
    ev.Begin(api, WB_CAT_SCRIPT, 0, ret);
    ev.Add(L"app=\"%ls\"", app[0] ? app : L"?");
    if (name[0])
        ev.Add(L" name=\"%ls\"", name);
    ev.Add(L" len=%lu ", length);
    // preview: UTF-16 text for scripts, raw bytes otherwise
    wchar_t preview[201];
    size_t n = 0;
    const size_t chars = length / 2 < 200 ? length / 2 : 200;
    bool text = length >= 4 && (length & 1) == 0;
    if (text) {
        wchar_t tmp[200];
        if (!WbSafeCopy(tmp, buffer, chars * sizeof(wchar_t)))
            text = false;
        for (size_t i = 0; text && i < chars; ++i) {
            wchar_t c = tmp[i];
            if (c == 0)
                break;
            preview[n++] = (c == L'\r' || c == L'\n' || c == L'\t') ? L' ' : (c < 0x20 ? L'.' : c);
        }
        preview[n] = 0;
    }
    if (text && n)
        ev.Add(L"\"%ls%ls\"", preview, length / 2 > chars ? L"..." : L"");
    else
        ev.AddHex(buffer, length, 32);
    if (saved)
        ev.Flag(WB_F_EVIDENCE, reply.file[0] ? reply.file : L"saved");
    ev.Send();
}

HRESULT WINAPI H_AmsiScanBuffer(void* ctx, PVOID buffer, ULONG length, LPCWSTR contentName, void* session, int* result)
{
    Capture(ctx, buffer, length, contentName, _ReturnAddress(), "AMSI.ScanBuffer");
    return O_AmsiScanBuffer(ctx, buffer, length, contentName, session, result);
}

HRESULT WINAPI H_AmsiScanString(void* ctx, LPCWSTR string, LPCWSTR contentName, void* session, int* result)
{
    size_t len = 0;
    __try {
        while (string && string[len] && len < (16u << 20))
            ++len;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    Capture(ctx, string, (ULONG)(len * sizeof(wchar_t)), contentName, _ReturnAddress(), "AMSI.ScanString");
    return O_AmsiScanString(ctx, string, contentName, session, result);
}

void Install(HMODULE m)
{
    int n = WbHookExport(m, "AmsiScanBuffer", (void*)H_AmsiScanBuffer, (void**)&O_AmsiScanBuffer);
    n += WbHookExport(m, "AmsiScanString", (void*)H_AmsiScanString, (void**)&O_AmsiScanString);
    if (n)
        WbInfo(L"AMSI hooks: %d functions hooked - script content will be captured", n);
}

}  // namespace

void WbAmsiInit()
{
    if (g_cfg.flags & WB_CFG_AMSI)
        if (HMODULE m = GetModuleHandleW(L"amsi.dll"))
            Install(m);
}

void WbAmsiOnModule(HMODULE module, const wchar_t* baseName)
{
    if ((g_cfg.flags & WB_CFG_AMSI) && _wcsicmp(baseName, L"amsi.dll") == 0)
        Install(module);
}
