// identity.cpp - a different machine identity per session (WB_CFG_IDENTITY).
//
// Values that identify the analyst's machine - to the malware's operators, and to the lists
// of "known sandbox / analyst machines" some families carry - are replaced by values derived
// from the session's random seed (WbConfig::idSeed), so every process of a session agrees:
//   computer name       GetComputerName(Ex) A/W, registry (ComputerName, Tcpip Hostname),
//                       COMPUTERNAME / USERDOMAIN / LOGONSERVER - same length as the real one
//   MachineGuid         HKLM\SOFTWARE\Microsoft\Cryptography (a common bot id)
//   ProductId           HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion (digits replaced)
//   HwProfileGuid       ...\IDConfigDB\Hardware Profiles\0001
//   volume serials      FileFsVolumeInformation
//   MAC addresses       device part (the vendor prefix stays plausible), see hwprofile.cpp
// The user name is left alone: it is part of every profile path, and changing it in some
// places but not others would itself give the sandbox away.
#include "sensor.h"
#include <wchar.h>

namespace {

bool Active() { return (g_cfg.flags & WB_CFG_IDENTITY) != 0 && g_cfg.idSeed != 0; }

uint32_t Mix(uint32_t x)
{
    x ^= x >> 16;
    x *= 0x7feb352d;
    x ^= x >> 15;
    x *= 0x846ca68b;
    return x ^ (x >> 16);
}
uint32_t Rand(uint32_t salt) { return Mix(g_cfg.idSeed ^ Mix(salt)); }

wchar_t g_realName[64] = L"", g_fakeName[64] = L"";

// A believable name of the same length: DESKTOP-XXXXXXX style when the real one is, letters and
// digits otherwise.
void MakeName()
{
    const size_t n = wcslen(g_realName);
    const wchar_t* chars = L"ABCDEFGHJKLMNPQRSTUVWXYZ0123456789";
    const bool desktop = n == 15 && _wcsnicmp(g_realName, L"DESKTOP-", 8) == 0;
    for (size_t i = 0; i < n && i < 63; ++i)
        g_fakeName[i] = desktop && i < 8 ? g_realName[i] : chars[Rand(100 + (uint32_t)i) % 34];
    g_fakeName[n < 63 ? n : 63] = 0;
}

// replaces the real computer name inside s (case-insensitively, case of the match kept)
template <class Ch>
void ReplaceName(Ch* s, size_t len)
{
    const size_t n = wcslen(g_realName);
    if (!n || len < n)
        return;
    for (size_t i = 0; i + n <= len; ++i) {
        size_t k = 0;
        while (k < n && (wchar_t)towupper((wchar_t)s[i + k]) == (wchar_t)towupper(g_realName[k]))
            ++k;
        if (k == n)
            for (k = 0; k < n; ++k)
                s[i + k] = (Ch)(iswlower((wchar_t)s[i + k]) ? towlower(g_fakeName[k]) : g_fakeName[k]);
    }
}

void Guid(uint32_t salt, wchar_t* out)  // 36 characters, lower-case hex
{
    uint32_t v[4] = {Rand(salt), Rand(salt + 1), Rand(salt + 2), Rand(salt + 3)};
    swprintf(out, 37, L"%08x-%04x-%04x-%04x-%04x%08x", v[0], v[1] >> 16, (v[1] & 0x0FFF) | 0x4000, (v[2] >> 16 & 0x3FFF) | 0x8000,
             v[2] & 0xFFFF, v[3]);
}

typedef BOOL(WINAPI* GetNameW_t)(LPWSTR, LPDWORD);
typedef BOOL(WINAPI* GetNameA_t)(LPSTR, LPDWORD);
typedef BOOL(WINAPI* GetNameExW_t)(int, LPWSTR, LPDWORD);
typedef BOOL(WINAPI* GetNameExA_t)(int, LPSTR, LPDWORD);
struct NameApis {
    GetNameW_t   w = nullptr;
    GetNameA_t   a = nullptr;
    GetNameExW_t exw = nullptr;
    GetNameExA_t exa = nullptr;
} g_kb, g_k32;

#define NAME_HOOKS(o)                                                                                              \
    BOOL WINAPI H_GetComputerNameW_##o(LPWSTR b, LPDWORD n)                                                       \
    {                                                                                                              \
        const BOOL r = g_##o.w(b, n);                                                                              \
        if (r && b && n)                                                                                           \
            __try { ReplaceName(b, *n); } __except (EXCEPTION_EXECUTE_HANDLER) {}                                 \
        return r;                                                                                                  \
    }                                                                                                              \
    BOOL WINAPI H_GetComputerNameA_##o(LPSTR b, LPDWORD n)                                                        \
    {                                                                                                              \
        const BOOL r = g_##o.a(b, n);                                                                              \
        if (r && b && n)                                                                                           \
            __try { ReplaceName(b, *n); } __except (EXCEPTION_EXECUTE_HANDLER) {}                                 \
        return r;                                                                                                  \
    }                                                                                                              \
    BOOL WINAPI H_GetComputerNameExW_##o(int f, LPWSTR b, LPDWORD n)                                              \
    {                                                                                                              \
        const BOOL r = g_##o.exw(f, b, n);                                                                         \
        if (r && b && n)                                                                                           \
            __try { ReplaceName(b, *n); } __except (EXCEPTION_EXECUTE_HANDLER) {}                                 \
        return r;                                                                                                  \
    }                                                                                                              \
    BOOL WINAPI H_GetComputerNameExA_##o(int f, LPSTR b, LPDWORD n)                                               \
    {                                                                                                              \
        const BOOL r = g_##o.exa(f, b, n);                                                                         \
        if (r && b && n)                                                                                           \
            __try { ReplaceName(b, *n); } __except (EXCEPTION_EXECUTE_HANDLER) {}                                 \
        return r;                                                                                                  \
    }
NAME_HOOKS(kb)
NAME_HOOKS(k32)

void HookNames(HMODULE m, NameApis& o, void* w, void* a, void* exw, void* exa)
{
    WbHookExport(m, "GetComputerNameW", w, (void**)&o.w);
    WbHookExport(m, "GetComputerNameA", a, (void**)&o.a);
    WbHookExport(m, "GetComputerNameExW", exw, (void**)&o.exw);
    WbHookExport(m, "GetComputerNameExA", exa, (void**)&o.exa);
}

void FixEnv(const wchar_t* name)
{
    wchar_t v[256];
    if (GetEnvironmentVariableW(name, v, _countof(v))) {
        ReplaceName(v, wcslen(v));
        SetEnvironmentVariableW(name, v);
    }
}

}  // namespace

void WbIdInit()
{
    if (!Active())
        return;
    DWORD n = _countof(g_realName);
    if (!GetComputerNameW(g_realName, &n))  // the sensor's own import: the real name
        return;
    MakeName();
    static const wchar_t* const kVars[] = {L"COMPUTERNAME", L"USERDOMAIN", L"LOGONSERVER", L"USERDOMAIN_ROAMINGPROFILE"};
    for (const wchar_t* v : kVars)
        FixEnv(v);
    HookNames(GetModuleHandleW(L"kernelbase.dll"), g_kb, (void*)H_GetComputerNameW_kb, (void*)H_GetComputerNameA_kb,
              (void*)H_GetComputerNameExW_kb, (void*)H_GetComputerNameExA_kb);
    HookNames(GetModuleHandleW(L"kernel32.dll"), g_k32, (void*)H_GetComputerNameW_k32, (void*)H_GetComputerNameA_k32,
              (void*)H_GetComputerNameExW_k32, (void*)H_GetComputerNameExA_k32);
    WbInfo(L"identity: this session's machine is \"%ls\"", g_fakeName);
}

const wchar_t* WbIdComputerName()
{
    if (!g_realName[0]) {
        DWORD n = _countof(g_realName);
        GetComputerNameW(g_realName, &n);
    }
    return Active() && g_fakeName[0] ? g_fakeName : g_realName;
}

// Stable within a session; without identity randomisation, stable per machine.
uint32_t WbIdValue(uint32_t salt)
{
    if (Active())
        return Rand(salt);
    uint32_t h = 2166136261u;
    for (const wchar_t* c = WbIdComputerName(); *c; ++c)
        h = (h ^ (uint32_t)*c) * 16777619u;
    return Mix(h ^ Mix(salt));
}

// Registry value data of identity values (same length as the real data).
void WbIdFixValue(const wchar_t* key, PCUNICODE_STRING valueName, ULONG cls, PVOID info, ULONG length)
{
    if (!Active() || !key || !valueName || !info || cls != 2 /*KeyValuePartialInformation*/ || length < 12)
        return;
    wchar_t value[64];
    WbSafeCopyUS(valueName, value, _countof(value));
    __try {
        const ULONG type = ((ULONG*)info)[1];
        ULONG dataLen = ((ULONG*)info)[2];
        if (12 + (ULONGLONG)dataLen > length)
            dataLen = length - 12;
        wchar_t* data = (wchar_t*)((BYTE*)info + 12);
        const size_t chars = dataLen / sizeof(wchar_t);
        if (type != REG_SZ && type != REG_EXPAND_SZ)
            return;
        if (WbContainsI(key, L"\\ComputerName") || WbContainsI(key, L"\\Tcpip\\Parameters")) {
            ReplaceName(data, chars);
        } else if (WbContainsI(key, L"\\Microsoft\\Cryptography") && _wcsicmp(value, L"MachineGuid") == 0 && chars >= 36) {
            wchar_t g[37];
            Guid(1, g);
            memcpy(data, g, 36 * sizeof(wchar_t));
        } else if (WbContainsI(key, L"\\Hardware Profiles\\") && _wcsicmp(value, L"HwProfileGuid") == 0 && chars >= 38) {
            wchar_t g[37];
            Guid(9, g);
            for (int i = 0; i < 36; ++i)
                data[1 + i] = (wchar_t)towupper(g[i]);
        } else if (WbContainsI(key, L"\\Windows NT\\CurrentVersion") && _wcsicmp(value, L"ProductId") == 0) {
            for (size_t i = 0; i < chars && data[i]; ++i)
                if (iswdigit(data[i]))
                    data[i] = (wchar_t)(L'0' + Rand(200 + (uint32_t)i) % 10);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

// FileFsVolumeInformation (1): { LARGE_INTEGER CreationTime; ULONG SerialNumber; ... }
void WbIdFixVolume(ULONG cls, PVOID info, ULONG length)
{
    if (!Active() || cls != 1 || !info || length < 12)
        return;
    __try {
        ULONG* serial = (ULONG*)((BYTE*)info + 8);
        *serial ^= Rand(*serial) | 0x01010101;  // stable per volume, never the real value
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

// MAC addresses: the device part, stable per adapter
void WbIdFixMac(BYTE* mac, ULONG len)
{
    if (!Active() || len < 6)
        return;
    const uint32_t r = Rand(((uint32_t)mac[3] << 16) | ((uint32_t)mac[4] << 8) | mac[5]) | 0x010101;
    mac[3] ^= (BYTE)r, mac[4] ^= (BYTE)(r >> 8), mac[5] ^= (BYTE)(r >> 16);
}
