// wb_fakeip.h - stable fake addresses for simulated DNS.
//
// Every name maps to an address in 198.18.0.0/15 (RFC 2544 benchmarking range: never routed on
// the internet). The mapping is a pure function of the lower-cased name, so the sensor (in any
// process) and the fake DNS server agree without talking to each other.
#pragma once
#include <stdint.h>
#include <wchar.h>

// Writes the 4 address bytes (network order) for name.
inline void WbFakeIpForName(const wchar_t* name, uint8_t out[4])
{
    uint32_t h = 2166136261u;  // FNV-1a over the lower-cased UTF-16 name, trailing dot ignored
    size_t n = wcslen(name);
    if (n && name[n - 1] == L'.')
        --n;
    for (size_t i = 0; i < n; ++i) {
        wchar_t c = name[i];
        if (c >= L'A' && c <= L'Z')
            c = (wchar_t)(c - L'A' + L'a');
        h = (h ^ (uint8_t)c) * 16777619u;
        h = (h ^ (uint8_t)(c >> 8)) * 16777619u;
    }
    out[0] = 198;
    out[1] = (uint8_t)(18 + ((h >> 16) & 1));
    out[2] = (uint8_t)(h >> 8);
    uint8_t d = (uint8_t)h;
    out[3] = d == 0 ? 1 : d == 255 ? 254 : d;
}

inline bool WbIsFakeIp(const uint8_t a[4]) { return a[0] == 198 && (a[1] == 18 || a[1] == 19); }
