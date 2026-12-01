// wb_fakeip.h - stable fake addresses for simulated DNS.
//
// Every name maps to an ordinary-looking public IPv4 address. The mapping is a pure function of
// the lower-cased name, so the sensor (in any process) and the fake DNS server agree without
// talking to each other.
//
// Why public-looking addresses are safe: the sensor rewrites *every* outbound connection to a
// fakenet listener regardless of its destination, and the AppContainer has no network
// capability, so nothing is ever sent to these addresses. Using a reserved range instead (such
// as 198.18.0.0/15) would let a sample detect the sandbox by looking at the answer.
#pragma once
#include <stdint.h>
#include <wchar.h>

// First octets of large, ordinary public allocations (cloud and hosting providers). None of
// them is private, loopback, link-local, multicast, documentation or benchmarking space.
static const uint8_t kWbFakeFirstOctets[] = {23, 34, 35, 45, 52, 54, 64, 66, 69, 72, 74, 104, 107, 142, 151, 162, 185, 199, 208, 209};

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
    h ^= h >> 15;
    h *= 0x2C1B3C6Du;
    h ^= h >> 12;
    out[0] = kWbFakeFirstOctets[h % (sizeof(kWbFakeFirstOctets) / sizeof(kWbFakeFirstOctets[0]))];
    out[1] = (uint8_t)(h >> 8);
    out[2] = (uint8_t)(h >> 16);
    uint8_t d = (uint8_t)(h >> 24);
    out[3] = d == 0 ? 1 : d == 255 ? 254 : d;
}

// Heuristic for machine-generated names (DGA domains, kill-switch domains, "does a random name
// resolve?" sandbox checks). Looks at the longest label below the public suffix.
inline bool WbLooksRandomName(const wchar_t* name)
{
    if (!name)
        return false;
    size_t n = wcslen(name);
    if (n && name[n - 1] == L'.')
        --n;
    // split labels; ignore the last one (TLD)
    size_t best = 0, bestStart = 0, start = 0, lastDot = (size_t)-1;
    for (size_t i = 0; i <= n; ++i) {
        if (i == n || name[i] == L'.') {
            if (i < n)
                lastDot = i;
            if (i < n && i - start > best) {
                best = i - start;
                bestStart = start;
            }
            start = i + 1;
        }
    }
    if (lastDot == (size_t)-1 || best < 10)
        return false;
    const wchar_t* l = name + bestStart;
    int vowels = 0, digits = 0, letters = 0, run = 0, maxRun = 0, distinct = 0;
    bool seen[128] = {};
    for (size_t i = 0; i < best; ++i) {
        wchar_t c = l[i];
        if (c >= L'A' && c <= L'Z')
            c = (wchar_t)(c - L'A' + L'a');
        if (c < 128 && !seen[c]) {
            seen[c] = true;
            ++distinct;
        }
        if (c >= L'0' && c <= L'9') {
            ++digits;
            run = 0;
        } else if (c >= L'a' && c <= L'z') {
            ++letters;
            if (c == L'a' || c == L'e' || c == L'i' || c == L'o' || c == L'u' || c == L'y') {
                ++vowels;
                run = 0;
            } else if (++run > maxRun) {
                maxRun = run;
            }
        } else {
            run = 0;  // '-' etc.
        }
    }
    if (!letters)
        return false;
    const double vowelRatio = (double)vowels / letters;
    int score = 0;
    if (maxRun >= 5) ++score;                       // "qwrtzk"
    if (vowelRatio < 0.22) ++score;                 // few vowels
    if (digits && letters && digits * 4 >= (int)best) ++score;  // mixed digits
    if (best >= 20) ++score;                        // very long label
    if (distinct * 10 >= (int)best * 7 && best >= 14) ++score;   // high character diversity
    return score >= 2;
}
