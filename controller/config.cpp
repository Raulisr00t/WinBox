// config.cpp - see config.h.
#include "config.h"
#include "util.h"
#include <algorithm>
#include <map>

namespace {

const size_t kMaxFile = 64u << 20;  // bytes read per evidence file

bool Printable(unsigned char c) { return c >= 0x20 && c < 0x7F; }

std::wstring W(const std::string& s) { return std::wstring(s.begin(), s.end()); }

std::string Lower(std::string s)
{
    for (char& c : s)
        c = (char)tolower((unsigned char)c);
    return s;
}

// infrastructure every Windows binary names: not an indicator
bool Benign(const std::string& hostOrUrl)
{
    static const char* const kHosts[] = {
        "microsoft.com", "windows.com", "windowsupdate.com", "msftncsi.com", "live.com", "bing.com", "office.com",
        "w3.org", "xmlsoap.org", "openxmlformats.org", "purl.org", "ietf.org", "schemas.", "digicert.com", "verisign.com",
        "symantec.com", "symcb.com", "symcd.com", "thawte.com", "globalsign.", "sectigo.com", "comodoca.com", "usertrust.com",
        "entrust.net", "godaddy.com", "letsencrypt.org", "identrust.com", "apache.org", "adobe.com", "mozilla.org", "example.com",
        "example.org", "localhost", "127.0.0.1", "0.0.0.0", "openssl.org", "unicode.org", "gnu.org", "python.org", "oracle.com",
        "java.com", "sun.com", "netscape.com", "ocsp.", "crl.", "aia.",
    };
    const std::string l = Lower(hostOrUrl);
    for (const char* h : kHosts)
        if (l.find(h) != std::string::npos)
            return true;
    return false;
}

bool HostChar(char c) { return isalnum((unsigned char)c) || c == '.' || c == '-' || c == '_'; }
bool UrlChar(char c) { return Printable((unsigned char)c) && c != ' ' && c != '"' && c != '\'' && c != '<' && c != '>' && c != '`'; }

// URLs inside a printable string
void Urls(const std::string& s, std::vector<std::string>* out)
{
    for (size_t p = 0; (p = s.find("://", p)) != std::string::npos; p += 3) {
        size_t b = p;
        while (b > 0 && isalpha((unsigned char)s[b - 1]))
            --b;
        const std::string scheme = Lower(s.substr(b, p - b));
        if (scheme != "http" && scheme != "https" && scheme != "ftp" && scheme != "ws" && scheme != "wss" && scheme != "tcp")
            continue;
        size_t e = p + 3, hostEnd;
        while (e < s.size() && HostChar(s[e]))
            ++e;
        hostEnd = e;
        if (hostEnd - (p + 3) < 4 || s.substr(p + 3, hostEnd - p - 3).find('.') == std::string::npos)
            continue;
        while (e < s.size() && UrlChar(s[e]))
            ++e;
        out->push_back(s.substr(b, e - b));
    }
}

bool IsIp(const std::string& s, size_t at, size_t* end)
{
    size_t p = at;
    for (int part = 0; part < 4; ++part) {
        size_t d = 0;
        unsigned v = 0;
        while (p < s.size() && isdigit((unsigned char)s[p]) && d < 3)
            v = v * 10 + (unsigned)(s[p++] - '0'), ++d;
        if (!d || v > 255)
            return false;
        if (part < 3) {
            if (p >= s.size() || s[p] != '.')
                return false;
            ++p;
        }
    }
    *end = p;
    return true;
}

// a.b.c.d:port (a port is required: plain dotted quads in binaries are mostly version numbers)
void Endpoints(const std::string& s, std::vector<std::string>* out)
{
    for (size_t i = 0; i < s.size(); ++i) {
        if (!isdigit((unsigned char)s[i]) || (i && (isalnum((unsigned char)s[i - 1]) || s[i - 1] == '.')))
            continue;
        size_t e;
        if (!IsIp(s, i, &e) || e >= s.size() || s[e] != ':')
            continue;
        size_t q = e + 1, digits = 0;
        unsigned port = 0;
        while (q < s.size() && isdigit((unsigned char)s[q]) && digits < 5)
            port = port * 10 + (unsigned)(s[q++] - '0'), ++digits;
        if (!digits || port == 0 || port > 65535 || (q < s.size() && isdigit((unsigned char)s[q])))
            continue;
        out->push_back(s.substr(i, q - i));
        i = q;
    }
}

bool B58(char c) { return isalnum((unsigned char)c) && c != '0' && c != 'O' && c != 'I' && c != 'l'; }

// whole-token wallet addresses
void Wallets(const std::string& s, std::vector<std::pair<std::string, std::string>>* out)
{
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && !isalnum((unsigned char)s[i]))
            ++i;
        size_t e = i;
        while (e < s.size() && isalnum((unsigned char)s[e]))
            ++e;
        const std::string t = s.substr(i, e - i);
        i = e;
        if (t.size() >= 42 && t.size() <= 62 && t.compare(0, 3, "bc1") == 0) {
            bool ok = true;
            for (char c : t.substr(3))
                ok &= (islower((unsigned char)c) || isdigit((unsigned char)c)) && c != '1' && c != 'b' && c != 'i' && c != 'o';
            if (ok)
                out->push_back({"bitcoin", t});
        } else if (t.size() >= 26 && t.size() <= 35 && (t[0] == '1' || t[0] == '3')) {
            bool ok = true;
            int upper = 0, lower = 0, digit = 0;
            for (char c : t) {
                ok &= B58(c);
                upper += isupper((unsigned char)c) != 0, lower += islower((unsigned char)c) != 0, digit += isdigit((unsigned char)c) != 0;
            }
            if (ok && upper >= 3 && lower >= 3 && digit >= 2)  // random-looking, not a word or a number
                out->push_back({"bitcoin", t});
        } else if (t.size() == 42 && t[0] == '0' && t[1] == 'x') {
            bool ok = true;
            for (char c : t.substr(2))
                ok &= isxdigit((unsigned char)c) != 0;
            if (ok)
                out->push_back({"ethereum", t});
        } else if (t.size() == 95 && t[0] == '4') {
            bool ok = true;
            for (char c : t)
                ok &= B58(c);
            if (ok)
                out->push_back({"monero", t});
        }
    }
}

void Tokens(const std::string& s, const std::wstring& source, Extraction* out)
{
    // Telegram bot token: <8-10 digits>:<35 chars>
    for (size_t p = 0; (p = s.find(':', p)) != std::string::npos; ++p) {
        size_t b = p;
        while (b > 0 && isdigit((unsigned char)s[b - 1]))
            --b;
        if (p - b < 8 || p - b > 10 || (b && isalnum((unsigned char)s[b - 1])))
            continue;
        size_t e = p + 1;
        while (e < s.size() && (isalnum((unsigned char)s[e]) || s[e] == '_' || s[e] == '-'))
            ++e;
        if (e - p - 1 == 35)
            out->findings.push_back({L"telegram", W(s.substr(b, e - b)), source, L"Telegram bot token"});
    }
    for (const char* hook : {"discord.com/api/webhooks/", "discordapp.com/api/webhooks/"})
        for (size_t p = 0; (p = s.find(hook, p)) != std::string::npos; ++p) {
            size_t e = p;
            while (e < s.size() && UrlChar(s[e]))
                ++e;
            out->findings.push_back({L"discord", W(s.substr(p, e - p)), source, L"Discord webhook"});
        }
}

void ScanString(const std::string& s, const std::wstring& source, const wchar_t* how, Extraction* out)
{
    std::vector<std::string> v;
    Urls(s, &v);
    for (const auto& u : v)
        if (!Benign(u))
            out->findings.push_back({how ? L"hidden-url" : L"url", W(u), source, how ? how : L""});
    if (how)
        return;  // decoded strings: URLs only
    v.clear();
    Endpoints(s, &v);
    for (const auto& ep : v)
        if (!Benign(ep))
            out->findings.push_back({L"endpoint", W(ep), source, L""});
    std::vector<std::pair<std::string, std::string>> w;
    Wallets(s, &w);
    for (const auto& [coin, a] : w)
        out->findings.push_back({L"wallet", W(a), source, W(coin)});
    Tokens(s, source, out);
}

int B64(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
}

// Base64 runs of 20+ characters that decode to text containing a URL
void Base64Urls(const std::string& s, const std::wstring& source, Extraction* out)
{
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && B64(s[i]) < 0)
            ++i;
        size_t e = i;
        while (e < s.size() && B64(s[e]) >= 0)
            ++e;
        if (e - i >= 20) {
            std::string dec;
            unsigned acc = 0;
            int bits = 0;
            for (size_t k = i; k < e; ++k) {
                acc = (acc << 6) | (unsigned)B64(s[k]);
                bits += 6;
                if (bits >= 8) {
                    bits -= 8;
                    dec += (char)((acc >> bits) & 0xFF);
                }
            }
            // UTF-16 text (PowerShell -EncodedCommand) -> drop the zero bytes
            size_t zeros = 0;
            for (size_t k = 1; k < dec.size(); k += 2)
                zeros += dec[k] == 0;
            if (dec.size() > 8 && zeros * 2 >= dec.size() - 2) {
                std::string n;
                for (size_t k = 0; k < dec.size(); k += 2)
                    n += dec[k];
                dec = n;
            }
            if (dec.find("://") != std::string::npos)
                ScanString(dec, source, L"Base64", out);
        }
        i = e;
    }
}

// "http" XOR k: the byte differences of the encoded text do not depend on k, so one pass finds
// every key: h^t, t^t (0), t^p
void XorUrls(const unsigned char* d, size_t n, const std::wstring& source, Extraction* out)
{
    const unsigned char d1 = 'h' ^ 't', d3 = 't' ^ 'p';
    size_t found = 0;
    for (size_t i = 0; i + 8 < n && found < 64; ++i) {
        if ((d[i] ^ d[i + 1]) != d1 || d[i + 1] != d[i + 2] || (d[i + 2] ^ d[i + 3]) != d3)
            continue;
        const unsigned char k = d[i] ^ 'h';
        if (!k)
            continue;  // plain text: found by the string scan
        std::string s;
        for (size_t j = i; j < n && s.size() < 512; ++j) {
            const unsigned char c = d[j] ^ k;
            if (!Printable(c))
                break;
            s += (char)c;
        }
        if (s.size() < 12 || (s.compare(0, 7, "http://") != 0 && s.compare(0, 8, "https://") != 0))
            continue;
        wchar_t how[32];
        swprintf_s(how, L"XOR key 0x%02x", k);
        const size_t before = out->findings.size();
        ScanString(s, source, how, out);
        found += out->findings.size() - before;
        i += s.size();
    }
}

// ---- Cobalt Strike beacon configuration
// The settings block is a list of { id u16, type u16 (1 short, 2 int, 3 data), length u16,
// value } entries, big-endian, XOR-encoded with 0x69 (3.x) or 0x2E (4.x). It starts with
// setting 1 (BeaconType, short) followed by setting 2 (Port, short).
struct CsField {
    unsigned short id;
    const wchar_t* name;
};
const CsField kCsFields[] = {
    {1, L"BeaconType"}, {2, L"Port"}, {3, L"SleepTime"}, {4, L"MaxGetSize"}, {5, L"Jitter"}, {8, L"C2Server"},
    {9, L"UserAgent"}, {10, L"HttpPostUri"}, {12, L"HttpGetHeader"}, {13, L"HttpPostHeader"}, {14, L"SpawnTo"},
    {15, L"PipeName"}, {26, L"HttpGetVerb"}, {27, L"HttpPostVerb"}, {29, L"SpawnTo_x86"}, {30, L"SpawnTo_x64"},
    {37, L"Watermark"}, {50, L"Proxy"},
};
const wchar_t* BeaconType(unsigned v)
{
    switch (v) {
    case 0: return L"HTTP";
    case 1: return L"Hybrid HTTP DNS";
    case 2: return L"SMB";
    case 4: return L"TCP";
    case 8: return L"HTTPS";
    case 10: return L"TCP bind";
    default: return nullptr;
    }
}

void CobaltStrike(const unsigned char* d, size_t n, const std::wstring& source, Extraction* out)
{
    for (unsigned char key : {(unsigned char)0x69, (unsigned char)0x2E, (unsigned char)0x00}) {
        // 00 01 00 01 00 02 <type> | 00 02 00 01 00 02 <port>
        const unsigned char head[] = {0, 1, 0, 1, 0, 2};
        for (size_t i = 0; i + 16 < n; ++i) {
            bool m = true;
            for (size_t k = 0; k < 6 && m; ++k)
                m = (d[i + k] ^ key) == head[k];
            if (!m || (d[i + 8] ^ key) != 0 || (d[i + 9] ^ key) != 2 || (d[i + 10] ^ key) != 0 || (d[i + 11] ^ key) != 1)
                continue;
            ExtractedConfig cfg;
            cfg.family = L"CobaltStrike";
            cfg.source = source;
            wchar_t k[16];
            swprintf_s(k, L"0x%02x", key);
            cfg.fields.push_back({L"XorKey", k});
            size_t p = i;
            for (int count = 0; count < 128 && p + 6 <= n; ++count) {
                auto u16 = [&](size_t at) { return (unsigned)(((d[at] ^ key) << 8) | (d[at + 1] ^ key)); };
                const unsigned id = u16(p), type = u16(p + 2), len = u16(p + 4);
                if (id == 0 || type < 1 || type > 3 || p + 6 + len > n || len > 4096)
                    break;
                const unsigned char* v = d + p + 6;
                const wchar_t* name = nullptr;
                for (const CsField& f : kCsFields)
                    if (f.id == id)
                        name = f.name;
                if (name) {
                    std::wstring value;
                    if (type == 1 && len == 2) {
                        const unsigned x = ((v[0] ^ key) << 8) | (v[1] ^ key);
                        const wchar_t* bt = id == 1 ? BeaconType(x) : nullptr;
                        value = bt ? bt : std::to_wstring(x);
                    } else if (type == 2 && len == 4) {
                        value = std::to_wstring(((unsigned)(v[0] ^ key) << 24) | ((unsigned)(v[1] ^ key) << 16) |
                                                ((unsigned)(v[2] ^ key) << 8) | (unsigned)(v[3] ^ key));
                    } else if (type == 3) {
                        for (unsigned j = 0; j < len; ++j) {
                            const unsigned char c = v[j] ^ key;
                            if (!c)
                                break;
                            value += Printable(c) ? (wchar_t)c : L'.';
                        }
                    }
                    if (!value.empty())
                        cfg.fields.push_back({name, value});
                }
                p += 6 + len;
            }
            if (cfg.fields.size() >= 4) {
                for (const auto& [f, v] : cfg.fields)
                    if (f == L"C2Server")
                        out->findings.push_back({L"c2", v, source, L"Cobalt Strike C2Server"});
                out->configs.push_back(cfg);
                return;
            }
        }
    }
}

}  // namespace

void ExtractFromBuffer(const unsigned char* d, size_t n, const std::wstring& source, Extraction* out)
{
    // printable ASCII and UTF-16LE strings of 6+ characters
    std::string s;
    auto flush = [&]() {
        if (s.size() >= 6) {
            ScanString(s, source, nullptr, out);
            Base64Urls(s, source, out);
        }
        s.clear();
    };
    for (size_t i = 0; i < n; ++i) {
        if (Printable(d[i]))
            s += (char)d[i];
        else
            flush();
    }
    flush();
    for (size_t i = 0; i + 1 < n; i += 2) {
        if (Printable(d[i]) && d[i + 1] == 0)
            s += (char)d[i];
        else
            flush();
    }
    flush();
    for (size_t i = 1; i + 1 < n; i += 2) {  // odd alignment
        if (Printable(d[i]) && d[i + 1] == 0)
            s += (char)d[i];
        else
            flush();
    }
    flush();
    XorUrls(d, n, source, out);
    CobaltStrike(d, n, source, out);
}

// Certificates carried as text (PowerShell Authenticode blocks, PEM) are Base64 DER full of CA
// URLs: blanked before scanning, they are not the program's indicators.
void BlankCertificates(std::string* data)
{
    static const std::pair<const char*, const char*> kBlocks[] = {
        {"# SIG # Begin signature block", "# SIG # End signature block"},
        {"-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"},
        {"-----BEGIN PKCS7-----", "-----END PKCS7-----"},
    };
    for (const auto& [begin, end] : kBlocks)
        for (size_t p = 0; (p = data->find(begin, p)) != std::string::npos;) {
            size_t e = data->find(end, p);
            e = e == std::string::npos ? data->size() : e + strlen(end);
            std::fill(data->begin() + (ptrdiff_t)p, data->begin() + (ptrdiff_t)e, ' ');
            p = e;
        }
}

Extraction ExtractConfigs(const std::wstring& sessionDir, const std::vector<EvidenceItem>& items)
{
    Extraction all;
    std::set<std::wstring> done;
    for (const EvidenceItem& it : items) {
        if (it.path.empty() || !done.insert(it.sha256.empty() ? it.path : it.sha256).second)
            continue;
        std::string data;
        if (!ReadWholeFile(sessionDir + L"\\" + it.path, &data) || data.empty())
            continue;
        if (data.size() > kMaxFile)
            data.resize(kMaxFile);
        BlankCertificates(&data);
        ExtractFromBuffer((const unsigned char*)data.data(), data.size(), it.path, &all);
    }
    // one finding per (kind, value): the first source wins
    std::set<std::pair<std::wstring, std::wstring>> seen;
    std::vector<ExtractedFinding> unique;
    for (auto& f : all.findings)
        if (seen.insert({f.kind, f.value}).second)
            unique.push_back(f);
    all.findings.swap(unique);
    return all;
}
