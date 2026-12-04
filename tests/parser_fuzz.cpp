// parser_fuzz.cpp - mutation fuzzing of the parsers that read what a sample controls.
//
//   parser_fuzz <rules folder> [seconds per target] [seed]
//
// Targets (each for the given time, default 4 s), all in this process, so a crash or a hang
// is the failure:
//   tls      fakenet's TLS server fed mutated ClientHellos (TLS 1.3 / 1.2, every extension)
//   yara     the YARA-lite parser fed mutated rule files, then a scan
//   scan     the shipped YARA rules over mutated and adversarial buffers (regex stress)
//   rules    the detection-rules parser fed mutated rule files, then events matched
//   config   the configuration extractor over mutated buffers (Cobalt Strike TLV, Base64, XOR)
// Prints "parser fuzz ok <iterations>" at the end. Deterministic for a given seed.
#include <winsock2.h>
#include "../fakenet/tls.h"
#include "../controller/config.h"
#include "../controller/rules.h"
#include "../controller/util.h"
#include "../controller/yara.h"
#include <stdio.h>
#include <stdlib.h>
#include <algorithm>
#include <string>
#include <vector>

namespace {

struct Rng {
    unsigned long long s;
    unsigned Next()
    {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        return (unsigned)(s >> 11);
    }
    size_t Below(size_t n) { return n ? Next() % n : 0; }
};

std::string Mutate(const std::string& seed, Rng& r)
{
    std::string s = seed;
    const int edits = 1 + (int)r.Below(8);
    for (int i = 0; i < edits; ++i) {
        const size_t at = r.Below(s.size() + 1);
        switch (r.Below(8)) {
        case 0:  // flip a bit
            if (!s.empty())
                s[r.Below(s.size())] ^= (char)(1 << r.Below(8));
            break;
        case 1:  // random byte
            if (!s.empty())
                s[r.Below(s.size())] = (char)r.Next();
            break;
        case 2:  // insert random bytes
            s.insert(at, std::string(1 + r.Below(16), (char)r.Next()));
            break;
        case 3:  // delete a run
            if (at < s.size())
                s.erase(at, 1 + r.Below(32));
            break;
        case 4:  // truncate
            s.resize(r.Below(s.size() + 1));
            break;
        case 5:  // interesting values (lengths)
            if (s.size() >= 2) {
                static const unsigned short kVals[] = {0, 1, 0x7F, 0x80, 0xFF, 0x100, 0x3FFF, 0x4000, 0x7FFF, 0xFFFF};
                const unsigned short v = kVals[r.Below(_countof(kVals))];
                const size_t p = r.Below(s.size() - 1);
                s[p] = (char)(v >> 8), s[p + 1] = (char)v;
            }
            break;
        case 6:  // duplicate a slice
            if (!s.empty()) {
                const size_t a = r.Below(s.size()), n = 1 + r.Below(64);
                s.insert(r.Below(s.size() + 1), s.substr(a, n));
            }
            break;
        default:  // swap two slices
            if (s.size() > 8) {
                const size_t a = r.Below(s.size() - 4), b = r.Below(s.size() - 4);
                for (int k = 0; k < 4; ++k)
                    std::swap(s[a + k], s[b + k]);
            }
            break;
        }
        if (s.size() > (1u << 20))
            s.resize(1u << 20);
    }
    return s;
}

void Put16(std::string& s, size_t v) { s += (char)(v >> 8), s += (char)v; }
void Put24(std::string& s, size_t v) { s += (char)(v >> 16), Put16(s, v); }

// A plausible ClientHello record: every extension the server reads.
std::string ClientHello(bool tls13, Rng& r)
{
    std::string ext;
    auto add = [&](unsigned type, const std::string& body) {
        Put16(ext, type);
        Put16(ext, body.size());
        ext += body;
    };
    const std::string host = "fuzz.winbox-test.invalid";
    std::string sni;
    Put16(sni, host.size() + 3);
    sni += '\0';
    Put16(sni, host.size());
    add(0, sni + host);
    add(10, std::string("\x00\x04\x00\x1d\x00\x17", 6));                  // x25519, secp256r1
    add(13, std::string("\x00\x06\x04\x01\x08\x04\x04\x03", 8));          // rsa_pkcs1_sha256, rsa_pss_rsae_sha256, ecdsa
    add(23, "");                                                          // extended master secret
    add(0xFF01, std::string("\x00", 1));
    if (tls13) {
        add(43, std::string("\x04\x03\x04\x03\x03", 5));                  // TLS 1.3, 1.2
        std::string share;
        Put16(share, 36);
        share += std::string("\x00\x1d\x00\x20", 4);
        for (int i = 0; i < 32; ++i)
            share += (char)r.Next();
        add(51, share);
    }
    std::string body = "\x03\x03";
    for (int i = 0; i < 32; ++i)
        body += (char)r.Next();
    body += (char)32;
    for (int i = 0; i < 32; ++i)
        body += (char)r.Next();
    body += std::string("\x00\x08\x13\x01\xC0\x2F\x00\x9C\x00\xFF", 10);
    body += std::string("\x01\x00", 2);
    Put16(body, ext.size());
    body += ext;
    std::string hs(1, '\x01');
    Put24(hs, body.size());
    hs += body;
    std::string rec = "\x16\x03\x01";
    Put16(rec, hs.size());
    return rec + hs;
}

bool WriteText(const std::wstring& path, const std::string& s) { return WriteWholeFile(path, s.data(), s.size()); }

}  // namespace

int wmain(int argc, wchar_t** argv)
{
    if (argc < 2) {
        fwprintf(stderr, L"usage: parser_fuzz <rules folder> [seconds per target] [seed]\n"
                         L"       parser_fuzz --load <file.yar>     (time one YARA file: load + 4 KB scan)\n");
        return 2;
    }
    if (argc > 2 && wcscmp(argv[1], L"--scanbench") == 0) {  // 1 MB of each data shape against one .yar file
        YaraLite y;
        std::wstring log;
        y.Load(argv[2], &log);
        std::string seed;
        ReadWholeFile(argv[2], &seed);
        Rng r{1};
        for (int shape = 0; shape < 4; ++shape) {
            std::string d;
            while (d.size() < (1u << 20))
                d += shape == 0 ? std::string(4096, 'A')
                   : shape == 1 ? seed.substr(r.Below(seed.size()), 1 + r.Below(48))
                   : shape == 2 ? "http://a" + std::string(r.Below(4096), 'a')
                                : std::string(1, (char)r.Next());
            d.resize(1u << 20);
            const ULONGLONG t0 = GetTickCount64();
            y.Scan((const BYTE*)d.data(), d.size());
            printf("shape %d: %llu ms\n", shape, GetTickCount64() - t0);
        }
        return 0;
    }
    if (argc > 2 && wcscmp(argv[1], L"--load") == 0) {
        YaraLite y;
        std::wstring log;
        ULONGLONG t0 = GetTickCount64();
        y.Load(argv[2], &log);
        const ULONGLONG load = GetTickCount64() - t0;
        std::vector<BYTE> d(4096, 0x41);
        t0 = GetTickCount64();
        y.Scan(d.data(), d.size());
        printf("load %llu ms, scan %llu ms, %zu rules, %zu skipped\n", load, GetTickCount64() - t0, y.Rules(), y.Skipped());
        return 0;
    }
    const std::wstring rulesDir = argv[1];
    const ULONGLONG budget = (argc > 2 ? (ULONGLONG)_wtoi(argv[2]) : 4) * 1000;
    Rng rng{argc > 3 ? (unsigned long long)_wtoi64(argv[3]) : 0x5eed1234abcdULL};
    wchar_t tmpDir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpDir);
    const std::wstring tmp = std::wstring(tmpDir) + L"winbox_fuzz_" + std::to_wstring(GetCurrentProcessId());
    unsigned long long total = 0;
    auto run = [&](const char* name, auto&& one) {
        const ULONGLONG end = GetTickCount64() + budget;
        unsigned long long n = 0;
        ULONGLONG slowest = 0;
        while (GetTickCount64() < end) {
            const ULONGLONG t0 = GetTickCount64();
            one();
            slowest = std::max(slowest, GetTickCount64() - t0);
            ++n;
        }
        printf("  %-6s %llu iterations, slowest %llu ms\n", name, n, slowest);
        fflush(stdout);
        total += n;
    };

    // ---- tls
    BYTE keyId[20];
    if (!TlsServer::Init(keyId)) {
        printf("tls init failed\n");
        return 1;
    }
    run("tls", [&] {
        std::string input = Mutate(ClientHello(rng.Below(2) == 0, rng), rng);
        if (rng.Below(4) == 0)  // something after the hello: a CCS, garbage records
            input += Mutate(std::string("\x14\x03\x03\x00\x01\x01\x16\x03\x03\x00\x05\x10\x00\x00\x01\x00", 16), rng);
        size_t pos = 0;
        TlsServer t;
        t.rawRecv = [&](char* b, int len) {
            const size_t n = std::min((size_t)len, input.size() - pos);
            memcpy(b, input.data() + pos, n);
            pos += n;
            return (int)n;
        };
        t.rawSend = [](const std::string&) {};
        std::wstring sni, problem;
        t.Handshake("", &sni, &problem);
    });

    // ---- yara parser
    std::string yarSeed;
    ReadWholeFile(rulesDir + L"\\default.yar", &yarSeed);
    std::vector<BYTE> sample(4096);
    run("yara", [&] {
        // from memory: a file full of malware signatures written a thousand times a second is
        // what antivirus software scans first
        const std::string text = Mutate(yarSeed, rng);
        YaraLite y;
        std::wstring log;
        const ULONGLONG t0 = GetTickCount64();
        y.LoadText(text, &log);
        if (GetTickCount64() - t0 > 1000)  // keep slow inputs for a closer look
            WriteText(tmp + L".slow.yar", text);
        for (BYTE& b : sample)
            b = (BYTE)rng.Next();
        y.Scan(sample.data(), sample.size());
    });

    // ---- yara scan: the shipped rules over hostile data (long runs, near-matches, huge buffers)
    YaraLite shipped;
    std::wstring log;
    const ULONGLONG loadStart = GetTickCount64();
    shipped.Load(rulesDir + L"\\default.yar", &log);
    printf("  (default.yar loads in %llu ms)\n", GetTickCount64() - loadStart);
    run("scan", [&] {
        std::string d;
        const size_t size = rng.Below(4) == 0 ? (1u << 20) : 1 + rng.Below(65536);
        switch (rng.Below(4)) {
        case 0:
            d.assign(size, (char)rng.Next());  // one byte repeated
            break;
        case 1:
            while (d.size() < size)  // repeated near-matches of rule strings
                d += yarSeed.substr(rng.Below(yarSeed.size()), 1 + rng.Below(48));
            break;
        case 2:
            while (d.size() < size)
                d += "http://a" + std::string(rng.Below(4096), 'a');
            break;
        default:
            for (size_t i = 0; i < size; ++i)
                d += (char)rng.Next();
        }
        d.resize(size);
        shipped.Scan((const BYTE*)d.data(), d.size());
    });

    // ---- regex strings over long uniform runs (deep recursion in std::regex if unbounded)
    YaraLite rx;
    rx.LoadText("rule R1 { strings: $a = /a(b|c)*d/ $b = /x.*y/ $c = /(ab)+c/ condition: any of them }", &log);
    if (!rx.Rules()) {
        printf("regex rule not loaded\n");
        return 1;
    }
    run("regex", [&] {
        const size_t n = 1 + rng.Below(4u << 20);
        std::string d = rng.Below(2) ? "a" : "x";
        d += std::string(n, rng.Below(2) ? 'b' : 'a');
        d += rng.Below(2) ? "d" : "y";
        rx.Scan((const BYTE*)d.data(), d.size());
    });

    // ---- detection rules parser + matcher
    std::string rulesSeed;
    ReadWholeFile(rulesDir + L"\\default.rules", &rulesSeed);
    run("rules", [&] {
        Rules r;
        std::wstring err;
        if (!r.LoadText(Mutate(rulesSeed, rng), L"fuzz.rules", &err))
            return;
        for (int i = 0; i < 8; ++i) {
            WbEvent e{};
            static const char* const kApis[] = {"NtWriteFile", "NtCreateUserProcess", "FakeNet.HTTP", "NtSetValueKey",
                                                "NtAllocateVirtualMemory", "NtWriteVirtualMemory", "NtCreateThreadEx", "AFD.Send"};
            strcpy_s(e.api, kApis[rng.Below(_countof(kApis))]);
            e.pid = 100 + (uint32_t)rng.Below(3);
            e.targetPid = (uint32_t)rng.Below(4) ? 200 : 0;
            e.time = (int64_t)i * 10000000;
            const std::string det = Mutate("C:\\Users\\x\\AppData\\Local\\Temp\\stage2.exe len=4096 [PE file written] \\login data", rng);
            for (size_t k = 0; k < det.size() && k < _countof(e.detail) - 1; ++k)
                e.detail[k] = (wchar_t)(unsigned char)det[k];
            std::vector<const Rule*> out;
            r.Match(e, &out);
        }
    });

    // ---- configuration extractor
    std::string cs;  // a Cobalt-Strike-shaped block to mutate
    for (unsigned id = 1; id <= 12; ++id) {
        Put16(cs, id), Put16(cs, id % 3 + 1);
        const std::string v = id % 3 == 2 ? std::string("cs.example.invalid,/a\0", 21) : std::string("\x00\x08", 2);
        Put16(cs, v.size());
        cs += v;
    }
    for (char& c : cs)
        c ^= 0x2e;
    const std::string cfgSeed = std::string("aHR0cDovL2EuaW52YWxpZC94 bot=1234567890:AAEhBP0av28Wt3Lz1Kh6QqBvTXhOzmAbcde ") + cs +
                                "http://x.invalid/ 10.0.0.1:443 bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
    run("config", [&] {
        const std::string d = Mutate(cfgSeed, rng);
        Extraction x;
        ExtractFromBuffer((const unsigned char*)d.data(), d.size(), L"fuzz", &x);
    });

    printf("parser fuzz ok %llu\n", total);
    return 0;
}
