// fuzz_targets.cpp - libFuzzer targets for every parser that reads what a sample (or the micro-VM
// it ran in) controls. One file, one target per build: WB_FUZZ_<NAME> picks it (CMakeLists.txt,
// -DWINBOX_FUZZ=ON builds them all, each with AddressSanitizer and libFuzzer).
//
//   fuzz_tls            fakenet's TLS server: a client's handshake records
//   fuzz_yara_rules     the YARA-lite compiler: a rule file, then a scan
//   fuzz_yara_scan      the shipped YARA rules over the input (catastrophic patterns, huge runs)
//   fuzz_rules          WinBox's detection-rules parser
//   fuzz_config         the configuration extractor (Cobalt Strike TLV, Base64, XOR, URLs ...)
//   fuzz_sigma_rule     the Sigma compiler (its YAML subset, modifiers, conditions), then a match
//   fuzz_sigma_events   events.jsonl -> Sigma events, then the shipped Sigma rules on them
//   fuzz_session_name   names of files coming back from the micro-VM: an accepted name must be safe
//   fuzz_wim_xml        a WIM's XML description -> editions, the choice, the unattend file
//
// A crash, an AddressSanitizer report, a hang (-timeout) or an abort() on a broken invariant is a bug.
#include <winsock2.h>
#include <windows.h>
#include <stdint.h>
#include <stdlib.h>
#include <algorithm>
#include <string>
#include <vector>

#include "../controller/util.h"

namespace {

std::wstring ExeDir()
{
    wchar_t p[MAX_PATH];
    GetModuleFileNameW(nullptr, p, MAX_PATH);
    std::wstring s = p;
    return s.substr(0, s.find_last_of(L'\\'));
}

}  // namespace

// =================================================================== fuzz_tls
#if defined(WB_FUZZ_TLS)
#include "../fakenet/tls.h"
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    static bool ready = [] {
        BYTE keyId[20];
        return TlsServer::Init(keyId);
    }();
    if (!ready)
        return 0;
    const std::string input((const char*)data, size);
    size_t pos = 0;
    TlsServer t;
    t.rawRecv = [&](char* b, int len) {
        const size_t n = (std::min)((size_t)len, input.size() - pos);
        memcpy(b, input.data() + pos, n);
        pos += n;
        return (int)n;
    };
    t.rawSend = [](const std::string&) {};
    std::wstring sni, problem;
    t.Handshake("", &sni, &problem);
    return 0;
}

// =================================================================== fuzz_yara_rules / fuzz_yara_scan
#elif defined(WB_FUZZ_YARA_RULES) || defined(WB_FUZZ_YARA_SCAN)
#include "../controller/yara.h"
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
#if defined(WB_FUZZ_YARA_RULES)
    YaraLite y;
    std::wstring log;
    y.LoadText(std::string((const char*)data, size), &log);
    static const std::string sample = "MZ\x90\x00 This program cannot be run in DOS mode http://example.com/a.exe powershell -enc AAAA";
    y.Scan((const BYTE*)sample.data(), sample.size());
#else
    static YaraLite* shipped = [] {
        auto* y = new YaraLite;
        std::wstring log;
        y->Load(ExeDir() + L"\\rules\\default.yar", &log);
        return y;
    }();
    shipped->Scan(data, size);
#endif
    return 0;
}

// =================================================================== fuzz_rules
#elif defined(WB_FUZZ_RULES)
#include "../controller/rules.h"
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    Rules r;
    std::wstring error;
    r.LoadText(std::string((const char*)data, size), L"fuzz.rules", &error);
    return 0;
}

// =================================================================== fuzz_config
#elif defined(WB_FUZZ_CONFIG)
#include "../controller/config.h"
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    Extraction out;
    ExtractFromBuffer(data, size, L"fuzz", &out);
    return 0;
}

// =================================================================== fuzz_sigma_rule / fuzz_sigma_events
#elif defined(WB_FUZZ_SIGMA_RULE) || defined(WB_FUZZ_SIGMA_EVENTS)
#include "../controller/sigma.h"
namespace {
const char* kEvents =
    "{\"type\":\"event\",\"pid\":1000,\"api\":\"NtCreateUserProcess\",\"status\":\"0x00000000\",\"detail\":\"C:\\\\Tools\\\\run.exe cmd=\\\"run.exe -nop -enc AAAA\\\" child=2000\"}\n"
    "{\"type\":\"event\",\"pid\":2000,\"api\":\"NtSetValueKey\",\"status\":\"0x00000000\",\"detail\":\"\\\\REGISTRY\\\\USER\\\\S-1\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run value=\\\"x\\\" type=1 size=2 data=\\\"y\\\"\"}\n"
    "{\"type\":\"event\",\"pid\":2000,\"api\":\"AFD.Connect\",\"status\":\"0x00000000\",\"detail\":\"203.0.113.7:4444\"}\n";
}
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
#if defined(WB_FUZZ_SIGMA_RULE)
    static const std::vector<SigmaEvent> events = SigmaEventsFromText(kEvents, 1000, L"C:\\x\\sample.exe", L"sample.exe");
    SigmaEngine e;
    e.LoadText(std::string((const char*)data, size), "fuzz.yml");
    e.Run(events);
#else
    static SigmaEngine* shipped = [] {
        auto* e = new SigmaEngine;
        e->LoadDirectory(ExeDir() + L"\\rules\\sigma");
        return e;
    }();
    shipped->Run(SigmaEventsFromText(std::string((const char*)data, size), 1000, L"C:\\x\\sample.exe", L"sample.exe"));
#endif
    return 0;
}

// =================================================================== fuzz_session_name
#elif defined(WB_FUZZ_SESSION_NAME)
#include "../controller/vmrecv.h"
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    std::wstring rel;
    if (!CheckSessionName(std::string((const char*)data, size), &rel).empty())
        return 0;
    // accepted: it must stay inside the session folder, whatever it looked like
    if (rel.empty() || rel[0] == L'\\' || rel.find(L':') != std::wstring::npos || rel.find(L'/') != std::wstring::npos)
        abort();
    size_t start = 0;
    for (size_t i = 0; i <= rel.size(); ++i)
        if (i == rel.size() || rel[i] == L'\\') {
            const std::wstring part = rel.substr(start, i - start);
            if (part.empty() || part == L"." || part == L".." || part.back() == L'.' || part.back() == L' ')
                abort();
            for (wchar_t c : part)
                if (c < 32 || wcschr(L"*?\"<>|", c))
                    abort();
            start = i + 1;
        }
    return 0;
}

// =================================================================== fuzz_wim_xml
#elif defined(WB_FUZZ_WIM_XML)
#include "../image/imagebuild.h"
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    const std::wstring xml((const wchar_t*)data, size / sizeof(wchar_t));
    const auto editions = ParseWimEditions(xml);
    if (const WimEdition* e = PickEdition(editions)) {
        ImageManifest m;
        m.edition = *e;
        m.identity = RandomIdentity(7);
        ManifestJson(m);
        UnattendXml(m.identity, L"C:\\WinBoxGuest\\agent\\winbox_guest.exe --first-logon");
    }
    return 0;
}

#else
#error "pick a target: WB_FUZZ_<NAME>"
#endif
