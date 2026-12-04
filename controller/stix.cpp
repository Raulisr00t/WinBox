// stix.cpp - the session's results for threat-intel platforms:
//   report.stix.json   STIX 2.1 bundle: the sample (file), a malware-analysis object with the
//                      verdict, indicators with STIX patterns for every IOC, the ATT&CK
//                      techniques (attack-pattern) and relationships between them
//   report.misp.json   a MISP event (attributes + ATT&CK galaxy tags), importable as is
// IOCs: domains, URLs, contacted IP addresses (only addresses the program used itself - the
// fake internet's stand-in addresses for names are left out), mutexes, hashes of dropped files.
#include "session.h"
#include "../common/wb_fakeip.h"
#include "util.h"
#include <set>

namespace {

std::string Uuid(const char* type)
{
    std::wstring h = RandomHex(16);
    h[12] = L'4';                                          // version 4
    h[16] = L"89ab"[h[16] % 4];                            // variant
    const std::string s = Utf8(h);
    return std::string(type) + "--" + s.substr(0, 8) + "-" + s.substr(8, 4) + "-" + s.substr(12, 4) + "-" + s.substr(16, 4) + "-" +
           s.substr(20);
}

std::string Escape(const std::wstring& v)  // inside a STIX pattern string: ' and \ escaped
{
    std::wstring r;
    for (wchar_t c : v) {
        if (c == L'\'' || c == L'\\')
            r += L'\\';
        r += c;
    }
    return Utf8(r);
}

std::string IsoNow()
{
    SYSTEMTIME t;
    GetSystemTime(&t);
    char b[40];
    snprintf(b, sizeof(b), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond,
             t.wMilliseconds);
    return b;
}

}  // namespace

void Session::WriteStixMisp(const std::wstring& samplePath, const std::wstring& sampleSha, int score, const std::wstring& verdict,
                            const std::set<std::wstring>& techniques, const std::vector<EvidenceItem>& evidence)
{
    // ---- IOCs
    std::set<std::wstring> fake;  // stand-in addresses given out for names
    for (const auto& d : domains_) {
        uint8_t a[4];
        WbFakeIpForName(d.c_str(), a);
        fake.insert(std::to_wstring(a[0]) + L"." + std::to_wstring(a[1]) + L"." + std::to_wstring(a[2]) + L"." + std::to_wstring(a[3]));
    }
    std::set<std::wstring> ips;
    for (const auto& ep : ips_) {
        std::wstring ip = ep;
        if (ip.size() && ip[0] == L'[')
            ip = ip.substr(1, ip.find(L']') - 1);
        else if (ip.find(L'.') != std::wstring::npos)
            ip = ip.substr(0, ip.find(L':'));
        if (!ip.empty() && !fake.count(ip))
            ips.insert(ip);
    }
    std::set<std::wstring> dropped;
    for (const auto& it : evidence)
        if (it.kind == L"file" && !it.sha256.empty())
            dropped.insert(it.sha256);

    const std::string now = IsoNow();
    const std::string label = score >= 50 ? "malicious" : score >= 20 ? "suspicious" : "benign";
    const std::string sampleName = Utf8(BaseName(samplePath));

    // ---- STIX 2.1
    std::string o;
    auto add = [&](const std::string& obj) { o += (o.empty() ? "" : ",\n") + obj; };
    const std::string fileId = Uuid("file"), analysisId = Uuid("malware-analysis");
    add("{\"type\":\"file\",\"spec_version\":\"2.1\",\"id\":\"" + fileId + "\",\"name\":" + JsonStr(BaseName(samplePath)) +
        ",\"hashes\":{\"SHA-256\":" + JsonStr(sampleSha) + "}}");
    add("{\"type\":\"malware-analysis\",\"spec_version\":\"2.1\",\"id\":\"" + analysisId + "\",\"created\":\"" + now +
        "\",\"modified\":\"" + now + "\",\"product\":\"WinBox\",\"analysis_engine_version\":\"" + std::to_string(WB_PROTOCOL_VERSION) +
        "\",\"result\":\"" + label + "\",\"result_name\":" + JsonStr(verdict + L" (score " + std::to_wstring(score) + L"/100)") +
        ",\"sample_ref\":\"" + fileId + "\"}");
    auto indicator = [&](const std::string& name, const std::string& pattern) {
        const std::string id = Uuid("indicator");
        add("{\"type\":\"indicator\",\"spec_version\":\"2.1\",\"id\":\"" + id + "\",\"created\":\"" + now + "\",\"modified\":\"" +
            now + "\",\"name\":" + JsonStr(WideFromUtf8(name)) + ",\"indicator_types\":[\"" +
            (label == "benign" ? "anomalous-activity" : "malicious-activity") + "\"],\"pattern\":" + JsonStr(WideFromUtf8(pattern)) +
            ",\"pattern_type\":\"stix\",\"valid_from\":\"" + now + "\"}");
        add("{\"type\":\"relationship\",\"spec_version\":\"2.1\",\"id\":\"" + Uuid("relationship") + "\",\"created\":\"" + now +
            "\",\"modified\":\"" + now + "\",\"relationship_type\":\"based-on\",\"source_ref\":\"" + id + "\",\"target_ref\":\"" +
            analysisId + "\"}");
    };
    for (const auto& d : domains_)
        indicator("domain " + Utf8(d), "[domain-name:value = '" + Escape(d) + "']");
    for (const auto& u : urls_)
        indicator("url " + Utf8(u), "[url:value = '" + Escape(u) + "']");
    for (const auto& ip : ips)
        indicator("ip " + Utf8(ip), std::string(ip.find(L':') != std::wstring::npos ? "[ipv6-addr" : "[ipv4-addr") +
                                        ":value = '" + Escape(ip) + "']");
    for (const auto& m : mutexes_)
        indicator("mutex " + Utf8(m), "[mutex:name = '" + Escape(m) + "']");
    for (const auto& h : dropped)
        indicator("dropped file " + Utf8(h), "[file:hashes.'SHA-256' = '" + Utf8(h) + "']");
    for (const auto& t : techniques) {
        const std::string id = Uuid("attack-pattern");
        add("{\"type\":\"attack-pattern\",\"spec_version\":\"2.1\",\"id\":\"" + id + "\",\"created\":\"" + now + "\",\"modified\":\"" +
            now + "\",\"name\":" + JsonStr(t) + ",\"external_references\":[{\"source_name\":\"mitre-attack\",\"external_id\":" +
            JsonStr(t) + ",\"url\":\"https://attack.mitre.org/techniques/" + Utf8(t.substr(0, 5)) +
            (t.size() > 5 ? "/" + Utf8(t.substr(6)) : std::string()) + "/\"}]}");
        add("{\"type\":\"relationship\",\"spec_version\":\"2.1\",\"id\":\"" + Uuid("relationship") + "\",\"created\":\"" + now +
            "\",\"modified\":\"" + now + "\",\"relationship_type\":\"related-to\",\"source_ref\":\"" + analysisId +
            "\",\"target_ref\":\"" + id + "\"}");
    }
    const std::string stix = "{\"type\":\"bundle\",\"id\":\"" + Uuid("bundle") + "\",\"objects\":[\n" + o + "\n]}\n";
    WriteWholeFile(opts_.sessionDir + L"\\report.stix.json", stix.data(), stix.size());

    // ---- MISP event
    std::string a;
    auto attr = [&](const char* type, const char* category, const std::wstring& value, bool ids) {
        a += std::string(a.empty() ? "" : ",\n") + "{\"type\":\"" + type + "\",\"category\":\"" + category + "\",\"value\":" +
             JsonStr(value) + ",\"to_ids\":" + (ids ? "true" : "false") + "}";
    };
    attr("sha256", "Payload delivery", sampleSha, true);
    attr("filename", "Payload delivery", BaseName(samplePath), false);
    for (const auto& d : domains_)
        attr("domain", "Network activity", d, true);
    for (const auto& u : urls_)
        attr("url", "Network activity", u, true);
    for (const auto& ip : ips)
        attr("ip-dst", "Network activity", ip, true);
    for (const auto& m : mutexes_)
        attr("mutex", "Artifacts dropped", m, false);
    for (const auto& h : dropped)
        attr("sha256", "Artifacts dropped", h, true);
    std::string tags;
    for (const auto& t : techniques)
        tags += std::string(tags.empty() ? "" : ",") + "{\"name\":" + JsonStrA(("misp-galaxy:mitre-attack-pattern=\"" + Utf8(t) + "\"").c_str()) + "}";
    const int threat = score >= 50 ? 1 : score >= 20 ? 2 : 4;  // high / medium / undefined
    const std::string misp = "{\"Event\":{\"info\":" + JsonStrA(("WinBox analysis: " + sampleName).c_str()) +
                             ",\"date\":\"" + now.substr(0, 10) + "\",\"threat_level_id\":\"" + std::to_string(threat) +
                             "\",\"analysis\":\"2\",\"distribution\":\"0\",\"Attribute\":[\n" + a + "\n],\"Tag\":[" + tags + "]}}\n";
    WriteWholeFile(opts_.sessionDir + L"\\report.misp.json", misp.data(), misp.size());
}
