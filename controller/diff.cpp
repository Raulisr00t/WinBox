// diff.cpp - what changed between two runs:  winbox --diff <session A> <session B>
//
// Compares the two report.json files: verdict and score, ATT&CK techniques, indicators,
// processes, files, registry and network IOCs. Useful for two versions of a sample, the same
// sample with different options (--net, --sleep-cap, --hw-profile ...), or a sample before and
// after it "decided" the machine was a sandbox. Prints the differences and writes diff.html
// into session B.
#include "diff.h"
#include "util.h"
#include <windows.h>
#include <map>
#include <memory>
#include <set>
#include <stdio.h>

namespace {

// ---- a small JSON reader (report.json is written by WinBox itself)
struct Json {
    enum Kind { Null, Bool, Num, Str, Arr, Obj } kind = Null;
    double                                 num = 0;
    std::wstring                           str;
    std::vector<Json>                      arr;
    std::map<std::string, Json>            obj;
    const Json& operator[](const char* k) const
    {
        static const Json none;
        auto it = obj.find(k);
        return it == obj.end() ? none : it->second;
    }
};

struct Parser {
    const std::string& s;
    size_t             p = 0;
    void Ws()
    {
        while (p < s.size() && isspace((unsigned char)s[p]))
            ++p;
    }
    std::string RawString()
    {
        std::string o;
        ++p;  // "
        while (p < s.size() && s[p] != '"') {
            char c = s[p++];
            if (c == '\\' && p < s.size()) {
                const char e = s[p++];
                if (e == 'n') c = '\n';
                else if (e == 't') c = '\t';
                else if (e == 'r') c = '\r';
                else if (e == 'u' && p + 4 <= s.size()) {
                    const unsigned v = (unsigned)strtoul(s.substr(p, 4).c_str(), nullptr, 16);
                    p += 4;
                    wchar_t w[2] = {(wchar_t)v, 0};
                    o += Utf8(w);
                    continue;
                } else c = e;
            }
            o += c;
        }
        ++p;
        return o;
    }
    Json Value()
    {
        Json j;
        Ws();
        if (p >= s.size())
            return j;
        const char c = s[p];
        if (c == '{') {
            j.kind = Json::Obj;
            ++p;
            for (;;) {
                Ws();
                if (p >= s.size() || s[p] == '}') { ++p; break; }
                if (s[p] == ',') { ++p; continue; }
                const std::string key = RawString();
                Ws();
                ++p;  // :
                j.obj[key] = Value();
            }
        } else if (c == '[') {
            j.kind = Json::Arr;
            ++p;
            for (;;) {
                Ws();
                if (p >= s.size() || s[p] == ']') { ++p; break; }
                if (s[p] == ',') { ++p; continue; }
                j.arr.push_back(Value());
            }
        } else if (c == '"') {
            j.kind = Json::Str;
            j.str = WideFromUtf8(RawString());
        } else if (s.compare(p, 4, "true") == 0 || s.compare(p, 5, "false") == 0) {
            j.kind = Json::Bool;
            j.num = s[p] == 't';
            p += s[p] == 't' ? 4 : 5;
        } else if (s.compare(p, 4, "null") == 0) {
            p += 4;
        } else {
            j.kind = Json::Num;
            char* end = nullptr;
            j.num = strtod(s.c_str() + p, &end);
            p = end ? (size_t)(end - s.c_str()) : p + 1;
        }
        return j;
    }
};

bool Load(const std::wstring& session, Json* out)
{
    std::string raw;
    if (!ReadWholeFile(session + L"\\report.json", &raw))
        return false;
    Parser pr{raw};
    *out = pr.Value();
    return out->kind == Json::Obj;
}

std::set<std::wstring> Strings(const Json& arr, const char* field = nullptr)
{
    std::set<std::wstring> out;
    for (const Json& v : arr.arr)
        out.insert(field ? v[field].str : v.str);
    out.erase(L"");
    return out;
}

}  // namespace

int RunDiff(const std::wstring& a, const std::wstring& b)
{
    Json ja, jb;
    if (!Load(a, &ja) || !Load(b, &jb)) {
        fwprintf(stderr, L"winbox: --diff needs two session folders with report.json\n");
        return 2;
    }
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    const bool vt = GetConsoleMode(out, &mode) && SetConsoleMode(out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    auto color = [&](const char* c) { return vt ? Widen(c) : std::wstring(); };
    std::wstring html;
    size_t changes = 0;

    const int sa = (int)ja["verdict"]["score"].num, sb = (int)jb["verdict"]["score"].num;
    wprintf(L"\n%lsWinBox diff%ls\n  A  %ls  (%ls, %d/100)\n  B  %ls  (%ls, %d/100)\n", color("\x1b[1m").c_str(), color("\x1b[0m").c_str(),
            ja["sample"]["path"].str.c_str(), ja["verdict"]["label"].str.c_str(), sa, jb["sample"]["path"].str.c_str(),
            jb["verdict"]["label"].str.c_str(), sb);
    if (ja["sample"]["sha256"].str != jb["sample"]["sha256"].str)
        wprintf(L"     different samples (sha256 %.12ls... vs %.12ls...)\n", ja["sample"]["sha256"].str.c_str(), jb["sample"]["sha256"].str.c_str());
    html += L"<h1>WinBox diff</h1><table><tr><th></th><th>sample</th><th>verdict</th></tr><tr><td>A</td><td>" +
            HtmlEscape(ja["sample"]["path"].str) + L"</td><td>" + HtmlEscape(ja["verdict"]["label"].str) + L" (" + std::to_wstring(sa) +
            L")</td></tr><tr><td>B</td><td>" + HtmlEscape(jb["sample"]["path"].str) + L"</td><td>" + HtmlEscape(jb["verdict"]["label"].str) +
            L" (" + std::to_wstring(sb) + L")</td></tr></table>";

    auto section = [&](const wchar_t* title, const std::set<std::wstring>& x, const std::set<std::wstring>& y) {
        std::vector<std::wstring> gone, added;
        for (const auto& v : x)
            if (!y.count(v)) gone.push_back(v);
        for (const auto& v : y)
            if (!x.count(v)) added.push_back(v);
        if (gone.empty() && added.empty())
            return;
        changes += gone.size() + added.size();
        wprintf(L"\n%ls── %ls%ls\n", color("\x1b[96m").c_str(), title, color("\x1b[0m").c_str());
        html += L"<h2>" + HtmlEscape(title) + L"</h2><ul>";
        for (const auto& v : added) {
            wprintf(L"  %ls+ %ls%ls\n", color("\x1b[92m").c_str(), v.substr(0, 200).c_str(), color("\x1b[0m").c_str());
            html += L"<li class=add>+ " + HtmlEscape(v) + L"</li>";
        }
        for (const auto& v : gone) {
            wprintf(L"  %ls− %ls%ls\n", color("\x1b[91m").c_str(), v.substr(0, 200).c_str(), color("\x1b[0m").c_str());
            html += L"<li class=del>&minus; " + HtmlEscape(v) + L"</li>";
        }
        html += L"</ul>";
    };
    section(L"ATT&CK techniques", Strings(ja["attack_techniques"]), Strings(jb["attack_techniques"]));
    section(L"Indicators", Strings(ja["indicators"], "text"), Strings(jb["indicators"], "text"));
    std::set<std::wstring> pa, pb;  // processes by image name (pids differ between runs)
    for (const Json& p : ja["processes"].arr) pa.insert(BaseName(p["image"].str));
    for (const Json& p : jb["processes"].arr) pb.insert(BaseName(p["image"].str));
    section(L"Processes", pa, pb);
    section(L"Files written", Strings(ja["files"]["written"]), Strings(jb["files"]["written"]));
    section(L"Files deleted", Strings(ja["files"]["deleted"]), Strings(jb["files"]["deleted"]));
    section(L"Registry values set", Strings(ja["registry"]["set"]), Strings(jb["registry"]["set"]));
    section(L"Domains", Strings(ja["iocs"]["domains"]), Strings(jb["iocs"]["domains"]));
    section(L"URLs", Strings(ja["iocs"]["urls"]), Strings(jb["iocs"]["urls"]));
    section(L"Endpoints", Strings(ja["iocs"]["endpoints"]), Strings(jb["iocs"]["endpoints"]));
    section(L"Mutexes", Strings(ja["iocs"]["mutexes"]), Strings(jb["iocs"]["mutexes"]));
    wprintf(L"\n%zu difference(s); score %d -> %d\n", changes, sa, sb);

    const std::wstring page =
        L"<!doctype html><html><head><meta charset=utf-8><title>WinBox diff</title><style>"
        L"body{font:14px Segoe UI,system-ui,sans-serif;margin:24px;background:#fafafa;color:#222}"
        L"td,th{padding:4px 10px;text-align:left}.add{color:#2e7d32}.del{color:#b00020}li{font-family:Consolas,monospace;font-size:13px}"
        L"@media(prefers-color-scheme:dark){body{background:#1c1c1e;color:#eee}.add{color:#81c784}.del{color:#ef9a9a}}"
        L"</style></head><body>" + html + L"<p>" + std::to_wstring(changes) + L" difference(s)</p></body></html>";
    const std::string u = Utf8(page);
    WriteWholeFile(b + L"\\diff.html", u.data(), u.size());
    wprintf(L"diff report: %ls\\diff.html\n", b.c_str());
    return 0;
}
