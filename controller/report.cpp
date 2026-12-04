// report.cpp - end-of-session reports in the session directory:
//   report.json  machine-readable summary (verdict, indicators with ATT&CK ids, IOCs, evidence)
//   report.html  self-contained human-readable report (open in any browser, works offline)
//   iocs.txt     plain indicator list for blocklists / threat-intel tools
#include "session.h"
#include "util.h"
#include <algorithm>
#include <functional>

namespace {

std::string JsonArray(const std::set<std::wstring>& items)
{
    std::string s = "[";
    bool first = true;
    for (const auto& i : items) {
        if (!first)
            s += ",";
        s += JsonStr(i);
        first = false;
    }
    return s + "]";
}

std::wstring Pretty(std::wstring p)
{
    for (size_t pos; (pos = p.find(L"\\??\\")) != std::wstring::npos;)
        p.erase(pos, 4);
    return p;
}

std::wstring NowText()
{
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t b[64];
    swprintf_s(b, L"%04u-%02u-%02u %02u:%02u:%02u", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return b;
}

const wchar_t* kCss = LR"CSS(
:root{--bg:#f7f7f5;--fg:#1d1d1b;--muted:#6b6b66;--card:#fff;--line:#e3e2dd;--hi:#c0392b;--med:#b9770e;--low:#5d6d7e;--ok:#1e8449;--code:#f0efeb}
@media (prefers-color-scheme:dark){:root{--bg:#161615;--fg:#e9e8e4;--muted:#a3a29c;--card:#1f1f1d;--line:#34332f;--hi:#ff6b5b;--med:#f0b44c;--low:#9fb0c0;--ok:#58d68d;--code:#2a2a27}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,"Segoe UI",system-ui,sans-serif}
main{max-width:1180px;margin:0 auto;padding:24px 16px 64px}h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 10px;padding-bottom:6px;border-bottom:1px solid var(--line)}
.muted{color:var(--muted)}.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 16px;margin:10px 0}
.verdict{display:flex;gap:24px;flex-wrap:wrap;align-items:center}.big{font-size:28px;font-weight:600}
.sev-3{color:var(--hi)}.sev-2{color:var(--med)}.sev-1{color:var(--low)}.ok{color:var(--ok)}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600}td.mono,code,.mono{font-family:Consolas,"Cascadia Mono",monospace;font-size:12px;word-break:break-all}
.tag{display:inline-block;padding:1px 6px;border-radius:4px;background:var(--code);font-size:11px;margin:0 4px 2px 0}
ul.tree,ul.tree ul{list-style:none;padding-left:18px;margin:0}ul.tree{padding-left:0}
.wrap{overflow-x:auto}details summary{cursor:pointer;color:var(--muted)}
)CSS";

}  // namespace

void Session::WriteReports(const std::wstring& samplePath, const std::wstring& sampleSha, DWORD exitCode, bool killed,
                           int score, const std::wstring& verdict)
{
    const std::vector<EvidenceItem> ev = evidence_.All();
    std::lock_guard<std::mutex> lock(mu_);

    std::vector<const Indicator*> sorted;
    for (const auto& ind : indicators_)
        sorted.push_back(&ind);
    std::stable_sort(sorted.begin(), sorted.end(), [](const Indicator* a, const Indicator* b) { return a->severity > b->severity; });

    // ATT&CK techniques seen
    std::set<std::wstring> techniques;
    for (const auto& ind : indicators_) {
        size_t start = 0;
        const std::wstring& a = ind.attack;
        for (size_t i = 0; i <= a.size(); ++i)
            if (i == a.size() || a[i] == L',') {
                if (i > start)
                    techniques.insert(a.substr(start, i - start));
                start = i + 1;
            }
    }

    WriteStixMisp(samplePath, sampleSha, score, verdict, techniques, ev);

    // ---------------------------------------------------------------- report.json
    std::string j = "{\n";
    j += "\"tool\":\"WinBox\",\"generated\":" + JsonStr(NowText()) + ",\n";
    j += "\"sample\":{\"path\":" + JsonStr(samplePath) + ",\"sha256\":" + JsonStr(sampleSha) + ",\"exit_code\":" +
         std::to_string(exitCode) + ",\"killed\":" + (killed ? "true" : "false") + "},\n";
    j += "\"verdict\":{\"score\":" + std::to_string(score) + ",\"label\":" + JsonStr(verdict) + "},\n";
    j += "\"attack_techniques\":" + JsonArray(techniques) + ",\n";
    j += "\"indicators\":[";
    for (size_t i = 0; i < sorted.size(); ++i) {
        const Indicator& ind = *sorted[i];
        j += std::string(i ? "," : "") + "\n {\"severity\":" + JsonStr(SeverityName(ind.severity)) + ",\"pid\":" +
             std::to_string(ind.pid) + ",\"count\":" + std::to_string(ind.count) + ",\"attack\":" + JsonStr(ind.attack) +
             ",\"rule\":" + JsonStr(ind.rule) + ",\"text\":" + JsonStr(Pretty(ind.text)) + "}";
    }
    j += "\n],\n\"processes\":[";
    bool first = true;
    for (const auto& [pid, p] : procs_) {
        j += std::string(first ? "" : ",") + "\n {\"pid\":" + std::to_string(pid) + ",\"ppid\":" + std::to_string(p.ppid) +
             ",\"image\":" + JsonStr(Pretty(p.image)) + ",\"cmdline\":" + JsonStr(p.cmdline) +
             ",\"instrumented\":" + (p.instrumented ? "true" : "false") + "}";
        first = false;
    }
    j += "\n],\n\"iocs\":{\"domains\":" + JsonArray(domains_) + ",\"urls\":" + JsonArray(urls_) + ",\"endpoints\":" +
         JsonArray(ips_) + ",\"mutexes\":" + JsonArray(mutexes_) + "},\n";
    j += "\"files\":{\"written\":" + JsonArray(filesWritten_) + ",\"deleted\":" + JsonArray(filesDeleted_) +
         ",\"renamed\":" + JsonArray(filesRenamed_) + "},\n";
    j += "\"registry\":{\"set\":" + JsonArray(regSet_) + ",\"deleted\":" + JsonArray(regDeleted_) + "},\n";
    j += "\"network\":{\"dns\":" + JsonArray(dns_) + ",\"connections\":" + JsonArray(network_) + ",\"simulated\":" +
         JsonArray(simulated_) + "},\n";
    j += "\"evidence\":[";
    for (size_t i = 0; i < ev.size(); ++i) {
        const auto& it = ev[i];
        char addr[32];
        snprintf(addr, sizeof(addr), "\"0x%llx\"", (unsigned long long)it.address);
        j += std::string(i ? "," : "") + "\n {\"kind\":" + JsonStr(it.kind) + ",\"pid\":" + std::to_string(it.pid) +
             ",\"reason\":" + JsonStr(it.reason) + ",\"path\":" + JsonStr(it.path) + ",\"sha256\":" + JsonStr(it.sha256) +
             ",\"size\":" + std::to_string(it.size) + ",\"address\":" + addr + ",\"pe\":" + (it.pe ? "true" : "false") +
             ",\"note\":" + JsonStr(it.note) + "}";
    }
    j += "\n],\n\"stats\":{\"events\":" + std::to_string(totalEvents_) + ",\"rejected_messages\":" + std::to_string(rejected_) + "}\n}\n";
    WriteWholeFile(opts_.sessionDir + L"\\report.json", j.data(), j.size());

    // ---------------------------------------------------------------- iocs.txt
    std::wstring iocs = L"# WinBox indicators of compromise\r\n# sample sha256 " + sampleSha + L"\r\n";
    auto iocSection = [&](const wchar_t* title, const std::set<std::wstring>& s) {
        if (s.empty())
            return;
        iocs += L"\r\n# " + std::wstring(title) + L"\r\n";
        for (const auto& x : s)
            iocs += x + L"\r\n";
    };
    iocSection(L"domains", domains_);
    iocSection(L"urls", urls_);
    iocSection(L"endpoints", ips_);
    iocSection(L"mutexes", mutexes_);
    std::set<std::wstring> hashes;
    for (const auto& it : ev)
        if (it.pe)
            hashes.insert(it.sha256 + L"  " + it.path);
    iocSection(L"sha256 of PE files and PE images found in memory", hashes);
    const std::string iocsUtf8 = Utf8(iocs);
    WriteWholeFile(opts_.sessionDir + L"\\iocs.txt", iocsUtf8.data(), iocsUtf8.size());

    // ---------------------------------------------------------------- report.html
    std::wstring h;
    h.reserve(256 * 1024);
    h += L"<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
         L"<title>WinBox report</title><style>";
    h += kCss;
    h += L"</style></head><body><main>";
    h += L"<h1>WinBox behaviour report</h1><div class=muted>" + HtmlEscape(NowText()) + L" &middot; session " +
         HtmlEscape(opts_.sessionDir) + L"</div>";

    const wchar_t* vcls = score >= 50 ? L"sev-3" : score >= 20 ? L"sev-2" : score > 0 ? L"sev-1" : L"ok";
    h += L"<div class='card verdict'><div><div class='big " + std::wstring(vcls) + L"'>" + HtmlEscape(verdict) +
         L"</div><div class=muted>score " + std::to_wstring(score) + L"/100 &middot; " + std::to_wstring(indicators_.size()) +
         L" indicators &middot; " + std::to_wstring(totalEvents_) + L" events</div></div>";
    h += L"<div><div class=muted>sample</div><div class=mono>" + HtmlEscape(samplePath) + L"</div><div class=mono>sha256 " +
         HtmlEscape(sampleSha) + L"</div><div class=muted>exit code " + std::to_wstring(exitCode) +
         (killed ? L" (process tree terminated at the end of the session)" : L"") + L"</div></div></div>";

    if (!techniques.empty()) {
        h += L"<h2>MITRE ATT&amp;CK techniques</h2><div>";
        for (const auto& t : techniques) {
            std::wstring url = t;
            for (wchar_t& c : url)
                if (c == L'.')
                    c = L'/';
            h += L"<a class=tag href='https://attack.mitre.org/techniques/" + HtmlEscape(url) + L"/'>" + HtmlEscape(t) + L"</a>";
        }
        h += L"</div>";
    }

    h += L"<h2>Indicators</h2>";
    if (sorted.empty())
        h += L"<p class=muted>None.</p>";
    else {
        h += L"<div class=wrap><table><tr><th>Severity</th><th>PID</th><th>Indicator</th><th>ATT&amp;CK</th><th>Count</th></tr>";
        for (const Indicator* ind : sorted)
            h += L"<tr><td class=sev-" + std::to_wstring(ind->severity) + L">" + SeverityName(ind->severity) + L"</td><td>" +
                 std::to_wstring(ind->pid) + L"</td><td class=mono>" + HtmlEscape(Pretty(ind->text)) + L"</td><td>" +
                 HtmlEscape(ind->attack) + L"</td><td>" + std::to_wstring(ind->count) + L"</td></tr>";
        h += L"</table></div>";
    }

    // process tree
    h += L"<h2>Process tree</h2><div class=card><ul class=tree>";
    std::set<uint32_t> printed;
    std::function<void(uint32_t)> node = [&](uint32_t pid) {
        if (!printed.insert(pid).second)
            return;
        const Proc& p = procs_[pid];
        h += L"<li><span class=mono>" + std::to_wstring(pid) + L"</span> " + HtmlEscape(Pretty(p.image.empty() ? L"?" : p.image));
        if (!p.cmdline.empty())
            h += L"<div class='muted mono'>" + HtmlEscape(p.cmdline) + L"</div>";
        if (!p.instrumented)
            h += L" <span class=muted>(not instrumented)</span>";
        std::wstring kids;
        bool any = false;
        for (auto& [cpid, c] : procs_)
            if (c.ppid == pid && cpid != pid && !printed.count(cpid)) {
                if (!any)
                    h += L"<ul>";
                any = true;
                node(cpid);
            }
        if (any)
            h += L"</ul>";
        h += L"</li>";
    };
    for (auto& [pid, p] : procs_)
        if (!procs_.count(p.ppid) || p.ppid == pid)
            node(pid);
    h += L"</ul></div>";

    // evidence
    h += L"<h2>Evidence</h2>";
    if (ev.empty())
        h += L"<p class=muted>Nothing collected.</p>";
    else {
        h += L"<div class=wrap><table><tr><th>Kind</th><th>PID</th><th>Reason</th><th>File</th><th>SHA-256</th><th>Size</th></tr>";
        for (const auto& it : ev)
            h += L"<tr><td>" + HtmlEscape(it.kind) + (it.pe ? L" <span class='tag sev-3'>PE</span>" : L"") + L"</td><td>" +
                 (it.pid ? std::to_wstring(it.pid) : L"") + L"</td><td>" + HtmlEscape(it.reason) +
                 (it.note.empty() ? L"" : L"<div class=muted>" + HtmlEscape(it.note) + L"</div>") + L"</td><td class=mono>" +
                 HtmlEscape(it.path) + L"</td><td class=mono>" + HtmlEscape(it.sha256) + L"</td><td>" + std::to_wstring(it.size) +
                 L"</td></tr>";
        h += L"</table></div>";
    }

    auto list = [&](const wchar_t* title, const std::set<std::wstring>& items) {
        h += L"<h2>" + std::wstring(title) + L" <span class=muted>(" + std::to_wstring(items.size()) + L")</span></h2>";
        if (items.empty()) {
            h += L"<p class=muted>None.</p>";
            return;
        }
        h += L"<div class=card>";
        size_t i = 0;
        for (const auto& s : items) {
            if (i++ == 400) {
                h += L"<div class=muted>... see report.json</div>";
                break;
            }
            h += L"<div class=mono>" + HtmlEscape(Pretty(s)) + L"</div>";
        }
        h += L"</div>";
    };
    list(L"DNS lookups", dns_);
    list(L"URLs requested", urls_);
    list(L"Simulated network traffic", simulated_);
    list(L"Network connections", network_);
    list(L"Files written", filesWritten_);
    list(L"Files deleted", filesDeleted_);
    list(L"Files renamed", filesRenamed_);
    list(L"Registry values set", regSet_);
    list(L"Registry keys / values deleted", regDeleted_);
    list(L"Named mutexes", mutexes_);
    list(L"Script content seen by AMSI", scripts_);

    h += L"<h2>About this report</h2><p class=muted>Generated by WinBox, a user-mode sandbox. All file and registry changes were "
         L"redirected into the session folder, network traffic was answered by a simulated internet, and evidence was collected "
         L"by the controller outside the sandbox. Full event log: <code>events.jsonl</code>. Evidence files have the extensions "
         L"<code>.bin_</code> / <code>.pe_</code> so they cannot be started by accident.</p>";
    h += L"</main></body></html>";
    const std::string html = Utf8(h);
    WriteWholeFile(opts_.sessionDir + L"\\report.html", html.data(), html.size());
}
