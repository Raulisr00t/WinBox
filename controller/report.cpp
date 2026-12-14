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
.graph text{font:11px Consolas,"Cascadia Mono",monospace;fill:var(--fg)}.graph .g-tag{font-weight:700}.graph .g-more{fill:var(--muted)}
.g-box{fill:var(--card);stroke:var(--fg);stroke-width:1.2}.g-out{stroke-dasharray:3 2;stroke:var(--muted)}.g-chip{fill:var(--card);stroke-width:1.2}
.g-file{stroke:var(--med)}.g-net{stroke:var(--low)}.g-reg{stroke:var(--hi)}.g-run{stroke:var(--hi);stroke-width:2.2}
.g-edge,.g-tree{fill:none;stroke:var(--line);stroke-width:1.2}.g-exec{fill:none;stroke:var(--hi);stroke-width:1.6;stroke-dasharray:6 3}
.g-inj{fill:none;stroke:var(--hi);stroke-width:1.6}.g-arrowhead{fill:var(--hi)}
.g-sev3{stroke:var(--hi);stroke-width:2.4}.g-sev2{stroke:var(--med);stroke-width:2}
ol.chain{margin:0;padding-left:22px}ol.chain li{margin:6px 0}ol.chain .tag{margin-right:6px}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600}td.mono,code,.mono{font-family:Consolas,"Cascadia Mono",monospace;font-size:12px;word-break:break-all}
.tag{display:inline-block;padding:1px 6px;border-radius:4px;background:var(--code);font-size:11px;margin:0 4px 2px 0}
ul.tree,ul.tree ul{list-style:none;padding-left:18px;margin:0}ul.tree{padding-left:0}
.wrap{overflow-x:auto}details summary{cursor:pointer;color:var(--muted)}
.shots{display:flex;gap:12px;overflow-x:auto}.shots figure{margin:0;flex:0 0 320px}
.shots img{width:320px;border:1px solid var(--line);border-radius:4px;display:block}.shots figcaption{font-size:12px;color:var(--muted);margin-top:4px}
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

    std::string graphJson, chainJson, layersJson;
    std::wstring graphHtml, chainHtml, layersHtml;
    WriteGraph(&graphJson, &graphHtml);
    KillChain(sorted, &chainJson, &chainHtml);
    ScriptTimeline(&layersJson, &layersHtml);

    // ---------------------------------------------------------------- report.json
    std::string j = "{\n";
    j += "\"tool\":\"WinBox\",\"generated\":" + JsonStr(NowText()) + ",\n";
    j += "\"sample\":{\"path\":" + JsonStr(samplePath) + ",\"sha256\":" + JsonStr(sampleSha) + ",\"exit_code\":" +
         std::to_string(exitCode) + ",\"killed\":" + (killed ? "true" : "false") + "},\n";
    j += "\"verdict\":{\"score\":" + std::to_string(score) + ",\"label\":" + JsonStr(verdict) + "},\n";
    j += "\"isolation\":{\"level\":" + JsonStr(opts_.isolation) + ",\"note\":" + JsonStr(opts_.isolationNote) + "},\n";
    j += "\"attack_techniques\":" + JsonArray(techniques) + ",\n";
    j += "\"kill_chain\":" + chainJson + ",\n";
    j += "\"script_layers\":" + layersJson + ",\n";
    j += "\"screenshots\":[";
    for (size_t i = 0; i < screenshots_.size(); ++i) {
        const auto& s = screenshots_[i];
        std::string wins;
        for (const auto& w : s.windows)
            wins += (wins.empty() ? "" : ",") + JsonStr(w);
        std::wstring file = s.file;
        for (auto& c : file)
            if (c == L'\\')
                c = L'/';
        j += std::string(i ? "," : "") + "\n {\"ms\":" + std::to_string(s.ms) + ",\"file\":" + JsonStr(file) + ",\"windows\":[" + wins + "]}";
    }
    j += "],\n";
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
    j += "\n],\n\"graph\":" + graphJson + ",\n\"configs\":[";
    for (size_t i = 0; i < extraction_.configs.size(); ++i) {
        const ExtractedConfig& c = extraction_.configs[i];
        j += std::string(i ? "," : "") + "{\"family\":" + JsonStr(c.family) + ",\"source\":" + JsonStr(c.source) + ",\"fields\":{";
        for (size_t k = 0; k < c.fields.size(); ++k)
            j += std::string(k ? "," : "") + JsonStr(c.fields[k].first) + ":" + JsonStr(c.fields[k].second);
        j += "}}";
    }
    j += "],\n\"extracted\":[";
    for (size_t i = 0; i < extraction_.findings.size(); ++i) {
        const ExtractedFinding& f = extraction_.findings[i];
        j += std::string(i ? "," : "") + "{\"kind\":" + JsonStr(f.kind) + ",\"value\":" + JsonStr(f.value) + ",\"source\":" +
             JsonStr(f.source) + ",\"detail\":" + JsonStr(f.detail) + "}";
    }
    j += "],\n\"iocs\":{\"domains\":" + JsonArray(domains_) + ",\"urls\":" + JsonArray(urls_) + ",\"endpoints\":" +
         JsonArray(ips_) + ",\"mutexes\":" + JsonArray(mutexes_) + ",\"ja3\":" + JsonArray(ja3_) + ",\"accounts\":" + JsonArray(accounts_) + "},\n";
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
    iocSection(L"TLS client fingerprints (JA3, server name)", ja3_);
    iocSection(L"accounts the program logged in with (mail / FTP)", accounts_);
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
         HtmlEscape(sampleSha) + L"</div><div class=muted>isolation: <b>" + HtmlEscape(opts_.isolation) + L"</b>" +
         (opts_.isolationNote.empty() ? L"" : L" - " + HtmlEscape(opts_.isolationNote)) + L"</div><div class=muted>exit code " +
         std::to_wstring(exitCode) +
         (killed ? L" (process tree terminated at the end of the session)" : L"") + L"</div></div></div>";

    h += chainHtml;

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

    // what it showed on screen
    if (!screenshots_.empty()) {
        h += L"<h2>On screen <span class=muted>(" + std::to_wstring(screenshots_.size()) + L")</span></h2><div class='card shots'>";
        for (const auto& s : screenshots_) {
            std::wstring file = s.file;
            for (auto& c : file)
                if (c == L'\\')
                    c = L'/';
            wchar_t when[32];
            swprintf_s(when, L"%llu.%01llu s", s.ms / 1000, (s.ms % 1000) / 100);
            std::wstring titles;
            for (const auto& w : s.windows)
                titles += (titles.empty() ? L"" : L" · ") + HtmlEscape(w);
            h += L"<figure><a href='" + HtmlEscape(file) + L"'><img loading=lazy src='" + HtmlEscape(file) + L"'></a><figcaption><b>" + when +
                 L"</b> " + titles + L"</figcaption></figure>";
        }
        h += L"</div>";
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
    h += L"<h2>Behaviour graph</h2>" + graphHtml;
    h += layersHtml;

    // extracted configuration
    if (!extraction_.configs.empty() || !extraction_.findings.empty()) {
        h += L"<h2>Extracted from the evidence</h2>";
        for (const ExtractedConfig& c : extraction_.configs) {
            h += L"<div class=card><b>" + HtmlEscape(c.family) + L" configuration</b> <span class='muted mono'>" + HtmlEscape(c.source) +
                 L"</span><table>";
            for (const auto& [k, v] : c.fields)
                h += L"<tr><th>" + HtmlEscape(k) + L"</th><td class=mono>" + HtmlEscape(v) + L"</td></tr>";
            h += L"</table></div>";
        }
        if (!extraction_.findings.empty()) {
            h += L"<div class=wrap><table><tr><th>Kind</th><th>Value</th><th>How</th><th>Found in</th></tr>";
            size_t n = 0;
            for (const ExtractedFinding& f : extraction_.findings) {
                if (++n > 300) {
                    h += L"<tr><td colspan=4 class=muted>... see evidence\\configs.json</td></tr>";
                    break;
                }
                h += L"<tr><td>" + HtmlEscape(f.kind) + L"</td><td class=mono>" + HtmlEscape(f.value) + L"</td><td>" + HtmlEscape(f.detail) +
                     L"</td><td class=mono>" + HtmlEscape(f.source) + L"</td></tr>";
            }
            h += L"</table></div>";
        }
    }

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

// ======================================================================= behaviour graph
//
// Who did what to the outside of itself, and how it chains: process -> started -> process,
// process -> wrote -> file, file -> was started as -> process (a dropped stage running),
// process -> reached -> URL / server / endpoint, process -> set -> persistence value,
// process -> injected into -> process. report.json gets every node and edge; report.html an
// SVG (no script, works offline) with the processes as a tree on the left and what each one
// touched on the right - dropped files that ran are linked back to the process they became.

namespace {

std::wstring Key(std::wstring p)
{
    for (size_t pos; (pos = p.find(L"\\??\\")) != std::wstring::npos;)
        p.erase(pos, 4);
    for (wchar_t& c : p)
        c = (wchar_t)towlower(c);
    return p;
}

bool Interesting(const std::wstring& path)  // files worth a node even when nothing ran them
{
    static const wchar_t* const kExt[] = {L".exe", L".dll", L".scr", L".sys", L".ps1", L".bat", L".cmd", L".vbs", L".js",
                                          L".jse", L".hta", L".lnk", L".msi", L".com", L".cpl", L".wsf", L".jar", L".txt"};
    const std::wstring k = Key(path);
    for (const wchar_t* e : kExt) {
        const size_t n = wcslen(e);
        if (k.size() > n && k.compare(k.size() - n, n, e) == 0)
            return true;
    }
    return false;
}

std::wstring Shorten(const std::wstring& s, size_t n)
{
    return s.size() <= n ? s : s.substr(0, n / 3) + L"…" + s.substr(s.size() - (n - n / 3 - 1));
}

std::wstring BaseOf(const std::wstring& p)
{
    const size_t s = p.find_last_of(L"\\/");
    return s == std::wstring::npos ? p : p.substr(s + 1);
}

}  // namespace

// ======================================================================= script layers
//
// Obfuscated scripts unpack in layers (an encoded command runs a string through IEX, which runs
// the next one ...): AMSI sees every layer. They are listed in the order the engines saw them,
// with what each one does; PowerShell's own module scripts are counted, not listed.

void Session::ScriptTimeline(std::string* json, std::wstring* html)
{
    struct Trait {
        const wchar_t* needle;
        const wchar_t* says;
    };
    static const Trait kTraits[] = {
        {L"frombase64string", L"decodes Base64"},    {L"-enc", L"encoded command"},          {L"invoke-expression", L"runs a string as code"},
        {L"iex", L"runs a string as code"},          {L"eval(", L"runs a string as code"},   {L"execute(", L"runs a string as code"},
        {L"downloadstring", L"downloads"},           {L"downloadfile", L"downloads"},        {L"invoke-webrequest", L"downloads"},
        {L"net.webclient", L"downloads"},            {L"xmlhttp", L"downloads"},             {L"[reflection.assembly]::load", L"loads an assembly"},
        {L"virtualalloc", L"allocates memory for code"}, {L"amsiutils", L"AMSI bypass"},     {L"start-process", L"starts a process"},
        {L"wscript.shell", L"starts a process"},     {L"-bxor", L"XOR decoding"},            {L"[char]", L"builds strings from characters"},
        {L"gzipstream", L"decompresses"},            {L"deflatestream", L"decompresses"},     {L"add-mppreference", L"weakens Defender"},
        {L"set-mppreference", L"weakens Defender"},
    };
    std::vector<const ScriptLayer*> shown;
    size_t modules = 0;
    for (const auto& l : scriptLayers_) {
        std::wstring low = l.detail;
        for (wchar_t& c : low)
            c = (wchar_t)towlower(c);
        if (low.find(L"\\modules\\") != std::wstring::npos || low.find(L"_modules_") != std::wstring::npos ||
            low.find(L"set-strictmode -version 1") != std::wstring::npos) {
            ++modules;  // PowerShell's own module and formatting scripts
            continue;
        }
        shown.push_back(&l);
    }
    std::string j = "[";
    std::wstring rows;
    const int64_t t0 = shown.empty() ? 0 : shown.front()->time;
    for (size_t i = 0; i < shown.size(); ++i) {
        const ScriptLayer& l = *shown[i];
        std::wstring low = l.detail;
        for (wchar_t& c : low)
            c = (wchar_t)towlower(c);
        std::set<std::wstring> says;
        for (const Trait& t : kTraits)
            if (low.find(t.needle) != std::wstring::npos)
                says.insert(t.says);
        std::wstring what;
        for (const auto& s : says)
            what += (what.empty() ? L"" : L", ") + s;
        std::wstring app, file;
        if (size_t a = l.detail.find(L"app=\""); a != std::wstring::npos)
            app = l.detail.substr(a + 5, l.detail.find(L'"', a + 5) - a - 5);
        if (size_t f = l.detail.find(L"evidence\\scripts\\"); f != std::wstring::npos)
            file = l.detail.substr(f, l.detail.find(L']', f) == std::wstring::npos ? std::wstring::npos : l.detail.find(L']', f) - f);
        const double at = (double)(l.time - t0) / 1e7;
        wchar_t when[32];
        swprintf_s(when, L"+%.1f s", at);
        j += std::string(i ? "," : "") + "\n {\"layer\":" + std::to_string(i + 1) + ",\"seconds\":" + std::to_string(at) +
             ",\"pid\":" + std::to_string(l.pid) + ",\"engine\":" + JsonStr(app) + ",\"does\":" + JsonStr(what) + ",\"file\":" +
             JsonStr(file) + ",\"text\":" + JsonStr(l.detail.substr(0, 400)) + "}";
        if (i < 200)
            rows += L"<tr><td>" + std::to_wstring(i + 1) + L"</td><td>" + when + L"</td><td>" + std::to_wstring(l.pid) + L"</td><td>" +
                    HtmlEscape(app.substr(0, 40)) + L"</td><td>" + (what.empty() ? L"<span class=muted>-</span>" : HtmlEscape(what)) +
                    L"</td><td class=mono>" + HtmlEscape(l.detail.substr(0, 220)) + L"</td></tr>";
    }
    *json = j + (shown.empty() ? "]" : "\n]");
    html->clear();
    if (!shown.empty() || modules)
        *html = L"<h2>Script layers <span class=muted>(" + std::to_wstring(shown.size()) + L" in the order the script engines ran them" +
                (modules ? L"; " + std::to_wstring(modules) + L" PowerShell module scripts not listed" : L"") + L")</span></h2>" +
                (rows.empty() ? L"" : L"<div class=wrap><table><tr><th>#</th><th>When</th><th>PID</th><th>Engine</th><th>What it does</th>"
                                      L"<th>Content (AMSI)</th></tr>" + rows + L"</table></div>");
}

// ======================================================================= kill chain
//
// The indicators grouped into the phases of an attack, in the order they unfold - the first
// thing a reader of the report sees: what the sample got as far as doing.

namespace {

struct Phase {
    const wchar_t*            name;
    const wchar_t*            what;       // one line for the reader
    std::vector<const wchar_t*> prefixes;  // ATT&CK technique ids (prefix match)
};

const std::vector<Phase>& Phases()
{
    static const std::vector<Phase> k = {
        {L"Evasion checks", L"looked for a sandbox, a VM, a debugger or the sensor", {L"T1497", L"T1622"}},
        {L"Defence evasion", L"disabled or bypassed defences (AMSI / ETW / hooks), hid or obfuscated code", {L"T1562", L"T1027", L"T1070", L"T1112", L"T1014"}},
        {L"Execution", L"ran code: shells, scripts, WMI, dropped programs, in-memory payloads", {L"T1059", L"T1106", L"T1204", L"T1047", L"T1620", L"T1129"}},
        {L"Privilege / injection", L"moved into other processes", {L"T1055", L"T1134", L"T1548"}},
        {L"Persistence", L"set itself up to survive a reboot", {L"T1547", L"T1053", L"T1543", L"T1546", L"T1574", L"T1197"}},
        {L"Credential access", L"went after passwords, cookies, keys or wallets", {L"T1555", L"T1003", L"T1552", L"T1539", L"T1056", L"T1528"}},
        {L"Discovery", L"looked around the machine and its security products", {L"T1082", L"T1057", L"T1012", L"T1518", L"T1016", L"T1083", L"T1033"}},
        {L"Collection", L"collected screen, clipboard, keystrokes or files", {L"T1113", L"T1115", L"T1005", L"T1119"}},
        {L"Command and control", L"talked to its operators or fetched more code", {L"T1071", L"T1105", L"T1573", L"T1090", L"T1102", L"T1219"}},
        {L"Exfiltration", L"sent data out", {L"T1041", L"T1048", L"T1567"}},
        {L"Impact", L"damaged data or the system (encryption, deleted backups, payment demands)", {L"T1486", L"T1490", L"T1485", L"T1657", L"T1489"}},
    };
    return k;
}

}  // namespace

void Session::KillChain(const std::vector<const Indicator*>& sorted, std::string* json, std::wstring* html)
{
    std::string j = "[";
    std::wstring h;
    bool first = true;
    for (const Phase& ph : Phases()) {
        const Indicator* top = nullptr;
        size_t count = 0;
        std::set<std::wstring> techs;
        for (const Indicator* ind : sorted) {  // sorted by severity: the first match is the strongest
            bool hit = false;
            size_t start = 0;
            for (size_t i = 0; i <= ind->attack.size(); ++i)
                if (i == ind->attack.size() || ind->attack[i] == L',') {
                    const std::wstring t = ind->attack.substr(start, i - start);
                    for (const wchar_t* p : ph.prefixes)
                        if (!t.empty() && t.rfind(p, 0) == 0) {
                            hit = true;
                            techs.insert(t);
                        }
                    start = i + 1;
                }
            if (hit) {
                ++count;
                if (!top)
                    top = ind;
            }
        }
        if (!top)
            continue;
        std::wstring t;
        for (const auto& x : techs)
            t += (t.empty() ? L"" : L", ") + x;
        j += std::string(first ? "" : ",") + "\n {\"phase\":" + JsonStr(ph.name) + ",\"indicators\":" + std::to_string(count) +
             ",\"severity\":" + JsonStr(SeverityName(top->severity)) + ",\"techniques\":" + JsonStr(t) + ",\"example\":" +
             JsonStr(Pretty(top->text).substr(0, 300)) + "}";
        first = false;
        h += L"<li><span class='tag sev-" + std::to_wstring(top->severity) + L"'>" + ph.name + L"</span> " + ph.what + L" <span class=muted>(" +
             std::to_wstring(count) + L" indicator" + (count == 1 ? L"" : L"s") + L": " + HtmlEscape(t) + L")</span><div class='mono muted'>" +
             HtmlEscape(Pretty(top->text).substr(0, 220)) + L"</div></li>";
    }
    *json = j + (first ? "]" : "\n]");
    *html = h.empty() ? L"" : L"<h2>What it did</h2><div class=card><ol class=chain>" + h + L"</ol></div>";
}

void Session::WriteGraph(std::string* json, std::wstring* html)
{
    // processes in tree order (depth-first from the roots)
    std::vector<std::pair<uint32_t, int>> order;
    std::set<uint32_t> seen;
    std::function<void(uint32_t, int)> walk = [&](uint32_t pid, int depth) {
        if (!seen.insert(pid).second)
            return;
        order.push_back({pid, depth});
        for (const auto& [cpid, c] : procs_)
            if (c.ppid == pid && cpid != pid)
                walk(cpid, depth + 1);
    };
    for (const auto& [pid, p] : procs_)
        if (!procs_.count(p.ppid) || p.ppid == pid)
            walk(pid, 0);
    for (const auto& [pid, p] : procs_)  // cycles: whatever is left
        walk(pid, 0);

    // dropped files that later ran: file key -> the process it became
    std::map<std::wstring, uint32_t> ranAs;
    std::set<std::wstring> written;
    for (const auto& [pid, p] : procs_)
        for (const auto& f : p.wrote)
            written.insert(Key(f));
    for (const auto& [pid, p] : procs_)
        if (!p.image.empty() && written.count(Key(p.image)))
            ranAs[Key(p.image)] = pid;

    // ---- JSON: nodes and edges
    std::string j = "{\"nodes\":[";
    std::string edges;
    bool firstNode = true, firstEdge = true;
    auto node = [&](const std::string& id, const char* type, const std::wstring& label) {
        j += std::string(firstNode ? "" : ",") + "\n {\"id\":" + JsonStrA(id.c_str()) + ",\"type\":\"" + type + "\",\"label\":" +
             JsonStr(label) + "}";
        firstNode = false;
    };
    auto edge = [&](const std::string& from, const std::string& to, const char* type) {
        edges += std::string(firstEdge ? "" : ",") + "\n {\"from\":" + JsonStrA(from.c_str()) + ",\"to\":" + JsonStrA(to.c_str()) +
                 ",\"type\":\"" + type + "\"}";
        firstEdge = false;
    };
    std::map<std::wstring, std::string> artifactIds;
    auto artifact = [&](const char* type, const std::wstring& label) {
        const std::wstring k = Widen(type) + L":" + Key(label);
        auto it = artifactIds.find(k);
        if (it != artifactIds.end())
            return it->second;
        const std::string id = std::string(type).substr(0, 1) + std::to_string(artifactIds.size() + 1);
        artifactIds[k] = id;
        node(id, type, label);
        return id;
    };
    for (const auto& [pid, depth] : order) {
        const Proc& p = procs_[pid];
        node("p" + std::to_string(pid), "process", std::to_wstring(pid) + L" " + (p.image.empty() ? L"?" : Pretty(p.image)));
    }
    for (const auto& [pid, depth] : order) {
        const Proc& p = procs_[pid];
        const std::string me = "p" + std::to_string(pid);
        if (procs_.count(p.ppid) && p.ppid != pid)
            edge("p" + std::to_string(p.ppid), me, "started");
        size_t files = 0;
        for (const auto& f : p.wrote) {
            const auto ran = ranAs.find(Key(f));
            if (ran == ranAs.end() && (!Interesting(f) || ++files > 200))
                continue;
            const std::string id = artifact("file", Pretty(f));
            edge(me, id, "wrote");
            if (ran != ranAs.end())
                edge(id, "p" + std::to_string(ran->second), "executed");
        }
        for (const auto& n : p.net)
            edge(me, artifact("network", n), "connected");
        for (const auto& r : p.persist)
            edge(me, artifact("registry", r), "persisted");
        for (uint32_t t : p.injected)
            if (procs_.count(t))
                edge(me, "p" + std::to_string(t), "injected");
    }
    j += "\n],\"edges\":[" + edges + "\n]}";
    *json = j;

    // ---- SVG
    struct Chip {
        const wchar_t* cls;
        const wchar_t* tag;
        std::wstring   text;
        uint32_t       ranAs;  // the process this dropped file became
    };
    const int kRow = 24, kBoxW = 300, kChipX = 400, kChipW = 620, kIndent = 22, kMaxChips = 12;
    std::map<uint32_t, int> boxY, worst;
    for (const auto& ind : indicators_)
        worst[ind.pid] = std::max(worst[ind.pid], ind.severity);
    std::wstring body;
    struct Pending {
        int x, y;
        uint32_t to;
    };
    std::vector<Pending> exec;
    int y = 10;
    for (const auto& [pid, depth] : order) {
        const Proc& p = procs_[pid];
        std::vector<Chip> chips;
        size_t otherFiles = 0;
        for (const auto& f : p.wrote) {
            const auto ran = ranAs.find(Key(f));
            if (ran != ranAs.end())
                chips.insert(chips.begin(), {L"g-run", L"RAN", Pretty(f), ran->second});
            else if (Interesting(f))
                chips.push_back({L"g-file", L"FILE", Pretty(f), 0});
            else
                ++otherFiles;
        }
        for (const auto& r : p.persist)
            chips.push_back({L"g-reg", L"REG", r, 0});
        for (const auto& n : p.net)
            chips.push_back({L"g-net", L"NET", n, 0});
        size_t hidden = 0;
        if (chips.size() > (size_t)kMaxChips) {
            hidden = chips.size() - kMaxChips;
            chips.resize(kMaxChips);
        }
        const bool more = hidden || otherFiles;
        const int rows = (int)chips.size() + (more ? 1 : 0);
        const int x = 10 + depth * kIndent;
        boxY[pid] = y;
        const std::wstring name = p.image.empty() ? L"?" : BaseOf(Pretty(p.image));
        const int sev = worst.count(pid) ? worst[pid] : 0;
        body += L"<g><title>" + HtmlEscape(Pretty(p.image) + L"\n" + p.cmdline) + L"</title><rect class='g-box" +
                (p.instrumented ? L"" : L" g-out") + (sev >= 3 ? L" g-sev3" : sev == 2 ? L" g-sev2" : L"") + L"' x='" + std::to_wstring(x) + L"' y='" + std::to_wstring(y) + L"' width='" +
                std::to_wstring(kBoxW - depth * kIndent) + L"' height='20' rx='4'/><text x='" + std::to_wstring(x + 6) + L"' y='" +
                std::to_wstring(y + 14) + L"'>" + std::to_wstring(pid) + L"  " + HtmlEscape(Shorten(name, 34)) + L"</text></g>";
        for (size_t i = 0; i < chips.size(); ++i) {
            const int cy = y + (int)i * kRow;
            body += L"<path class='g-edge' d='M" + std::to_wstring(10 + kBoxW) + L" " + std::to_wstring(y + 10) + L" C" +
                    std::to_wstring(kChipX - 40) + L" " + std::to_wstring(y + 10) + L" " + std::to_wstring(kChipX - 40) + L" " +
                    std::to_wstring(cy + 10) + L" " + std::to_wstring(kChipX) + L" " + std::to_wstring(cy + 10) + L"'/>";
            body += L"<g><title>" + HtmlEscape(chips[i].text) + L"</title><rect class='g-chip " + chips[i].cls + L"' x='" +
                    std::to_wstring(kChipX) + L"' y='" + std::to_wstring(cy) + L"' width='" + std::to_wstring(kChipW) +
                    L"' height='20' rx='4'/><text x='" + std::to_wstring(kChipX + 6) + L"' y='" + std::to_wstring(cy + 14) +
                    L"'><tspan class=g-tag>" + chips[i].tag + L"</tspan>  " + HtmlEscape(Shorten(chips[i].text, 88)) + L"</text></g>";
            if (chips[i].ranAs)
                exec.push_back({kChipX, cy + 10, chips[i].ranAs});
        }
        if (more) {
            const int cy = y + (int)chips.size() * kRow;
            std::wstring t;
            if (hidden)
                t += L"+" + std::to_wstring(hidden) + L" more";
            if (otherFiles)
                t += (t.empty() ? L"" : L", ") + std::to_wstring(otherFiles) + L" other file(s) written";
            body += L"<text class=g-more x='" + std::to_wstring(kChipX + 6) + L"' y='" + std::to_wstring(cy + 14) + L"'>" +
                    HtmlEscape(t) + L" - see report.json</text>";
        }
        y += (rows > 1 ? rows : 1) * kRow + 12;
    }
    std::wstring edgesSvg;
    // started: tree connectors
    for (const auto& [pid, depth] : order) {
        const Proc& p = procs_[pid];
        if (!depth || !boxY.count(p.ppid))
            continue;
        const int px = 10 + (depth - 1) * kIndent + 8, cx = 10 + depth * kIndent;
        edgesSvg += L"<path class=g-tree d='M" + std::to_wstring(px) + L" " + std::to_wstring(boxY[p.ppid] + 20) + L" V" +
                    std::to_wstring(boxY[pid] + 10) + L" H" + std::to_wstring(cx) + L"'/>";
    }
    // a dropped file became a process: back from its chip to that process's box
    for (const Pending& e : exec)
        if (boxY.count(e.to)) {
            const int ty = boxY[e.to] + 10, tx = 10 + kBoxW;
            edgesSvg += L"<path class=g-exec marker-end='url(#g-arrow)' d='M" + std::to_wstring(e.x) + L" " + std::to_wstring(e.y) +
                        L" C" + std::to_wstring(e.x - 70) + L" " + std::to_wstring(e.y) + L" " + std::to_wstring(tx + 60) + L" " +
                        std::to_wstring(ty) + L" " + std::to_wstring(tx + 2) + L" " + std::to_wstring(ty) + L"'><title>dropped, then run</title></path>";
        }
    // injection: arcs on the left
    for (const auto& [pid, depth] : order)
        for (uint32_t t : procs_[pid].injected)
            if (boxY.count(t)) {
                const int y1 = boxY[pid] + 10, y2 = boxY[t] + 10;
                edgesSvg += L"<path class=g-inj marker-end='url(#g-arrow)' d='M8 " + std::to_wstring(y1) + L" C-30 " + std::to_wstring(y1) +
                            L" -30 " + std::to_wstring(y2) + L" 8 " + std::to_wstring(y2) + L"'><title>injected into</title></path>";
            }
    std::wstring& h = *html;
    h = L"<div class='card wrap'><svg class=graph viewBox='-40 0 " + std::to_wstring(kChipX + kChipW + 50) + L" " + std::to_wstring(y) +
        L"' width='100%' role=img aria-label='behaviour graph'><defs><marker id=g-arrow viewBox='0 0 10 10' refX=9 refY=5 "
        L"markerWidth=6 markerHeight=6 orient=auto-start-reverse><path d='M0 0L10 5L0 10z' class=g-arrowhead/></marker></defs>" +
        edgesSvg + body + L"</svg><div class=muted>RAN = a file this process wrote that was then started (the curved arrow leads to "
        L"that process) &middot; FILE = executables, scripts, shortcuts and notes written &middot; REG = persistence values "
        L"&middot; NET = URLs, TLS servers and endpoints reached &middot; red arcs on the left = injection. Hover for full "
        L"paths.</div></div>";
}
