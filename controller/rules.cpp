// rules.cpp
#include "rules.h"
#include "util.h"
#include <wctype.h>
#include <algorithm>

namespace {

std::wstring Lower(std::wstring s)
{
    for (wchar_t& c : s)
        c = (wchar_t)towlower(c);
    return s;
}

std::wstring Trim(const std::wstring& s)
{
    size_t a = 0, b = s.size();
    while (a < b && iswspace(s[a]))
        ++a;
    while (b > a && iswspace(s[b - 1]))
        --b;
    return s.substr(a, b - a);
}

std::vector<std::wstring> Split(const std::wstring& s, wchar_t sep)
{
    std::vector<std::wstring> out;
    size_t start = 0;
    for (size_t i = 0; i <= s.size(); ++i)
        if (i == s.size() || s[i] == sep) {
            std::wstring part = Trim(s.substr(start, i - start));
            if (part.size() >= 2 && part.front() == L'"' && part.back() == L'"')
                part = part.substr(1, part.size() - 2);
            if (!part.empty())
                out.push_back(Lower(part));
            start = i + 1;
        }
    return out;
}

bool Glob(const wchar_t* p, const wchar_t* s)
{
    // iterative wildcard match with backtracking on '*'
    const wchar_t *star = nullptr, *ss = nullptr;
    while (*s) {
        if (*p == L'?' || *p == towlower(*s)) {
            ++p;
            ++s;
        } else if (*p == L'*') {
            star = p++;
            ss = s;
        } else if (star) {
            p = star + 1;
            s = ++ss;
        } else {
            return false;
        }
    }
    while (*p == L'*')
        ++p;
    return !*p;
}

int CategoryFromName(const std::wstring& n)
{
    static const wchar_t* const k[] = {L"sandbox", L"file", L"reg", L"proc", L"mem", L"net", L"sys", L"image", L"ui", L"rpc", L"script"};
    for (int i = 0; i < (int)_countof(k); ++i)
        if (n == k[i])
            return i;
    return -2;
}

}  // namespace

bool Rules::Load(const std::wstring& path, std::wstring* error)
{
    std::string raw;
    if (!ReadWholeFile(path, &raw)) {
        *error = L"cannot read " + path;
        return false;
    }
    return LoadText(raw, path, error);
}

bool Rules::LoadText(std::string raw, const std::wstring& path, std::wstring* error)
{
    if (raw.size() >= 3 && (unsigned char)raw[0] == 0xEF)
        raw.erase(0, 3);
    const std::wstring text = WideFromUtf8(raw);
    Rule cur;
    bool open = false;
    auto finish = [&]() {
        if (open && !cur.name.empty())
            rules_.push_back(cur);
        cur = Rule{};
        open = false;
    };
    int lineNo = 0;
    size_t start = 0;
    auto fail = [&](const std::wstring& what) {
        *error = path + L":" + std::to_wstring(lineNo) + L": " + what;
        return false;
    };
    for (size_t i = 0; i <= text.size(); ++i) {
        if (i < text.size() && text[i] != L'\n')
            continue;
        ++lineNo;
        std::wstring line = text.substr(start, i - start);
        start = i + 1;
        line = Trim(line);
        if (!line.empty() && line[0] == L'#')  // comments are whole lines ('#' may appear in patterns)
            line.clear();
        if (line.empty()) {
            finish();
            continue;
        }
        const size_t colon = line.find(L':');
        if (colon == std::wstring::npos)
            return fail(L"expected 'key: value'");
        const std::wstring key = Lower(Trim(line.substr(0, colon)));
        const std::wstring value = Trim(line.substr(colon + 1));
        if (key == L"rule") {
            finish();
            cur.name = value;
            cur.steps.emplace_back();
            open = true;
            continue;
        }
        if (!open)
            return fail(L"'" + key + L"' outside a rule");
        RuleStep& step = cur.steps.back();
        if (key == L"then")
            cur.steps.emplace_back();
        else if (key == L"api")
            step.api = Split(value, L',');
        else if (key == L"category") {
            step.category = CategoryFromName(Lower(value));
            if (step.category == -2)
                return fail(L"unknown category '" + value + L"'");
        } else if (key == L"contains")
            step.any = Split(value, L'|');
        else if (key == L"all")
            step.all = Split(value, L'|');
        else if (key == L"not")
            step.none = Split(value, L'|');
        else if (key == L"origin")
            step.programOnly = Lower(value) == L"program";
        else if (key == L"remote")
            step.remote = Lower(value) == L"yes" || Lower(value) == L"true";
        else if (key == L"same") {
            const std::wstring v = Lower(value);
            step.same = v == L"subject" ? 1 : v == L"target" ? 2 : -1;
            if (step.same < 0)
                return fail(L"same: subject or target");
            if (cur.steps.size() < 2)
                return fail(L"'same' needs a previous step");
        } else if (key == L"within") {
            const std::wstring v = Lower(value);
            const double n = _wtof(v.c_str());
            const wchar_t unit = v.empty() ? L's' : v.back();
            const double sec = unit == L'h' ? n * 3600 : unit == L'm' ? n * 60 : n;
            if (sec <= 0)
                return fail(L"within: a duration like 30s, 5m or 1h");
            cur.within = (int64_t)(sec * 10000000);
        } else if (key == L"scope") {
            const std::wstring v = Lower(value);
            if (v != L"process" && v != L"session")
                return fail(L"scope: process or session");
            cur.sessionScope = v == L"session";
        } else if (key == L"severity") {
            const std::wstring v = Lower(value);
            cur.severity = v == L"high" ? 3 : v == L"low" ? 1 : 2;
        } else if (key == L"attack")
            cur.attack = value;
        else
            return fail(L"unknown key '" + key + L"'");
    }
    finish();
    return true;
}

namespace {

bool StepMatches(const RuleStep& r, const WbEvent& e, const std::wstring& api, const std::wstring& detail)
{
    if (r.category >= 0 && r.category != e.category)
        return false;
    if (r.programOnly && (e.flags & WB_F_SYSORIGIN))
        return false;
    if (r.remote && (!e.targetPid || e.targetPid == e.pid))
        return false;
    if (!r.api.empty()) {
        bool ok = false;
        for (const auto& g : r.api)
            if (Glob(g.c_str(), api.c_str())) {
                ok = true;
                break;
            }
        if (!ok)
            return false;
    }
    bool ok = r.any.empty();
    for (const auto& s : r.any)
        if (detail.find(s) != std::wstring::npos) {
            ok = true;
            break;
        }
    for (const auto& s : r.all)
        if (ok && detail.find(s) == std::wstring::npos)
            ok = false;
    for (const auto& s : r.none)
        if (ok && detail.find(s) != std::wstring::npos)
            ok = false;
    return ok;
}

}  // namespace

std::wstring EventSubject(const std::wstring& detail)
{
    static const wchar_t* const kEnds[] = {L" len=", L" cmd=", L" value=", L" type=", L" size=", L" [", L" ->", L" pid=",
                                           L" access=", L" child=", L" data="};
    size_t end = detail.size();
    for (const wchar_t* m : kEnds) {
        const size_t p = detail.find(m);
        if (p != std::wstring::npos && p < end)
            end = p;
    }
    std::wstring s = Lower(detail.substr(0, end));
    for (size_t p; (p = s.find(L"\\??\\")) != std::wstring::npos;)
        s.erase(p, 4);
    return s;
}

void Rules::Match(const WbEvent& e, std::vector<const Rule*>* out)
{
    if (rules_.empty())
        return;
    const std::wstring api = Lower(Widen(e.api));
    const std::wstring detail = Lower(e.detail);
    bool anySequence = false;
    for (const Rule& r : rules_) {
        if (r.steps.size() == 1) {
            if (StepMatches(r.steps[0], e, api, detail))
                out->push_back(&r);
        } else {
            anySequence = true;
        }
    }
    if (!anySequence)
        return;

    std::lock_guard<std::mutex> lock(seqMu_);
    std::wstring subject;
    bool haveSubject = false;
    auto subjectOf = [&]() -> const std::wstring& {
        if (!haveSubject)
            subject = EventSubject(e.detail), haveSubject = true;
        return subject;
    };
    // advance waiting sequences (each event moves a partial at most one step)
    for (size_t i = 0; i < partials_.size();) {
        Partial& p = partials_[i];
        const Rule& r = rules_[p.rule];
        if (e.time - p.start > r.within) {
            partials_.erase(partials_.begin() + (ptrdiff_t)i);
            continue;
        }
        const RuleStep& step = r.steps[p.next];
        const bool scopeOk = r.sessionScope || p.pid == e.pid;
        const bool sameOk = step.same == 0 || (step.same == 1 && !p.subject.empty() && subjectOf() == p.subject) ||
                            (step.same == 2 && p.target && e.targetPid == p.target);
        if (!scopeOk || !sameOk || !StepMatches(step, e, api, detail)) {
            ++i;
            continue;
        }
        if (p.next + 1 < r.steps.size()) {
            ++p.next;
            p.subject = subjectOf();
            p.target = e.targetPid;
            ++i;
            continue;
        }
        const std::pair<size_t, uint32_t> key{p.rule, r.sessionScope ? 0u : e.pid};
        if (std::find(fired_.begin(), fired_.end(), key) == fired_.end()) {
            fired_.push_back(key);
            out->push_back(&r);
        }
        partials_.erase(partials_.begin() + (ptrdiff_t)i);
    }
    // start new ones
    for (size_t ri = 0; ri < rules_.size(); ++ri) {
        const Rule& r = rules_[ri];
        if (r.steps.size() < 2 || !StepMatches(r.steps[0], e, api, detail))
            continue;
        if (std::find(fired_.begin(), fired_.end(), std::pair<size_t, uint32_t>{ri, r.sessionScope ? 0u : e.pid}) != fired_.end())
            continue;
        size_t mine = 0;
        for (const Partial& p : partials_)
            mine += p.rule == ri;
        if (mine >= 64) {  // the oldest of this rule makes room
            for (size_t i = 0; i < partials_.size(); ++i)
                if (partials_[i].rule == ri) {
                    partials_.erase(partials_.begin() + (ptrdiff_t)i);
                    break;
                }
        }
        partials_.push_back({ri, 1, e.pid, e.time, subjectOf(), e.targetPid});
    }
}

int SeverityFromAttack(const std::wstring& attack, uint32_t flags)
{
    if (!(flags & (WB_F_SUSPICIOUS | WB_F_UNBACKED)))
        return 1;
    // techniques that are almost never benign in a sample
    static const wchar_t* const kHigh[] = {L"T1055", L"T1562", L"T1003", L"T1486", L"T1490", L"T1547", L"T1543",
                                           L"T1053", L"T1546", L"T1574", L"T1620", L"T1056", L"T1113", L"T1115",
                                           L"T1014", L"T1070", L"T1555", L"T1552", L"T1539", L"T1041", L"T1528",
                                           L"T1005"};
    for (const wchar_t* h : kHigh)
        if (attack.find(h) != std::wstring::npos)
            return 3;
    return 2;
}

const wchar_t* SeverityName(int s)
{
    return s >= 3 ? L"high" : s == 2 ? L"medium" : L"low";
}
