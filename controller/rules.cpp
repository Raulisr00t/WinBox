// rules.cpp
#include "rules.h"
#include "util.h"
#include <wctype.h>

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
        if (colon == std::wstring::npos) {
            *error = path + L":" + std::to_wstring(lineNo) + L": expected 'key: value'";
            return false;
        }
        const std::wstring key = Lower(Trim(line.substr(0, colon)));
        const std::wstring value = Trim(line.substr(colon + 1));
        if (key == L"rule") {
            finish();
            cur.name = value;
            open = true;
            continue;
        }
        if (!open) {
            *error = path + L":" + std::to_wstring(lineNo) + L": '" + key + L"' outside a rule";
            return false;
        }
        if (key == L"api")
            cur.api = Split(value, L',');
        else if (key == L"category") {
            cur.category = CategoryFromName(Lower(value));
            if (cur.category == -2) {
                *error = path + L":" + std::to_wstring(lineNo) + L": unknown category '" + value + L"'";
                return false;
            }
        } else if (key == L"contains")
            cur.any = Split(value, L'|');
        else if (key == L"all")
            cur.all = Split(value, L'|');
        else if (key == L"not")
            cur.none = Split(value, L'|');
        else if (key == L"severity") {
            const std::wstring v = Lower(value);
            cur.severity = v == L"high" ? 3 : v == L"low" ? 1 : 2;
        } else if (key == L"attack")
            cur.attack = value;
        else if (key == L"origin")
            cur.programOnly = Lower(value) == L"program";
        else {
            *error = path + L":" + std::to_wstring(lineNo) + L": unknown key '" + key + L"'";
            return false;
        }
    }
    finish();
    return true;
}

void Rules::Match(const WbEvent& e, std::vector<const Rule*>* out) const
{
    if (rules_.empty())
        return;
    const std::wstring api = Lower(Widen(e.api));
    const std::wstring detail = Lower(e.detail);
    for (const Rule& r : rules_) {
        if (r.category >= 0 && r.category != e.category)
            continue;
        if (r.programOnly && (e.flags & WB_F_SYSORIGIN))
            continue;
        if (!r.api.empty()) {
            bool ok = false;
            for (const auto& g : r.api)
                if (Glob(g.c_str(), api.c_str())) {
                    ok = true;
                    break;
                }
            if (!ok)
                continue;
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
        if (ok)
            out->push_back(&r);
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
