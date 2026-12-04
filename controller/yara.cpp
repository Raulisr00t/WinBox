// yara.cpp - built-in YARA rules (the common subset), so every analysis scans with them
// without an external yara64.exe:
//   strings    "text" (nocase, wide, ascii; fullword / private accepted and ignored),
//              { hex } with ?? and nibble wildcards, jumps [n] [n-m] [-] and ( a | b ) alternatives,
//              /regex/ (ECMAScript flavour, i flag)
//   condition  and / or / not, ( ), $a, #a (count), filesize, uint8/16/32(offset), numbers
//              (with KB / MB), == != < <= > >=, any|all|N of them, any|all|N of ($a, $b*), true, false
//   meta       attack = "T1055" and description = "..." are shown with a match
// Anything else (modules such as pe., for-loops, @a / !a offsets ...) makes the rule be
// skipped and reported in the session notes.
#include "yara.h"
#include "util.h"
#include <algorithm>
#include <cctype>

namespace {

std::string StripComments(const std::string& s)
{
    std::string o;
    bool inStr = false;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (inStr) {
            o += c;
            if (c == '\\' && i + 1 < s.size())
                o += s[++i];
            else if (c == '"')
                inStr = false;
            continue;
        }
        if (c == '"') {
            inStr = true;
            o += c;
        } else if (c == '/' && i + 1 < s.size() && s[i + 1] == '/') {
            while (i < s.size() && s[i] != '\n')
                ++i;
            o += '\n';
        } else if (c == '/' && i + 1 < s.size() && s[i + 1] == '*') {
            const size_t e = s.find("*/", i + 2);
            i = e == std::string::npos ? s.size() : e + 1;
            o += ' ';
        } else {
            o += c;
        }
    }
    return o;
}

void SkipWs(const std::string& s, size_t& p)
{
    while (p < s.size() && isspace((unsigned char)s[p]))
        ++p;
}

std::string Word(const std::string& s, size_t& p)
{
    SkipWs(s, p);
    const size_t b = p;
    while (p < s.size() && (isalnum((unsigned char)s[p]) || s[p] == '_' || s[p] == '$' || s[p] == '*' || s[p] == '#' || s[p] == '.'))
        ++p;
    return s.substr(b, p - b);
}

bool QuotedString(const std::string& s, size_t& p, std::string* out)
{
    SkipWs(s, p);
    if (p >= s.size() || s[p] != '"')
        return false;
    ++p;
    out->clear();
    while (p < s.size() && s[p] != '"') {
        char c = s[p++];
        if (c == '\\' && p < s.size()) {
            const char e = s[p++];
            if (e == 'n') c = '\n';
            else if (e == 'r') c = '\r';
            else if (e == 't') c = '\t';
            else if (e == 'x' && p + 1 < s.size()) {
                c = (char)strtol(s.substr(p, 2).c_str(), nullptr, 16);
                p += 2;
            } else c = e;
        }
        *out += c;
    }
    ++p;
    return true;
}

int Hex(char c) { return c >= '0' && c <= '9' ? c - '0' : (c | 0x20) >= 'a' && (c | 0x20) <= 'f' ? (c | 0x20) - 'a' + 10 : -1; }

// ---- condition evaluation
struct Eval {
    const std::vector<std::string>&     t;
    const std::map<std::string, size_t>& cnt;
    const BYTE*                          d;
    size_t                               n;
    size_t                               i = 0;
    bool                                 err = false;

    const std::string& Peek() const
    {
        static const std::string end;
        return i < t.size() ? t[i] : end;
    }
    bool Accept(const char* w)
    {
        if (Peek() == w) {
            ++i;
            return true;
        }
        return false;
    }
    long long Number(const std::string& w)
    {
        if (w.empty() || !isdigit((unsigned char)w[0])) {
            err = true;
            return 0;
        }
        long long v = (w.size() > 2 && w[1] == 'x') ? strtoll(w.c_str() + 2, nullptr, 16) : strtoll(w.c_str(), nullptr, 10);
        if (w.size() > 2 && w.substr(w.size() - 2) == "KB") v *= 1024;
        if (w.size() > 2 && w.substr(w.size() - 2) == "MB") v *= 1024 * 1024;
        return v;
    }
    // ids named by a set: them | ( $a, $b* )
    std::vector<std::string> Set()
    {
        std::vector<std::string> ids;
        if (Accept("them")) {
            for (const auto& [k, v] : cnt)
                ids.push_back(k);
            return ids;
        }
        if (!Accept("(")) {
            err = true;
            return ids;
        }
        while (!err && Peek() != ")") {
            const std::string w = t[i++];
            if (w.empty() || w[0] != '$') {
                err = true;
                break;
            }
            if (w.back() == '*') {
                for (const auto& [k, v] : cnt)
                    if (k.rfind(w.substr(0, w.size() - 1), 0) == 0)
                        ids.push_back(k);
            } else {
                ids.push_back(w);
            }
            Accept(",");
            if (i >= t.size())
                err = true;
        }
        Accept(")");
        return ids;
    }
    long long Of(long long need, bool all)
    {
        const std::vector<std::string> ids = Set();
        long long hit = 0;
        for (const auto& id : ids) {
            auto it = cnt.find(id);
            hit += it != cnt.end() && it->second > 0;
        }
        return all ? (!ids.empty() && hit == (long long)ids.size()) : hit >= need;
    }
    long long Value()
    {
        const std::string w = Peek();
        if (w.empty()) {
            err = true;
            return 0;
        }
        ++i;
        if (w == "(") {
            const long long v = Expr();
            if (!Accept(")"))
                err = true;
            return v;
        }
        if (w == "true") return 1;
        if (w == "false") return 0;
        if (w == "any" || w == "all") {
            if (!Accept("of")) err = true;
            return Of(1, w == "all");
        }
        if (w == "filesize") return (long long)n;
        if (w == "uint8" || w == "uint16" || w == "uint32") {
            if (!Accept("(")) { err = true; return 0; }
            const long long off = Number(Peek());
            ++i;
            if (!Accept(")")) err = true;
            const size_t width = w == "uint8" ? 1 : w == "uint16" ? 2 : 4;
            if (off < 0 || (size_t)off + width > n) return 0;
            long long v = 0;
            for (size_t k = 0; k < width; ++k)
                v |= (long long)d[off + k] << (8 * k);
            return v;
        }
        if (w[0] == '$') {
            auto it = cnt.find(w);
            if (it == cnt.end()) { err = true; return 0; }
            return it->second > 0;
        }
        if (w[0] == '#') {
            auto it = cnt.find("$" + w.substr(1));
            if (it == cnt.end()) { err = true; return 0; }
            return (long long)it->second;
        }
        if (isdigit((unsigned char)w[0])) {
            const long long v = Number(w);
            if (Accept("of"))
                return Of(v, false);
            return v;
        }
        err = true;
        return 0;
    }
    long long Cmp()
    {
        long long a = Value();
        const std::string op = Peek();
        if (op == "==" || op == "!=" || op == "<" || op == "<=" || op == ">" || op == ">=") {
            ++i;
            const long long b = Value();
            return op == "==" ? a == b : op == "!=" ? a != b : op == "<" ? a < b : op == "<=" ? a <= b : op == ">" ? a > b : a >= b;
        }
        return a;
    }
    long long Not() { return Accept("not") ? !Not() : Cmp(); }
    long long And()
    {
        long long v = Not();
        while (!err && Accept("and"))
            v = Not() && v;
        return v;
    }
    long long Expr()
    {
        long long v = And();
        while (!err && Accept("or"))
            v = And() || v;
        return v;
    }
};

std::vector<std::string> Tokens(const std::string& c)
{
    std::vector<std::string> t;
    for (size_t p = 0; p < c.size();) {
        const char ch = c[p];
        if (isspace((unsigned char)ch)) {
            ++p;
        } else if (strchr("(),", ch)) {
            t.push_back(std::string(1, ch));
            ++p;
        } else if (strchr("=!<>", ch)) {
            std::string op(1, ch);
            if (p + 1 < c.size() && c[p + 1] == '=')
                op += '=';
            t.push_back(op);
            p += op.size();
        } else {
            const size_t b = p;
            while (p < c.size() && (isalnum((unsigned char)c[p]) || strchr("_$#*.", c[p])))
                ++p;
            if (p == b) {
                t.push_back(std::string(1, ch));  // unsupported character: the evaluation fails
                ++p;
            } else {
                t.push_back(c.substr(b, p - b));
            }
        }
    }
    return t;
}

}  // namespace

bool YaraLite::ParseRule(const std::string& s, size_t& p, Rule* r, std::string* why)
{
    const size_t open = s.find('{', p);
    if (open == std::string::npos)
        return *why = "no body", false;
    p = open + 1;
    std::string section;
    for (;;) {
        SkipWs(s, p);
        if (p >= s.size())
            return *why = "unterminated rule", false;
        if (s[p] == '}' && section != "condition") {
            ++p;
            break;
        }
        // section keyword?
        size_t q = p;
        const std::string w = Word(s, q);
        if (q < s.size() && s[q] == ':' && (w == "meta" || w == "strings" || w == "condition")) {
            section = w;
            p = q + 1;
            if (section == "condition") {
                const size_t end = s.find('}', p);
                if (end == std::string::npos)
                    return *why = "unterminated condition", false;
                r->cond = Tokens(s.substr(p, end - p));
                p = end + 1;
                break;
            }
            continue;
        }
        if (section == "meta") {
            const std::string key = Word(s, p);
            SkipWs(s, p);
            if (key.empty() || p >= s.size() || s[p] != '=')
                return *why = "bad meta", false;
            ++p;
            std::string value;
            if (!QuotedString(s, p, &value))
                value = Word(s, p);
            if (key == "attack") r->attack = value;
            if (key == "description") r->description = value;
        } else if (section == "strings") {
            Str st;
            st.id = Word(s, p);
            SkipWs(s, p);
            if (st.id.empty() || st.id[0] != '$' || p >= s.size() || s[p] != '=')
                return *why = "bad string definition", false;
            ++p;
            SkipWs(s, p);
            if (p < s.size() && s[p] == '"') {
                QuotedString(s, p, &st.bytes);
                st.mask.assign(st.bytes.size(), '\xFF');
            } else if (p < s.size() && s[p] == '{') {
                const size_t e = s.find('}', p);
                if (e == std::string::npos)
                    return *why = "unterminated hex string", false;
                const std::string h = s.substr(p + 1, e - p - 1);
                p = e + 1;
                std::string re;
                bool complex = false;
                for (size_t k = 0; k < h.size();) {
                    const char c = h[k];
                    if (isspace((unsigned char)c)) { ++k; continue; }
                    if (c == '[') {
                        const size_t ce = h.find(']', k);
                        if (ce == std::string::npos) return *why = "bad jump", false;
                        std::string j = h.substr(k + 1, ce - k - 1);
                        j.erase(std::remove(j.begin(), j.end(), ' '), j.end());
                        const size_t dash = j.find('-');
                        re += dash == std::string::npos ? "[\\s\\S]{" + j + "}"
                                                        : "[\\s\\S]{" + (dash ? j.substr(0, dash) : "0") + "," + j.substr(dash + 1) + "}";
                        complex = true;
                        k = ce + 1;
                        continue;
                    }
                    if (c == '(' || c == ')' || c == '|') {
                        re += c == '(' ? "(?:" : std::string(1, c);
                        complex = true;
                        ++k;
                        continue;
                    }
                    if (k + 1 >= h.size()) return *why = "odd hex digits", false;
                    const int hi = Hex(h[k]), lo = Hex(h[k + 1]);
                    if ((hi < 0 && h[k] != '?') || (lo < 0 && h[k + 1] != '?')) return *why = "bad hex", false;
                    BYTE v = (BYTE)(((hi < 0 ? 0 : hi) << 4) | (lo < 0 ? 0 : lo)), m = (BYTE)((hi < 0 ? 0 : 0xF0) | (lo < 0 ? 0 : 0x0F));
                    st.bytes += (char)v;
                    st.mask += (char)m;
                    char tmp[48];
                    if (m == 0xFF) snprintf(tmp, sizeof(tmp), "\\x%02x", v);
                    else if (m == 0) snprintf(tmp, sizeof(tmp), "[\\s\\S]");
                    else if (m == 0xF0) snprintf(tmp, sizeof(tmp), "[\\x%02x-\\x%02x]", v, v | 0x0F);
                    else {  // ?H: 16 possible bytes
                        std::string cls = "[";
                        for (int x = 0; x < 16; ++x) { snprintf(tmp, sizeof(tmp), "\\x%02x", (x << 4) | (v & 0x0F)); cls += tmp; }
                        re += cls + "]";
                        k += 2;
                        continue;
                    }
                    re += tmp;
                    k += 2;
                }
                if (complex) {
                    st.useRegex = true;
                    try { st.re = std::regex(re, std::regex::ECMAScript | std::regex::optimize); }
                    catch (...) { return *why = "hex pattern", false; }
                }
            } else if (p < s.size() && s[p] == '/') {
                size_t e = p + 1;
                while (e < s.size() && s[e] != '/')
                    e += s[e] == '\\' ? 2 : 1;
                if (e >= s.size()) return *why = "unterminated regex", false;
                const std::string pat = s.substr(p + 1, e - p - 1);
                p = e + 1;
                bool icase = false;
                while (p < s.size() && isalpha((unsigned char)s[p]))
                    icase |= s[p++] == 'i';
                st.useRegex = true;
                try { st.re = std::regex(pat, std::regex::ECMAScript | std::regex::optimize | (icase ? std::regex::icase : std::regex::ECMAScript)); }
                catch (...) { return *why = "regex " + pat, false; }
            } else {
                return *why = "unknown string kind", false;
            }
            // modifiers up to the end of the line
            bool sawAscii = false;
            for (;;) {
                size_t q2 = p;
                while (q2 < s.size() && (s[q2] == ' ' || s[q2] == '\t'))
                    ++q2;
                if (q2 >= s.size() || !isalpha((unsigned char)s[q2]))
                    break;
                const std::string m = Word(s, q2);
                if (m == "nocase") st.nocase = true;
                else if (m == "wide") st.wide = true;
                else if (m == "ascii") sawAscii = true;
                else if (m == "fullword" || m == "private") {}
                else if (m == "meta" || m == "strings" || m == "condition") break;
                else return *why = "modifier " + m, false;
                p = q2;
            }
            if (st.wide && !sawAscii)
                st.ascii = false;
            r->strings.push_back(std::move(st));
        } else {
            return *why = "content outside sections", false;
        }
    }
    // the condition must evaluate on empty data (unknown names / syntax are found here)
    std::map<std::string, size_t> cnt;
    for (const auto& st : r->strings)
        cnt[st.id] = 0;
    Eval e{r->cond, cnt, nullptr, 0};
    e.Expr();
    if (e.err || e.i != r->cond.size())
        return *why = "condition", false;
    return true;
}

bool YaraLite::Load(const std::wstring& path, std::wstring* log)
{
    std::string raw;
    if (!ReadWholeFile(path, &raw))
        return false;
    return LoadText(raw, log);
}

bool YaraLite::LoadText(const std::string& raw, std::wstring* log)
{
    const std::string s = StripComments(raw);
    size_t p = 0;
    for (;;) {
        // next "rule NAME" (private / global qualifiers allowed)
        size_t at = std::string::npos;
        for (size_t q = s.find("rule", p); q != std::string::npos; q = s.find("rule", q + 4))
            if ((q == 0 || isspace((unsigned char)s[q - 1])) && q + 4 < s.size() && isspace((unsigned char)s[q + 4])) {
                at = q;
                break;
            }
        if (at == std::string::npos)
            break;
        p = at + 4;
        Rule r;
        r.name = Word(s, p);
        std::string why;
        if (s.substr(at > 7 ? at - 7 : 0, 7).find("import") != std::string::npos || !ParseRule(s, p, &r, &why)) {
            ++skipped_;
            *log += L"  skipped " + Widen(r.name.c_str()) + L" (" + Widen(why.c_str()) + L")\n";
            // continue after this rule's closing brace at depth 0
            int depth = 0;
            for (size_t q = s.find('{', at); q < s.size(); ++q) {
                if (s[q] == '{') ++depth;
                else if (s[q] == '}' && --depth == 0) { p = q + 1; break; }
            }
            continue;
        }
        rules_.push_back(std::move(r));
    }
    return true;
}

size_t YaraLite::Count(const Str& st, const BYTE* d, size_t n)
{
    if (st.useRegex) {
        // std::regex recurses per character of a match: on sample-controlled data (a dump of one
        // long line) that can exhaust the stack. Matched in 64 KB windows that overlap by 4 KB,
        // so a match up to 4 KB long that crosses a window edge is still found; matches that
        // start in the overlap are counted by the window they start in.
        const size_t m = n < (16u << 20) ? n : (16u << 20);
        const size_t kWindow = 64 * 1024, kOverlap = 4 * 1024;
        size_t hits = 0;
        for (size_t base = 0; base < m && hits < 100; base += kWindow - kOverlap) {
            const size_t len = std::min(kWindow, m - base);
            const std::string view((const char*)d + base, len);
            for (std::sregex_iterator it(view.begin(), view.end(), st.re), end; it != end && hits < 100; ++it)
                if (base == 0 || (size_t)it->position() >= kOverlap || base + len == m)
                    ++hits;
            if (base + len == m)
                break;
        }
        return hits;
    }
    static const struct Fold {
        BYTE t[256];
        Fold()
        {
            for (int i = 0; i < 256; ++i)
                t[i] = (BYTE)(i >= 'A' && i <= 'Z' ? i + 32 : i);
        }
    } fold;
    size_t hits = 0;
    auto search = [&](const std::string& pat, const std::string& mask) {
        const size_t len = pat.size();
        if (!len || len > n)
            return;
        // pattern and mask with case already folded
        BYTE p[512], mk[512];
        if (len > sizeof(p))
            return;
        for (size_t k = 0; k < len; ++k) {
            mk[k] = (BYTE)mask[k];
            p[k] = (BYTE)((st.nocase ? fold.t[(BYTE)pat[k]] : (BYTE)pat[k]) & mk[k]);
        }
        auto at = [&](size_t i) {
            for (size_t k = 0; k < len; ++k) {
                const BYTE a = st.nocase ? fold.t[d[i + k]] : d[i + k];
                if ((a & mk[k]) != p[k])
                    return false;
            }
            return true;
        };
        const size_t last = n - len;
        if (!st.nocase && mk[0] == 0xFF) {  // exact first byte: let memchr find the candidates
            for (const BYTE* c = d; c && (size_t)(c - d) <= last && hits < 100;) {
                c = (const BYTE*)memchr(c, p[0], last - (size_t)(c - d) + 1);
                if (!c)
                    break;
                if (at((size_t)(c - d)))
                    ++hits;
                ++c;
            }
            return;
        }
        for (size_t i = 0; i <= last && hits < 100; ++i)
            if (((st.nocase ? fold.t[d[i]] : d[i]) & mk[0]) == p[0] && at(i))
                ++hits;
    };
    if (st.ascii)
        search(st.bytes, st.mask);
    if (st.wide) {
        std::string w, wm;
        for (size_t k = 0; k < st.bytes.size(); ++k) {
            w += st.bytes[k];
            w += '\0';
            wm += st.mask[k];
            wm += '\xFF';
        }
        search(w, wm);
    }
    return hits;
}

std::vector<YaraHit> YaraLite::Scan(const BYTE* d, size_t n) const
{
    std::vector<YaraHit> hits;
    for (const Rule& r : rules_) {
        std::map<std::string, size_t> cnt;
        for (const Str& st : r.strings)
            cnt[st.id] += Count(st, d, n);
        Eval e{r.cond, cnt, d, n};
        if (e.Expr() && !e.err)
            hits.push_back({r.name, r.attack, r.description});
    }
    return hits;
}
