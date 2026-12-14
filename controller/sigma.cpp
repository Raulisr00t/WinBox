// sigma.cpp - see sigma.h. A YAML subset (what Sigma rules use), the rule compiler, the condition
// language, and WinBox's events as Sigma log sources.
#include "sigma.h"
#include "util.h"

#include <windows.h>
#include <algorithm>
#include <functional>
#include <regex>
#include <set>

namespace {

// =================================================================== YAML (the subset Sigma uses)
struct YNode {
    enum Type { Null, Scalar, Map, List } type = Null;
    std::string scalar;
    std::vector<std::pair<std::string, YNode>> map;
    std::vector<YNode> list;
    const YNode* Get(const char* key) const
    {
        for (const auto& [k, v] : map)
            if (k == key)
                return &v;
        return nullptr;
    }
    std::string Str(const char* key) const
    {
        const YNode* n = Get(key);
        return n && n->type == Scalar ? n->scalar : std::string();
    }
};

struct YLine {
    int indent;
    std::string text;
};

std::string Trim(const std::string& s)
{
    const size_t b = s.find_first_not_of(" \t"), e = s.find_last_not_of(" \t\r");
    return b == std::string::npos ? std::string() : s.substr(b, e - b + 1);
}

std::string StripComment(const std::string& s)
{
    char quote = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (quote) {
            if (c == quote)
                quote = 0;
        } else if (c == '\'' || c == '"') {
            if (i == 0 || s[i - 1] == ' ' || s[i - 1] == ':' || s[i - 1] == '-' || s[i - 1] == '[' || s[i - 1] == ',')
                quote = c;
        } else if (c == '#' && (i == 0 || s[i - 1] == ' ' || s[i - 1] == '\t')) {
            return s.substr(0, i);
        }
    }
    return s;
}

YNode ScalarNode(const std::string& raw)
{
    YNode n;
    const std::string s = Trim(raw);
    if (s.empty() || s == "null" || s == "~")
        return n;
    n.type = YNode::Scalar;
    if (s.size() >= 2 && s.front() == '\'' && s.back() == '\'') {
        for (size_t i = 1; i + 1 < s.size(); ++i) {
            n.scalar += s[i];
            if (s[i] == '\'' && s[i + 1] == '\'')
                ++i;
        }
    } else if (s.size() >= 2 && s.front() == '"' && s.back() == '"') {
        for (size_t i = 1; i + 1 < s.size(); ++i) {
            if (s[i] == '\\' && i + 2 < s.size()) {
                const char e = s[++i];
                n.scalar += e == 'n' ? '\n' : e == 't' ? '\t' : e;
            } else {
                n.scalar += s[i];
            }
        }
    } else {
        n.scalar = s;
    }
    return n;
}

YNode InlineList(const std::string& s)  // [a, 'b', "c"]
{
    YNode n;
    n.type = YNode::List;
    std::string cur;
    char quote = 0;
    for (size_t i = 1; i + 1 < s.size(); ++i) {
        const char c = s[i];
        if (quote) {
            cur += c;
            if (c == quote)
                quote = 0;
        } else if (c == '\'' || c == '"') {
            quote = c;
            cur += c;
        } else if (c == ',') {
            n.list.push_back(ScalarNode(cur));
            cur.clear();
        } else {
            cur += c;
        }
    }
    if (!Trim(cur).empty())
        n.list.push_back(ScalarNode(cur));
    return n;
}

// "key: value" -> key, value; false if the line is not a mapping entry
bool SplitKey(const std::string& text, std::string* key, std::string* value)
{
    char quote = 0;
    for (size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (quote) {
            if (c == quote)
                quote = 0;
            continue;
        }
        if ((c == '\'' || c == '"') && i == 0) {
            quote = c;
            continue;
        }
        if (c == ':' && (i + 1 == text.size() || text[i + 1] == ' ')) {
            *key = ScalarNode(text.substr(0, i)).scalar;
            *value = Trim(text.substr(i + 1));
            return true;
        }
    }
    return false;
}

class YParser {
public:
    explicit YParser(std::vector<YLine> lines) : l_(std::move(lines)) {}
    YNode Parse() { return i_ < l_.size() ? Block(l_[i_].indent) : YNode{}; }

private:
    bool IsItem(size_t k) const { return l_[k].text == "-" || l_[k].text.rfind("- ", 0) == 0; }

    YNode Value(const std::string& v, int indent)
    {
        if (v.empty()) {  // nested block, or a list at the same indentation as its key
            if (i_ < l_.size() && (l_[i_].indent > indent || (l_[i_].indent == indent && IsItem(i_))))
                return Block(l_[i_].indent);
            return YNode{};
        }
        if (v[0] == '|' || v[0] == '>') {  // block scalar: kept as text
            YNode n;
            n.type = YNode::Scalar;
            while (i_ < l_.size() && l_[i_].indent > indent)
                n.scalar += (n.scalar.empty() ? "" : "\n") + l_[i_++].text;
            return n;
        }
        if (v[0] == '[' && v.back() == ']')
            return InlineList(v);
        return ScalarNode(v);
    }

    YNode Block(int indent)
    {
        YNode n;
        if (IsItem(i_)) {
            n.type = YNode::List;
            while (i_ < l_.size() && l_[i_].indent == indent && IsItem(i_)) {
                const std::string item = l_[i_].text == "-" ? "" : Trim(l_[i_].text.substr(2));
                std::string k, v;
                if (item.empty()) {
                    ++i_;
                    n.list.push_back(i_ < l_.size() && l_[i_].indent > indent ? Block(l_[i_].indent) : YNode{});
                } else if (SplitKey(item, &k, &v) && item[0] != '\'' && item[0] != '"') {
                    // "- key: value" starts a mapping; its next keys sit at the item's column
                    l_[i_].indent = indent + 2;
                    l_[i_].text = item;
                    n.list.push_back(Block(indent + 2));
                } else {
                    ++i_;
                    n.list.push_back(item[0] == '[' ? InlineList(item) : ScalarNode(item));
                }
            }
            return n;
        }
        n.type = YNode::Map;
        while (i_ < l_.size() && l_[i_].indent == indent && !IsItem(i_)) {
            std::string k, v;
            if (!SplitKey(l_[i_].text, &k, &v)) {
                ++i_;
                continue;
            }
            ++i_;
            n.map.push_back({k, Value(v, indent)});
        }
        return n;
    }

    std::vector<YLine> l_;
    size_t i_ = 0;
};

YNode ParseYaml(const std::string& text)
{
    std::vector<YLine> lines;
    size_t pos = 0;
    bool started = false;
    while (pos <= text.size()) {
        size_t e = text.find('\n', pos);
        if (e == std::string::npos)
            e = text.size();
        std::string raw = text.substr(pos, e - pos);
        pos = e + 1;
        if (!raw.empty() && raw.back() == '\r')
            raw.pop_back();
        if (raw.rfind("---", 0) == 0) {  // documents after the first are not read
            if (started)
                break;
            continue;
        }
        const std::string s = StripComment(raw);
        if (Trim(s).empty())
            continue;
        int indent = 0;
        while (indent < (int)s.size() && s[indent] == ' ')
            ++indent;
        lines.push_back({indent, Trim(s)});
        started = true;
        if (e == text.size())
            break;
    }
    return YParser(std::move(lines)).Parse();
}

// =================================================================== matching
std::string Lower(std::string s)
{
    for (auto& c : s)
        c = (char)tolower((unsigned char)c);
    return s;
}

// A pattern: characters (lower-case) and wildcards. kAny = *, kOne = ?.
constexpr int kAny = -1, kOne = -2;
using Pattern = std::vector<int>;

// A Sigma value's text -> pattern: * and ? are wildcards, \* and \? literal characters, \\ before a
// wildcard a literal backslash; any other backslash is just a backslash (Windows paths).
Pattern ValuePattern(const std::string& v)
{
    Pattern p;
    for (size_t i = 0; i < v.size(); ++i) {
        const char c = v[i];
        if (c == '\\' && i + 1 < v.size() && (v[i + 1] == '*' || v[i + 1] == '?')) {
            p.push_back((unsigned char)v[++i]);
        } else if (c == '\\' && i + 2 < v.size() && v[i + 1] == '\\' && (v[i + 2] == '*' || v[i + 2] == '?')) {
            p.push_back('\\');
            ++i;
        } else if (c == '*') {
            p.push_back(kAny);
        } else if (c == '?') {
            p.push_back(kOne);
        } else {
            p.push_back((unsigned char)tolower((unsigned char)c));
        }
    }
    return p;
}

// does the (lower-case) text match the pattern, as a whole
bool Glob(const Pattern& pat, const std::string& s)
{
    size_t pi = 0, si = 0, star = std::string::npos, mark = 0;
    while (si < s.size()) {
        if (pi < pat.size() && pat[pi] == kAny) {
            star = pi++;
            mark = si;
        } else if (pi < pat.size() && (pat[pi] == kOne || pat[pi] == (unsigned char)s[si])) {
            ++pi, ++si;
        } else if (star != std::string::npos) {
            pi = star + 1;
            si = ++mark;
        } else {
            return false;
        }
    }
    while (pi < pat.size() && pat[pi] == kAny)
        ++pi;
    return pi == pat.size();
}

Pattern Wrapped(const std::string& v, bool before, bool after)  // contains / startswith / endswith
{
    Pattern p;
    if (before)
        p.push_back(kAny);
    const Pattern inner = ValuePattern(v);
    p.insert(p.end(), inner.begin(), inner.end());
    if (after)
        p.push_back(kAny);
    return p;
}

bool ParseIpv4(const std::string& s, uint32_t* out)
{
    unsigned a, b, c, d;
    char tail;
    if (sscanf_s(s.c_str(), "%u.%u.%u.%u%c", &a, &b, &c, &d, &tail, 1) != 4 || a > 255 || b > 255 || c > 255 || d > 255)
        return false;
    *out = a << 24 | b << 16 | c << 8 | d;
    return true;
}

struct Value {
    enum Kind { Glob, Regex, Cidr, Exists, Number, Null } kind = Glob;
    Pattern     pattern;   // Glob
    std::regex  re;
    uint32_t    net = 0, mask = 0;
    bool        exists = true;
    char        op = '=';  // Number: < > l(<=) g(>=)
    double      num = 0;
};

struct FieldCond {
    std::string        field;  // lower-case
    std::vector<Value> values;
    bool               all = false;
};

bool MatchValue(const Value& v, const std::string* field)
{
    switch (v.kind) {
    case Value::Null:
        return !field || field->empty();
    case Value::Exists:
        return (field != nullptr) == v.exists;
    default:
        break;
    }
    if (!field)
        return false;
    switch (v.kind) {
    case Value::Glob:
        return Glob(v.pattern, Lower(*field));
    case Value::Regex:
        return std::regex_search(*field, v.re);
    case Value::Cidr: {
        uint32_t ip = 0;
        return ParseIpv4(*field, &ip) && (ip & v.mask) == v.net;
    }
    case Value::Number: {
        char* end = nullptr;
        const double x = strtod(field->c_str(), &end);
        if (end == field->c_str())
            return false;
        return v.op == '<' ? x < v.num : v.op == '>' ? x > v.num : v.op == 'l' ? x <= v.num : x >= v.num;
    }
    default:
        return false;
    }
}

bool MatchCond(const FieldCond& c, const SigmaEvent& e)
{
    const auto it = e.fields.find(c.field);
    const std::string* f = it == e.fields.end() ? nullptr : &it->second;
    if (c.all) {
        for (const auto& v : c.values)
            if (!MatchValue(v, f))
                return false;
        return true;
    }
    for (const auto& v : c.values)
        if (MatchValue(v, f))
            return true;
    return false;
}

struct Selection {
    std::vector<std::vector<FieldCond>> anyOf;     // OR of AND-groups
    std::vector<Pattern>                keywords;  // globs over every value
    bool Match(const SigmaEvent& e) const
    {
        if (!keywords.empty()) {
            for (const auto& k : keywords)
                for (const auto& [name, value] : e.fields)
                    if (Glob(k, Lower(value)))
                        return true;
            return false;
        }
        for (const auto& group : anyOf) {
            bool ok = true;
            for (const auto& c : group)
                if (!(ok = MatchCond(c, e)))
                    break;
            if (ok)
                return true;
        }
        return false;
    }
};

// ---- the condition: a small expression tree
struct Cond {
    enum Op { Sel, And, Or, Not, AnyOf, AllOf } op = Sel;
    std::vector<int> sels;               // Sel: one; AnyOf / AllOf: the matching selections
    std::vector<std::unique_ptr<Cond>> kids;
};

class CondParser {
public:
    CondParser(const std::string& text, const std::vector<std::string>& names) : names_(names)
    {
        std::string cur;
        for (char c : text) {
            if (c == '(' || c == ')') {
                if (!cur.empty()) tok_.push_back(cur), cur.clear();
                tok_.push_back(std::string(1, c));
            } else if (c == ' ' || c == '\t' || c == '\n') {
                if (!cur.empty()) tok_.push_back(cur), cur.clear();
            } else {
                cur += c;
            }
        }
        if (!cur.empty())
            tok_.push_back(cur);
    }
    std::unique_ptr<Cond> Parse(std::string* error)
    {
        for (const auto& t : tok_)
            if (t.find('|') != std::string::npos) {
                *error = "aggregations (| count() ...) are not supported";
                return nullptr;
            }
        auto c = Or(error);
        if (c && i_ != tok_.size()) {
            *error = "unexpected '" + tok_[i_] + "' in the condition";
            return nullptr;
        }
        return c;
    }

private:
    bool Is(const char* w) const { return i_ < tok_.size() && Lower(tok_[i_]) == w; }
    std::unique_ptr<Cond> Or(std::string* error)
    {
        auto left = And(error);
        while (left && Is("or")) {
            ++i_;
            auto right = And(error);
            if (!right)
                return nullptr;
            auto c = std::make_unique<Cond>();
            c->op = Cond::Or;
            c->kids.push_back(std::move(left));
            c->kids.push_back(std::move(right));
            left = std::move(c);
        }
        return left;
    }
    std::unique_ptr<Cond> And(std::string* error)
    {
        auto left = Factor(error);
        while (left && Is("and")) {
            ++i_;
            auto right = Factor(error);
            if (!right)
                return nullptr;
            auto c = std::make_unique<Cond>();
            c->op = Cond::And;
            c->kids.push_back(std::move(left));
            c->kids.push_back(std::move(right));
            left = std::move(c);
        }
        return left;
    }
    std::unique_ptr<Cond> Factor(std::string* error)
    {
        if (i_ >= tok_.size()) {
            *error = "the condition ends too early";
            return nullptr;
        }
        if (Is("not")) {
            ++i_;
            auto k = Factor(error);
            if (!k)
                return nullptr;
            auto c = std::make_unique<Cond>();
            c->op = Cond::Not;
            c->kids.push_back(std::move(k));
            return c;
        }
        if (tok_[i_] == "(") {
            ++i_;
            auto c = Or(error);
            if (!c || i_ >= tok_.size() || tok_[i_] != ")") {
                if (c)
                    *error = "unbalanced parentheses";
                return nullptr;
            }
            ++i_;
            return c;
        }
        const std::string w = Lower(tok_[i_]);
        if ((w == "1" || w == "any" || w == "all") && i_ + 1 < tok_.size() && Lower(tok_[i_ + 1]) == "of") {
            if (i_ + 2 >= tok_.size()) {
                *error = "'of' without selections";
                return nullptr;
            }
            const std::string pattern = Lower(tok_[i_ + 2]);
            i_ += 3;
            auto c = std::make_unique<Cond>();
            c->op = w == "all" ? Cond::AllOf : Cond::AnyOf;
            for (size_t k = 0; k < names_.size(); ++k)
                if (pattern == "them" || Glob(ValuePattern(pattern), Lower(names_[k])))
                    c->sels.push_back((int)k);
            if (c->sels.empty()) {
                *error = "no selection matches '" + pattern + "'";
                return nullptr;
            }
            return c;
        }
        for (size_t k = 0; k < names_.size(); ++k)
            if (names_[k] == tok_[i_]) {
                ++i_;
                auto c = std::make_unique<Cond>();
                c->sels.push_back((int)k);
                return c;
            }
        *error = "unknown selection '" + tok_[i_] + "'";
        return nullptr;
    }

    std::vector<std::string> tok_;
    const std::vector<std::string>& names_;
    size_t i_ = 0;
};

bool Eval(const Cond& c, const std::vector<char>& sel)
{
    switch (c.op) {
    case Cond::Sel: return sel[c.sels[0]] != 0;
    case Cond::Not: return !Eval(*c.kids[0], sel);
    case Cond::And: return Eval(*c.kids[0], sel) && Eval(*c.kids[1], sel);
    case Cond::Or: return Eval(*c.kids[0], sel) || Eval(*c.kids[1], sel);
    case Cond::AnyOf:
        for (int s : c.sels)
            if (sel[s]) return true;
        return false;
    case Cond::AllOf:
        for (int s : c.sels)
            if (!sel[s]) return false;
        return true;
    }
    return false;
}

const std::set<std::string> kCategories = {"process_creation", "registry_set", "registry_add", "registry_delete", "registry_event",
                                           "file_event", "file_delete", "file_rename", "image_load", "dns_query",
                                           "network_connection", "ps_script"};

}  // namespace

// =================================================================== the rule
struct SigmaRule {
    std::string title, id, level, attack, category, origin;
    int severity = 1;
    std::vector<std::string> names;
    std::vector<Selection> selections;
    std::vector<std::unique_ptr<Cond>> conditions;  // OR of them (a list of conditions)

    bool Applies(const SigmaEvent& e) const
    {
        return category == e.category || (category == "registry_event" && e.category.rfind("registry_", 0) == 0);
    }
    bool Match(const SigmaEvent& e) const
    {
        std::vector<char> sel(selections.size());
        for (size_t i = 0; i < selections.size(); ++i)
            sel[i] = selections[i].Match(e);
        for (const auto& c : conditions)
            if (Eval(*c, sel))
                return true;
        return false;
    }
};

namespace {

bool CompileValues(const YNode& n, const std::vector<std::string>& mods, FieldCond* fc, std::string* error)
{
    std::vector<const YNode*> items;
    if (n.type == YNode::List)
        for (const auto& x : n.list)
            items.push_back(&x);
    else
        items.push_back(&n);
    std::string how = "exact";
    bool windash = false;
    for (const auto& m : mods) {
        if (m == "contains" || m == "startswith" || m == "endswith" || m == "re" || m == "cidr" || m == "exists" || m == "gt" || m == "gte" ||
            m == "lt" || m == "lte")
            how = m;
        else if (m == "all")
            fc->all = true;
        else if (m == "windash")
            windash = true;
        else if (m == "i" || m == "m" || m == "s")
            ;  // regex flags: case-insensitive matching is the default anyway
        else {
            *error = "the '" + m + "' modifier is not supported";
            return false;
        }
    }
    for (const YNode* item : items) {
        if (item->type == YNode::Null) {
            Value v;
            v.kind = Value::Null;
            fc->values.push_back(v);
            continue;
        }
        if (item->type != YNode::Scalar) {
            *error = "a value is not a plain value";
            return false;
        }
        std::vector<std::string> texts = {item->scalar};
        if (windash) {  // -x also as /x (and the dashes people paste)
            std::string slash = item->scalar;
            for (size_t p = 0; p < slash.size(); ++p)
                if (slash[p] == '-' && (p == 0 || slash[p - 1] == ' '))
                    slash[p] = '/';
            if (slash != item->scalar)
                texts.push_back(slash);
        }
        for (const auto& t : texts) {
            Value v;
            if (how == "re") {
                v.kind = Value::Regex;
                try {
                    v.re = std::regex(t, std::regex::ECMAScript | std::regex::icase);
                } catch (...) {
                    *error = "the regular expression '" + t + "' is not supported";
                    return false;
                }
            } else if (how == "cidr") {
                v.kind = Value::Cidr;
                const size_t slash = t.find('/');
                uint32_t ip = 0;
                const int bits = slash == std::string::npos ? 32 : atoi(t.c_str() + slash + 1);
                if (!ParseIpv4(t.substr(0, slash), &ip) || bits < 0 || bits > 32) {
                    *error = "only IPv4 CIDR ranges are supported";
                    return false;
                }
                v.mask = bits ? 0xFFFFFFFFu << (32 - bits) : 0;
                v.net = ip & v.mask;
            } else if (how == "exists") {
                v.kind = Value::Exists;
                v.exists = Lower(t) == "true";
            } else if (how == "gt" || how == "gte" || how == "lt" || how == "lte") {
                v.kind = Value::Number;
                v.op = how == "gt" ? '>' : how == "lt" ? '<' : how == "lte" ? 'l' : 'g';
                v.num = atof(t.c_str());
            } else {
                v.pattern = Wrapped(t, how == "contains" || how == "endswith", how == "contains" || how == "startswith");
            }
            fc->values.push_back(std::move(v));
        }
    }
    return true;
}

bool CompileSelection(const YNode& n, Selection* s, std::string* error)
{
    auto group = [&](const YNode& m, std::vector<FieldCond>* out) {
        for (const auto& [key, val] : m.map) {
            std::vector<std::string> parts;
            size_t start = 0;
            for (size_t i = 0; i <= key.size(); ++i)
                if (i == key.size() || key[i] == '|') {
                    parts.push_back(key.substr(start, i - start));
                    start = i + 1;
                }
            FieldCond fc;
            fc.field = Lower(parts[0]);
            std::vector<std::string> mods;
            for (size_t i = 1; i < parts.size(); ++i)
                mods.push_back(Lower(parts[i]));
            if (fc.field.empty()) {
                *error = "a field without a name";
                return false;
            }
            if (!CompileValues(val, mods, &fc, error))
                return false;
            out->push_back(std::move(fc));
        }
        return true;
    };
    if (n.type == YNode::Map) {
        s->anyOf.emplace_back();
        return group(n, &s->anyOf.back());
    }
    if (n.type == YNode::List) {
        for (const auto& item : n.list) {
            if (item.type == YNode::Map) {
                s->anyOf.emplace_back();
                if (!group(item, &s->anyOf.back()))
                    return false;
            } else if (item.type == YNode::Scalar) {
                s->keywords.push_back(Wrapped(item.scalar, true, true));
            }
        }
        if (!s->anyOf.empty() && !s->keywords.empty()) {
            *error = "a selection mixing keywords and fields";
            return false;
        }
        return true;
    }
    if (n.type == YNode::Scalar) {
        s->keywords.push_back(Wrapped(n.scalar, true, true));
        return true;
    }
    *error = "an empty selection";
    return false;
}

}  // namespace

SigmaEngine::SigmaEngine() = default;
SigmaEngine::~SigmaEngine() = default;
size_t SigmaEngine::Loaded() const { return rules_.size(); }

bool SigmaEngine::LoadText(const std::string& yaml, const std::string& origin)
{
    auto skip = [&](const std::string& why) {
        skipped_.push_back({origin, why});
        return false;
    };
    // files saved by Windows editors often start with a UTF-8 byte-order mark
    const YNode doc = ParseYaml(yaml.rfind("\xEF\xBB\xBF", 0) == 0 ? yaml.substr(3) : yaml);
    if (doc.type != YNode::Map)
        return skip("not a Sigma rule");
    auto r = std::make_unique<SigmaRule>();
    r->origin = origin;
    r->title = doc.Str("title");
    r->id = doc.Str("id");
    r->level = Lower(doc.Str("level"));
    const YNode* ls = doc.Get("logsource");
    const YNode* det = doc.Get("detection");
    if (r->title.empty() || !ls || !det || det->type != YNode::Map)
        return skip("no title, logsource or detection");
    r->category = Lower(ls->Str("category"));
    const std::string product = Lower(ls->Str("product"));
    if (!product.empty() && product != "windows")
        return skip("for " + product + ", not Windows");
    if (r->category.empty())
        return skip("an event-log rule (service " + ls->Str("service") + "), not a log category");
    if (!kCategories.count(r->category))
        return skip("log category " + r->category + " is not produced by WinBox");
    r->severity = r->level == "critical" || r->level == "high" ? 3 : r->level == "medium" ? 2 : 1;
    if (const YNode* tags = doc.Get("tags"))
        for (const auto& t : tags->list) {
            const std::string low = Lower(t.scalar);
            if (low.rfind("attack.t", 0) == 0) {
                std::string id = low.substr(7);
                for (auto& c : id)
                    c = (char)toupper((unsigned char)c);
                r->attack += (r->attack.empty() ? "" : ",") + id;
            }
        }
    const YNode* condition = nullptr;
    for (const auto& [name, node] : det->map) {
        if (name == "condition") {
            condition = &node;
            continue;
        }
        if (name == "timeframe")
            return skip("timeframes (correlation) are not supported");
        Selection s;
        std::string error;
        if (!CompileSelection(node, &s, &error))
            return skip(name + ": " + error);
        r->names.push_back(name);
        r->selections.push_back(std::move(s));
    }
    if (!condition)
        return skip("no condition");
    std::vector<std::string> conds;
    if (condition->type == YNode::Scalar)
        conds.push_back(condition->scalar);
    else
        for (const auto& c : condition->list)
            conds.push_back(c.scalar);
    for (const auto& text : conds) {
        std::string error;
        auto c = CondParser(text, r->names).Parse(&error);
        if (!c)
            return skip("condition: " + error);
        r->conditions.push_back(std::move(c));
    }
    rules_.push_back(std::move(r));
    return true;
}

void SigmaEngine::LoadDirectory(const std::wstring& dir)
{
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE)
        return;
    do {
        const std::wstring n = fd.cFileName;
        if (n == L"." || n == L"..")
            continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            LoadDirectory(dir + L"\\" + n);
            continue;
        }
        const size_t dot = n.rfind(L'.');
        const std::wstring ext = dot == std::wstring::npos ? L"" : n.substr(dot);
        if (_wcsicmp(ext.c_str(), L".yml") != 0 && _wcsicmp(ext.c_str(), L".yaml") != 0)
            continue;
        std::string text;
        if (ReadWholeFile(dir + L"\\" + n, &text))
            LoadText(text, Utf8(n));
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

std::vector<SigmaMatch> SigmaEngine::Run(const std::vector<SigmaEvent>& events) const
{
    std::vector<SigmaMatch> out;
    for (const auto& r : rules_) {
        SigmaMatch m;
        for (const auto& e : events)
            if (r->Applies(e) && r->Match(e)) {
                if (!m.count++) {
                    m.example = e.summary;
                    m.pid = e.pid;
                }
            }
        if (!m.count)
            continue;
        m.title = r->title;
        m.id = r->id;
        m.level = r->level;
        m.attack = r->attack;
        m.severity = r->severity;
        out.push_back(std::move(m));
    }
    return out;
}

// =================================================================== WinBox's events as Sigma's
namespace {

std::string JsonField(const std::string& line, const char* key)
{
    const std::string k = std::string("\"") + key + "\":";
    size_t p = line.find(k);
    if (p == std::string::npos)
        return {};
    p += k.size();
    if (p >= line.size())
        return {};
    if (line[p] != '"') {
        size_t e = p;
        while (e < line.size() && line[e] != ',' && line[e] != '}')
            ++e;
        return line.substr(p, e - p);
    }
    std::string s;
    for (++p; p < line.size() && line[p] != '"'; ++p) {
        if (line[p] != '\\' || p + 1 >= line.size()) {
            s += line[p];
            continue;
        }
        const char e = line[++p];
        if (e == 'u' && p + 4 < line.size()) {
            const unsigned cp = strtoul(line.substr(p + 1, 4).c_str(), nullptr, 16);
            p += 4;
            s += Utf8(std::wstring(1, (wchar_t)cp));
        } else {
            s += e == 'n' ? '\n' : e == 't' ? '\t' : e == 'r' ? '\r' : e;
        }
    }
    return s;
}

std::string StripNt(std::string p)
{
    if (p.rfind("\\??\\", 0) == 0)
        p = p.substr(4);
    for (const char* tag : {" [sandboxed]", " [redirected]"}) {
        const size_t t = p.find(tag);
        if (t != std::string::npos)
            p.erase(t);
    }
    return p;
}

std::string RegistryKey(std::string k)
{
    if (k.rfind("\\REGISTRY\\MACHINE", 0) == 0)
        return "HKLM" + k.substr(17);
    if (k.rfind("\\REGISTRY\\USER", 0) == 0)
        return "HKU" + k.substr(14);
    return k;
}

// "<thing> key=..." -> <thing>
std::string Head(const std::string& d, const char* stop)
{
    const size_t s = d.find(stop);
    return StripNt(s == std::string::npos ? d : d.substr(0, s));
}

std::string Quoted(const std::string& d, const char* key)  // key="value"
{
    const std::string k = std::string(key) + "=\"";
    const size_t p = d.find(k);
    if (p == std::string::npos)
        return {};
    const size_t e = d.find('"', p + k.size());
    return e == std::string::npos ? std::string() : d.substr(p + k.size(), e - p - k.size());
}

}  // namespace

std::vector<SigmaEvent> SigmaEventsFromSession(const std::wstring& sessionDir, unsigned long rootPid, const std::wstring& rootImage,
                                               const std::wstring& rootCommandLine, bool rootEvent)
{
    std::string all;
    ReadWholeFile(sessionDir + L"\\events.jsonl", &all);
    std::vector<SigmaEvent> out = SigmaEventsFromText(all, rootPid, rootImage, rootCommandLine, rootEvent);
    // the scripts AMSI saw, deobfuscated: evidence\scripts\NNN_<pid>_<name>.txt
    const std::wstring scripts = sessionDir + L"\\evidence\\scripts";
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((scripts + L"\\*.txt").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            std::string raw;
            if (!ReadWholeFile(scripts + L"\\" + fd.cFileName, &raw))
                continue;
            std::string text = raw;
            size_t zeros = 0;
            for (size_t i = 1; i < raw.size(); i += 2)
                zeros += raw[i] == 0;
            if (raw.size() >= 2 && zeros * 4 > raw.size())  // UTF-16
                text = Utf8(std::wstring((const wchar_t*)raw.data(), raw.size() / 2));
            const std::wstring n = fd.cFileName;
            const size_t u1 = n.find(L'_'), u2 = u1 == std::wstring::npos ? std::wstring::npos : n.find(L'_', u1 + 1);
            SigmaEvent e;
            e.category = "ps_script";
            e.pid = u1 == std::wstring::npos ? 0 : wcstoul(n.c_str() + u1 + 1, nullptr, 10);
            e.fields = {{"scriptblocktext", text}, {"path", Utf8(u2 == std::wstring::npos ? n : n.substr(u2 + 1))}, {"processid", std::to_string(e.pid)}};
            e.summary = "script " + Utf8(n);
            out.push_back(std::move(e));
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    return out;
}

std::vector<SigmaEvent> SigmaEventsFromText(const std::string& all, unsigned long rootPid, const std::wstring& rootImage,
                                            const std::wstring& rootCommandLine, bool rootEvent)
{
    std::vector<SigmaEvent> out;
    std::map<unsigned long, std::string> image, cmdline;
    image[rootPid] = Utf8(rootImage);
    cmdline[rootPid] = Utf8(rootCommandLine);
    auto add = [&](const char* cat, unsigned long pid, std::map<std::string, std::string> fields, const std::string& summary) {
        SigmaEvent e;
        e.category = cat;
        e.pid = pid;
        fields["image"] = image.count(pid) ? image[pid] : "";
        fields["processid"] = std::to_string(pid);
        e.fields = std::move(fields);
        e.summary = summary;
        out.push_back(std::move(e));
    };
    // the root: a document opened by the user (WinBox stands in for a double-click in Explorer)
    if (rootEvent) {
        add("process_creation", rootPid,
            {{"commandline", Utf8(rootCommandLine)}, {"parentimage", "C:\\Windows\\explorer.exe"}, {"parentcommandline", "C:\\Windows\\explorer.exe"}},
            "started " + Utf8(rootImage));
        out.back().fields["image"] = Utf8(rootImage);
    }

    size_t pos = 0;
    while (pos < all.size()) {
        size_t e = all.find('\n', pos);
        if (e == std::string::npos)
            e = all.size();
        const std::string line = all.substr(pos, e - pos);
        pos = e + 1;
        if (line.find("\"type\":\"event\"") == std::string::npos)
            continue;
        const std::string api = JsonField(line, "api");
        const bool ok = JsonField(line, "status") == "0x00000000";
        const unsigned long pid = strtoul(JsonField(line, "pid").c_str(), nullptr, 10);
        const std::string d = JsonField(line, "detail");
        if (api == "NtCreateUserProcess" && ok) {
            const size_t c = d.find(" cmd=\""), ch = d.rfind("\" child=");
            const std::string img = StripNt(c == std::string::npos ? d : d.substr(0, c));
            const std::string cmd = c != std::string::npos && ch != std::string::npos && ch > c ? d.substr(c + 6, ch - c - 6) : img;
            const unsigned long child = ch == std::string::npos ? 0 : strtoul(d.c_str() + ch + 8, nullptr, 10);
            add("process_creation", child,
                {{"commandline", cmd}, {"parentimage", image[pid]}, {"parentcommandline", cmdline[pid]}, {"parentprocessid", std::to_string(pid)}},
                cmd);
            out.back().fields["image"] = img;
            image[child] = img;
            cmdline[child] = cmd;
        } else if (api == "NtSetValueKey" && ok) {
            const std::string key = RegistryKey(Head(d, " value=")), name = Quoted(d, "value");
            std::string data = Quoted(d, "data");
            const size_t t = d.find(" type=");
            if (data.empty() && t != std::string::npos && strtoul(d.c_str() + t + 6, nullptr, 10) == 4) {
                const size_t dp = d.find(" data=");
                char b[40];
                sprintf_s(b, "DWORD (0x%08lx)", dp == std::string::npos ? 0ul : strtoul(d.c_str() + dp + 6, nullptr, 0));
                data = b;
            }
            add("registry_set", pid, {{"targetobject", key + "\\" + name}, {"details", data}, {"eventtype", "SetValue"}},
                key + "\\" + name + " = " + data);
        } else if (api == "NtCreateKey" && ok && d.find("(created)") != std::string::npos) {
            const std::string key = RegistryKey(Head(d, " access="));
            add("registry_add", pid, {{"targetobject", key}, {"eventtype", "CreateKey"}}, "created " + key);
        } else if ((api == "NtDeleteKey" || api == "NtDeleteValueKey") && ok) {
            std::string key = RegistryKey(Head(d, " value="));
            if (api == "NtDeleteValueKey")
                key += "\\" + Quoted(d, "value");
            add("registry_delete", pid, {{"targetobject", key}, {"eventtype", api == "NtDeleteKey" ? "DeleteKey" : "DeleteValue"}}, "deleted " + key);
        } else if (api == "NtCreateFile" && ok) {
            const size_t dp = d.find(" disp=");
            const std::string dispWord = dp == std::string::npos ? "" : d.substr(dp + 6, d.find(' ', dp + 6) - dp - 6);
            const size_t a = d.find("access=0x");
            const unsigned long access = a == std::string::npos ? 0 : strtoul(d.c_str() + a + 9, nullptr, 16);
            const bool creates = dispWord == "CREATE" || dispWord == "OVERWRITE" || dispWord == "OVERWRITE_IF" || dispWord == "SUPERSEDE" ||
                                 dispWord == "OPEN_IF";
            const bool writes = access & (0x2 | 0x4 | 0x40000000 | 0x10000000);  // write / append data, GENERIC_WRITE / ALL
            if (creates && writes) {
                const std::string path = Head(d, " access=");
                add("file_event", pid, {{"targetfilename", path}}, "wrote " + path);
            }
        } else if (api == "NtSetInformationFile.Delete" && ok) {
            const std::string path = StripNt(d);
            add("file_delete", pid, {{"targetfilename", path}}, "deleted " + path);
        } else if (api == "NtSetInformationFile.Rename" && ok) {
            const size_t arrow = d.find(" -> ");
            const std::string from = StripNt(d.substr(0, arrow)), to = arrow == std::string::npos ? "" : StripNt(d.substr(arrow + 4));
            add("file_rename", pid, {{"sourcefilename", from}, {"targetfilename", to}}, "renamed " + from + " -> " + to);
        } else if (api == "ImageLoad") {
            const std::string path = Head(d, " base=");
            add("image_load", pid, {{"imageloaded", path}}, "loaded " + path);
        } else if (api.rfind("DNS.", 0) == 0) {
            const size_t arrow = d.find(" -> ");
            const std::string name = d.substr(0, arrow);
            std::string result = arrow == std::string::npos ? "" : d.substr(arrow + 4);
            result = result.substr(0, result.find(' '));
            add("dns_query", pid, {{"queryname", name}, {"queryresults", result}}, "resolved " + name);
        } else if (api == "AFD.Connect") {
            const std::string target = d.substr(0, d.find(' '));
            const size_t colon = target.rfind(':');
            add("network_connection", pid,
                {{"destinationip", target.substr(0, colon)}, {"destinationport", colon == std::string::npos ? "" : target.substr(colon + 1)},
                 {"initiated", "true"}, {"protocol", "tcp"}},
                "connected to " + target);
        }
    }
    return out;
}
