// yara.h - a built-in YARA rule engine for the common subset (see yara.cpp).
#pragma once
#include <windows.h>
#include <string>
#include <vector>
#include <regex>
#include <map>

struct YaraHit {
    std::string rule;
    std::string attack;       // meta: attack = "T1055"
    std::string description;  // meta: description
};

class YaraLite {
public:
    // Adds the rules of a .yar file. Rules using syntax outside the supported subset are skipped
    // (counted, and named in *log).
    bool Load(const std::wstring& path, std::wstring* log);
    bool LoadText(const std::string& text, std::wstring* log);  // the same, from memory
    std::vector<YaraHit> Scan(const BYTE* data, size_t size) const;
    size_t Rules() const { return rules_.size(); }
    size_t Skipped() const { return skipped_; }

private:
    struct Str {
        std::string id;
        std::string bytes;           // literal / masked hex
        std::string mask;            // 0xFF = exact, 0x0F / 0xF0 nibble, 0x00 any
        bool        nocase = false, ascii = true, wide = false;
        bool        useRegex = false;
        std::regex  re;
    };
    struct Rule {
        std::string                    name, attack, description;
        std::vector<Str>               strings;
        std::vector<std::string>       cond;  // condition tokens
    };
    bool ParseRule(const std::string& text, size_t& p, Rule* r, std::string* why);
    static size_t Count(const Str& s, const BYTE* d, size_t n);
    std::vector<Rule> rules_;
    size_t            skipped_ = 0;
};
