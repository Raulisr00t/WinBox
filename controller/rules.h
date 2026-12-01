// rules.h - detection rules evaluated by the controller on every event.
//
// Rules live in a plain text file (default: rules\default.rules next to winbox.exe), so analysts
// can add detections without rebuilding the sensor. Format - one block per rule, blank line or
// the next "rule:" ends a block, lines starting with '#' are comments:
//
//   rule:      Shadow copies deleted
//   api:       NtCreateUserProcess          (wildcards * and ?, several separated by ',')
//   category:  proc                         (file reg proc mem net sys image ui rpc script)
//   contains:  vssadmin | delete shadows    (any of these substrings, case-insensitive)
//   all:       delete | shadows             (all of these substrings)
//   not:       /?                           (none of these substrings)
//   severity:  high                         (low | medium | high)
//   attack:    T1490                        (ATT&CK technique id(s))
//   origin:    program                      (skip calls made by Windows' own DLLs on their own behalf)
//
// All conditions present must hold. Substrings are matched against the event's detail text.
#pragma once
#include <string>
#include <vector>
#include "../common/wb_protocol.h"

struct Rule {
    std::wstring              name;
    std::vector<std::wstring> api;        // globs, lower-case
    int                       category = -1;
    std::vector<std::wstring> any, all, none;  // lower-case substrings
    int                       severity = 2;
    std::wstring              attack;
    bool                      programOnly = false;  // origin: program
};

class Rules {
public:
    // Returns false and fills *error (file:line: message) on a syntax error.
    bool Load(const std::wstring& path, std::wstring* error);
    size_t Count() const { return rules_.size(); }
    void Match(const WbEvent& e, std::vector<const Rule*>* out) const;

private:
    std::vector<Rule> rules_;
};

int SeverityFromAttack(const std::wstring& attack, uint32_t flags);  // built-in severity of sensor tags
const wchar_t* SeverityName(int s);
