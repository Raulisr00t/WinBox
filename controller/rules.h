// rules.h - detection rules evaluated by the controller on every event.
//
// Rules live in plain text files (every rules\*.rules next to winbox.exe), so analysts can add
// detections without rebuilding the sensor. Format - one block per rule, blank line or the next
// "rule:" ends a block, lines starting with '#' are comments:
//
//   rule:      Shadow copies deleted
//   api:       NtCreateUserProcess          (wildcards * and ?, several separated by ',')
//   category:  proc                         (file reg proc mem net sys image ui rpc script)
//   contains:  vssadmin | delete shadows    (any of these substrings, case-insensitive)
//   all:       delete | shadows             (all of these substrings)
//   not:       /?                           (none of these substrings)
//   origin:    program                      (skip calls made by Windows' own DLLs on their own behalf)
//   remote:    yes                          (the call targets another process)
//   severity:  high                         (low | medium | high)
//   attack:    T1490                        (ATT&CK technique id(s))
//
// All conditions present must hold. Substrings are matched against the event's detail text.
//
// Sequences: "then:" starts the next step - a rule fires on the event that completes its last
// step, when every step matched in order:
//
//   rule:      Classic injection
//   api:       NtAllocateVirtualMemory      step 1
//   remote:    yes
//   then:
//   api:       NtWriteVirtualMemory         step 2
//   same:      target                       (subject: the same file / key / image as the step
//   then:                                    before; target: the same other process)
//   api:       NtCreateThreadEx
//   same:      target
//   within:    60s                          (first to last step; s / m / h; default 5m)
//   scope:     process                      (process: all steps in one process; session: any)
//
// A sequence fires once per process (scope process) or once per session (scope session).
#pragma once
#include <mutex>
#include <string>
#include <vector>
#include "../common/wb_protocol.h"

struct RuleStep {
    std::vector<std::wstring> api;        // globs, lower-case
    int                       category = -1;
    std::vector<std::wstring> any, all, none;  // lower-case substrings
    bool                      programOnly = false;  // origin: program
    bool                      remote = false;       // remote: yes
    int                       same = 0;             // 1 subject, 2 target (as the previous step)
};

struct Rule {
    std::wstring          name;
    std::vector<RuleStep> steps;     // one for an ordinary rule
    int                   severity = 2;
    std::wstring          attack;
    int64_t               within = 5LL * 60 * 10000000;  // 100 ns units
    bool                  sessionScope = false;
};

class Rules {
public:
    // Returns false and fills *error (file:line: message) on a syntax error.
    bool Load(const std::wstring& path, std::wstring* error);
    bool LoadText(std::string text, const std::wstring& name, std::wstring* error);  // from memory
    size_t Count() const { return rules_.size(); }
    // Rules matched by (or, for sequences, completed with) this event.
    void Match(const WbEvent& e, std::vector<const Rule*>* out);

private:
    struct Partial {
        size_t       rule;
        size_t       next;      // the step this partial waits for
        uint32_t     pid;
        int64_t      start;
        std::wstring subject;   // of the last matched step
        uint32_t     target;
    };
    std::vector<Rule>    rules_;
    std::mutex           seqMu_;
    std::vector<Partial> partials_;
    std::vector<std::pair<size_t, uint32_t>> fired_;  // (rule, pid or 0 for the session)
};

int SeverityFromAttack(const std::wstring& attack, uint32_t flags);  // built-in severity of sensor tags
const wchar_t* SeverityName(int s);
// The object an event is about: its detail text up to the first decoration (" len=", " cmd=", " [", ...).
std::wstring EventSubject(const std::wstring& detail);
