// session.h - receives sensor connections, writes the event log, collects evidence and builds
// the behaviour summary and report.
#pragma once
#include <windows.h>
#include <stdint.h>
#include <atomic>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>
#include "../common/wb_protocol.h"
#include "evidence.h"
#include "rules.h"

enum class ConsoleMode { Quiet, Default, Verbose };

struct SessionOptions {
    std::wstring jsonlPath;
    // Isolation (ISOLATE_FS / ISOLATE_REG) is not optional: no command-line switch clears it.
    uint32_t     configFlags = WB_CFG_ISOLATE_FS | WB_CFG_ISOLATE_REG | WB_CFG_FOLLOW_CHILDREN | WB_CFG_STACKWALK |
                           WB_CFG_SYSCALL_MONITOR | WB_CFG_TRACE_ALL | WB_CFG_DUMPS | WB_CFG_AMSI | WB_CFG_TIMEWARP |
                           WB_CFG_DNS_NX_RANDOM | WB_CFG_UI | WB_CFG_RPC | WB_CFG_REAL_LISTINGS | WB_CFG_CLEAN_VIEW;
    bool         realListings = false;  // --real-listings: show the user's real files (default: clean view)
    uint32_t     traceLimit = 25;       // --trace-limit: log-only traces per syscall and process (0 = all)
    WbViewRoots  view{};                // clean-view roots (filled by main)
    uint32_t     sleepCapMs = 0;
    uint32_t     netPolicy = WB_NET_SIMULATE;
    uint32_t     dnsPolicy = WB_DNS_FAKE;
    std::wstring sessionDir;   // Win32 path
    std::wstring regRoot;      // NT path of the registry shadow root
    std::wstring pipeName;     // \\.\pipe\<random>
    std::wstring workDir;      // the sample's working folder (always visible in listings)
    std::wstring rulesPath;    // detection rules (optional)
    ConsoleMode  console = ConsoleMode::Default;
};

// One indicator line of the summary / report.
struct Indicator {
    std::wstring text;
    std::wstring attack;     // technique ids
    std::wstring rule;       // rule name, if it came from a rule
    int          severity = 0;  // 1 low, 2 medium, 3 high
    uint32_t     pid = 0;
    uint64_t     count = 0;
};

class Session {
public:
    // Creates the first pipe instance and starts accepting connections.
    bool Start(const SessionOptions& opts, SECURITY_ATTRIBUTES* pipeSa, std::wstring* error);
    void SetJob(HANDLE job) { job_ = job; }
    void SetFakeNetPid(DWORD pid) { fakenetPid_ = pid; }

    int  ConnectedSensors() const { return connected_.load(); }
    bool FakeNetReady() const { return fakenetReady_.load(); }
    bool SensorSeen(uint32_t pid);
    void Note(const std::wstring& text);   // controller message: console + log
    // The box at the top of a run: what runs, where, how it is isolated and watched.
    void PrintBanner(const std::wstring& sample, const std::wstring& sha, const std::wstring& cmd, bool copy,
                     const std::wstring& container);
    void Flush();                          // pushes buffered log lines to disk
    // Memory scan of processes still running when the session ends (timeout / Ctrl+C).
    void ScanLive(const std::vector<DWORD>& pids);
    void Finish(const std::wstring& samplePath, const std::wstring& sampleSha, DWORD exitCode, bool killed);
    // Indicator from outside the event stream (e.g. a YARA match on collected evidence).
    void ExternalIndicator(const std::wstring& api, const std::wstring& text, const char* attack, int severity);
    std::vector<EvidenceItem> CollectedEvidence() { return evidence_.All(); }
    void CollectDroppedFiles() { std::vector<EvidenceItem> f; evidence_.CollectDroppedFiles(&f); droppedCollected_ = true; }
    void Close();

    const SessionOptions& Options() const { return opts_; }

private:
    struct Proc {
        uint32_t     ppid = 0;
        std::wstring image;
        std::wstring cmdline;
        bool         instrumented = false;
        bool         disconnected = false;
    };

    void AcceptLoop(HANDLE first);
    void ClientLoop(HANDLE pipe);
    bool InJob(uint32_t pid);
    void OnHello(uint32_t pid, const WbHello& hello);
    void OnEvent(const WbEvent& ev);
    void OnDisconnect(uint32_t pid);
    WbNetReply OnNetRequest(uint32_t pid, const WbNetRequest& req);
    std::vector<BYTE> OnDirList(const WbDirListRequest& req);
    void OnFakeNetLog(const WbFakeNetLog& log);
    void OnEvidence(const std::vector<EvidenceItem>& items);
    void AddIndicator(const std::wstring& text, const std::wstring& attack, const std::wstring& rule, int severity,
                      uint32_t pid);

    // fake internet (winbox_fakenet.exe)
    std::atomic<bool>          fakenetReady_{false};
    std::atomic<DWORD>         fakenetPid_{0};
    std::mutex                 netMu_;
    HANDLE                     fakenetCtrl_ = INVALID_HANDLE_VALUE;
    uint16_t                   fnPorts_[WB_FN_KINDS][WB_FAKENET_POOL] = {};
    int                        fnNext_[WB_FN_KINDS] = {};
    std::map<std::string, int> fnAssigned_;  // destination key -> listener index
    std::string                fnOwner_[WB_FN_KINDS][WB_FAKENET_POOL];  // listener -> destination key

    void WriteConsoleLine(const std::wstring& line, const char* color);
    void WriteJson(const std::string& line);
    void PrintSummary(int score, const std::wstring& verdict);
    // terminal presentation (console.cpp)
    void WriteSegments(const std::vector<std::pair<std::wstring, const char*>>& segs);
    std::wstring Short(const std::wstring& s) const;  // ~ for the profile, <sandbox>, . for the work folder
    void RenderEvent(const WbEvent& e, int severity, const std::vector<const Rule*>& matched, const std::wstring& attack);
    void PrintProcessLine(uint32_t pid, uint32_t ppid, const std::wstring& image);
    void PrintNote(const std::wstring& text);
    static int64_t Now64();
    void WriteReports(const std::wstring& samplePath, const std::wstring& sampleSha, DWORD exitCode, bool killed,
                      int score, const std::wstring& verdict);

    SessionOptions       opts_;
    SECURITY_ATTRIBUTES* sa_ = nullptr;
    HANDLE               job_ = nullptr;
    std::atomic<int>     connected_{0};
    std::mutex           mu_;
    FILE*                jsonl_ = nullptr;
    bool                 vt_ = false;
    HANDLE               out_ = INVALID_HANDLE_VALUE;
    bool                 outIsConsole_ = false;
    Evidence             evidence_;
    Rules                rules_;
    bool                 droppedCollected_ = false;

    // summary state (guarded by mu_)
    uint64_t                             totalEvents_ = 0;
    uint64_t                             rejected_ = 0;     // malformed / unauthorised messages
    std::map<uint32_t, Proc>             procs_;
    std::set<uint32_t>                   hello_;            // pids that completed HELLO
    std::set<uint32_t>                   storeNoted_;       // pids told about Store-app activation
    std::map<std::string, uint64_t>      apiCounts_;
    std::set<std::wstring>               filesWritten_, filesDeleted_, filesRenamed_;
    std::set<std::wstring>               regSet_, regDeleted_;
    std::set<std::wstring>               network_, mutexes_, dns_, simulated_, scripts_;
    std::set<std::wstring>               domains_, urls_, ips_;
    std::vector<Indicator>               indicators_;
    std::map<std::wstring, size_t>       indicatorIndex_;
};
