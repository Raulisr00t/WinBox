// session.h - receives sensor connections, writes the event log, collects evidence and builds
// the behaviour summary and report.
#pragma once
#include "screens.h"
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
#include "config.h"
#include "fetch.h"
#include "evidence.h"
#include "livedin.h"
#include "rules.h"

enum class ConsoleMode { Quiet, Default, Verbose };

struct SessionOptions {
    std::wstring jsonlPath;
    // Isolation (ISOLATE_FS / ISOLATE_REG) is not optional: no command-line switch clears it.
    uint32_t     configFlags = WB_CFG_ISOLATE_FS | WB_CFG_ISOLATE_REG | WB_CFG_FOLLOW_CHILDREN | WB_CFG_STACKWALK |
                           WB_CFG_SYSCALL_MONITOR | WB_CFG_TRACE_ALL | WB_CFG_DUMPS | WB_CFG_AMSI | WB_CFG_TIMEWARP |
                           WB_CFG_DNS_NX_RANDOM | WB_CFG_UI | WB_CFG_RPC | WB_CFG_REAL_LISTINGS | WB_CFG_CLEAN_VIEW |
                           WB_CFG_HW_PROFILE | WB_CFG_BUFFERS | WB_CFG_CLICKER | WB_CFG_IDENTITY;
    bool         realListings = false;  // --real-listings: show the user's real files (default: clean view)
    uint32_t     traceLimit = 25;       // --trace-limit: log-only traces per syscall and process (0 = all)
    // --hw-profile cores,ramGB,diskGB,uptimeHours: the machine the program is shown at least
    uint32_t     idSeed = 0;            // per-session identity seed (filled by main)
    uint32_t     hwCores = 4, hwRamMB = 8192, hwDiskGB = 256, hwUptimeSec = 0;  // uptime: random per session
    WbViewRoots  view{};                // clean-view roots (filled by main)
    uint32_t     sleepCapMs = 1000;     // longer sleeps / waits are shortened (clocks advance to match)
    uint32_t     netPolicy = WB_NET_SIMULATE;
    uint32_t     dnsPolicy = WB_DNS_FAKE;
    std::wstring sessionDir;   // Win32 path
    std::wstring regRoot;      // NT path of the registry shadow root
    std::wstring pipeName;     // \\.\pipe\<random>
    std::wstring workDir;      // the sample's working folder (always visible in listings)
    std::wstring rulesPath;    // detection rules (optional)
    std::wstring sensorPath;   // winbox_hook.dll (winbox_hook32.dll next to it for WoW64 programs)
    DWORD        sensorStartRva = 0;  // WbStartRemote in the x64 sensor (remote-thread fallback)
    ConsoleMode  console = ConsoleMode::Default;
    // which isolation protected this run: "micro-VM + container" or "container" (+ why not more)
    std::wstring isolation = L"container";
    std::wstring isolationNote;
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
    // A process of the job died from an exception (job notification): reported, so an analysis
    // cut short by a crash - of the sample, or of WinBox's sensor inside it - is never silent.
    void OnCrash(uint32_t pid, DWORD code);
    // the planted profile (decoys / honeytokens): events touching it are tagged
    void SetLivedIn(const LivedIn* l)
    {
        livedIn_ = l;
        evidence_.SetPlanted(l->Hashes());
    }
    void SetFakeNetPid(DWORD pid) { fakenetPid_ = pid; }
    void SetScreenshots(std::vector<Screenshot> s) { screenshots_ = std::move(s); }  // report: filmstrip

    int  ConnectedSensors() const { return connected_.load(); }
    bool FakeNetReady() const { return fakenetReady_.load(); }
    bool SensorSeen(uint32_t pid);
    void Note(const std::wstring& text);   // controller message: console + log
    // The box at the top of a run: what runs, where, how it is isolated and watched.
    void PrintBanner(const std::wstring& sample, const std::wstring& sha, const std::wstring& cmd, bool copy,
                     const std::wstring& container, int bits = 64,
                     const std::wstring& desktop = L"");
    void Flush();                          // pushes buffered log lines to disk
    // Memory scan of processes still running when the session ends (timeout / Ctrl+C).
    void ScanLive(const std::vector<DWORD>& pids);
    void Finish(const std::wstring& samplePath, const std::wstring& sampleSha, DWORD exitCode, bool killed);
    // Indicator from outside the event stream (e.g. a YARA match on collected evidence).
    void ExternalIndicator(const std::wstring& api, const std::wstring& text, const char* attack, int severity,
                           uint32_t pid = 0);
    std::vector<EvidenceItem> CollectedEvidence() { return evidence_.All(); }
    void CollectDroppedFiles()
    {
        std::vector<EvidenceItem> f;
        evidence_.CollectDroppedFiles(&f);
        droppedCollected_ = true;
        ReportYara(f);
    }
    void SetYara(const YaraLite* y) { evidence_.SetYara(y); }
    void ReportYara(const std::vector<EvidenceItem>& items);
    void Close();

    const SessionOptions& Options() const { return opts_; }

private:
    struct Proc {
        uint32_t     ppid = 0;
        std::wstring image;
        std::wstring cmdline;
        bool         instrumented = false;
        bool         disconnected = false;
        // behaviour graph (report.cpp): what this process did to the outside of itself
        std::set<std::wstring> wrote;     // files written (program's view of the path)
        std::set<std::wstring> net;       // URLs, TLS server names, endpoints
        std::set<std::wstring> persist;   // persistence registry values
        std::set<uint32_t>     injected;  // processes it wrote into / started code in
    };
    void GraphNote(uint32_t pid, std::set<std::wstring> Proc::*what, const std::wstring& item);  // mu_ held
    void WriteGraph(std::string* json, std::wstring* html);                                     // report.cpp, mu_ held
    void KillChain(const std::vector<const Indicator*>& sorted, std::string* json, std::wstring* html);  // report.cpp, mu_ held

    void AcceptLoop(HANDLE first);
    void ClientLoop(HANDLE pipe);
    bool InJob(uint32_t pid);
    void OnHello(uint32_t pid, const WbHello& hello);
    void OnEvent(const WbEvent& ev);
    void TagPlanted(WbEvent& e) const;  // honeytoken read / decoy changed / secret exfiltrated
    void TrackRansomware(const WbEvent& e);
    void WriteStixMisp(const std::wstring& samplePath, const std::wstring& sampleSha, int score, const std::wstring& verdict,
                       const std::set<std::wstring>& techniques, const std::vector<EvidenceItem>& evidence);  // stix.cpp  // mass encryption / renames / ransom notes (mu_ held)
    void OnDisconnect(uint32_t pid);
    WbNetReply OnNetRequest(uint32_t pid, const WbNetRequest& req);
    std::vector<BYTE> OnDirList(const WbDirListRequest& req);
    WbInjectReply OnInject(uint32_t clientPid, const WbInjectRequest& req);
    void OnFakeNetLog(const WbFakeNetLog& log);
    void OnFetch(HANDLE pipe, const WbFetchRequest& req);  // real downloads (fetch.h)
    void OnEvidence(const std::vector<EvidenceItem>& items);
    void ExtractFromEvidence();
    void AnalyzeNetwork();  // beaconing, DNS tunnelling (end of session)
    bool SignedInstalled(const std::wstring& image);  // mu_ held
    void AddIndicator(const std::wstring& text, const std::wstring& attack, const std::wstring& rule, int severity,
                      uint32_t pid);

    // fake internet (winbox_fakenet.exe)
    std::atomic<bool>          fakenetReady_{false};
    std::atomic<DWORD>         fakenetPid_{0};
    std::atomic<uint64_t>      fetchedBytes_{0};  // real downloads this session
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
    Extraction                           extraction_;
    // network behaviour over the whole run (AnalyzeNetwork)
    std::map<std::pair<uint32_t, std::wstring>, std::vector<int64_t>> contacts_;  // (pid, destination) -> times
    std::set<std::wstring>               dnsNames_, ja3_, accounts_;  // accounts: mailbox / FTP logins the program used
    struct ScriptLayer {
        int64_t      time;
        uint32_t     pid;
        std::wstring detail;  // AMSI event text: app, length, preview, evidence file
    };
    std::vector<ScriptLayer>             scriptLayers_;  // in the order the script engines saw them
    void ScriptTimeline(std::string* json, std::wstring* html);  // report.cpp, mu_ held
    std::map<std::wstring, bool>         signedCache_;  // configs / hidden indicators (config.cpp), end of session
    std::map<std::wstring, size_t>       indicatorIndex_;
    const LivedIn* livedIn_ = nullptr;
    std::vector<Screenshot> screenshots_;
    uint8_t        fnTlsKeyId_[20] = {};  // fake internet TLS certificates (see WbConfig::tlsKeyId)
    struct Ransom {
        std::set<std::wstring>        encrypted;   // files written with near-random data
        std::map<std::wstring, int>   renamedTo;   // new extension -> files renamed to it
        std::set<std::wstring>        notes;       // ransom-note-like files written
        bool                          reported = false, noteReported = false;
    };
    std::map<uint32_t, Ransom> ransom_;
};
