// session.h - receives sensor connections, writes the event log, builds the summary.
#pragma once
#include <windows.h>
#include <stdint.h>
#include <atomic>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>
#include "../common/wb_protocol.h"

enum class ConsoleMode { Quiet, Default, Verbose };

struct SessionOptions {
    std::wstring jsonlPath;
    uint32_t     configFlags = WB_CFG_FOLLOW_CHILDREN | WB_CFG_STACKWALK | WB_CFG_SYSCALL_MONITOR | WB_CFG_TRACE_ALL;
    uint32_t     sleepCapMs = 0;
    uint32_t     netPolicy = WB_NET_ALLOW;
    uint32_t     dnsPolicy = WB_DNS_PASS;
    std::wstring sessionDir;   // Win32 path, used when isolation is on
    std::wstring regRoot;      // NT path of the registry shadow root
    ConsoleMode  console = ConsoleMode::Default;
};

class Session {
public:
    // Creates the first pipe instance (fails if another WinBox session is running) and
    // starts accepting sensor connections.
    bool Start(const SessionOptions& opts, SECURITY_ATTRIBUTES* pipeSa, std::wstring* error);

    int  ConnectedSensors() const { return connected_.load(); }
    bool FakeNetReady() const { return fakenetReady_.load(); }
    bool AnySensorSeen() const { return seen_.load() > 0; }
    void Note(const std::wstring& text);   // controller message: console + log
    void PrintSummary();
    void Close();

private:
    struct Proc {
        uint32_t     ppid = 0;
        std::wstring image;
        std::wstring cmdline;
        bool         instrumented = false;
        bool         disconnected = false;
    };
    struct Indicator {
        std::wstring text;
        uint32_t     pid = 0;
        uint64_t     count = 0;
    };

    void AcceptLoop(HANDLE first);
    void ClientLoop(HANDLE pipe);
    void OnHello(const WbHello& hello);
    void OnEvent(const WbEvent& ev);
    void OnDisconnect(uint32_t pid);
    WbNetReply OnNetRequest(const WbNetRequest& req);
    void OnFakeNetLog(const WbFakeNetLog& log);

    // fake internet (winbox_fakenet.exe)
    std::atomic<bool>          fakenetReady_{false};
    std::mutex                 netMu_;
    HANDLE                     fakenetCtrl_ = INVALID_HANDLE_VALUE;
    uint16_t                   fnPorts_[WB_FN_KINDS][WB_FAKENET_POOL] = {};
    int                        fnNext_[WB_FN_KINDS] = {};
    std::map<std::string, int> fnAssigned_;  // destination key -> listener index
    std::string                fnOwner_[WB_FN_KINDS][WB_FAKENET_POOL];  // listener -> destination key

    void WriteConsoleLine(const std::wstring& line, const char* color);
    void WriteJson(const std::string& line);
    void PrintTree(uint32_t pid, int depth, std::set<uint32_t>& printed);

    SessionOptions      opts_;
    SECURITY_ATTRIBUTES* sa_ = nullptr;
    std::atomic<int>    connected_{0};
    std::atomic<int>    seen_{0};
    std::mutex          mu_;
    FILE*               jsonl_ = nullptr;
    bool                vt_ = false;
    HANDLE              out_ = INVALID_HANDLE_VALUE;
    bool                outIsConsole_ = false;

    // summary state (guarded by mu_)
    uint64_t                             totalEvents_ = 0;
    std::map<uint32_t, Proc>             procs_;
    std::map<std::string, uint64_t>      apiCounts_;
    std::set<std::wstring>               filesWritten_, filesDeleted_, filesRenamed_;
    std::set<std::wstring>               regSet_, regDeleted_;
    std::set<std::wstring>               network_, mutexes_, dns_, simulated_;
    std::vector<Indicator>               indicators_;
    std::map<std::wstring, size_t>       indicatorIndex_;
};
