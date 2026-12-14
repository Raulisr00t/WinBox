// etw.h - the kernel's own view of an analysis (Event Tracing for Windows).
//
// WinBox's sensor lives inside the sample's processes, where a determined sample can go around it
// (direct syscalls, unhooking, a process started before the sensor could follow). The kernel's
// event providers cannot be bypassed from user mode: when WinBox runs as administrator - always
// inside its micro-VM - a real-time ETW session records, for the sample's process tree:
//   Microsoft-Windows-Kernel-Process   process start / stop, image loads
//   Microsoft-Windows-Kernel-File      file create / new file / delete / rename
//   Microsoft-Windows-Kernel-Registry  key create / delete, value set / delete
//   Microsoft-Windows-Kernel-Network   TCP connects (IPv4 / IPv6)
// into kernel.jsonl, and cross-checks it with the sensor: a process the kernel saw run that the
// sensor never saw is an indicator (the sensor was bypassed or evaded).
#pragma once
#include <windows.h>
#include <functional>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

struct KernelProc {
    DWORD        pid = 0, ppid = 0;
    std::wstring image;
    unsigned     images = 0;   // DLLs it loaded (a process that never ran loads none)
    bool         exited = false;
};

struct KernelEvent {
    uint64_t     ms = 0;       // since the session started
    DWORD        pid = 0;
    std::string  kind;         // process.start, process.stop, image, file.create, file.new, file.delete,
                               // file.rename, reg.createkey, reg.deletekey, reg.setvalue, reg.deletevalue, net.connect
    std::wstring detail;
};

// Processes the kernel saw run in the tree that the sensor never reported (seen(pid) = false).
// Console hosts and error reporting are Windows' own helpers, not the sample's.
std::vector<KernelProc> RanWithoutSensor(const std::vector<KernelProc>& procs, const std::function<bool(DWORD)>& seen);

class KernelView {
public:
    ~KernelView() { Stop(); }
    // Needs administrator rights (else false, *why says so). Call before the root process runs.
    bool Start(DWORD rootPid, std::wstring* why);
    void Stop();
    bool Running() const { return session_ != 0; }
    std::vector<KernelProc>  Processes();
    std::vector<KernelEvent> Events();
    uint64_t Dropped() const { return dropped_; }
    void WriteJsonl(const std::wstring& path);

    // internal (the ETW callback)
    void OnRecord(void* record);

private:
    bool InTree(DWORD pid);
    void Add(DWORD pid, const char* kind, const std::wstring& detail);

    uint64_t     session_ = 0, trace_ = 0;
    std::wstring name_;
    std::vector<BYTE> props_;
    std::thread  thread_;
    std::mutex   mu_;
    std::set<DWORD> tree_;
    std::vector<KernelProc>  procs_;
    std::vector<KernelEvent> events_;
    uint64_t     start_ = 0, dropped_ = 0;
};
