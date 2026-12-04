// evidence.h - evidence collected by the controller from sandboxed processes.
//
// Memory is read by the controller itself (ReadProcessMemory on the lower-integrity container
// process) and written to <session>\evidence, a folder the AppContainer cannot access, so a
// sample can neither tamper with nor delete what was collected.
//
//   evidence\memory\   executable memory dumps (unpacked code, injected payloads, hollowed images)
//   evidence\scripts\  content scanned by AMSI (deobfuscated scripts, in-memory .NET assemblies)
#pragma once
#include "yara.h"
#include <windows.h>
#include <stdint.h>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>
#include "../common/wb_protocol.h"

struct EvidenceItem {
    uint32_t     pid = 0;
    std::wstring kind;      // "memory", "script", "file"
    std::wstring reason;    // why it was collected
    std::wstring path;      // relative to the session dir
    std::wstring sha256;
    uint64_t     size = 0;
    uint64_t     address = 0;
    bool         pe = false;  // starts with an MZ/PE header
    std::wstring note;
    std::vector<YaraHit> yara;  // built-in YARA rules that matched
};

class Evidence {
public:
    void SetYara(const YaraLite* y) { yara_ = y; }
    // files planted before the run (lower-case fs path -> sha256): not "dropped" while unchanged
    void SetPlanted(const std::map<std::wstring, std::wstring>& p) { planted_ = p; }
    void Init(const std::wstring& sessionDir);
    // Handles a WB_MSG_CAPTURE from pid. New items are appended to *items (for logging).
    WbCaptureReply Capture(uint32_t pid, const WbCapture& req, std::vector<EvidenceItem>* items);
    // Scans every region of a process: private executable memory, modified image code, images
    // without a file on disk. Used when a process exits and for processes still running at the end.
    void ExitScan(uint32_t pid, std::vector<EvidenceItem>* items);
    // Hashes the files the program created or changed (the copy-on-write tree) and lists them.
    void CollectDroppedFiles(std::vector<EvidenceItem>* items);
    std::vector<EvidenceItem> All();

private:
    struct Region {
        uint64_t base, size;
    };
    bool DumpAllocation(HANDLE process, uint32_t pid, uint64_t addr, const std::wstring& reason,
                        std::vector<EvidenceItem>* items, uint64_t* allocBase = nullptr, const std::wstring& note = L"");
    bool SaveBytes(uint32_t pid, const std::wstring& kind, const std::wstring& reason, const std::wstring& name,
                   const std::vector<BYTE>& data, uint64_t address, std::vector<EvidenceItem>* items,
                   const std::wstring& note = L"");
    bool IsOwn(uint32_t pid, uint64_t base);
    void ScanForPe(HANDLE p, uint32_t pid, uint64_t base, size_t size, std::vector<EvidenceItem>* items);

    std::mutex                             mu_;
    std::wstring                           dir_, evidenceDir_;
    std::set<std::wstring>                 hashes_;       // dedupe
    std::map<uint32_t, int>                perPid_;       // dumps per process
    std::map<uint32_t, std::vector<uint64_t>> own_;       // sensor allocations per process
    std::map<uint32_t, bool>               scanned_;
    uint64_t                               totalBytes_ = 0;
    int                                    counter_ = 0;
    std::vector<EvidenceItem>              all_;
    std::map<std::wstring, std::wstring> planted_;
    const YaraLite* yara_ = nullptr;
};
