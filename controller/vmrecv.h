// vmrecv.h - the session coming back from WinBox's micro-VM, written into the host's session folder.
//
// Everything in it was produced inside a VM where malware ran: it is untrusted input. The guest
// sends each file as FILE_BEGIN (u64 size, u16 name length, UTF-8 relative name) followed by FILE
// data frames; this receiver accepts a file only if
//   - its name is a plain relative path: no "..", ".", empty or absolute parts, no drive letters,
//     no ':' (alternate data streams), no device names (CON, NUL, COM1 ...), no control or wildcard
//     characters, no trailing dots / spaces, at most 16 levels and 240 characters
//   - it does not exist yet (nothing the host wrote is replaced) and no folder on its way is a link
//   - it stays within the limits: 4 GB per file, 16 GB and 200,000 files per session
// and refuses the whole session otherwise. Files are only ever created, never opened through links.
#pragma once
#include <stdint.h>
#include <string>

// "" when the name is acceptable (*rel = the Windows relative path), else why not.
std::wstring CheckSessionName(const std::string& utf8, std::wstring* rel);

class SessionReceiver {
public:
    explicit SessionReceiver(const std::wstring& root) : root_(root) {}
    ~SessionReceiver();
    bool Begin(const std::string& payload, std::wstring* error);    // FILE_BEGIN
    bool Data(const char* p, size_t n, std::wstring* error);        // FILE
    bool Finish(std::wstring* error);                               // DONE: nothing left half-written
    uint64_t Files() const { return files_; }
    uint64_t Bytes() const { return total_; }

    static constexpr uint64_t kMaxFile = 4ull << 30, kMaxTotal = 16ull << 30, kMaxFiles = 200000;

private:
    bool Fail(std::wstring* error, const std::wstring& why);
    std::wstring root_;
    void*        file_ = nullptr;  // HANDLE of the file being received
    uint64_t     left_ = 0, files_ = 0, total_ = 0;
    std::wstring current_;
};
