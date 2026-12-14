// vmrecv.cpp - see vmrecv.h.
#include "vmrecv.h"
#include "util.h"

#include <windows.h>

namespace {

bool ReservedDeviceName(std::wstring part)
{
    const size_t dot = part.find(L'.');  // "CON.txt" is the console too
    if (dot != std::wstring::npos)
        part = part.substr(0, dot);
    while (!part.empty() && part.back() == L' ')
        part.pop_back();
    for (auto& c : part)
        c = (wchar_t)towupper(c);
    static const wchar_t* const kNames[] = {L"CON", L"PRN", L"AUX", L"NUL", L"CONIN$", L"CONOUT$", L"CLOCK$"};
    for (const wchar_t* n : kNames)
        if (part == n)
            return true;
    // COM1-9, LPT1-9 (and the superscript-digit forms Windows also treats as devices)
    if (part.size() == 4 && (part.compare(0, 3, L"COM") == 0 || part.compare(0, 3, L"LPT") == 0))
        return (part[3] >= L'0' && part[3] <= L'9') || part[3] == 0x00B9 || part[3] == 0x00B2 || part[3] == 0x00B3;
    return false;
}

}  // namespace

std::wstring CheckSessionName(const std::string& utf8, std::wstring* rel)
{
    if (utf8.empty() || utf8.size() > 1024)
        return L"empty or over-long name";
    if (utf8.find('\0') != std::string::npos)
        return L"NUL in the name";
    const std::wstring name = WideFromUtf8(utf8);
    if (name.empty() || name.size() > 240)
        return L"empty or over-long name";
    std::wstring out;
    int depth = 0;
    size_t start = 0;
    for (size_t i = 0; i <= name.size(); ++i) {
        if (i < name.size() && name[i] != L'/' && name[i] != L'\\')
            continue;
        const std::wstring part = name.substr(start, i - start);
        start = i + 1;
        if (part.empty() || part == L"." || part == L"..")
            return L"empty, '.' or '..' path part (" + name + L")";
        for (wchar_t c : part)
            if (c < 32 || c == 127 || wcschr(L":*?\"<>|", c))
                return L"forbidden character in " + name;
        if (part.back() == L'.' || part.back() == L' ')
            return L"trailing dot or space in " + name;
        if (ReservedDeviceName(part))
            return L"device name " + part;
        if (++depth > 16)
            return L"deeper than 16 levels: " + name;
        out += (out.empty() ? L"" : L"\\") + part;
    }
    if (name[0] == L'/' || name[0] == L'\\')
        return L"absolute path " + name;
    *rel = out;
    return L"";
}

SessionReceiver::~SessionReceiver()
{
    if (file_) {  // half-received: does not stay
        CloseHandle((HANDLE)file_);
        DeleteFileW(current_.c_str());
    }
}

bool SessionReceiver::Fail(std::wstring* error, const std::wstring& why)
{
    *error = L"the micro-VM's session was refused: " + why;
    return false;
}

bool SessionReceiver::Begin(const std::string& payload, std::wstring* error)
{
    if (file_ && left_)
        return Fail(error, L"a new file before the previous one was complete");
    if (file_) {
        CloseHandle((HANDLE)file_);
        file_ = nullptr;
    }
    if (payload.size() < 10)
        return Fail(error, L"malformed file header");
    uint64_t size = 0;
    memcpy(&size, payload.data(), 8);
    const uint16_t nameLen = (uint16_t)((uint8_t)payload[8] | ((uint8_t)payload[9] << 8));
    if ((size_t)nameLen + 10 != payload.size())
        return Fail(error, L"malformed file header");
    std::wstring rel;
    const std::wstring why = CheckSessionName(payload.substr(10), &rel);
    if (!why.empty())
        return Fail(error, why);
    if (size > kMaxFile)
        return Fail(error, rel + L" is larger than 4 GB");
    if (++files_ > kMaxFiles)
        return Fail(error, L"more than 200,000 files");
    if (total_ + size > kMaxTotal)
        return Fail(error, L"more than 16 GB");
    total_ += size;
    // the folders on the way: created here or already plain folders - never links
    std::wstring dir = root_;
    for (size_t p = rel.find(L'\\'); p != std::wstring::npos; p = rel.find(L'\\', p + 1)) {
        dir = root_ + L"\\" + rel.substr(0, p);
        if (!CreateDirectoryW(dir.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS)
            return Fail(error, L"cannot create " + dir);
        const DWORD a = GetFileAttributesW(dir.c_str());
        if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY) || (a & FILE_ATTRIBUTE_REPARSE_POINT))
            return Fail(error, dir + L" is not a plain folder");
    }
    current_ = root_ + L"\\" + rel;
    HANDLE h = CreateFileW(current_.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return Fail(error, GetLastError() == ERROR_FILE_EXISTS ? rel + L" exists already (nothing is replaced)" : L"cannot create " + rel);
    file_ = h;
    left_ = size;
    return true;
}

bool SessionReceiver::Data(const char* p, size_t n, std::wstring* error)
{
    if (!file_ || n > left_)
        return Fail(error, L"file data beyond the announced size");
    DWORD w = 0;
    if (!WriteFile((HANDLE)file_, p, (DWORD)n, &w, nullptr) || w != n)
        return Fail(error, L"cannot write " + current_);
    left_ -= n;
    return true;
}

bool SessionReceiver::Finish(std::wstring* error)
{
    if (file_ && left_)
        return Fail(error, L"the last file is incomplete");
    if (file_) {
        CloseHandle((HANDLE)file_);
        file_ = nullptr;
    }
    return true;
}
