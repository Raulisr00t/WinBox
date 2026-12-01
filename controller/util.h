// util.h - small helpers shared by the controller sources.
#pragma once
#include <windows.h>
#include <aclapi.h>
#include <stdint.h>
#include <string>
#include <vector>

std::string  Utf8(const std::wstring& w);
std::wstring WideFromUtf8(const std::string& s);
std::wstring Widen(const char* s);                 // ASCII / Latin-1 -> UTF-16
std::string  JsonStr(const std::wstring& w);       // quoted, escaped JSON string
std::string  JsonStrA(const char* s);              // same for ASCII
std::wstring HtmlEscape(const std::wstring& s);
std::wstring Win32Error(DWORD e);

std::wstring RandomHex(size_t bytes);              // cryptographically random, lower-case hex
std::wstring RandomLetters(size_t count);          // a..z

// SHA-256 as lower-case hex; empty on failure.
std::wstring Sha256(const void* data, size_t size);
std::wstring Sha256File(const std::wstring& path, uint64_t* size = nullptr);

std::wstring ProcessName(DWORD pid);
std::wstring FullPath(const std::wstring& p);
std::wstring DirName(const std::wstring& p);
std::wstring BaseName(const std::wstring& p);
bool         StartsWithI(const std::wstring& s, const std::wstring& prefix);
bool         CreateDirs(const std::wstring& dir);     // creates every missing level
bool         WriteWholeFile(const std::wstring& path, const void* data, size_t size);
bool         ReadWholeFile(const std::wstring& path, std::string* out);
void         DeleteTree(const std::wstring& dir);     // recursive delete (no reparse-point traversal)

// Access grants for one AppContainer SID, revoked again by RevokeAll(). Grants name the
// container's own SID (not ALL APPLICATION PACKAGES), so no other app on the machine gains
// access, and nothing is left behind on the files after the run.
class AccessGrants {
public:
    explicit AccessGrants(PSID sid) : sid_(sid) {}
    ~AccessGrants() { RevokeAll(); }
    bool Read(const std::wstring& file);                  // read + execute, this object only
    bool Write(const std::wstring& dir);                  // full control, inherited
    bool Key(const std::wstring& setNamedSecurityPath);   // registry, full control, inherited
    void RevokeAll();

private:
    struct Grant {
        std::wstring   path;
        SE_OBJECT_TYPE type;
    };
    bool Apply(const std::wstring& path, SE_OBJECT_TYPE type, DWORD rights, DWORD inheritance, ACCESS_MODE mode);
    PSID               sid_;
    std::vector<Grant> grants_;
};
