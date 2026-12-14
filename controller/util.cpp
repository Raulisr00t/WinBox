// util.cpp
#include "util.h"
#include <bcrypt.h>
#include <stdio.h>

#pragma comment(lib, "bcrypt.lib")

std::string Utf8(const std::wstring& w)
{
    if (w.empty())
        return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

std::wstring WideFromUtf8(const std::string& s)
{
    if (s.empty())
        return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
    return w;
}

std::wstring Widen(const char* s)
{
    std::wstring w;
    if (s)
        while (*s)
            w += (wchar_t)(unsigned char)*s++;
    return w;
}

std::string JsonStr(const std::wstring& w)
{
    std::string in = Utf8(w), out = "\"";
    for (unsigned char c : in) {
        switch (c) {
        case '"':  out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                char b[8];
                snprintf(b, sizeof(b), "\\u%04x", c);
                out += b;
            } else {
                out += (char)c;
            }
        }
    }
    return out + "\"";
}

std::string JsonStrA(const char* s) { return JsonStr(Widen(s)); }

std::wstring HtmlEscape(const std::wstring& s)
{
    std::wstring o;
    o.reserve(s.size());
    for (wchar_t c : s) {
        switch (c) {
        case L'<': o += L"&lt;"; break;
        case L'>': o += L"&gt;"; break;
        case L'&': o += L"&amp;"; break;
        case L'"': o += L"&quot;"; break;
        default:   o += c;
        }
    }
    return o;
}

std::wstring Win32Error(DWORD e)
{
    wchar_t* msg = nullptr;
    FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                   nullptr, e, 0, (LPWSTR)&msg, 0, nullptr);
    std::wstring s = std::to_wstring(e) + L": " + (msg ? msg : L"unknown error");
    if (msg)
        LocalFree(msg);
    while (!s.empty() && (s.back() == L'\n' || s.back() == L'\r'))
        s.pop_back();
    return s;
}

std::wstring RandomHex(size_t bytes)
{
    std::vector<BYTE> raw(bytes);
    if (!BCRYPT_SUCCESS(BCryptGenRandom(nullptr, raw.data(), (ULONG)raw.size(), BCRYPT_USE_SYSTEM_PREFERRED_RNG)))
        return {};
    std::wstring s;
    wchar_t hex[3];
    for (BYTE b : raw) {
        swprintf_s(hex, L"%02x", b);
        s += hex;
    }
    return s;
}

std::wstring RandomLetters(size_t count)
{
    std::vector<BYTE> raw(count);
    BCryptGenRandom(nullptr, raw.data(), (ULONG)raw.size(), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    std::wstring s;
    for (BYTE b : raw)
        s += (wchar_t)(L'a' + b % 26);
    return s;
}

namespace {

struct Sha {
    BCRYPT_ALG_HANDLE  alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    bool ok = false;
    Sha()
    {
        ok = BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) &&
             BCRYPT_SUCCESS(BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0));
    }
    ~Sha()
    {
        if (hash) BCryptDestroyHash(hash);
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    }
    void Add(const void* p, size_t n)
    {
        if (ok && n)
            ok = BCRYPT_SUCCESS(BCryptHashData(hash, (PUCHAR)p, (ULONG)n, 0));
    }
    std::wstring Hex()
    {
        BYTE d[32];
        if (!ok || !BCRYPT_SUCCESS(BCryptFinishHash(hash, d, sizeof(d), 0)))
            return {};
        std::wstring s;
        wchar_t hex[3];
        for (BYTE b : d) {
            swprintf_s(hex, L"%02x", b);
            s += hex;
        }
        return s;
    }
};

}  // namespace

std::wstring Sha256(const void* data, size_t size)
{
    Sha s;
    s.Add(data, size);
    return s.Hex();
}

std::wstring Sha256File(const std::wstring& path, uint64_t* size)
{
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (f == INVALID_HANDLE_VALUE)
        return {};
    Sha s;
    std::vector<BYTE> buf(1 << 20);
    uint64_t total = 0;
    DWORD n = 0;
    while (ReadFile(f, buf.data(), (DWORD)buf.size(), &n, nullptr) && n) {
        s.Add(buf.data(), n);
        total += n;
    }
    CloseHandle(f);
    if (size)
        *size = total;
    return s.Hex();
}

std::wstring ProcessName(DWORD pid)
{
    std::wstring name = L"?";
    if (HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)) {
        wchar_t path[MAX_PATH];
        DWORD size = MAX_PATH;
        if (QueryFullProcessImageNameW(h, 0, path, &size))
            name = BaseName(path);
        CloseHandle(h);
    }
    return name;
}

std::wstring FullPath(const std::wstring& p)
{
    wchar_t buf[MAX_PATH * 2];
    DWORD n = GetFullPathNameW(p.c_str(), _countof(buf), buf, nullptr);
    std::wstring s = (n && n < _countof(buf)) ? buf : p;
    while (s.size() > 3 && (s.back() == L'\\' || s.back() == L'/'))
        s.pop_back();
    return s;
}

std::wstring DirName(const std::wstring& p)
{
    size_t s = p.find_last_of(L"\\/");
    return s == std::wstring::npos ? L"." : p.substr(0, s);
}

std::wstring BaseName(const std::wstring& p)
{
    size_t s = p.find_last_of(L"\\/");
    return s == std::wstring::npos ? p : p.substr(s + 1);
}

bool StartsWithI(const std::wstring& s, const std::wstring& prefix)
{
    return s.size() >= prefix.size() && _wcsnicmp(s.c_str(), prefix.c_str(), prefix.size()) == 0;
}

bool CreateDirs(const std::wstring& dir)
{
    for (size_t pos = 3; (pos = dir.find(L'\\', pos + 1)) != std::wstring::npos;)
        CreateDirectoryW(dir.substr(0, pos).c_str(), nullptr);
    return CreateDirectoryW(dir.c_str(), nullptr) || GetLastError() == ERROR_ALREADY_EXISTS;
}

bool WriteWholeFile(const std::wstring& path, const void* data, size_t size)
{
    HANDLE f = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE)
        return false;
    const BYTE* p = (const BYTE*)data;
    bool ok = true;
    while (size && ok) {
        DWORD chunk = size > (1u << 30) ? (1u << 30) : (DWORD)size, w = 0;
        ok = WriteFile(f, p, chunk, &w, nullptr) && w == chunk;
        p += chunk;
        size -= chunk;
    }
    CloseHandle(f);
    return ok;
}

bool ReadWholeFile(const std::wstring& path, std::string* out)
{
    // files still open for writing (the live events.jsonl) can be read too
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE)
        return false;
    LARGE_INTEGER size{};
    GetFileSizeEx(f, &size);
    out->resize((size_t)size.QuadPart);
    DWORD n = 0;
    const bool ok = out->empty() || (ReadFile(f, out->data(), (DWORD)out->size(), &n, nullptr) && n == out->size());
    CloseHandle(f);
    return ok;
}

namespace {
void DeleteTreeLong(const std::wstring& dir);
}

// Sessions hold paths far beyond MAX_PATH (the program's AppContainer profile, deep fs\ trees):
// everything below is deleted through \\?\ extended-length paths.
void DeleteTree(const std::wstring& dir)
{
    std::wstring d = dir;
    if (d.size() >= 3 && d[1] == L':' && d[2] == L'\\')
        d = L"\\\\?\\" + d;
    else if (d.rfind(L"\\\\", 0) == 0 && d.rfind(L"\\\\?\\", 0) != 0)
        d = L"\\\\?\\UNC\\" + d.substr(2);
    DeleteTreeLong(d);
}

namespace {
void DeleteTreeLong(const std::wstring& dir)
{
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            const std::wstring name = fd.cFileName;
            if (name == L"." || name == L"..")
                continue;
            const std::wstring full = dir + L"\\" + name;
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                DeleteTreeLong(full);
            } else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                RemoveDirectoryW(full.c_str());  // junction: remove the link, never its target
            } else {
                SetFileAttributesW(full.c_str(), FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(full.c_str());
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    SetFileAttributesW(dir.c_str(), FILE_ATTRIBUTE_NORMAL);
    RemoveDirectoryW(dir.c_str());
}
}  // namespace

// ---------------------------------------------------------------- AccessGrants

bool AccessGrants::Apply(const std::wstring& path, SE_OBJECT_TYPE type, DWORD rights, DWORD inheritance, ACCESS_MODE mode)
{
    PACL oldDacl = nullptr, newDacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    bool ok = false;
    if (GetNamedSecurityInfoW(path.c_str(), type, DACL_SECURITY_INFORMATION, nullptr, nullptr, &oldDacl, nullptr, &sd) ==
        ERROR_SUCCESS) {
        EXPLICIT_ACCESSW ea{};
        ea.grfAccessPermissions = rights;
        ea.grfAccessMode = mode;
        ea.grfInheritance = inheritance;
        ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
        ea.Trustee.ptstrName = (LPWSTR)sid_;
        if (SetEntriesInAclW(1, &ea, oldDacl, &newDacl) == ERROR_SUCCESS)
            ok = SetNamedSecurityInfoW((LPWSTR)path.c_str(), type, DACL_SECURITY_INFORMATION, nullptr, nullptr, newDacl,
                                       nullptr) == ERROR_SUCCESS;
    }
    if (newDacl)
        LocalFree(newDacl);
    if (sd)
        LocalFree(sd);
    return ok;
}

bool AccessGrants::Read(const std::wstring& file)
{
    if (!Apply(file, SE_FILE_OBJECT, GENERIC_READ | GENERIC_EXECUTE, NO_INHERITANCE, GRANT_ACCESS))
        return false;
    grants_.push_back({file, SE_FILE_OBJECT});
    return true;
}

bool AccessGrants::Write(const std::wstring& dir)
{
    if (!Apply(dir, SE_FILE_OBJECT, GENERIC_ALL, SUB_CONTAINERS_AND_OBJECTS_INHERIT, GRANT_ACCESS))
        return false;
    grants_.push_back({dir, SE_FILE_OBJECT});
    return true;
}

bool AccessGrants::Key(const std::wstring& path)
{
    if (!Apply(path, SE_REGISTRY_KEY, KEY_ALL_ACCESS, SUB_CONTAINERS_AND_OBJECTS_INHERIT, GRANT_ACCESS))
        return false;
    grants_.push_back({path, SE_REGISTRY_KEY});
    return true;
}

void AccessGrants::RevokeAll()
{
    // REVOKE_ACCESS removes every ACE for the SID, including the inherited copies on children
    // once the parent's ACL is re-propagated by SetNamedSecurityInfo.
    for (auto it = grants_.rbegin(); it != grants_.rend(); ++it)
        Apply(it->path, it->type, 0, NO_INHERITANCE, REVOKE_ACCESS);
    grants_.clear();
}
