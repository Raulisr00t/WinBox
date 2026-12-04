// wb_view.h - the "clean machine" view of the real file system a sandboxed program gets.
//
// Shared by the sensor (which hides real files from listings, opens and attribute queries
// inside the program) and the controller (which lists folders the container may not list
// itself), so both enforce exactly the same rule:
//
//   real Windows       C:\Windows, Program Files, ProgramData           as they are
//   C:\                only the standard Windows folders
//   C:\Users           the current user and Public
//   user profile       the standard, empty folders (Desktop, Documents, Downloads, ...)
//   Public             the standard, empty folders
//   everything else    under the profile / Public: empty;  elsewhere: does not exist
//   exceptions         the sample's working folder, the program's own folder (installed software), the
//                      AppContainer's profile folder and WinBox's own folder are shown as they are
//
// Header-only, no heap, no STL: usable inside detours.
#pragma once
#include <windows.h>
#include <wchar.h>

#define WB_VIEW_PATH 260

#pragma pack(push, 8)
struct WbViewRoots {           // all lower-case, no trailing backslash (drive root: "c:\")
    wchar_t sysRoot[8];
    wchar_t windows[WB_VIEW_PATH];
    wchar_t programData[WB_VIEW_PATH];
    wchar_t programFiles[WB_VIEW_PATH];
    wchar_t programFiles86[WB_VIEW_PATH];
    wchar_t users[WB_VIEW_PATH];
    wchar_t profile[WB_VIEW_PATH];
    wchar_t publicDir[WB_VIEW_PATH];
    wchar_t exempt[4][WB_VIEW_PATH];  // working folder, program folder, AppContainer folder, WinBox's own folder
};
#pragma pack(pop)

enum WbView { WB_VIEW_REAL = 0, WB_VIEW_FILTER = 1, WB_VIEW_EMPTY = 2, WB_VIEW_HIDDEN = 3 };

inline void WbViewLower(const wchar_t* in, wchar_t* out, size_t cch)
{
    size_t n = 0;
    for (; in && in[n] && n + 1 < cch; ++n)
        out[n] = (wchar_t)towlower(in[n]);
    out[n] = 0;
    while (n > 3 && out[n - 1] == L'\\')
        out[--n] = 0;
}

// Fills the roots from this process's environment (controller side).
inline void WbViewInit(WbViewRoots* r, const wchar_t* exempt0, const wchar_t* exempt1, const wchar_t* exempt2,
                       const wchar_t* exempt3)
{
    memset(r, 0, sizeof(*r));
    wchar_t b[WB_VIEW_PATH];
    auto env = [&](const wchar_t* name, wchar_t* out) {
        b[0] = 0;
        GetEnvironmentVariableW(name, b, WB_VIEW_PATH);
        WbViewLower(b, out, WB_VIEW_PATH);
    };
    env(L"SystemRoot", r->windows);
    env(L"ProgramData", r->programData);
    env(L"ProgramW6432", r->programFiles);
    if (!r->programFiles[0])
        env(L"ProgramFiles", r->programFiles);
    env(L"ProgramFiles(x86)", r->programFiles86);
    env(L"USERPROFILE", r->profile);
    env(L"PUBLIC", r->publicDir);
    wcsncpy_s(r->users, r->profile, _TRUNCATE);
    if (wchar_t* s = wcsrchr(r->users, L'\\'))
        *s = 0;
    wchar_t drive[8] = L"";
    GetEnvironmentVariableW(L"SystemDrive", drive, 8);
    _snwprintf_s(r->sysRoot, _TRUNCATE, L"%c:\\", (wchar_t)towlower(drive[0] ? drive[0] : L'c'));
    const wchar_t* ex[4] = {exempt0, exempt1, exempt2, exempt3};
    for (int i = 0; i < 4; ++i)
        WbViewLower(ex[i], r->exempt[i], WB_VIEW_PATH);
}

// path == root, or path lies below root
inline bool WbViewUnder(const wchar_t* path, const wchar_t* root)
{
    const size_t n = wcslen(root);
    if (!n || wcsncmp(path, root, n) != 0)
        return false;
    return path[n] == 0 || path[n] == L'\\' || root[n - 1] == L'\\';
}

// If `dir` is a strict ancestor of `path`, copies the next component of `path` into `child`.
inline bool WbViewChildToward(const wchar_t* dir, const wchar_t* path, wchar_t* child, size_t cch)
{
    const size_t n = wcslen(dir);
    if (!n || !path[0] || wcsncmp(path, dir, n) != 0)
        return false;
    const wchar_t* rest = path + n;
    if (dir[n - 1] != L'\\') {
        if (*rest != L'\\')
            return false;
        ++rest;
    }
    if (!*rest)
        return false;
    size_t k = 0;
    while (rest[k] && rest[k] != L'\\' && k + 1 < cch) {
        child[k] = rest[k];
        ++k;
    }
    child[k] = 0;
    return k > 0;
}

inline bool WbViewInList(const wchar_t* name, const wchar_t* const* list)
{
    for (; *list; ++list)
        if (wcscmp(name, *list) == 0)
            return true;
    return false;
}

// Policy for a real directory (dir: lower-case, no trailing backslash except a drive root).
// *allow receives the static list of visible names for WB_VIEW_FILTER (may be empty).
inline WbView WbViewDir(const WbViewRoots& r, const wchar_t* dir, const wchar_t* const** allow)
{
    static const wchar_t* const kNone[] = {nullptr};
    static const wchar_t* const kRoot[] = {L"program files", L"program files (x86)", L"programdata", L"users", L"windows",
                                           L"perflogs", L"$recycle.bin", L"documents and settings", L"recovery",
                                           L"system volume information", L"pagefile.sys", L"swapfile.sys",
                                           L"hiberfil.sys", L"dumpstack.log.tmp", nullptr};
    static const wchar_t* const kUsers[] = {L"public", L"default", L"default user", L"all users", L"desktop.ini", nullptr};
    static const wchar_t* const kProfile[] = {L"appdata", L"contacts", L"desktop", L"documents", L"downloads",
                                              L"favorites", L"links", L"music", L"pictures", L"saved games",
                                              L"searches", L"videos", L"ntuser.dat", L"ntuser.ini", nullptr};
    static const wchar_t* const kAppData[] = {L"local", L"locallow", L"roaming", nullptr};
    static const wchar_t* const kLocal[] = {L"microsoft", L"packages", L"temp", nullptr};
    static const wchar_t* const kRoaming[] = {L"microsoft", nullptr};
    static const wchar_t* const kPublic[] = {L"desktop", L"documents", L"downloads", L"music", L"pictures", L"videos",
                                             L"libraries", L"accountpictures", L"desktop.ini", nullptr};
    *allow = kNone;
    for (const auto& e : r.exempt)
        if (e[0] && WbViewUnder(dir, e))
            return WB_VIEW_REAL;
    if (WbViewUnder(dir, r.windows) || WbViewUnder(dir, r.programData) || WbViewUnder(dir, r.programFiles) ||
        WbViewUnder(dir, r.programFiles86))
        return WB_VIEW_REAL;
    wchar_t sub[WB_VIEW_PATH];
    auto is = [&](const wchar_t* base, const wchar_t* tail) {
        _snwprintf_s(sub, _TRUNCATE, L"%ls%ls", base, tail);
        return wcscmp(dir, sub) == 0;
    };
    if (wcscmp(dir, r.sysRoot) == 0)
        return *allow = kRoot, WB_VIEW_FILTER;
    if (r.users[0] && wcscmp(dir, r.users) == 0)
        return *allow = kUsers, WB_VIEW_FILTER;  // + the user's own folder (see WbViewVisible)
    if (r.profile[0] && wcscmp(dir, r.profile) == 0)
        return *allow = kProfile, WB_VIEW_FILTER;
    if (r.profile[0] && is(r.profile, L"\\appdata"))
        return *allow = kAppData, WB_VIEW_FILTER;
    if (r.profile[0] && is(r.profile, L"\\appdata\\local"))
        return *allow = kLocal, WB_VIEW_FILTER;
    if (r.profile[0] && is(r.profile, L"\\appdata\\roaming"))
        return *allow = kRoaming, WB_VIEW_FILTER;
    if (r.publicDir[0] && wcscmp(dir, r.publicDir) == 0)
        return *allow = kPublic, WB_VIEW_FILTER;
    // ancestors of an exempt folder (e.g. %TEMP% above the working folder) show the way to it
    wchar_t child[WB_VIEW_PATH];
    for (const auto& e : r.exempt)
        if (e[0] && WbViewChildToward(dir, e, child, WB_VIEW_PATH))
            return WB_VIEW_FILTER;
    if ((r.profile[0] && WbViewUnder(dir, r.profile)) || (r.publicDir[0] && WbViewUnder(dir, r.publicDir)))
        return WB_VIEW_EMPTY;
    return WB_VIEW_HIDDEN;
}

// Is the real entry `name` of real directory `dir` visible to the program? (lower-case both)
// listing: for directory listings - WinBox's own folder (exempt[3]) must be reachable for the
// loader, but the path leading to it is not shown.
inline bool WbViewVisible(const WbViewRoots& r, const wchar_t* dir, const wchar_t* name, bool listing = false)
{
    if ((name[0] == L'.' && name[1] == 0) || (name[0] == L'.' && name[1] == L'.' && name[2] == 0))
        return true;
    const wchar_t* const* allow;
    switch (WbViewDir(r, dir, &allow)) {
    case WB_VIEW_REAL:
        return true;
    case WB_VIEW_FILTER: {
        if (WbViewInList(name, allow))
            return true;
        wchar_t child[WB_VIEW_PATH];
        for (int i = 0; i < 4; ++i)
            if (r.exempt[i][0] && !(listing && i == 3) && WbViewChildToward(dir, r.exempt[i], child, WB_VIEW_PATH) &&
                wcscmp(child, name) == 0)
                return true;
        if (r.users[0] && wcscmp(dir, r.users) == 0) {  // the current user's own profile folder
            const wchar_t* leaf = wcsrchr(r.profile, L'\\');
            return leaf && wcscmp(leaf + 1, name) == 0;
        }
        return false;
    }
    default:
        return false;
    }
}

// Is the real object at `path` (lower-case "c:\a\b") visible? Every ancestor must be visible too.
inline bool WbViewPathVisible(const WbViewRoots& r, const wchar_t* path)
{
    wchar_t dir[WB_VIEW_PATH * 2];
    wcsncpy_s(dir, path, _TRUNCATE);
    size_t n = wcslen(dir);
    while (n > 3 && dir[n - 1] == L'\\')
        dir[--n] = 0;
    if (n <= 3)
        return true;  // a drive root
    // walk from the deepest component up; stop early at a folder shown as it really is
    for (;;) {
        wchar_t* slash = wcsrchr(dir, L'\\');
        if (!slash)
            return true;
        wchar_t name[WB_VIEW_PATH];
        wcsncpy_s(name, slash + 1, _TRUNCATE);
        if (slash - dir == 2)  // parent is the drive root "c:"
            slash[1] = 0;
        else
            *slash = 0;
        const wchar_t* const* allow;
        const WbView v = WbViewDir(r, dir, &allow);
        if (v == WB_VIEW_REAL)
            return true;  // its ancestors are standard folders or exempt paths
        if (!WbViewVisible(r, dir, name))
            return false;
        if (wcslen(dir) <= 3)
            return true;
    }
}
