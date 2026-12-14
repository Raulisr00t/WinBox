// hosts.cpp - documents, scripts and shortcuts as samples: which program opens them.
//
//   .exe .com .scr            run directly
//   .bat .cmd                 cmd.exe /c
//   .ps1                      powershell.exe -NoProfile -ExecutionPolicy Bypass -File
//   .vbs .vbe .js .jse .wsf   wscript.exe
//   .hta                      mshta.exe
//   .msi                      msiexec.exe /i
//   .chm                      hh.exe
//   .dll .cpl .ocx            rundll32.exe <dll>,<export> (ordinal #1), with the
//                             32-bit rundll32 for a 32-bit DLL
//   .lnk                      its target and arguments (what double-clicking it would run)
//   Office / PDF documents    the real application when it is installed (App Paths): Word, Excel,
//                             PowerPoint, OneNote, Publisher, Visio, Acrobat / Acrobat Reader - what
//                             a victim's PC opens them with, whatever the default app happens to be
//   anything else             the program associated with the extension ("open" verb)
#include "hosts.h"
#include "util.h"
#include <windows.h>
#include <shlwapi.h>
#include <shlobj.h>
#include <shellapi.h>

#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "shell32.lib")

namespace {

std::wstring Sys(const wchar_t* exe, bool wow64 = false)
{
    wchar_t dir[MAX_PATH];
    if (wow64)
        GetSystemWow64DirectoryW(dir, MAX_PATH);
    else
        GetSystemDirectoryW(dir, MAX_PATH);
    return std::wstring(dir) + L"\\" + exe;
}

// An application's path from App Paths (per-user installs, then both machine views), "" if not installed.
std::wstring AppPath(const wchar_t* exe)
{
    const std::pair<HKEY, REGSAM> where[] = {{HKEY_CURRENT_USER, 0}, {HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY}, {HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY}};
    for (const auto& [root, view] : where) {
        wchar_t path[MAX_PATH] = L"";
        DWORD size = sizeof(path);
        const std::wstring key = std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\") + exe;
        if (RegGetValueW(root, key.c_str(), nullptr, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | view, nullptr, path, &size) == ERROR_SUCCESS) {
            std::wstring p = path;
            if (p.size() > 1 && p.front() == L'"')
                p = p.substr(1, p.find(L'"', 1) - 1);
            if (GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES)
                return p;
        }
    }
    return {};
}

// The real application for an Office / PDF document, "" if none is installed.
std::wstring DocumentApplication(const std::wstring& ext)
{
    struct Map { const wchar_t* exts; const wchar_t* apps[2]; };
    static const Map kMap[] = {
        {L".doc.docx.docm.dot.dotx.dotm.rtf.odt.", {L"WINWORD.EXE"}},
        {L".xls.xlsx.xlsm.xlsb.xlt.xltx.xltm.xla.xlam.ods.slk.iqy.", {L"EXCEL.EXE"}},
        {L".ppt.pptx.pptm.pps.ppsx.ppsm.pot.potx.potm.ppam.odp.", {L"POWERPNT.EXE"}},
        {L".one.onepkg.", {L"ONENOTE.EXE"}},
        {L".pub.", {L"MSPUB.EXE"}},
        {L".vsd.vsdx.vsdm.vss.vst.", {L"VISIO.EXE"}},
        {L".pdf.", {L"Acrobat.exe", L"AcroRd32.exe"}},
    };
    const std::wstring key = ext + L".";
    for (const auto& m : kMap)
        if (wcsstr(m.exts, key.c_str()))
            for (const wchar_t* app : m.apps)
                if (app)
                    if (std::wstring p = AppPath(app); !p.empty())
                        return p;
    return {};
}

std::wstring Ext(const std::wstring& path)
{
    const size_t dot = path.rfind(L'.'), slash = path.find_last_of(L"\\/");
    if (dot == std::wstring::npos || (slash != std::wstring::npos && dot < slash))
        return L"";
    std::wstring e = path.substr(dot);
    for (wchar_t& c : e)
        c = (wchar_t)towlower(c);
    return e;
}

bool Is32BitImage(const std::wstring& path)
{
    std::string head;
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE)
        return false;
    BYTE b[0x400];
    DWORD n = 0;
    ReadFile(f, b, sizeof(b), &n, nullptr);
    CloseHandle(f);
    if (n < 0x40)
        return false;
    const DWORD lfanew = *(DWORD*)(b + 0x3C);
    return lfanew + 6 <= n && *(WORD*)(b + lfanew + 4) == IMAGE_FILE_MACHINE_I386;
}

std::vector<std::wstring> SplitArgs(const std::wstring& cmd)
{
    std::vector<std::wstring> out;
    int argc = 0;
    if (LPWSTR* argv = CommandLineToArgvW(cmd.c_str(), &argc)) {
        for (int i = 0; i < argc; ++i)
            out.push_back(argv[i]);
        LocalFree(argv);
    }
    return out;
}

}  // namespace

bool HostFor(const std::wstring& file, const std::wstring& dllExport, HostPlan* plan, std::wstring* error)
{
    const std::wstring e = Ext(file);
    plan->host.clear();
    plan->args.clear();
    if (e == L".exe" || e == L".com" || e == L".scr" || e.empty())
        return true;  // runs as it is
    auto use = [&](const std::wstring& host, std::initializer_list<std::wstring> before, std::initializer_list<std::wstring> after = {}) {
        plan->host = host;
        plan->args.assign(before);
        plan->args.push_back(file);
        plan->args.insert(plan->args.end(), after);
        plan->how = BaseName(host);
        return true;
    };
    if (e == L".bat" || e == L".cmd")
        return use(Sys(L"cmd.exe"), {L"/c"});
    if (e == L".ps1")
        return use(Sys(L"WindowsPowerShell\\v1.0\\powershell.exe"), {L"-NoProfile", L"-ExecutionPolicy", L"Bypass", L"-File"});
    if (e == L".vbs" || e == L".vbe" || e == L".js" || e == L".jse" || e == L".wsf")
        return use(Sys(L"wscript.exe"), {});
    if (e == L".hta")
        return use(Sys(L"mshta.exe"), {});
    if (e == L".msi")
        return use(Sys(L"msiexec.exe"), {L"/i"});
    if (e == L".chm") {
        wchar_t win[MAX_PATH];
        GetWindowsDirectoryW(win, MAX_PATH);
        return use(std::wstring(win) + L"\\hh.exe", {});
    }
    if (e == L".dll" || e == L".cpl" || e == L".ocx") {
        // rundll32 takes "<dll>,<export>" as one argument
        plan->host = Sys(L"rundll32.exe", Is32BitImage(file));
        plan->args = {file + L"," + (dllExport.empty() ? std::wstring(L"#1") : dllExport)};
        plan->how = L"rundll32.exe (" + (dllExport.empty() ? std::wstring(L"#1") : dllExport) + L")";
        return true;
    }
    if (e == L".lnk") {
        bool ok = false;
        if (SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED))) {
            IShellLinkW* link = nullptr;
            IPersistFile* pf = nullptr;
            if (SUCCEEDED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&link))) &&
                SUCCEEDED(link->QueryInterface(IID_PPV_ARGS(&pf))) && SUCCEEDED(pf->Load(file.c_str(), STGM_READ))) {
                wchar_t target[MAX_PATH] = L"", args[INFOTIPSIZE] = L"";
                link->GetPath(target, MAX_PATH, nullptr, SLGP_RAWPATH);
                link->GetArguments(args, _countof(args));
                wchar_t expanded[MAX_PATH];
                ExpandEnvironmentStringsW(target, expanded, MAX_PATH);
                if (expanded[0]) {
                    plan->host = expanded;
                    plan->args = SplitArgs(std::wstring(L"x ") + args);
                    if (!plan->args.empty())
                        plan->args.erase(plan->args.begin());
                    plan->how = L"shortcut -> " + BaseName(plan->host) + (args[0] ? L" " + std::wstring(args) : L"");
                    ok = true;
                }
            }
            if (pf) pf->Release();
            if (link) link->Release();
            CoUninitialize();
        }
        if (!ok)
            *error = L"the shortcut could not be resolved";
        return ok;
    }
    // documents: the application malware targets, when it is installed
    if (const std::wstring app = DocumentApplication(e); !app.empty()) {
        plan->host = app;
        plan->args = {file};
        plan->how = L"opened with " + BaseName(app);
        return true;
    }
    // the associated program, as Explorer would start it
    wchar_t command[2048];
    DWORD n = _countof(command);
    if (FAILED(AssocQueryStringW(ASSOCF_NOTRUNCATE, ASSOCSTR_COMMAND, e.c_str(), L"open", command, &n)) || !command[0]) {
        *error = L"no program is associated with " + e + L" on this machine";
        return false;
    }
    std::wstring tpl = command;
    bool placed = false;
    for (const wchar_t* ph : {L"%1", L"%L", L"%l"})
        for (size_t p; (p = tpl.find(ph)) != std::wstring::npos;) {
            tpl.replace(p, 2, file);
            placed = true;
        }
    for (size_t p; (p = tpl.find(L'%')) != std::wstring::npos && p + 1 < tpl.size();)  // %* %u ... : nothing to pass
        tpl.erase(p, 2);
    std::vector<std::wstring> parts = SplitArgs(tpl);
    if (parts.empty()) {
        *error = L"the association for " + e + L" has no command";
        return false;
    }
    wchar_t host[MAX_PATH];
    ExpandEnvironmentStringsW(parts[0].c_str(), host, MAX_PATH);
    plan->host = host;
    plan->args.assign(parts.begin() + 1, parts.end());
    if (!placed)
        plan->args.push_back(file);
    plan->how = L"opened with " + BaseName(plan->host);
    if (plan->host.find(L"\\WindowsApps\\") != std::wstring::npos) {
        *error = L"the program for " + e + L" is a Store app (" + BaseName(plan->host) + L"), which cannot run inside the sandbox";
        return false;
    }
    return true;
}
