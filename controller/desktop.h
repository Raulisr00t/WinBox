// desktop.h - the sample's own desktop, and a console window for it on the user's desktop.
//
// PrivateDesktop: a desktop "WinBox_<random>" on the interactive window station. The sandboxed
// tree's windows live there, so it cannot see or capture the user's screen, poll the user's
// keystrokes (GetAsyncKeyState reads 0 on a desktop that is not receiving input), enumerate or
// message the user's windows, or install global hooks on them. Ctrl+Alt+B switches between the
// user's desktop and the sandbox desktop; the controller always switches back at the end.
//
// ConsoleRelay: console programs on a private desktop would get their console window there too.
// Instead they run on a pseudoconsole (ConPTY), and a relay window on the user's desktop
// (winbox.exe --console-relay) shows its output and sends keyboard input back.
#pragma once
#include <windows.h>
#include <string>
#include <thread>
#include <functional>

class PrivateDesktop {
public:
    ~PrivateDesktop();
    // acSid: the AppContainer that must be able to use the desktop.
    bool Create(PSID acSid, std::wstring* error);
    const std::wstring& Path() const { return path_; }  // "WinSta0\WinBox_xxxxxxxx" for STARTUPINFO.lpDesktop
    void Show(bool sandbox);                            // switch the input desktop
    bool HotkeyReady() const { return hotkey_; }
    HDESK Handle() const { return desk_; }
    void Close();

private:
    void HotkeyLoop(HDESK on);
    HDESK        desk_ = nullptr, user_ = nullptr;
    std::wstring path_;
    bool         showing_ = false, hotkey_ = false;
    DWORD        threadIds_[2] = {};
    HANDLE       threads_[2] = {};
};

// Pseudoconsole for a console program plus the relay window that displays it.
class ConsoleRelay {
public:
    ~ConsoleRelay();
    // Creates the pseudoconsole and starts the relay window (title shown in it).
    bool Start(const std::wstring& winboxExe, const std::wstring& title, std::wstring* error);
    // Headless (the default): the pseudoconsole with no window; its output (escape sequences
    // removed) goes to logPath.
    bool StartHeadless(const std::wstring& logPath, std::wstring* error);
    HPCON Handle() const { return pc_; }
    void Finish();  // the program ended: close the pseudoconsole (the relay drains and waits for a key)

private:
    HPCON  pc_ = nullptr;
    HANDLE inRead_ = nullptr, inWrite_ = nullptr, outRead_ = nullptr, outWrite_ = nullptr;
    HANDLE sizeRead_ = nullptr, sizeWrite_ = nullptr;
    HANDLE relay_ = nullptr;
    std::thread resizer_;
    std::thread drain_;  // headless: console output -> log file
};

// winbox.exe --console-relay <in> <out> <size>: the relay window's main (handles are inherited).
int RunConsoleRelay(int argc, wchar_t** argv);
