// screens.h - what the sample showed on screen: ransom notes, fake error dialogs, phishing windows.
//
// The sample runs on WinBox's private desktop, which is never shown, so the screen itself cannot
// be copied (an undisplayed desktop is not rendered). Instead a thread joins that desktop and
// draws every visible top-level window with PrintWindow, in z-order, onto one picture of the
// screen. A picture is taken when the visible windows (titles, positions) change - after a short
// settle - and every 15 s while windows are open; identical pictures are dropped; at most 60.
// Saved as screenshots\NNNN.png (Windows' WIC encoder); the report shows them as a filmstrip.
#pragma once
#include <windows.h>
#include <atomic>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

struct Screenshot {
    uint64_t                  ms = 0;   // since the recording started
    std::wstring              file;     // relative to the session: screenshots\0001.png
    std::vector<std::wstring> windows;  // visible window titles, top first
};

class ScreenRecorder {
public:
    ~ScreenRecorder() { Stop(); }
    bool Start(HDESK desktop, const std::wstring& sessionDir);
    void Stop();
    std::vector<Screenshot> Shots();

    static constexpr size_t kMaxShots = 60;

private:
    void Loop();
    bool Capture(const std::vector<HWND>& windows, std::vector<BYTE>* pixels, int* w, int* h);

    HDESK desk_ = nullptr;
    std::wstring dir_;
    std::thread thread_;
    std::atomic<bool> stop_{false}, done_{false};
    std::mutex mu_;
    std::vector<Screenshot> shots_;
    uint64_t start_ = 0;
};

// PNG from 32-bit BGRA pixels (top-down), through WIC. Exposed for the self-test.
bool WritePng(const std::wstring& path, const BYTE* bgra, int width, int height);
