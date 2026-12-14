// screens.cpp - see screens.h.
#include "screens.h"
#include "util.h"

#include <wincodec.h>
#include <stdio.h>

#pragma comment(lib, "windowscodecs.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")

bool WritePng(const std::wstring& path, const BYTE* bgra, int width, int height)
{
    IWICImagingFactory* f = nullptr;
    IWICStream* stream = nullptr;
    IWICBitmapEncoder* enc = nullptr;
    IWICBitmapFrameEncode* frame = nullptr;
    bool ok = SUCCEEDED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&f))) &&
              SUCCEEDED(f->CreateStream(&stream)) && SUCCEEDED(stream->InitializeFromFilename(path.c_str(), GENERIC_WRITE)) &&
              SUCCEEDED(f->CreateEncoder(GUID_ContainerFormatPng, nullptr, &enc)) && SUCCEEDED(enc->Initialize(stream, WICBitmapEncoderNoCache)) &&
              SUCCEEDED(enc->CreateNewFrame(&frame, nullptr)) && SUCCEEDED(frame->Initialize(nullptr)) &&
              SUCCEEDED(frame->SetSize(width, height));
    if (ok) {
        // PNG takes BGRA as it is; GDI leaves the alpha byte 0, so it is made opaque
        std::vector<BYTE> px(bgra, bgra + (size_t)width * height * 4);
        for (size_t i = 3; i < px.size(); i += 4)
            px[i] = 0xFF;
        WICPixelFormatGUID fmt = GUID_WICPixelFormat32bppBGRA;
        ok = SUCCEEDED(frame->SetPixelFormat(&fmt)) && IsEqualGUID(fmt, GUID_WICPixelFormat32bppBGRA) &&
             SUCCEEDED(frame->WritePixels(height, width * 4, (UINT)px.size(), px.data())) && SUCCEEDED(frame->Commit()) &&
             SUCCEEDED(enc->Commit());
    }
    if (frame) frame->Release();
    if (enc) enc->Release();
    if (stream) stream->Release();
    if (f) f->Release();
    if (!ok)
        DeleteFileW(path.c_str());
    return ok;
}

namespace {

struct Visible {
    HWND         hwnd;
    RECT         rect;
    std::wstring title;
};

BOOL CALLBACK Collect(HWND h, LPARAM p)
{
    auto* v = (std::vector<Visible>*)p;
    if (!IsWindowVisible(h) || IsIconic(h))
        return TRUE;
    const LONG_PTR ex = GetWindowLongPtrW(h, GWL_EXSTYLE);
    if (ex & WS_EX_TOOLWINDOW && !(ex & WS_EX_APPWINDOW) && GetWindowTextLengthW(h) == 0)
        return TRUE;  // invisible helpers
    RECT r{};
    GetWindowRect(h, &r);
    if (r.right - r.left < 8 || r.bottom - r.top < 8)
        return TRUE;
    wchar_t title[256] = L"";
    GetWindowTextW(h, title, _countof(title));
    v->push_back({h, r, title});
    return TRUE;
}

std::wstring Signature(const std::vector<Visible>& v)
{
    std::wstring s;
    for (const auto& w : v) {
        wchar_t b[96];
        swprintf_s(b, L"|%p %ld %ld %ld %ld ", (void*)w.hwnd, w.rect.left, w.rect.top, w.rect.right, w.rect.bottom);
        s += b + w.title;
    }
    return s;
}

// the window's picture is (almost) all black: nothing was painted
bool MostlyBlack(HDC dc, HBITMAP bmp, int w, int h)
{
    BITMAPINFO bi{};
    bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    std::vector<DWORD> px((size_t)w * h);
    if (!GetDIBits(dc, bmp, 0, h, px.data(), &bi, DIB_RGB_COLORS))
        return false;
    size_t black = 0;
    for (size_t i = 0; i < px.size(); i += 7)
        black += (px[i] & 0xFFFFFF) == 0;
    return black * 7 > px.size() * 9 / 10;
}

uint64_t Fnv(const std::vector<BYTE>& b)
{
    uint64_t h = 1469598103934665603ull;
    for (BYTE c : b)
        h = (h ^ c) * 1099511628211ull;
    return h;
}

}  // namespace

bool ScreenRecorder::Start(HDESK desktop, const std::wstring& sessionDir)
{
    if (!desktop)
        return false;
    desk_ = desktop;
    dir_ = sessionDir + L"\\screenshots";
    start_ = GetTickCount64();
    thread_ = std::thread([this] { Loop(); });
    return true;
}

void ScreenRecorder::Stop()
{
    stop_ = true;
    if (!thread_.joinable())
        return;
    // a window that hangs inside PrintWindow must not hold up the end of the analysis
    for (int i = 0; i < 30 && !done_; ++i)
        Sleep(100);
    if (done_)
        thread_.join();
    else
        thread_.detach();
}

std::vector<Screenshot> ScreenRecorder::Shots()
{
    std::lock_guard<std::mutex> l(mu_);
    return shots_;
}

bool ScreenRecorder::Capture(const std::vector<HWND>& windows, std::vector<BYTE>* pixels, int* w, int* h)
{
    *w = GetSystemMetrics(SM_CXSCREEN);
    *h = GetSystemMetrics(SM_CYSCREEN);
    if (*w <= 0 || *h <= 0)
        return false;
    HDC screen = GetDC(nullptr);
    HDC dc = CreateCompatibleDC(screen);
    BITMAPINFO bi{};
    bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
    bi.bmiHeader.biWidth = *w;
    bi.bmiHeader.biHeight = -*h;  // top-down
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    void* bits = nullptr;
    HBITMAP bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!bmp) {
        DeleteDC(dc);
        ReleaseDC(nullptr, screen);
        return false;
    }
    HGDIOBJ old = SelectObject(dc, bmp);
    RECT all{0, 0, *w, *h};
    HBRUSH bg = CreateSolidBrush(RGB(0, 84, 147));  // a plain desktop background
    FillRect(dc, &all, bg);
    DeleteObject(bg);
    // bottom-most first, so the top window ends up on top
    for (auto it = windows.rbegin(); it != windows.rend(); ++it) {
        RECT r{};
        GetWindowRect(*it, &r);
        const int ww = r.right - r.left, wh = r.bottom - r.top;
        if (ww <= 0 || wh <= 0 || ww > 16384 || wh > 16384 || IsHungAppWindow(*it))
            continue;  // a hung window would block PrintWindow
        HDC wdc = CreateCompatibleDC(screen);
        HBITMAP wb = CreateCompatibleBitmap(screen, ww, wh);
        HGDIOBJ wo = SelectObject(wdc, wb);
        // the window paints itself (WM_PRINT): works on a desktop the compositor never renders;
        // if that leaves it blank (DirectX content), the compositor's copy is tried
        if (!PrintWindow(*it, wdc, 0) || MostlyBlack(wdc, wb, ww, wh))
            PrintWindow(*it, wdc, PW_RENDERFULLCONTENT);
        // child controls (a dialog's text, edits, lists) are not always in the parent's picture:
        // each visible one paints itself on top, at its place in the window
        struct Ctx { HDC wdc; HDC screen; RECT parent; } ctx{wdc, screen, r};
        EnumChildWindows(*it, [](HWND c, LPARAM p) -> BOOL {
            auto* x = (Ctx*)p;
            if (!IsWindowVisible(c) || IsHungAppWindow(c))
                return TRUE;
            RECT cr{};
            GetWindowRect(c, &cr);
            const int cw = cr.right - cr.left, ch = cr.bottom - cr.top;
            if (cw <= 0 || ch <= 0 || cw > 16384 || ch > 16384)
                return TRUE;
            HDC cdc = CreateCompatibleDC(x->screen);
            HBITMAP cb = CreateCompatibleBitmap(x->screen, cw, ch);
            HGDIOBJ co = SelectObject(cdc, cb);
            if (PrintWindow(c, cdc, 0))
                BitBlt(x->wdc, cr.left - x->parent.left, cr.top - x->parent.top, cw, ch, cdc, 0, 0, SRCCOPY);
            SelectObject(cdc, co);
            DeleteObject(cb);
            DeleteDC(cdc);
            return TRUE;
        }, (LPARAM)&ctx);
        BitBlt(dc, r.left, r.top, ww, wh, wdc, 0, 0, SRCCOPY);
        SelectObject(wdc, wo);
        DeleteObject(wb);
        DeleteDC(wdc);
    }
    pixels->assign((BYTE*)bits, (BYTE*)bits + (size_t)*w * *h * 4);
    SelectObject(dc, old);
    DeleteObject(bmp);
    DeleteDC(dc);
    ReleaseDC(nullptr, screen);
    return true;
}

void ScreenRecorder::Loop()
{
    // the private desktop's windows are drawn from a thread on that desktop
    const bool dbg = GetEnvironmentVariableW(L"WINBOX_SCREEN_DEBUG", nullptr, 0) != 0;
    if (!SetThreadDesktop(desk_)) {
        if (dbg) fwprintf(stderr, L"[screens] SetThreadDesktop failed %lu\n", GetLastError());
        done_ = true;
        return;
    }
    CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    CreateDirectoryW(dir_.c_str(), nullptr);
    std::wstring lastSig;
    uint64_t lastHash = 0, lastShot = 0, changedAt = 0;
    bool pending = false;
    while (!stop_) {
        Sleep(150);
        std::vector<Visible> v;
        const BOOL en = EnumDesktopWindows(desk_, Collect, (LPARAM)&v);
        if (dbg) {
            static size_t lastN = (size_t)-1;
            if (v.size() != lastN) {
                lastN = v.size();
                fwprintf(stderr, L"[screens] enum=%d err=%lu visible=%zu%ls\n", en, en ? 0 : GetLastError(), v.size(),
                         v.empty() ? L"" : (L" first='" + v[0].title + L"'").c_str());
            }
        }
        const std::wstring sig = Signature(v);
        const uint64_t now = GetTickCount64();
        if (sig != lastSig) {
            lastSig = sig;
            changedAt = now;
            pending = !v.empty();
        }
        const bool settled = pending && now - changedAt >= 400;      // let the window paint itself
        const bool periodic = !v.empty() && now - lastShot >= 15000;  // animations, progress, countdowns
        if (!settled && !periodic)
            continue;
        pending = false;
        if (Shots().size() >= kMaxShots)
            break;
        std::vector<HWND> handles;
        for (const auto& w : v)
            handles.push_back(w.hwnd);
        std::vector<BYTE> px;
        int w = 0, h = 0;
        if (!Capture(handles, &px, &w, &h)) {
            if (dbg) fwprintf(stderr, L"[screens] capture failed\n");
            continue;
        }
        lastShot = now;
        const uint64_t hash = Fnv(px);
        if (hash == lastHash)
            continue;  // nothing new on screen
        lastHash = hash;
        wchar_t name[32];
        swprintf_s(name, L"%04zu.png", Shots().size() + 1);
        if (!WritePng(dir_ + L"\\" + name, px.data(), w, h)) {
            if (dbg) fwprintf(stderr, L"[screens] PNG not written\n");
            continue;
        }
        Screenshot s;
        s.ms = now - start_;
        s.file = std::wstring(L"screenshots\\") + name;
        for (const auto& win : v)
            s.windows.push_back(win.title.empty() ? L"(untitled)" : win.title);
        std::lock_guard<std::mutex> l(mu_);
        shots_.push_back(std::move(s));
    }
    CoUninitialize();
    done_ = true;
}
