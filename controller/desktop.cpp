// desktop.cpp - see desktop.h.
#include "desktop.h"
#include "util.h"
#include <sddl.h>
#include <bcrypt.h>
#include <stdio.h>
#include <vector>

namespace {

std::wstring SidText(PSID sid)
{
    wchar_t* s = nullptr;
    std::wstring r;
    if (ConvertSidToStringSidW(sid, &s)) {
        r = s;
        LocalFree(s);
    }
    return r;
}

std::wstring CurrentUserSid()
{
    HANDLE tok = nullptr;
    std::wstring r;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        BYTE buf[256];
        DWORD n = 0;
        if (GetTokenInformation(tok, TokenUser, buf, sizeof(buf), &n))
            r = SidText(((TOKEN_USER*)buf)->User.Sid);
        CloseHandle(tok);
    }
    return r;
}

constexpr int kHotkeyId = 0x5742;  // "WB"

}  // namespace

// ======================================================================= PrivateDesktop

bool PrivateDesktop::Create(PSID acSid, std::wstring* error)
{
    BYTE rnd[4];
    BCryptGenRandom(nullptr, rnd, sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    wchar_t name[32];
    swprintf_s(name, L"WinBox_%02x%02x%02x%02x", rnd[0], rnd[1], rnd[2], rnd[3]);
    // Only this user, SYSTEM and this sandbox's AppContainer; a low label so the (low integrity)
    // container may create windows on it.
    const std::wstring sddl = L"D:P(A;;GA;;;SY)(A;;GA;;;" + CurrentUserSid() + L")(A;;GA;;;" + SidText(acSid) + L")S:(ML;;NW;;;LW)";
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) {
        *error = L"desktop security descriptor";
        return false;
    }
    SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
    desk_ = CreateDesktopW(name, nullptr, nullptr, 0, GENERIC_ALL, &sa);
    LocalFree(sd);
    if (!desk_) {
        *error = L"CreateDesktop failed (" + std::to_wstring(GetLastError()) + L")";
        return false;
    }
    user_ = OpenInputDesktop(0, FALSE, DESKTOP_SWITCHDESKTOP);
    if (!user_)
        user_ = OpenDesktopW(L"Default", 0, FALSE, DESKTOP_SWITCHDESKTOP);
    // the desktop lives in this process' window station (WinSta0 for an interactive user)
    wchar_t winsta[128] = L"WinSta0";
    GetUserObjectInformationW(GetProcessWindowStation(), UOI_NAME, winsta, sizeof(winsta), nullptr);
    path_ = std::wstring(winsta) + L"\\" + name;

    // Ctrl+Alt+B on either desktop toggles. A hotkey belongs to the desktop of the thread that
    // registered it, so one thread sits on each desktop.
    struct Arg {
        PrivateDesktop* self;
        HDESK           on;
    };
    for (int i = 0; i < 2; ++i) {
        auto* a = new Arg{this, i == 0 ? nullptr : desk_};
        threads_[i] = CreateThread(
            nullptr, 0,
            [](LPVOID p) -> DWORD {
                Arg a = *(Arg*)p;
                delete (Arg*)p;
                a.self->HotkeyLoop(a.on);
                return 0;
            },
            a, 0, &threadIds_[i]);
    }
    return true;
}

void PrivateDesktop::HotkeyLoop(HDESK on)
{
    if (on && !SetThreadDesktop(on))
        return;
    if (RegisterHotKey(nullptr, kHotkeyId, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, 'B'))
        hotkey_ = true;
    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0) > 0)
        if (m.message == WM_HOTKEY && m.wParam == kHotkeyId)
            Show(!showing_);
    UnregisterHotKey(nullptr, kHotkeyId);
}

void PrivateDesktop::Show(bool sandbox)
{
    if (!desk_)
        return;
    if (SwitchDesktop(sandbox ? desk_ : user_))
        showing_ = sandbox;
}

void PrivateDesktop::Close()
{
    if (!desk_)
        return;
    Show(false);  // never leave the user on the sandbox desktop
    for (int i = 0; i < 2; ++i)
        if (threads_[i]) {
            PostThreadMessageW(threadIds_[i], WM_QUIT, 0, 0);
            WaitForSingleObject(threads_[i], 2000);
            CloseHandle(threads_[i]);
            threads_[i] = nullptr;
        }
    CloseDesktop(desk_);
    if (user_)
        CloseDesktop(user_);
    desk_ = user_ = nullptr;
}

PrivateDesktop::~PrivateDesktop() { Close(); }

// ======================================================================= ConsoleRelay

// The relay window outlives the analysis (it waits for a key). Started from winbox.exe itself it
// would keep that file locked - rebuilding or updating WinBox would fail while one is open - so it
// runs from a throw-away copy in %TEMP%\WinBox\relay; copies of closed windows are removed the next
// time a relay starts.
static std::wstring RelayCopy(const std::wstring& winboxExe)
{
    wchar_t tmp[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, tmp))
        return winboxExe;
    const std::wstring dir = std::wstring(tmp) + L"WinBox\\relay";
    CreateDirs(dir);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\winbox-relay-*.exe").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do
            DeleteFileW((dir + L"\\" + fd.cFileName).c_str());  // fails for windows still open: fine
        while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    const std::wstring copy = dir + L"\\winbox-relay-" + RandomHex(4) + L".exe";
    return CopyFileW(winboxExe.c_str(), copy.c_str(), FALSE) ? copy : winboxExe;
}

bool ConsoleRelay::Start(const std::wstring& winboxExeIn, const std::wstring& title, std::wstring* error)
{
    const std::wstring winboxExe = RelayCopy(winboxExeIn);
    SECURITY_ATTRIBUTES inherit{sizeof(inherit), nullptr, TRUE};
    // pseudoconsole side: not inheritable; relay side: inheritable
    if (!CreatePipe(&inRead_, &inWrite_, nullptr, 0) || !CreatePipe(&outRead_, &outWrite_, nullptr, 0) ||
        !CreatePipe(&sizeRead_, &sizeWrite_, nullptr, 0)) {
        *error = L"pipes";
        return false;
    }
    SetHandleInformation(inWrite_, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    SetHandleInformation(outRead_, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    SetHandleInformation(sizeWrite_, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    if (FAILED(CreatePseudoConsole({120, 30}, inRead_, outWrite_, 0, &pc_))) {
        *error = L"CreatePseudoConsole";
        return false;
    }

    // the relay: our own exe, outside the sandbox, on the user's desktop, inheriting only its 3 handles
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
    std::vector<BYTE> attr(size);
    auto* list = (LPPROC_THREAD_ATTRIBUTE_LIST)attr.data();
    InitializeProcThreadAttributeList(list, 1, 0, &size);
    HANDLE handles[3] = {inWrite_, outRead_, sizeWrite_};
    UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles, sizeof(handles), nullptr, nullptr);
    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof(si);
    std::wstring t = title;
    si.StartupInfo.lpTitle = t.data();
    wchar_t cmd[512];
    swprintf_s(cmd, L"\"%ls\" --console-relay %llu %llu %llu", winboxExe.c_str(), (unsigned long long)(ULONG_PTR)inWrite_,
               (unsigned long long)(ULONG_PTR)outRead_, (unsigned long long)(ULONG_PTR)sizeWrite_);
    PROCESS_INFORMATION pi{};
    const BOOL ok = CreateProcessW(winboxExe.c_str(), cmd, nullptr, nullptr, TRUE, CREATE_NEW_CONSOLE | EXTENDED_STARTUPINFO_PRESENT,
                                   nullptr, nullptr, &si.StartupInfo, &pi);
    DeleteProcThreadAttributeList(list);
    (void)inherit;
    if (!ok) {
        *error = L"relay window could not start (" + std::to_wstring(GetLastError()) + L")";
        return false;
    }
    relay_ = pi.hProcess;
    CloseHandle(pi.hThread);
    // the relay owns these ends now
    CloseHandle(inWrite_);
    CloseHandle(outRead_);
    CloseHandle(sizeWrite_);
    inWrite_ = outRead_ = sizeWrite_ = nullptr;
    // window size changes reported by the relay
    resizer_ = std::thread([this] {
        COORD c;
        DWORD n = 0;
        while (ReadFile(sizeRead_, &c, sizeof(c), &n, nullptr) && n == sizeof(c))
            if (c.X > 0 && c.Y > 0 && c.X < 1000 && c.Y < 1000 && pc_)
                ResizePseudoConsole(pc_, c);
    });
    return true;
}

bool ConsoleRelay::StartHeadless(const std::wstring& logPath, std::wstring* error)
{
    if (!CreatePipe(&inRead_, &inWrite_, nullptr, 0) || !CreatePipe(&outRead_, &outWrite_, nullptr, 0)) {
        *error = L"pipes";
        return false;
    }
    if (FAILED(CreatePseudoConsole({120, 30}, inRead_, outWrite_, 0, &pc_))) {
        *error = L"CreatePseudoConsole";
        return false;
    }
    HANDLE log = CreateFileW(logPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, 0, nullptr);
    HANDLE out = outRead_;
    outRead_ = nullptr;
    drain_ = std::thread([out, log] {
        // VT output -> plain text: CSI (ESC [ ... final), OSC (ESC ] ... BEL / ESC \), other ESC x dropped
        enum { Text, Esc, Csi, Osc, OscEsc } st = Text;
        char buf[8192];
        DWORD n = 0;
        std::string plain;
        while (ReadFile(out, buf, sizeof(buf), &n, nullptr) && n) {
            plain.clear();
            for (DWORD i = 0; i < n; ++i) {
                const unsigned char c = (unsigned char)buf[i];
                switch (st) {
                case Text:
                    if (c == 0x1B)
                        st = Esc;
                    else if (c != '\a')
                        plain += (char)c;
                    break;
                case Esc:
                    st = c == '[' ? Csi : c == ']' ? Osc : Text;
                    break;
                case Csi:
                    if (c >= 0x40 && c <= 0x7E)
                        st = Text;
                    break;
                case Osc:
                    st = c == '\a' ? Text : c == 0x1B ? OscEsc : Osc;
                    break;
                case OscEsc:
                    st = Text;
                    break;
                }
            }
            DWORD w = 0;
            if (log != INVALID_HANDLE_VALUE && !plain.empty())
                WriteFile(log, plain.data(), (DWORD)plain.size(), &w, nullptr);
        }
        CloseHandle(out);
        if (log != INVALID_HANDLE_VALUE)
            CloseHandle(log);
    });
    return true;
}

void ConsoleRelay::Finish()
{
    if (pc_) {
        ClosePseudoConsole(pc_);  // flushes; the relay then sees the end of the output
        pc_ = nullptr;
    }
    if (inRead_) CloseHandle(inRead_);
    if (outWrite_) CloseHandle(outWrite_);
    inRead_ = outWrite_ = nullptr;
    if (drain_.joinable())
        drain_.join();  // headless: the rest of the output is in the log
}

ConsoleRelay::~ConsoleRelay()
{
    Finish();
    if (sizeRead_) {
        CancelIoEx(sizeRead_, nullptr);
        CloseHandle(sizeRead_);
        sizeRead_ = nullptr;
    }
    if (resizer_.joinable())
        resizer_.detach();  // blocked in ReadFile until the relay exits
    if (relay_)
        CloseHandle(relay_);
}

// ======================================================================= the relay window

int RunConsoleRelay(int argc, wchar_t** argv)
{
    if (argc < 5)
        return 2;
    HANDLE in = (HANDLE)(ULONG_PTR)_wcstoui64(argv[2], nullptr, 10);
    HANDLE out = (HANDLE)(ULONG_PTR)_wcstoui64(argv[3], nullptr, 10);
    HANDLE sizePipe = (HANDLE)(ULONG_PTR)_wcstoui64(argv[4], nullptr, 10);
    HANDLE conIn = GetStdHandle(STD_INPUT_HANDLE), conOut = GetStdHandle(STD_OUTPUT_HANDLE);
    SetConsoleCP(CP_UTF8);
    SetConsoleOutputCP(CP_UTF8);
    // raw VT both ways: keys go to the program as the terminal sequences it expects (Ctrl+C included)
    SetConsoleMode(conIn, ENABLE_VIRTUAL_TERMINAL_INPUT | ENABLE_WINDOW_INPUT);
    SetConsoleMode(conOut, ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN);

    struct Ctx {
        HANDLE conIn, in, sizePipe;
    } ctx{conIn, in, sizePipe};
    // keyboard -> program; window size -> controller
    CreateThread(nullptr, 0, [](LPVOID p) -> DWORD {
        auto* c = (Ctx*)p;
        COORD last{0, 0};
        for (;;) {
            INPUT_RECORD rec[64];
            DWORD n = 0;
            if (WaitForSingleObject(c->conIn, 250) == WAIT_OBJECT_0) {
                if (!ReadConsoleInputW(c->conIn, rec, _countof(rec), &n))
                    return 0;
                std::string bytes;
                for (DWORD i = 0; i < n; ++i)
                    if (rec[i].EventType == KEY_EVENT && rec[i].Event.KeyEvent.bKeyDown && rec[i].Event.KeyEvent.uChar.UnicodeChar) {
                        char u[8];
                        const int k = WideCharToMultiByte(CP_UTF8, 0, &rec[i].Event.KeyEvent.uChar.UnicodeChar, 1, u, sizeof(u), nullptr, nullptr);
                        for (WORD r = 0; r < rec[i].Event.KeyEvent.wRepeatCount; ++r)
                            bytes.append(u, (size_t)k);
                    }
                DWORD w = 0;
                if (!bytes.empty() && !WriteFile(c->in, bytes.data(), (DWORD)bytes.size(), &w, nullptr))
                    return 0;
            }
            CONSOLE_SCREEN_BUFFER_INFO info;
            if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &info)) {
                COORD now{(SHORT)(info.srWindow.Right - info.srWindow.Left + 1), (SHORT)(info.srWindow.Bottom - info.srWindow.Top + 1)};
                if (now.X != last.X || now.Y != last.Y) {
                    last = now;
                    DWORD w = 0;
                    WriteFile(c->sizePipe, &now, sizeof(now), &w, nullptr);
                }
            }
        }
    }, &ctx, 0, nullptr);

    // program -> screen (WINBOX_RELAY_LOG=<file>: also copied there - used by the tests)
    wchar_t logPath[MAX_PATH] = L"";
    HANDLE log = INVALID_HANDLE_VALUE;
    if (GetEnvironmentVariableW(L"WINBOX_RELAY_LOG", logPath, MAX_PATH))
        log = CreateFileW(logPath, FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS, 0, nullptr);
    char buf[8192];
    DWORD n = 0;
    while (ReadFile(out, buf, sizeof(buf), &n, nullptr) && n) {
        DWORD w = 0;
        WriteFile(conOut, buf, n, &w, nullptr);
        if (log != INVALID_HANDLE_VALUE)
            WriteFile(log, buf, n, &w, nullptr);
    }
    if (log != INVALID_HANDLE_VALUE)
        CloseHandle(log);
    if (GetEnvironmentVariableW(L"WINBOX_RELAY_NOWAIT", nullptr, 0))
        return 0;
    const char done[] = "\r\n\x1b[96m[WinBox] the sandboxed program has ended - press any key to close this window\x1b[0m";
    DWORD w = 0;
    WriteFile(conOut, done, sizeof(done) - 1, &w, nullptr);
    FlushConsoleInputBuffer(conIn);
    SetConsoleMode(conIn, 0);
    INPUT_RECORD r;
    DWORD got = 0;
    // a key closes the window; so does a quarter of an hour without one
    const ULONGLONG until = GetTickCount64() + 15 * 60 * 1000;
    while (GetTickCount64() < until) {
        if (WaitForSingleObject(conIn, 1000) != WAIT_OBJECT_0)
            continue;
        if (!ReadConsoleInputW(conIn, &r, 1, &got))
            break;
        if (r.EventType == KEY_EVENT && r.Event.KeyEvent.bKeyDown)
            break;
    }
    return 0;
}
