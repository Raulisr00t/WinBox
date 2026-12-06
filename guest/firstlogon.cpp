// firstlogon.cpp - see firstlogon.h.
#include "firstlogon.h"

#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <lm.h>
#include <sddl.h>
#include <shlobj.h>
#include <taskschd.h>
#include <wbemidl.h>
#include <comdef.h>
#include <stdio.h>

#include <algorithm>
#include <random>
#include <set>
#include <string>
#include <vector>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "taskschd.lib")
#pragma comment(lib, "netapi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "bcrypt.lib")

namespace {

// ---------------------------------------------------------------- time, in local FILETIME ticks
using Ticks = uint64_t;
constexpr Ticks kSecond = 10000000ull, kMinute = 60 * kSecond, kHour = 60 * kMinute, kDay = 24 * kHour;

Ticks NowLocal()
{
    FILETIME u, l;
    GetSystemTimeAsFileTime(&u);
    FileTimeToLocalFileTime(&u, &l);
    return ((Ticks)l.dwHighDateTime << 32) | l.dwLowDateTime;
}

SYSTEMTIME Parts(Ticks t)
{
    FILETIME f{(DWORD)t, (DWORD)(t >> 32)};
    SYSTEMTIME s{};
    FileTimeToSystemTime(&f, &s);
    return s;
}

Ticks FromParts(const SYSTEMTIME& s)
{
    FILETIME f{};
    SystemTimeToFileTime(&s, &f);
    return ((Ticks)f.dwHighDateTime << 32) | f.dwLowDateTime;
}

Ticks DateOf(Ticks t) { return t - t % kDay; }

// local wall-clock time -> UTC with the daylight-saving rule of that date (not today's offset)
FILETIME ToUtc(Ticks local)
{
    FILETIME l{(DWORD)local, (DWORD)(local >> 32)}, u{};
    SYSTEMTIME ls{}, us{};
    if (FileTimeToSystemTime(&l, &ls) && TzSpecificLocalTimeToSystemTime(nullptr, &ls, &us) && SystemTimeToFileTime(&us, &u))
        return u;
    LocalFileTimeToFileTime(&l, &u);
    return u;
}

Ticks AddMonths(Ticks t, int months)
{
    SYSTEMTIME s = Parts(t);
    int m = s.wMonth - 1 + months;
    s.wYear = (WORD)(s.wYear + (m < 0 ? (m - 11) / 12 : m / 12));
    s.wMonth = (WORD)(((m % 12) + 12) % 12 + 1);
    if (s.wDay > 28)
        s.wDay = 28;
    return FromParts(s);
}

const wchar_t* const kMonths[] = {L"January", L"February", L"March",     L"April",   L"May",      L"June",
                                  L"July",    L"August",   L"September", L"October", L"November", L"December"};
const wchar_t* MonthName(Ticks t) { return kMonths[Parts(t).wMonth - 1]; }

std::wstring Format(Ticks t, const wchar_t* fmt)  // %Y %m %d %H %M %S %y
{
    const SYSTEMTIME s = Parts(t);
    std::wstring o;
    wchar_t b[8];
    for (const wchar_t* p = fmt; *p; ++p) {
        if (*p != L'%' || !p[1]) {
            o += *p;
            continue;
        }
        switch (*++p) {
        case L'Y': swprintf_s(b, L"%04u", s.wYear); break;
        case L'y': swprintf_s(b, L"%02u", s.wYear % 100); break;
        case L'm': swprintf_s(b, L"%02u", s.wMonth); break;
        case L'd': swprintf_s(b, L"%02u", s.wDay); break;
        case L'H': swprintf_s(b, L"%02u", s.wHour); break;
        case L'M': swprintf_s(b, L"%02u", s.wMinute); break;
        case L'S': swprintf_s(b, L"%02u", s.wSecond); break;
        default: b[0] = *p, b[1] = 0;
        }
        o += b;
    }
    return o;
}

// ---------------------------------------------------------------- the profile planter
class Planter {
public:
    Planter(const std::wstring& root, uint32_t seed) : root_(root), rng_(seed), now_(NowLocal())
    {
        installed_ = Past(240, 520);  // the PC was set up this long ago; everything below is younger
        ageDays_ = (int)((now_ - installed_) / kDay);
    }

    int Next(int lo, int hi) { return hi <= lo ? lo : lo + (int)(rng_() % (unsigned)(hi - lo)); }  // [lo, hi)
    template <class T>
    const T& Pick(const std::vector<T>& v) { return v[rng_() % v.size()]; }

    // a working day between minDays and maxDays ago, office hours
    Ticks Past(int minDays, int maxDays)
    {
        Ticks d = DateOf(now_) - (Ticks)Next(minDays, maxDays) * kDay;
        while (Parts(d).wDayOfWeek == 0 || Parts(d).wDayOfWeek == 6)
            d -= kDay;
        return d + Next(8, 18) * kHour + Next(0, 60) * kMinute + Next(0, 60) * kSecond;
    }
    Ticks Within(int maxAge) { return Past(1, (std::max)(2, (std::min)(maxAge, ageDays_))); }

    void Stamp(const std::wstring& path, Ticks created, Ticks modified) { StampUtc(path, ToUtc(created), ToUtc(modified)); }
    static void StampUtc(const std::wstring& path, const FILETIME& c, const FILETIME& m)
    {
        HANDLE h = CreateFileW(path.c_str(), FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                               FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (h == INVALID_HANDLE_VALUE)
            return;
        SetFileTime(h, &c, &m, &m);
        CloseHandle(h);
    }

    bool Write(const std::wstring& path, const std::string& bytes)
    {
        HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE)
            return false;
        DWORD w = 0;
        WriteFile(h, bytes.data(), (DWORD)bytes.size(), &w, nullptr);
        CloseHandle(h);
        return true;
    }

    // created at c, last edited a little later (never in the future)
    void Doc(const std::wstring& path, const std::wstring& text, Ticks c)
    {
        if (GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES || !Write(path, Utf8(text)))
            return;
        Ticks m = c + (Ticks)Next(0, (std::min)(20, (std::max)(1, (int)((now_ - c) / kDay)))) * kDay;
        if (m > now_)
            m = now_ - (Ticks)Next(2, 72) * kHour;
        Stamp(path, c, m);
        planted_.push_back(path);
    }

    // a small valid PDF with one line of text
    void Pdf(const std::wstring& path, const std::wstring& line, Ticks c)
    {
        std::string t;
        for (char ch : Utf8(line))
            if (ch != '(' && ch != ')' && ch != '\\')
                t += ch;
        const std::string content = "BT /F1 14 Tf 72 720 Td (" + t + ") Tj ET";
        const std::string objs[] = {
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
            "<< /Length " + std::to_string(content.size()) + " >>\nstream\n" + content + "\nendstream",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        };
        std::string pdf = "%PDF-1.4\n";
        std::vector<size_t> offsets;
        for (size_t i = 0; i < 5; ++i) {
            offsets.push_back(pdf.size());
            pdf += std::to_string(i + 1) + " 0 obj\n" + objs[i] + "\nendobj\n";
        }
        const size_t xref = pdf.size();
        pdf += "xref\n0 6\n0000000000 65535 f \n";
        for (size_t o : offsets) {
            char b[32];
            sprintf_s(b, "%010zu 00000 n \n", o);
            pdf += b;
        }
        pdf += "trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n" + std::to_string(xref) + "\n%%EOF\n";
        if (GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES || !Write(path, pdf))
            return;
        Stamp(path, c, c);
        planted_.push_back(path);
    }

    static std::string Utf8(const std::wstring& w)
    {
        if (w.empty())
            return {};
        const int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
        std::string s(n, '\0');
        WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), s.data(), n, nullptr, nullptr);
        return s;
    }

    void Plant();

    std::wstring root_;
    std::mt19937 rng_;
    Ticks now_, installed_ = 0;
    int ageDays_ = 0;
    std::vector<std::wstring> planted_;
};

const std::vector<std::wstring> kClients = {L"Northwind", L"Contoso", L"Fabrikam", L"Litware", L"Adatum", L"Tailspin", L"Woodgrove", L"Proseware"};

void MakeDirs(const std::wstring& p)
{
    for (size_t i = p.find(L'\\', 3); ; i = p.find(L'\\', i + 1)) {
        CreateDirectoryW(p.substr(0, i).c_str(), nullptr);
        if (i == std::wstring::npos)
            break;
    }
}

void FindJpegs(const std::wstring& dir, std::vector<std::wstring>* out)
{
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE)
        return;
    do {
        const std::wstring n = fd.cFileName;
        if (n == L"." || n == L"..")
            continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            FindJpegs(dir + L"\\" + n, out);
        else if (n.size() > 4 && _wcsicmp(n.c_str() + n.size() - 4, L".jpg") == 0)
            out->push_back(dir + L"\\" + n);
    } while (out->size() < 12 && FindNextFileW(h, &fd));
    FindClose(h);
}

void Planter::Plant()
{
    const std::wstring docs = root_ + L"\\Documents", desk = root_ + L"\\Desktop", down = root_ + L"\\Downloads",
                       pics = root_ + L"\\Pictures", recent = root_ + L"\\AppData\\Roaming\\Microsoft\\Windows\\Recent";
    for (const std::wstring& d : {docs + L"\\Work", docs + L"\\Personal", desk, down, pics + L"\\Camera Roll", recent})
        MakeDirs(d);

    // ---- work documents: the date first, the name follows from it
    for (int i = 0; i < 9; ++i) {
        const std::wstring client = Pick(kClients);
        const Ticks c = Within(400);
        const std::wstring month = MonthName(c), last = MonthName(AddMonths(c, -1));
        switch (Next(0, 4)) {
        case 0: {
            std::wstring rows = L"Item,Qty,Unit price,Total";
            for (int r = 1, n = Next(5, 14); r <= n; ++r) {
                const int q = Next(1, 40), p = Next(5, 900);
                rows += L"\r\nLine " + std::to_wstring(r) + L"," + std::to_wstring(q) + L"," + std::to_wstring(p) + L"," + std::to_wstring(q * p);
            }
            Doc(docs + L"\\Work\\" + client + L" budget " + last + L".csv", rows, c);
            break;
        }
        case 1:
            Doc(docs + L"\\Work\\Letter to " + client + L" - " + month + L".rtf",
                L"{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0 Calibri;}}\\f0\\fs22 Dear " + client + L" team,\\par\\par Please find attached the figures for " +
                    last + L". Let me know if anything needs to change before the review.\\par\\par Best regards\\par}",
                c);
            break;
        case 2:
            Pdf(docs + L"\\Work\\" + client + L" invoice " + Format(c, L"%y%m") + L"-" + std::to_wstring(Next(100, 999)) + L".pdf",
                L"Invoice for " + client + L" - " + last + L" " + std::to_wstring(Parts(AddMonths(c, -1)).wYear), c);
            break;
        default:
            Doc(docs + L"\\Work\\Meeting notes " + Format(c, L"%Y-%m-%d") + L".txt",
                L"Attendees: " + Pick(kClients) + L", " + Pick(kClients) + L"\r\n- follow up on Q" + std::to_wstring((Parts(c).wMonth + 2) / 3) +
                    L" numbers\r\n- send the draft by Friday\r\n- book the room for next week",
                c);
        }
    }
    // ---- personal
    Doc(docs + L"\\Personal\\shopping list.txt", L"milk\r\neggs\r\ncoffee\r\nbatteries (AA)\r\nbirthday card", Within(120));
    Doc(docs + L"\\Personal\\wifi and router.txt", L"router admin page: 192.168.1.1\r\nguest network: ask at reception", Within(500));
    Pdf(docs + L"\\Personal\\Lease agreement.pdf", L"Residential lease agreement", Within(500));
    {
        const Ticks c = Within(30);
        Doc(desk + L"\\todo.txt", std::wstring(L"- call the bank\r\n- renew parking permit\r\n- expenses for ") + MonthName(AddMonths(c, -1)), c);
    }
    // ---- downloads: statements arrive early in the month, for the month before
    for (int k = 0; k < 3; ++k) {
        SYSTEMTIME s = Parts(AddMonths(now_, -k));
        s.wDay = (WORD)Next(2, 8), s.wHour = (WORD)Next(8, 22), s.wMinute = (WORD)Next(0, 60), s.wSecond = 0, s.wMilliseconds = 0;
        const Ticks c = FromParts(s);
        if (c < now_ && c > installed_)
            Pdf(down + L"\\statement_" + Format(AddMonths(c, -1), L"%Y_%m") + L".pdf", L"Account statement", c);
    }
    Pdf(down + L"\\boarding-pass-" + std::to_wstring(Next(100000, 999999)) + L".pdf", L"Boarding pass", Within(200));
    {
        const Ticks c = Within(90);
        Doc(down + L"\\export (1).csv",
            L"Date,Description,Amount\r\n" + Format(c - (Ticks)Next(1, 20) * kDay, L"%Y-%m-%d") + L",Card payment," +
                std::to_wstring(Next(5, 300)) + L"." + std::to_wstring(Next(10, 99)),
            c);
    }
    // ---- photos: Windows' own pictures, named like a phone's after the moment they were taken
    wchar_t windir[MAX_PATH];
    GetWindowsDirectoryW(windir, MAX_PATH);
    std::vector<std::wstring> jpegs;
    FindJpegs(std::wstring(windir) + L"\\Web", &jpegs);
    for (const auto& src : jpegs) {
        const Ticks when = DateOf(Past(3, ageDays_)) + Next(7, 21) * kHour + Next(0, 60) * kMinute + Next(0, 60) * kSecond;
        const std::wstring dst = pics + L"\\Camera Roll\\IMG_" + Format(when, L"%Y%m%d_%H%M%S") + L".jpg";
        if (CopyFileW(src.c_str(), dst.c_str(), TRUE)) {
            Stamp(dst, when, when);
            planted_.push_back(dst);
        }
    }
    // ---- recently opened: shortcuts in Recent
    std::vector<std::wstring> docsOnly;
    for (const auto& f : planted_)
        if (f.find(L"Camera Roll") == std::wstring::npos)
            docsOnly.push_back(f);
    std::shuffle(docsOnly.begin(), docsOnly.end(), rng_);
    if (docsOnly.size() > 10)
        docsOnly.resize(10);
    for (const auto& f : docsOnly) {
        IShellLinkW* link = nullptr;
        if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&link))))
            break;
        link->SetPath(f.c_str());
        IPersistFile* pf = nullptr;
        const std::wstring lnk = recent + L"\\" + f.substr(f.find_last_of(L'\\') + 1) + L".lnk";
        if (SUCCEEDED(link->QueryInterface(IID_PPV_ARGS(&pf)))) {
            pf->Save(lnk.c_str(), TRUE);
            pf->Release();
            WIN32_FILE_ATTRIBUTE_DATA a{};
            if (GetFileAttributesExW(f.c_str(), GetFileExInfoStandard, &a))  // opened when last saved
                StampUtc(lnk, a.ftLastWriteTime, a.ftLastWriteTime);
        }
        link->Release();
    }
    // the profile was created with the machine
    for (const std::wstring& d : {root_, docs, desk, down, pics})
        Stamp(d, installed_, installed_);
}

// ---------------------------------------------------------------- the system (only inside the image)
void SetValue(HKEY root, const std::wstring& key, const wchar_t* name, DWORD type, const void* data, DWORD size)
{
    HKEY k = nullptr;
    if (RegCreateKeyExW(root, key.c_str(), 0, nullptr, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &k, nullptr) == ERROR_SUCCESS) {
        RegSetValueExW(k, name, 0, type, (const BYTE*)data, size);
        RegCloseKey(k);
    }
}
void SetString(HKEY root, const std::wstring& key, const wchar_t* name, const std::wstring& v)
{
    SetValue(root, key, name, REG_SZ, v.c_str(), (DWORD)((v.size() + 1) * sizeof(wchar_t)));
}

// Defender keeps running (a sample sees a normal, protected PC) but is blind to the analysis and
// never sends anything to Microsoft. Its exclusions live in an administrators-only key.
bool ConfigureDefender()
{
    IWbemLocator* loc = nullptr;
    IWbemServices* svc = nullptr;
    if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&loc))))
        return false;
    bool ok = SUCCEEDED(loc->ConnectServer(_bstr_t(L"root\\Microsoft\\Windows\\Defender"), nullptr, nullptr, nullptr, 0, nullptr, nullptr, &svc));
    loc->Release();
    if (!ok)
        return false;
    CoSetProxyBlanket(svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
    IWbemClassObject* cls = nullptr;
    ok = SUCCEEDED(svc->GetObject(_bstr_t(L"MSFT_MpPreference"), 0, nullptr, &cls, nullptr));
    auto call = [&](const wchar_t* method, auto fill) {
        IWbemClassObject* def = nullptr;
        IWbemClassObject* in = nullptr;
        bool r = SUCCEEDED(cls->GetMethod(method, 0, &def, nullptr)) && def && SUCCEEDED(def->SpawnInstance(0, &in));
        if (r) {
            fill(in);
            IWbemClassObject* outp = nullptr;
            r = SUCCEEDED(svc->ExecMethod(_bstr_t(L"MSFT_MpPreference"), _bstr_t(method), 0, nullptr, in, &outp, nullptr));
            if (outp)
                outp->Release();
        }
        if (in) in->Release();
        if (def) def->Release();
        return r;
    };
    if (ok) {
        ok = call(L"Set", [](IWbemClassObject* in) {
            _variant_t two((BYTE)2), zero((BYTE)0), yes(true);
            in->Put(L"SubmitSamplesConsent", 0, &two, 0);
            in->Put(L"MAPSReporting", 0, &zero, 0);
            in->Put(L"DisableBlockAtFirstSeen", 0, &yes, 0);
            in->Put(L"PUAProtection", 0, &zero, 0);
        });
        // every fixed drive
        std::vector<std::wstring> roots;
        const DWORD drives = GetLogicalDrives();
        for (int i = 2; i < 26; ++i)
            if (drives & (1u << i)) {
                const std::wstring r = std::wstring(1, (wchar_t)(L'A' + i)) + L":\\";
                if (GetDriveTypeW(r.c_str()) == DRIVE_FIXED)
                    roots.push_back(r);
            }
        ok = call(L"Add", [&](IWbemClassObject* in) {
                 SAFEARRAY* sa = SafeArrayCreateVector(VT_BSTR, 0, (ULONG)roots.size());
                 for (LONG i = 0; i < (LONG)roots.size(); ++i) {
                     BSTR b = SysAllocString(roots[i].c_str());
                     SafeArrayPutElement(sa, &i, b);
                     SysFreeString(b);
                 }
                 VARIANT v;
                 VariantInit(&v);
                 v.vt = VT_ARRAY | VT_BSTR;
                 v.parray = sa;
                 in->Put(L"ExclusionPath", 0, &v, 0);
                 VariantClear(&v);
             }) && ok;
    }
    if (cls) cls->Release();
    svc->Release();
    return ok;
}

std::wstring XmlEsc(const std::wstring& s)
{
    std::wstring o;
    for (wchar_t c : s)
        o += c == L'&' ? L"&amp;" : c == L'<' ? L"&lt;" : c == L'>' ? L"&gt;" : std::wstring(1, c);
    return o;
}

// The agent at every logon of this account, elevated (it sets the clock of a resumed VM).
bool RegisterAgentTask(const std::wstring& agentExe, const std::wstring& account)
{
    ITaskService* ts = nullptr;
    if (FAILED(CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&ts))))
        return false;
    ITaskFolder* folder = nullptr;
    IRegisteredTask* task = nullptr;
    bool ok = SUCCEEDED(ts->Connect(_variant_t(), _variant_t(), _variant_t(), _variant_t())) &&
              SUCCEEDED(ts->GetFolder(_bstr_t(L"\\"), &folder));
    if (ok) {
        const std::wstring xml =
            L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>"
            L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
            L"<Triggers><LogonTrigger><Enabled>true</Enabled><UserId>" + XmlEsc(account) + L"</UserId></LogonTrigger></Triggers>"
            L"<Principals><Principal id=\"Author\"><UserId>" + XmlEsc(account) + L"</UserId><LogonType>InteractiveToken</LogonType>"
            L"<RunLevel>HighestAvailable</RunLevel></Principal></Principals>"
            L"<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"
            L"<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>5</Priority></Settings>"
            L"<Actions Context=\"Author\"><Exec><Command>" + XmlEsc(agentExe) + L"</Command></Exec></Actions></Task>";
        ok = SUCCEEDED(folder->RegisterTask(_bstr_t(L"WinBoxGuest"), _bstr_t(xml.c_str()), TASK_CREATE_OR_UPDATE, _variant_t(), _variant_t(),
                                            TASK_LOGON_INTERACTIVE_TOKEN, _variant_t(L""), &task));
    }
    if (task) task->Release();
    if (folder) folder->Release();
    ts->Release();
    return ok;
}

void Log(const wchar_t* what, bool ok) { wprintf(L"  %-34ls %ls\n", what, ok ? L"ok" : L"FAILED"); }

}  // namespace

int RunFirstLogon(const std::wstring& rootIn, bool noSystem, uint32_t seed)
{
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    CoInitializeSecurity(nullptr, -1, nullptr, nullptr, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE, nullptr);
    std::wstring root = rootIn;
    if (root.empty()) {
        wchar_t p[MAX_PATH];
        root = GetEnvironmentVariableW(L"USERPROFILE", p, MAX_PATH) ? p : L"";
    }
    if (!seed)
        BCryptGenRandom(nullptr, (PUCHAR)&seed, sizeof(seed), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    MakeDirs(root);
    Planter p(root, seed);
    p.Plant();
    wprintf(L"lived-in profile: %zu files in %ls\n", p.planted_.size(), root.c_str());
    if (noSystem) {
        CoUninitialize();
        return 0;
    }

    // ---- the machine's age, owner and everyday software
    const std::wstring nt = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    const FILETIME inst = ToUtc(p.installed_);
    const uint64_t instUtc = ((uint64_t)inst.dwHighDateTime << 32) | inst.dwLowDateTime;
    const DWORD unix = (DWORD)((instUtc - 116444736000000000ull) / kSecond);
    SetValue(HKEY_LOCAL_MACHINE, nt, L"InstallDate", REG_DWORD, &unix, sizeof(unix));
    SetValue(HKEY_LOCAL_MACHINE, nt, L"InstallTime", REG_QWORD, &instUtc, sizeof(instUtc));
    wchar_t user[256];
    DWORD n = 256;
    GetUserNameW(user, &n);
    std::wstring owner = user;
    USER_INFO_2* ui = nullptr;
    if (NetUserGetInfo(nullptr, user, 2, (LPBYTE*)&ui) == NERR_Success && ui) {
        if (ui->usri2_full_name && *ui->usri2_full_name)
            owner = ui->usri2_full_name;
        NetApiBufferFree(ui);
    }
    SetString(HKEY_LOCAL_MACHINE, nt, L"RegisteredOwner", owner);
    SetString(HKEY_LOCAL_MACHINE, nt, L"RegisteredOrganization", p.Pick(kClients));
    struct App { std::wstring name, publisher, version; };
    const std::vector<App> apps = {
        {L"Google Chrome", L"Google LLC", L"13" + std::to_wstring(p.Next(0, 2)) + L".0." + std::to_wstring(p.Next(6000, 6999)) + L"." + std::to_wstring(p.Next(10, 200))},
        {L"7-Zip 24.08 (x64)", L"Igor Pavlov", L"24.08"},
        {L"Adobe Acrobat Reader (64-bit)", L"Adobe", L"24.00" + std::to_wstring(p.Next(1, 4)) + L".2" + std::to_wstring(p.Next(1000, 9999))},
        {L"Zoom Workplace (64-bit)", L"Zoom Communications, Inc.", L"6." + std::to_wstring(p.Next(0, 4)) + L"." + std::to_wstring(p.Next(1, 12))},
        {L"Notepad++ (64-bit x64)", L"Notepad++ Team", L"8." + std::to_wstring(p.Next(5, 8)) + L"." + std::to_wstring(p.Next(1, 9))},
        {L"VLC media player", L"VideoLAN", L"3.0." + std::to_wstring(p.Next(18, 22))},
    };
    for (const auto& a : apps) {
        const std::wstring k = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\" + a.name;
        SetString(HKEY_LOCAL_MACHINE, k, L"DisplayName", a.name);
        SetString(HKEY_LOCAL_MACHINE, k, L"Publisher", a.publisher);
        SetString(HKEY_LOCAL_MACHINE, k, L"DisplayVersion", a.version);
        SetString(HKEY_LOCAL_MACHINE, k, L"InstallDate", Format(p.Past(5, (std::max)(6, p.ageDays_)), L"%Y%m%d"));
        const DWORD size = (DWORD)p.Next(5, 600) * 1024;
        SetValue(HKEY_LOCAL_MACHINE, k, L"EstimatedSize", REG_DWORD, &size, sizeof(size));
    }
    Log(L"install date, owner, software", true);

    // ---- Defender, the agent's logon task, its folder
    Log(L"Defender: no cloud, excluded", ConfigureDefender());
    wchar_t self[MAX_PATH];
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    wchar_t domain[256];
    DWORD dn = 256;
    GetEnvironmentVariableW(L"COMPUTERNAME", domain, dn);
    Log(L"agent at every logon (elevated)", RegisterAgentTask(self, std::wstring(domain) + L"\\" + user));
    std::wstring guestDir = self;
    guestDir = guestDir.substr(0, guestDir.find_last_of(L'\\'));       // ...\agent
    guestDir = guestDir.substr(0, guestDir.find_last_of(L'\\'));       // C:\WinBoxGuest
    PSECURITY_DESCRIPTOR sd = nullptr;
    bool aclOk = false;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", SDDL_REVISION_1, &sd, nullptr)) {
        PACL dacl = nullptr;
        BOOL present = FALSE, defaulted = FALSE;
        GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted);
        aclOk = SetNamedSecurityInfoW(guestDir.data(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                      nullptr, nullptr, dacl, nullptr) == ERROR_SUCCESS;
        LocalFree(sd);
    }
    SetFileAttributesW(guestDir.c_str(), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_DIRECTORY);
    Log(L"agent folder: administrators only", aclOk);

    // ---- setup traces: the unattend files hold the account's password
    wchar_t windir[MAX_PATH];
    GetWindowsDirectoryW(windir, MAX_PATH);
    for (const wchar_t* f : {L"\\Panther\\unattend.xml", L"\\Panther\\Unattend\\unattend.xml", L"\\System32\\Sysprep\\unattend.xml"})
        DeleteFileW((std::wstring(windir) + f).c_str());
    Log(L"setup files with the password gone", GetFileAttributesW((std::wstring(windir) + L"\\Panther\\unattend.xml").c_str()) == INVALID_FILE_ATTRIBUTES);
    CoUninitialize();

    // ---- the agent, now (later logons: the task)
    STARTUPINFOW si{sizeof(si)};
    PROCESS_INFORMATION pi{};
    std::wstring cmd = L"\"" + std::wstring(self) + L"\"";
    if (CreateProcessW(self, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW | DETACHED_PROCESS, nullptr, nullptr, &si, &pi)) {
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    return 0;
}
