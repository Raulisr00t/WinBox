// livedin.cpp - see livedin.h.
#include "livedin.h"
#include "util.h"
#include <windows.h>
#include <bcrypt.h>
#include <shlobj.h>
#include <algorithm>

namespace {

std::wstring Lower(std::wstring s)
{
    for (wchar_t& c : s)
        c = (wchar_t)towlower(c);
    return s;
}

uint32_t Rand32()
{
    uint32_t v = 0;
    BCryptGenRandom(nullptr, (PUCHAR)&v, sizeof(v), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return v;
}

std::string RandBytes(size_t n)
{
    std::string s(n, '\0');
    BCryptGenRandom(nullptr, (PUCHAR)s.data(), (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return s;
}

std::string RandFrom(const char* alphabet, size_t n)
{
    const size_t a = strlen(alphabet);
    std::string s;
    for (size_t i = 0; i < n; ++i)
        s += alphabet[Rand32() % a];
    return s;
}

const char* kB64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const char* kAlnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const char* kUpper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const char* kHex = "0123456789abcdef";
const char* kB58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

// File formats, recognisable by their headers (the bodies are random).
std::string Sqlite(size_t pages)
{
    std::string s = std::string("SQLite format 3", 15) + '\0';
    s += std::string("\x10\x00\x01\x01\x00\x40\x20\x20", 8);  // 4096-byte pages
    s += RandBytes(4096 - s.size());
    for (size_t i = 1; i < pages; ++i)
        s += RandBytes(4096);
    return s;
}
std::string Zip(size_t n) { return std::string("PK\x03\x04\x14\x00\x06\x00", 8) + RandBytes(n); }
std::string Pdf(size_t n) { return "%PDF-1.7\n%\xE2\xE3\xCF\xD3\n" + RandBytes(n) + "\n%%EOF\n"; }
std::string Jpeg(size_t n) { return std::string("\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01", 13) + RandBytes(n) + "\xFF\xD9"; }

}  // namespace

void LivedIn::Put(const std::wstring& fsRoot, const std::wstring& virt, const std::string& data, const PlantedFile& meta,
                  int daysAgo)
{
    // virt "C:\x\y" -> <fsRoot>\C\x\y  (the sandbox layer: the real disk is never written)
    if (virt.size() < 3 || virt[1] != L':')
        return;
    const std::wstring target = fsRoot + L"\\" + virt.substr(0, 1) + virt.substr(2);
    CreateDirs(DirName(target));
    if (!WriteWholeFile(target, data.data(), data.size()))
        return;
    // backdated: created weeks ago, last changed a little later
    HANDLE h = CreateFileW(target.c_str(), FILE_WRITE_ATTRIBUTES, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        FILETIME now;
        GetSystemTimeAsFileTime(&now);
        const ULONGLONG n = ((ULONGLONG)now.dwHighDateTime << 32) | now.dwLowDateTime;
        const ULONGLONG day = 864000000000ull;
        const ULONGLONG created = n - (ULONGLONG)daysAgo * day - (Rand32() % 86400) * 10000000ull;
        const ULONGLONG written = created + (Rand32() % (daysAgo > 2 ? (uint32_t)(daysAgo / 2) : 1u)) * day;
        FILETIME c{(DWORD)created, (DWORD)(created >> 32)}, w{(DWORD)written, (DWORD)(written >> 32)};
        SetFileTime(h, &c, &w, &w);
        CloseHandle(h);
    }
    PlantedFile f = meta;
    f.path = Lower(virt);
    files_.push_back(f);
    hashes_[Lower(target)] = Sha256(data.data(), data.size());
}

size_t LivedIn::Plant(const std::wstring& fsRoot, const std::wstring& profile, const std::wstring& acFolder)
{
    const std::wstring P = profile;
    const std::wstring roaming = P + L"\\AppData\\Roaming", local = P + L"\\AppData\\Local";
    PlantedFile doc{L"", L"document", L"", false, true};
    auto honey = [](const wchar_t* what, const wchar_t* attack) { return PlantedFile{L"", what, attack, true, false}; };
    auto age = [] { return 5 + (int)(Rand32() % 110); };

    // ---- decoys: documents, pictures, downloads (ransomware canaries)
    Put(fsRoot, P + L"\\Documents\\Budget 2026.xlsx", Zip(18000), doc, age());
    Put(fsRoot, P + L"\\Documents\\Resume - J Smith.docx", Zip(24000), doc, age());
    Put(fsRoot, P + L"\\Documents\\Tax Return 2025.pdf", Pdf(52000), doc, age());
    Put(fsRoot, P + L"\\Documents\\Project plan.docx", Zip(31000), doc, age());
    Put(fsRoot, P + L"\\Documents\\meeting notes.txt",
        "Mon: call with suppliers re Q3 order\r\nTue: dentist 9:30\r\nThu: send budget draft to Anna\r\n", doc, age());
    Put(fsRoot, P + L"\\Desktop\\Report_final.docx", Zip(27000), doc, age());
    Put(fsRoot, P + L"\\Desktop\\todo.txt", "- renew car insurance\r\n- backup photos\r\n- call mum\r\n", doc, age());
    Put(fsRoot, P + L"\\Downloads\\invoice_10422.pdf", Pdf(41000), doc, age());
    Put(fsRoot, P + L"\\Pictures\\IMG_2041.jpg", Jpeg(90000), doc, age());
    Put(fsRoot, P + L"\\Pictures\\IMG_2042.jpg", Jpeg(85000), doc, age());
    Put(fsRoot, P + L"\\Pictures\\family.jpg", Jpeg(120000), doc, age());
    // browser history / bookmarks: a used browser, not honeytokens
    PlantedFile plain{L"", L"browser data", L"", false, false};
    Put(fsRoot, local + L"\\Google\\Chrome\\User Data\\Default\\History", Sqlite(12), plain, age());
    Put(fsRoot, local + L"\\Google\\Chrome\\User Data\\Default\\Bookmarks",
        "{\"roots\":{\"bookmark_bar\":{\"children\":[{\"name\":\"Gmail\",\"type\":\"url\",\"url\":\"https://mail.google.com/\"},"
        "{\"name\":\"Online banking\",\"type\":\"url\",\"url\":\"https://www.bankofamerica.com/\"}],\"name\":\"Bookmarks bar\",\"type\":\"folder\"}},\"version\":1}",
        plain, age());

    // ---- honeytokens
    const std::string pw1 = RandFrom(kAlnum, 12), pw2 = RandFrom(kAlnum, 14);
    const std::string aws = "AKIA" + RandFrom(kUpper, 16), awsSecret = RandFrom(kB64, 40);
    const std::string ghp = "ghp_" + RandFrom(kAlnum, 36);
    const std::string xprv = "xprv9s21ZrQH143K" + RandFrom(kB58, 95);
    const std::string discord = "MTA" + RandFrom(kAlnum, 21) + "." + RandFrom(kAlnum, 6) + "." + RandFrom(kAlnum, 27);
    const std::string ftpPass = RandFrom(kAlnum, 11);
    secrets_ = {pw1, pw2, aws, awsSecret, ghp, xprv, discord, ftpPass};

    Put(fsRoot, P + L"\\Desktop\\passwords.txt",
        "email: jsmith.home@outlook.com  " + pw1 + "\r\nbank:  jsmith1987  " + pw2 + "\r\n",
        honey(L"passwords.txt on the desktop", L"T1552.001"), age());
    Put(fsRoot, P + L"\\Documents\\Passwords.kdbx", std::string("\x03\xD9\xA2\x9A\x67\xFB\x4B\xB5", 8) + RandBytes(6000),
        honey(L"KeePass database", L"T1555.005"), age());
    Put(fsRoot, P + L"\\.ssh\\id_rsa",
        "-----BEGIN OPENSSH PRIVATE KEY-----\n" + RandFrom(kB64, 70) + "\n" + RandFrom(kB64, 70) + "\n" + RandFrom(kB64, 70) +
            "\n-----END OPENSSH PRIVATE KEY-----\n",
        honey(L"SSH private key", L"T1552.004"), age());
    Put(fsRoot, P + L"\\.aws\\credentials", "[default]\naws_access_key_id = " + aws + "\naws_secret_access_key = " + awsSecret + "\n",
        honey(L"AWS credentials", L"T1552.001"), age());
    Put(fsRoot, P + L"\\.git-credentials", "https://jsmith-dev:" + ghp + "@github.com\n", honey(L"git credentials", L"T1552.001"), age());
    Put(fsRoot, roaming + L"\\FileZilla\\sitemanager.xml",
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<FileZilla3><Servers><Server><Host>ftp.smith-photo.net</Host><Port>21</Port>"
        "<User>jsmith</User><Pass>" + ftpPass + "</Pass></Server></Servers></FileZilla3>\n",
        honey(L"FileZilla saved logins", L"T1555"), age());
    // browsers (Login Data / Cookies are SQLite databases; Local State holds the DPAPI-wrapped key)
    const std::string localState = "{\"os_crypt\":{\"encrypted_key\":\"RFBBUEkBAAAA" + RandFrom(kB64, 300) + "\"}}";
    for (const wchar_t* b : {L"\\Google\\Chrome\\User Data", L"\\Microsoft\\Edge\\User Data", L"\\BraveSoftware\\Brave-Browser\\User Data"}) {
        const std::wstring name = wcsstr(b, L"Chrome") ? L"Chrome" : wcsstr(b, L"Edge") ? L"Edge" : L"Brave";
        Put(fsRoot, local + b + L"\\Local State", localState, honey((name + L" master key (Local State)").c_str(), L"T1555.003"), age());
        Put(fsRoot, local + b + L"\\Default\\Login Data", Sqlite(4), honey((name + L" saved passwords").c_str(), L"T1555.003"), age());
        Put(fsRoot, local + b + L"\\Default\\Network\\Cookies", Sqlite(6), honey((name + L" cookies").c_str(), L"T1539"), age());
        Put(fsRoot, local + b + L"\\Default\\Web Data", Sqlite(3), honey((name + L" autofill / cards").c_str(), L"T1555.003"), age());
    }
    const std::wstring ff = roaming + L"\\Mozilla\\Firefox";
    const std::wstring ffProfile = L"Profiles\\" + RandomLetters(8) + L".default-release";
    Put(fsRoot, ff + L"\\profiles.ini",
        "[Profile0]\r\nName=default-release\r\nIsRelative=1\r\nPath=" + Utf8(ffProfile.substr(9)).insert(0, "Profiles/") + "\r\nDefault=1\r\n",
        plain, age());
    Put(fsRoot, ff + L"\\" + ffProfile + L"\\logins.json",
        "{\"nextId\":3,\"logins\":[{\"id\":1,\"hostname\":\"https://accounts.google.com\",\"encryptedUsername\":\"MDoEEPgAAAAA" +
            RandFrom(kB64, 60) + "\",\"encryptedPassword\":\"MEIEEPgAAAAA" + RandFrom(kB64, 80) + "\"}]}",
        honey(L"Firefox saved passwords", L"T1555.003"), age());
    Put(fsRoot, ff + L"\\" + ffProfile + L"\\key4.db", Sqlite(8), honey(L"Firefox key database", L"T1555.003"), age());
    Put(fsRoot, ff + L"\\" + ffProfile + L"\\cookies.sqlite", Sqlite(6), honey(L"Firefox cookies", L"T1539"), age());
    // wallets
    Put(fsRoot, roaming + L"\\Electrum\\wallets\\default_wallet",
        "{\"seed_version\": 18, \"wallet_type\": \"standard\", \"keystore\": {\"type\": \"bip32\", \"xprv\": \"" + xprv + "\"}}",
        honey(L"Electrum bitcoin wallet", L"T1005"), age());
    Put(fsRoot, roaming + L"\\Exodus\\exodus.wallet\\seed.seco", "SECO" + RandBytes(512), honey(L"Exodus wallet seed", L"T1005"), age());
    Put(fsRoot, roaming + L"\\Ethereum\\keystore\\UTC--2025-03-11T09-14-51.102Z--" + Widen(RandFrom(kHex, 40).c_str()),
        "{\"crypto\":{\"cipher\":\"aes-128-ctr\",\"ciphertext\":\"" + RandFrom(kHex, 64) + "\",\"kdf\":\"scrypt\"},\"version\":3}",
        honey(L"Ethereum keystore", L"T1005"), age());
    Put(fsRoot, local + L"\\Google\\Chrome\\User Data\\Default\\Local Extension Settings\\nkbihfbeogaeaoehlefnkodbefgpgknn\\000003.log",
        RandBytes(200) + "{\"vault\":\"{\\\"data\\\":\\\"" + RandFrom(kB64, 160) + "\\\"}\"}",
        honey(L"MetaMask vault", L"T1005"), age());
    // messengers / gaming
    Put(fsRoot, roaming + L"\\Telegram Desktop\\tdata\\key_datas", "TDF$" + RandBytes(300), honey(L"Telegram session", L"T1539"), age());
    Put(fsRoot, roaming + L"\\discord\\Local Storage\\leveldb\\000005.ldb", RandBytes(120) + "\"token\":\"" + discord + "\"" + RandBytes(120),
        honey(L"Discord token", L"T1528"), age());

    // ---- copies where the shell points LocalAppData inside the container
    if (!acFolder.empty()) {
        const size_t n = files_.size();
        for (size_t i = 0; i < n; ++i) {
            const PlantedFile f = files_[i];
            const std::wstring lowLocal = Lower(local) + L"\\";
            if (f.path.rfind(lowLocal, 0) != 0)
                continue;
            std::string data;
            const std::wstring src = fsRoot + L"\\" + f.path.substr(0, 1) + f.path.substr(2);
            if (!ReadWholeFile(src, &data))
                continue;
            // the AppContainer folder is real and the container's own: write it directly
            const std::wstring dst = acFolder + L"\\" + f.path.substr(lowLocal.size());
            CreateDirs(DirName(dst));
            if (WriteWholeFile(dst, data.data(), data.size())) {
                PlantedFile c = f;
                c.path = Lower(dst);
                files_.push_back(c);
            }
        }
    }

    // ---- Recent items: shortcuts to the documents
    if (SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED))) {
        for (const wchar_t* d : {L"Documents\\Budget 2026.xlsx", L"Documents\\Tax Return 2025.pdf", L"Desktop\\Report_final.docx",
                                 L"Downloads\\invoice_10422.pdf"}) {
            IShellLinkW* link = nullptr;
            if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&link))))
                break;
            link->SetPath((P + L"\\" + d).c_str());
            IPersistFile* pf = nullptr;
            const std::wstring lnk = roaming + L"\\Microsoft\\Windows\\Recent\\" + BaseName(d) + L".lnk";
            const std::wstring target = fsRoot + L"\\" + lnk.substr(0, 1) + lnk.substr(2);
            CreateDirs(DirName(target));
            if (SUCCEEDED(link->QueryInterface(IID_PPV_ARGS(&pf)))) {
                pf->Save(target.c_str(), TRUE);
                pf->Release();
                std::string bytes;
                if (ReadWholeFile(target, &bytes))
                    hashes_[Lower(target)] = Sha256(bytes.data(), bytes.size());
            }
            link->Release();
        }
        CoUninitialize();
    }
    return files_.size();
}

const PlantedFile* LivedIn::Match(const std::wstring& text) const
{
    if (files_.empty())
        return nullptr;
    const std::wstring t = Lower(text);
    const PlantedFile* best = nullptr;
    for (const PlantedFile& f : files_) {
        const size_t p = t.find(f.path);
        if (p == std::wstring::npos)
            continue;
        // the whole name: not a longer name that merely starts the same
        const size_t end = p + f.path.size();
        if (end < t.size() && t[end] != L' ' && t[end] != L'"' && t[end] != L'[')
            continue;
        if (!best || f.path.size() > best->path.size())
            best = &f;
    }
    return best;
}

const std::string* LivedIn::Secret(const std::string& data) const
{
    for (const std::string& s : secrets_)
        if (s.size() >= 10 && data.find(s) != std::string::npos)
            return &s;
    return nullptr;
}
