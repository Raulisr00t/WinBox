// imagebuild.cpp - see imagebuild.h.
#include "imagebuild.h"
#include "../controller/util.h"

#include <windows.h>
#include <bcrypt.h>
#include <random>

namespace {

std::wstring Tag(const std::wstring& xml, const wchar_t* tag, size_t from, size_t to)
{
    const std::wstring open = std::wstring(L"<") + tag + L">", close = std::wstring(L"</") + tag + L">";
    const size_t a = xml.find(open, from);
    if (a == std::wstring::npos || a >= to)
        return {};
    const size_t b = xml.find(close, a);
    return b == std::wstring::npos || b > to ? std::wstring() : xml.substr(a + open.size(), b - a - open.size());
}

bool EndsWith(const std::wstring& s, const wchar_t* tail)
{
    const size_t n = wcslen(tail);
    return s.size() >= n && s.compare(s.size() - n, n, tail) == 0;
}

std::string Xml(const std::wstring& s)
{
    std::string o;
    for (char c : Utf8(s))
        o += c == '&' ? "&amp;" : c == '<' ? "&lt;" : c == '>' ? "&gt;" : c == '"' ? "&quot;" : std::string(1, c);
    return o;
}

}  // namespace

bool WimEdition::Evaluation() const
{
    return editionId.find(L"Eval") != std::wstring::npos || name.find(L"Eval") != std::wstring::npos;
}

std::vector<WimEdition> ParseWimEditions(const std::wstring& xml)
{
    std::vector<WimEdition> out;
    for (size_t p = xml.find(L"<IMAGE INDEX=\""); p != std::wstring::npos; p = xml.find(L"<IMAGE INDEX=\"", p + 1)) {
        size_t end = xml.find(L"</IMAGE>", p);
        if (end == std::wstring::npos)
            end = xml.size();
        WimEdition e;
        e.index = (unsigned)_wtoi(xml.c_str() + p + 14);
        e.name = Tag(xml, L"NAME", p, end);
        e.editionId = Tag(xml, L"EDITIONID", p, end);
        const std::wstring major = Tag(xml, L"MAJOR", p, end), minor = Tag(xml, L"MINOR", p, end);
        const std::wstring build = Tag(xml, L"BUILD", p, end), sp = Tag(xml, L"SPBUILD", p, end);
        if (!major.empty())
            e.version = major + L"." + minor + L"." + build + (sp.empty() ? L"" : L"." + sp);
        if (e.index)
            out.push_back(e);
    }
    return out;
}

const WimEdition* PickEdition(const std::vector<WimEdition>& editions)
{
    auto notN = [](const WimEdition& e) { return e.name.find(L" N ") == std::wstring::npos && !EndsWith(e.name, L" N"); };
    using Test = bool (*)(const std::wstring&);
    const Test order[] = {
        [](const std::wstring& n) { return n.find(L"Enterprise LTSC") != std::wstring::npos && n.find(L"IoT") == std::wstring::npos; },
        [](const std::wstring& n) { return n.find(L"IoT Enterprise LTSC") != std::wstring::npos; },
        [](const std::wstring& n) { return EndsWith(n, L"Enterprise") || EndsWith(n, L"Enterprise Evaluation"); },
        [](const std::wstring& n) { return EndsWith(n, L"Pro"); },
    };
    for (Test t : order)
        for (const auto& e : editions)
            if (notN(e) && t(e.name))
                return &e;
    return editions.empty() ? nullptr : &editions[0];
}

GuestIdentity RandomIdentity(uint32_t seed)
{
    if (!seed)
        BCryptGenRandom(nullptr, (PUCHAR)&seed, sizeof(seed), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    std::mt19937 rng(seed);
    auto pick = [&](const std::vector<const wchar_t*>& v) { return std::wstring(v[rng() % v.size()]); };
    auto text = [&](const wchar_t* chars, int n) {
        std::wstring s;
        const size_t len = wcslen(chars);
        for (int i = 0; i < n; ++i)
            s += chars[rng() % len];
        return s;
    };
    const std::wstring first = pick({L"James", L"Maria", L"David", L"Laura", L"Michael", L"Anna", L"Daniel", L"Sarah", L"Robert",
                                     L"Emily", L"Thomas", L"Julia", L"Kevin", L"Olivia", L"Mark", L"Sophie"});
    const std::wstring last = pick({L"Miller", L"Lopez", L"Johnson", L"Kim", L"Brown", L"Garcia", L"Wilson", L"Martin", L"Clark",
                                    L"Walker", L"Young", L"Hall", L"Allen", L"Wright", L"Scott", L"Turner"});
    GuestIdentity id;
    id.user = std::wstring(1, (wchar_t)towlower(first[0])) + last;
    for (auto& c : id.user)
        c = (wchar_t)towlower(c);
    id.fullName = first + L" " + last;
    id.password = text(L"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789", 20);
    id.computer = L"DESKTOP-" + text(L"ABCDEFGHJKLMNPQRSTUVWXYZ0123456789", 7);
    id.serial = text(L"BCDFGHJKLMNPQRSTVWXYZ0123456789", 7);
    return id;
}

std::string UnattendXml(const GuestIdentity& id, const std::wstring& firstLogonCommand)
{
    const std::string arch = "processorArchitecture=\"amd64\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" "
                             "versionScope=\"nonSxS\" xmlns:wcm=\"http://schemas.microsoft.com/WMIConfig/2002/State\"";
    const std::string pw = "<Password><Value>" + Xml(id.password) + "</Value><PlainText>true</PlainText></Password>";
    return "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n"
           "<unattend xmlns=\"urn:schemas-microsoft-com:unattend\">\r\n"
           "  <settings pass=\"specialize\">\r\n"
           "    <component name=\"Microsoft-Windows-Shell-Setup\" " + arch + ">\r\n"
           "      <ComputerName>" + Xml(id.computer) + "</ComputerName>\r\n"
           "      <RegisteredOwner>" + Xml(id.fullName) + "</RegisteredOwner>\r\n"
           "    </component>\r\n"
           "  </settings>\r\n"
           "  <settings pass=\"oobeSystem\">\r\n"
           "    <component name=\"Microsoft-Windows-International-Core\" " + arch + ">\r\n"
           "      <InputLocale>en-US</InputLocale><SystemLocale>en-US</SystemLocale><UILanguage>en-US</UILanguage><UserLocale>en-US</UserLocale>\r\n"
           "    </component>\r\n"
           "    <component name=\"Microsoft-Windows-Shell-Setup\" " + arch + ">\r\n"
           "      <OOBE>\r\n"
           "        <HideEULAPage>true</HideEULAPage><HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>\r\n"
           "        <HideOnlineAccountScreens>true</HideOnlineAccountScreens><HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>\r\n"
           "        <ProtectYourPC>3</ProtectYourPC>\r\n"
           "      </OOBE>\r\n"
           "      <UserAccounts><LocalAccounts>\r\n"
           "        <LocalAccount wcm:action=\"add\"><Name>" + Xml(id.user) + "</Name><DisplayName>" + Xml(id.fullName) +
           "</DisplayName><Group>Administrators</Group>\r\n"
           "          " + pw + "</LocalAccount>\r\n"
           "      </LocalAccounts></UserAccounts>\r\n"
           "      <AutoLogon><Enabled>true</Enabled><Username>" + Xml(id.user) + "</Username><LogonCount>999999</LogonCount>\r\n"
           "        " + pw + "</AutoLogon>\r\n"
           "      <FirstLogonCommands>\r\n"
           "        <SynchronousCommand wcm:action=\"add\"><Order>1</Order><CommandLine>" + Xml(firstLogonCommand) +
           "</CommandLine></SynchronousCommand>\r\n"
           "      </FirstLogonCommands>\r\n"
           "    </component>\r\n"
           "  </settings>\r\n"
           "</unattend>\r\n";
}

std::wstring Iso8601(uint64_t ft)
{
    FILETIME f{(DWORD)ft, (DWORD)(ft >> 32)};
    SYSTEMTIME t{};
    FileTimeToSystemTime(&f, &t);
    wchar_t b[32];
    swprintf_s(b, L"%04u-%02u-%02uT%02u:%02u:%02uZ", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
    return b;
}

std::string ManifestJson(const ImageManifest& m)
{
    const bool eval = m.edition.Evaluation();
    const uint64_t ninetyDays = 90ull * 24 * 3600 * 10000000;
    std::string j = "{\r\n";
    j += "  \"tool\": \"winbox-microvm-image\",\r\n  \"version\": 3,\r\n";
    j += "  \"created\": " + JsonStr(Iso8601(m.createdUtc)) + ",\r\n";
    j += "  \"edition\": " + JsonStr(m.edition.name) + ",\r\n";
    j += "  \"edition_id\": " + JsonStr(m.edition.editionId) + ",\r\n";
    j += "  \"build\": " + JsonStr(m.edition.version) + ",\r\n";
    j += std::string("  \"evaluation\": ") + (eval ? "true" : "false") + ",\r\n";
    j += "  \"expires\": " + JsonStr(eval ? Iso8601(m.createdUtc + ninetyDays) : std::wstring()) + ",\r\n";
    j += "  \"computer\": " + JsonStr(m.identity.computer) + ",\r\n";
    j += "  \"user\": " + JsonStr(m.identity.user) + ",\r\n";
    j += "  \"serial\": " + JsonStr(m.identity.serial);
    if (m.imageSize)
        j += ",\r\n  \"image\": {\"size\": " + std::to_string(m.imageSize) + ", \"modified\": " + std::to_string(m.imageModified) +
             ", \"sha256\": " + JsonStr(m.imageSha256) + "}";
    if (!m.appsJson.empty()) {
        std::string apps = m.appsJson;
        while (!apps.empty() && (apps.back() == '\n' || apps.back() == '\r' || apps.back() == ' '))
            apps.pop_back();
        j += ",\r\n  \"apps\": " + apps;
    }
    if (m.stateSize)
        j += ",\r\n  \"state\": {\"size\": " + std::to_string(m.stateSize) + ", \"modified\": " + std::to_string(m.stateModified) + "}";
    return j + "\r\n}\r\n";
}
