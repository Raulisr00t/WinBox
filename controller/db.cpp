// WinBox's analysis database (see db.h). Windows' own SQLite: no third-party code, nothing to ship.
#include "db.h"
#include "util.h"

#include <windows.h>
#include <bcrypt.h>
#include <winsqlite/winsqlite3.h>
#include <stdio.h>

#include <algorithm>
#include <map>

#pragma comment(lib, "winsqlite3.lib")

namespace {

std::wstring EnvVar(const wchar_t* name)
{
    wchar_t buf[MAX_PATH * 2];
    const DWORD n = GetEnvironmentVariableW(name, buf, _countof(buf));
    return n && n < _countof(buf) ? std::wstring(buf, n) : std::wstring();
}

std::wstring DbFile()
{
    const std::wstring over = EnvVar(L"WINBOX_DB");  // internal: the test suite keeps its own
    if (!over.empty())
        return over;
    const std::wstring dir = EnvVar(L"LOCALAPPDATA") + L"\\WinBox";
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir + L"\\winbox.db";
}

std::wstring Now()
{
    SYSTEMTIME t;
    GetSystemTime(&t);
    wchar_t b[32];
    swprintf_s(b, L"%04u-%02u-%02uT%02u:%02u:%02uZ", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
    return b;
}

std::wstring Lower(std::wstring s)
{
    for (auto& c : s)
        c = (wchar_t)towlower(c);
    return s;
}

std::wstring Trim(const std::wstring& s)
{
    const size_t b = s.find_first_not_of(L" \t\r\n"), e = s.find_last_not_of(L" \t\r\n");
    return b == std::wstring::npos ? std::wstring() : s.substr(b, e - b + 1);
}

bool IsHex(const std::wstring& s)
{
    return !s.empty() && std::all_of(s.begin(), s.end(), [](wchar_t c) { return iswxdigit(c) != 0; });
}

// ---------------------------------------------------------------- SQLite, thinly wrapped
class Db {
public:
    ~Db()
    {
        if (db_)
            sqlite3_close(db_);
    }
    bool Open()
    {
        if (sqlite3_open_v2(Utf8(DbFile()).c_str(), &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                            nullptr) != SQLITE_OK)
            return false;
        sqlite3_busy_timeout(db_, 15000);  // batch children record at the same time
        return Exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;"
                    "CREATE TABLE IF NOT EXISTS samples(sha256 TEXT PRIMARY KEY, sha1 TEXT, md5 TEXT, size INTEGER, name TEXT,"
                    " first_seen TEXT, last_seen TEXT);"
                    "CREATE INDEX IF NOT EXISTS samples_sha1 ON samples(sha1);"
                    "CREATE INDEX IF NOT EXISTS samples_md5 ON samples(md5);"
                    "CREATE TABLE IF NOT EXISTS analyses(id INTEGER PRIMARY KEY, sha256 TEXT NOT NULL, at TEXT, score INTEGER,"
                    " verdict TEXT, isolation TEXT, session TEXT, engine TEXT);"
                    "CREATE INDEX IF NOT EXISTS analyses_sha ON analyses(sha256);"
                    "CREATE TABLE IF NOT EXISTS iocs(id INTEGER PRIMARY KEY, type TEXT NOT NULL, value TEXT NOT NULL COLLATE NOCASE,"
                    " first_seen TEXT, last_seen TEXT, UNIQUE(type, value));"
                    "CREATE INDEX IF NOT EXISTS iocs_value ON iocs(value);"
                    "CREATE TABLE IF NOT EXISTS sample_iocs(sha256 TEXT NOT NULL, ioc INTEGER NOT NULL, context TEXT,"
                    " PRIMARY KEY(sha256, ioc));"
                    "CREATE INDEX IF NOT EXISTS sample_iocs_ioc ON sample_iocs(ioc);");
    }
    bool Exec(const char* sql) { return sqlite3_exec(db_, sql, nullptr, nullptr, nullptr) == SQLITE_OK; }
    std::wstring Error() const { return db_ ? WideFromUtf8(sqlite3_errmsg(db_)) : L"cannot open the database"; }
    sqlite3* Handle() const { return db_; }

private:
    sqlite3* db_ = nullptr;
};

class Stmt {
public:
    Stmt(Db& db, const char* sql) { sqlite3_prepare_v2(db.Handle(), sql, -1, &s_, nullptr); }
    ~Stmt()
    {
        if (s_)
            sqlite3_finalize(s_);
    }
    Stmt& Bind(int i, const std::wstring& v)
    {
        const std::string u = Utf8(v);
        if (s_)
            sqlite3_bind_text(s_, i, u.c_str(), (int)u.size(), SQLITE_TRANSIENT);
        return *this;
    }
    Stmt& Bind(int i, long long v)
    {
        if (s_)
            sqlite3_bind_int64(s_, i, v);
        return *this;
    }
    bool Row() { return s_ && sqlite3_step(s_) == SQLITE_ROW; }
    bool Run()
    {
        if (!s_)
            return false;
        const int r = sqlite3_step(s_);
        sqlite3_reset(s_);
        return r == SQLITE_DONE || r == SQLITE_ROW;
    }
    std::wstring Text(int c)
    {
        const unsigned char* t = sqlite3_column_text(s_, c);
        return t ? WideFromUtf8((const char*)t) : std::wstring();
    }
    long long Int(int c) { return sqlite3_column_int64(s_, c); }

private:
    sqlite3_stmt* s_ = nullptr;
};

// ---------------------------------------------------------------- the sample's three hashes, one pass
struct Hashes {
    std::wstring md5, sha1, sha256;
    unsigned long long size = 0;
};

bool HashFile(const std::wstring& path, Hashes* h)
{
    const LPCWSTR algs[3] = {BCRYPT_MD5_ALGORITHM, BCRYPT_SHA1_ALGORITHM, BCRYPT_SHA256_ALGORITHM};
    BCRYPT_ALG_HANDLE a[3] = {};
    BCRYPT_HASH_HANDLE x[3] = {};
    bool ok = true;
    for (int i = 0; i < 3; ++i)
        ok = ok && BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&a[i], algs[i], nullptr, 0)) &&
             BCRYPT_SUCCESS(BCryptCreateHash(a[i], &x[i], nullptr, 0, nullptr, 0, 0));
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    ok = ok && f != INVALID_HANDLE_VALUE;
    if (ok) {
        std::vector<BYTE> buf(1 << 20);
        DWORD n = 0;
        while (ReadFile(f, buf.data(), (DWORD)buf.size(), &n, nullptr) && n) {
            for (int i = 0; i < 3; ++i)
                BCryptHashData(x[i], buf.data(), n, 0);
            h->size += n;
        }
    }
    if (f != INVALID_HANDLE_VALUE)
        CloseHandle(f);
    std::wstring* out[3] = {&h->md5, &h->sha1, &h->sha256};
    const ULONG len[3] = {16, 20, 32};
    for (int i = 0; i < 3; ++i) {
        BYTE d[32];
        if (ok && BCRYPT_SUCCESS(BCryptFinishHash(x[i], d, len[i], 0)))
            for (ULONG k = 0; k < len[i]; ++k) {
                wchar_t hx[3];
                swprintf_s(hx, L"%02x", d[k]);
                *out[i] += hx;
            }
        if (x[i]) BCryptDestroyHash(x[i]);
        if (a[i]) BCryptCloseAlgorithmProvider(a[i], 0);
    }
    return ok && !h->sha256.empty();
}

// ---------------------------------------------------------------- report.json: the few values the database keeps
std::wstring JsonStringAt(const std::string& j, size_t p)
{
    if (p >= j.size() || j[p] != '"')
        return {};
    std::string s;
    for (++p; p < j.size() && j[p] != '"'; ++p) {
        if (j[p] != '\\' || p + 1 >= j.size()) {
            s += j[p];
            continue;
        }
        const char e = j[++p];
        if (e == 'u' && p + 4 < j.size()) {
            const unsigned cp = strtoul(j.substr(p + 1, 4).c_str(), nullptr, 16);
            p += 4;
            s += Utf8(std::wstring(1, (wchar_t)cp));
        } else {
            s += e == 'n' ? '\n' : e == 't' ? '\t' : e == 'r' ? '\r' : e;
        }
    }
    return WideFromUtf8(s);
}

std::wstring JsonAfter(const std::string& j, const char* key)
{
    const size_t p = j.find(key);
    return p == std::string::npos ? std::wstring() : JsonStringAt(j, p + strlen(key));
}

// ---------------------------------------------------------------- iocs.txt sections -> types
const char* IocType(const std::wstring& title)
{
    if (title == L"domains") return "domain";
    if (title == L"urls") return "url";
    if (title == L"endpoints") return "endpoint";
    if (title == L"mutexes") return "mutex";
    if (title.rfind(L"TLS client", 0) == 0) return "ja3";
    if (title.rfind(L"accounts", 0) == 0) return "account";
    if (title.rfind(L"sha256", 0) == 0) return "sha256";
    return nullptr;
}

std::wstring Ellipsis(const std::wstring& sha) { return sha.size() > 16 ? sha.substr(0, 16) + L"…" : sha; }

}  // namespace

// ================================================================== public
std::wstring DbEngineId(const std::wstring& exeDir)
{
    // names, sizes and times of WinBox's programs and rules: a rebuilt sensor or an edited rule
    // means earlier conclusions are no longer this engine's
    std::wstring id;
    for (const std::wstring& pattern : {exeDir + L"\\winbox*.exe", exeDir + L"\\winbox*.dll", exeDir + L"\\rules\\*"}) {
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE)
            continue;
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                continue;
            wchar_t b[96];
            swprintf_s(b, L"|%lu.%lu.%lu.%lu", fd.nFileSizeLow, fd.nFileSizeHigh, fd.ftLastWriteTime.dwLowDateTime,
                       fd.ftLastWriteTime.dwHighDateTime);
            id += Lower(fd.cFileName) + b;
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    const std::string u = Utf8(id);
    BYTE d[32];
    if (!BCRYPT_SUCCESS(BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, (PUCHAR)u.data(), (ULONG)u.size(), d, sizeof(d))))
        return {};
    std::wstring hex;
    for (int i = 0; i < 8; ++i) {
        wchar_t hx[3];
        swprintf_s(hx, L"%02x", d[i]);
        hex += hx;
    }
    return hex;
}

bool DbCachedAnalysis(const std::wstring& sha256, const std::wstring& engine, DbAnalysis* out)
{
    if (sha256.empty() || engine.empty() || GetFileAttributesW(DbFile().c_str()) == INVALID_FILE_ATTRIBUTES)
        return false;
    Db db;
    if (!db.Open())
        return false;
    Stmt q(db, "SELECT at, score, verdict, isolation, session FROM analyses WHERE sha256=?1 AND engine=?2 ORDER BY id DESC");
    q.Bind(1, Lower(sha256)).Bind(2, engine);
    while (q.Row()) {
        const std::wstring session = q.Text(4);
        if (GetFileAttributesW((session + L"\\report.json").c_str()) == INVALID_FILE_ATTRIBUTES)
            continue;  // removed (winbox --clean): analyse again
        out->sha256 = Lower(sha256);
        out->at = q.Text(0);
        out->score = (int)q.Int(1);
        out->verdict = q.Text(2);
        out->isolation = q.Text(3);
        out->session = session;
        return true;
    }
    return false;
}

bool DbRecord(const std::wstring& samplePath, const std::wstring& sessionDir, const std::wstring& engine, std::wstring* error)
{
    std::string report, iocs;
    if (!ReadWholeFile(sessionDir + L"\\report.json", &report)) {
        *error = L"no report.json";
        return false;
    }
    ReadWholeFile(sessionDir + L"\\iocs.txt", &iocs);
    Hashes h;
    if (!HashFile(samplePath, &h)) {  // the sample is gone: the report still names its SHA-256
        const size_t p = report.find("\"sha256\":");
        h.sha256 = p == std::string::npos ? L"" : Lower(JsonStringAt(report, p + 9));
        if (h.sha256.empty()) {
            *error = L"cannot hash the sample";
            return false;
        }
    }
    int score = -1;
    const size_t sp = report.find("\"verdict\":{\"score\":");
    if (sp != std::string::npos)
        score = atoi(report.c_str() + sp + 19);
    const std::wstring verdict = JsonAfter(report, "\"label\":");
    const std::wstring isolation = JsonAfter(report, "\"isolation\":{\"level\":");
    const std::wstring now = Now();

    Db db;
    if (!db.Open()) {
        *error = db.Error();
        return false;
    }
    db.Exec("BEGIN IMMEDIATE");
    Stmt(db, "INSERT INTO samples(sha256, sha1, md5, size, name, first_seen, last_seen) VALUES(?1,?2,?3,?4,?5,?6,?6) "
             "ON CONFLICT(sha256) DO UPDATE SET last_seen=?6, sha1=COALESCE(NULLIF(?2,''), sha1), md5=COALESCE(NULLIF(?3,''), md5)")
        .Bind(1, h.sha256).Bind(2, h.sha1).Bind(3, h.md5).Bind(4, (long long)h.size).Bind(5, BaseName(samplePath)).Bind(6, now)
        .Run();
    Stmt(db, "INSERT INTO analyses(sha256, at, score, verdict, isolation, session, engine) VALUES(?1,?2,?3,?4,?5,?6,?7)")
        .Bind(1, h.sha256).Bind(2, now).Bind(3, (long long)score).Bind(4, verdict).Bind(5, isolation).Bind(6, sessionDir)
        .Bind(7, engine)
        .Run();
    Stmt upsert(db, "INSERT INTO iocs(type, value, first_seen, last_seen) VALUES(?1,?2,?3,?3) "
                    "ON CONFLICT(type, value) DO UPDATE SET last_seen=?3");
    Stmt link(db, "INSERT OR IGNORE INTO sample_iocs(sha256, ioc, context) VALUES(?1,?2,?3)");
    const char* type = nullptr;
    const std::wstring text = WideFromUtf8(iocs);
    size_t pos = 0;
    while (pos < text.size()) {
        size_t e = text.find(L'\n', pos);
        if (e == std::wstring::npos)
            e = text.size();
        const std::wstring line = Trim(text.substr(pos, e - pos));
        pos = e + 1;
        if (line.empty())
            continue;
        if (line[0] == L'#') {
            type = IocType(Trim(line.substr(1)));
            continue;
        }
        if (!type)
            continue;
        std::wstring value = line, context;
        if (!strcmp(type, "sha256") || !strcmp(type, "ja3")) {  // "<hash>  <path | server name>"
            const size_t sp2 = line.find_first_of(L" \t");
            if (sp2 != std::wstring::npos)
                value = line.substr(0, sp2), context = Trim(line.substr(sp2));
        }
        if (!strcmp(type, "sha256") || !strcmp(type, "domain"))
            value = Lower(value);
        if (value.empty() || value.size() > 2048 || (!strcmp(type, "sha256") && value == h.sha256))
            continue;
        upsert.Bind(1, Widen(type)).Bind(2, value).Bind(3, now).Run();
        Stmt id(db, "SELECT id FROM iocs WHERE type=?1 AND value=?2");
        id.Bind(1, Widen(type)).Bind(2, value);
        if (id.Row())
            link.Bind(1, h.sha256).Bind(2, id.Int(0)).Bind(3, context).Run();
    }
    if (!db.Exec("COMMIT")) {
        *error = db.Error();
        db.Exec("ROLLBACK");
        return false;
    }
    return true;
}

std::vector<DbSharedIoc> DbSharedIocs(const std::wstring& sha256)
{
    std::vector<DbSharedIoc> out;
    Db db;
    if (GetFileAttributesW(DbFile().c_str()) == INVALID_FILE_ATTRIBUTES || !db.Open())
        return out;
    Stmt q(db, "SELECT i.id, i.type, i.value, (SELECT COUNT(*) FROM sample_iocs o WHERE o.ioc=i.id AND o.sha256<>?1) n "
               "FROM sample_iocs s JOIN iocs i ON i.id=s.ioc WHERE s.sha256=?1 AND n>0 ORDER BY n DESC, i.type, i.value LIMIT 20");
    q.Bind(1, Lower(sha256));
    while (q.Row()) {
        DbSharedIoc s;
        s.type = q.Text(1);
        s.value = q.Text(2);
        s.count = (int)q.Int(3);
        Stmt o(db, "SELECT o.sha256 FROM sample_iocs o JOIN samples m ON m.sha256=o.sha256 WHERE o.ioc=?1 AND o.sha256<>?2 "
                   "ORDER BY m.last_seen DESC LIMIT 5");
        o.Bind(1, q.Int(0)).Bind(2, Lower(sha256));
        while (o.Row())
            s.samples.push_back(o.Text(0));
        out.push_back(std::move(s));
    }
    return out;
}

void DbPrintShared(const std::wstring& sha256)
{
    const auto shared = DbSharedIocs(sha256);
    if (shared.empty())
        return;
    wprintf(L"[winbox] seen in other samples (%ls):\n", DbFile().c_str());
    for (const auto& s : shared) {
        std::wstring who;
        for (const auto& x : s.samples)
            who += (who.empty() ? L"" : L", ") + Ellipsis(x);
        wprintf(L"         %-8ls %ls  - %d other sample%ls: %ls\n", s.type.c_str(), s.value.c_str(), s.count,
                s.count == 1 ? L"" : L"s", who.c_str());
    }
}

namespace {

struct QueryResult {
    struct Sample {
        std::wstring sha256, sha1, md5, name, first, last;
        long long size = 0;
        std::vector<DbAnalysis> analyses;
        std::vector<std::pair<std::wstring, std::wstring>> iocs;  // type, value
    };
    struct Ioc {
        std::wstring type, value, first, last;
        std::vector<std::pair<std::wstring, std::wstring>> samples;  // sha256, name
    };
    std::vector<Sample> samples;
    std::vector<Ioc>    iocs;
};

QueryResult Lookup(const std::wstring& raw)
{
    QueryResult r;
    const std::wstring q = Trim(raw);
    Db db;
    if (q.empty() || GetFileAttributesW(DbFile().c_str()) == INVALID_FILE_ATTRIBUTES || !db.Open())
        return r;
    const bool hash = IsHex(q) && (q.size() == 32 || q.size() == 40 || q.size() == 64);
    if (hash) {
        Stmt s(db, "SELECT sha256, sha1, md5, size, name, first_seen, last_seen FROM samples WHERE sha256=?1 OR sha1=?1 OR md5=?1");
        s.Bind(1, Lower(q));
        while (s.Row()) {
            QueryResult::Sample m;
            m.sha256 = s.Text(0), m.sha1 = s.Text(1), m.md5 = s.Text(2), m.size = s.Int(3), m.name = s.Text(4);
            m.first = s.Text(5), m.last = s.Text(6);
            Stmt a(db, "SELECT at, score, verdict, isolation, session FROM analyses WHERE sha256=?1 ORDER BY id DESC LIMIT 10");
            a.Bind(1, m.sha256);
            while (a.Row()) {
                DbAnalysis x;
                x.at = a.Text(0), x.score = (int)a.Int(1), x.verdict = a.Text(2), x.isolation = a.Text(3), x.session = a.Text(4);
                m.analyses.push_back(x);
            }
            Stmt i(db, "SELECT i.type, i.value FROM sample_iocs s JOIN iocs i ON i.id=s.ioc WHERE s.sha256=?1 ORDER BY i.type, i.value");
            i.Bind(1, m.sha256);
            while (i.Row())
                m.iocs.emplace_back(i.Text(0), i.Text(1));
            r.samples.push_back(std::move(m));
        }
    }
    // indicators: exact first, then (for words of 4+ characters) containing it
    for (int pass = 0; pass < 2 && r.iocs.empty(); ++pass) {
        if (pass == 1 && (q.size() < 4 || hash))
            break;
        Stmt s(db, pass == 0 ? "SELECT id, type, value, first_seen, last_seen FROM iocs WHERE value=?1 LIMIT 20"
                             : "SELECT id, type, value, first_seen, last_seen FROM iocs WHERE value LIKE '%' || ?1 || '%' LIMIT 20");
        s.Bind(1, q);
        while (s.Row()) {
            QueryResult::Ioc c;
            c.type = s.Text(1), c.value = s.Text(2), c.first = s.Text(3), c.last = s.Text(4);
            Stmt m(db, "SELECT m.sha256, m.name FROM sample_iocs x JOIN samples m ON m.sha256=x.sha256 WHERE x.ioc=?1 "
                       "ORDER BY m.last_seen DESC LIMIT 50");
            m.Bind(1, s.Int(0));
            while (m.Row())
                c.samples.emplace_back(m.Text(0), m.Text(1));
            r.iocs.push_back(std::move(c));
        }
    }
    return r;
}

}  // namespace

bool DbQuery(const std::wstring& q)
{
    const QueryResult r = Lookup(q);
    if (r.samples.empty() && r.iocs.empty())
        return false;
    for (const auto& m : r.samples) {
        wprintf(L"sample   %ls\n         md5 %ls  sha1 %ls\n         %ls, %lld bytes, first seen %ls, last seen %ls\n",
                m.sha256.c_str(), m.md5.c_str(), m.sha1.c_str(), m.name.c_str(), m.size, m.first.c_str(), m.last.c_str());
        for (const auto& a : m.analyses)
            wprintf(L"  %ls  %-20ls score %3d  [%ls]  %ls\\report.html\n", a.at.c_str(), a.verdict.c_str(), a.score,
                    a.isolation.c_str(), a.session.c_str());
        for (const auto& [t, v] : m.iocs)
            wprintf(L"  ioc  %-8ls %ls\n", t.c_str(), v.c_str());
        DbPrintShared(m.sha256);
    }
    for (const auto& c : r.iocs) {
        wprintf(L"%-8ls %ls  (first seen %ls, last seen %ls) - %zu sample%ls\n", c.type.c_str(), c.value.c_str(), c.first.c_str(),
                c.last.c_str(), c.samples.size(), c.samples.size() == 1 ? L"" : L"s");
        for (const auto& [sha, name] : c.samples)
            wprintf(L"         %ls  %ls\n", sha.c_str(), name.c_str());
    }
    return true;
}

std::string DbQueryJson(const std::wstring& q)
{
    const QueryResult r = Lookup(q);
    std::string j = "{\"query\":" + JsonStr(q) + ",\"samples\":[";
    for (size_t k = 0; k < r.samples.size(); ++k) {
        const auto& m = r.samples[k];
        j += std::string(k ? "," : "") + "{\"sha256\":" + JsonStr(m.sha256) + ",\"sha1\":" + JsonStr(m.sha1) + ",\"md5\":" +
             JsonStr(m.md5) + ",\"name\":" + JsonStr(m.name) + ",\"size\":" + std::to_string(m.size) + ",\"first_seen\":" +
             JsonStr(m.first) + ",\"last_seen\":" + JsonStr(m.last) + ",\"analyses\":[";
        for (size_t i = 0; i < m.analyses.size(); ++i) {
            const auto& a = m.analyses[i];
            j += std::string(i ? "," : "") + "{\"at\":" + JsonStr(a.at) + ",\"score\":" + std::to_string(a.score) + ",\"verdict\":" +
                 JsonStr(a.verdict) + ",\"isolation\":" + JsonStr(a.isolation) + ",\"session\":" + JsonStr(a.session) + "}";
        }
        j += "],\"iocs\":[";
        for (size_t i = 0; i < m.iocs.size(); ++i)
            j += std::string(i ? "," : "") + "{\"type\":" + JsonStr(m.iocs[i].first) + ",\"value\":" + JsonStr(m.iocs[i].second) + "}";
        j += "]}";
    }
    j += "],\"iocs\":[";
    for (size_t k = 0; k < r.iocs.size(); ++k) {
        const auto& c = r.iocs[k];
        j += std::string(k ? "," : "") + "{\"type\":" + JsonStr(c.type) + ",\"value\":" + JsonStr(c.value) + ",\"first_seen\":" +
             JsonStr(c.first) + ",\"last_seen\":" + JsonStr(c.last) + ",\"samples\":[";
        for (size_t i = 0; i < c.samples.size(); ++i)
            j += std::string(i ? "," : "") + "{\"sha256\":" + JsonStr(c.samples[i].first) + ",\"name\":" + JsonStr(c.samples[i].second) + "}";
        j += "]}";
    }
    return j + "]}";
}
