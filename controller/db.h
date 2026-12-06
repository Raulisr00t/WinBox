// WinBox's analysis database: every sample (MD5 / SHA-1 / SHA-256), every analysis and every
// indicator, and which samples share which indicators. Windows' own SQLite (winsqlite3.dll),
// %LOCALAPPDATA%\WinBox\winbox.db. Written by the controller that owns the session: the host for
// micro-VM runs (the guest's database is thrown away with the VM), batch / API children for theirs.
#pragma once
#include <string>
#include <vector>

struct DbAnalysis {
    std::wstring sha256, at, verdict, isolation, session;
    int          score = -1;
};

struct DbSharedIoc {
    std::wstring              type, value;
    std::vector<std::wstring> samples;  // other samples' SHA-256 (most recent first, at most 5)
    int                       count = 0;  // how many other samples
};

// What this build of WinBox would conclude: its programs and rules (size + time). A cached result
// is only reused for the same engine.
std::wstring DbEngineId(const std::wstring& exeDir);
// The latest analysis of this sample by this engine whose report still exists.
bool DbCachedAnalysis(const std::wstring& sha256, const std::wstring& engine, DbAnalysis* out);
// After an analysis: the sample's hashes, report.json's verdict and iocs.txt's indicators.
bool DbRecord(const std::wstring& samplePath, const std::wstring& sessionDir, const std::wstring& engine,
              std::wstring* error);
// This sample's indicators that other samples showed too.
std::vector<DbSharedIoc> DbSharedIocs(const std::wstring& sha256);
// Prints them (console summary after an analysis or a cached result).
void DbPrintShared(const std::wstring& sha256);
// winbox <md5|sha1|sha256|indicator>: everything the database knows. false = nothing matched.
bool DbQuery(const std::wstring& q);
// The same as JSON (the API's GET /lookup?q=).
std::string DbQueryJson(const std::wstring& q);
