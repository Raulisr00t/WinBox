// diag.h - WinBox's own diagnostics: what it did (a structured log) and, if it ever crashes, why
// (a minidump). Not the sample's events - those are in each session's events.jsonl.
//
//   %LOCALAPPDATA%\WinBox\logs\winbox-YYYYMMDD.jsonl   one JSON object per line: time, pid, tool,
//                                                       level, event, message, fields; kept 14 days
//   %LOCALAPPDATA%\WinBox\crashes\<tool>-<time>-<pid>.dmp  on an unhandled exception, a C++
//                                                       terminate, a CRT invalid parameter or a pure call
// The same records go to ETW (TraceLogging provider "WinBox", {7c1d6bd2-7c2a-5e0b-9f86-1f6c2f6f0d8a})
// for Windows' own tracing tools. WINBOX_LOG_DIR / WINBOX_CRASH_DIR move them (the test suite).
#pragma once
#include <string>
#include <utility>
#include <vector>

// Once per process, first thing in main: the tool's name ("winbox", "winbox_image" ...).
void DiagInit(const wchar_t* tool);

enum class DiagLevel { Info, Warning, Error };
using DiagFields = std::vector<std::pair<std::string, std::wstring>>;

// event: a stable machine name ("analysis.start", "microvm.boot" ...); message: for people.
void DiagLog(DiagLevel level, const char* event, const std::wstring& message, const DiagFields& fields = {});

// Where a crash dump of this process would go (for messages and tests).
std::wstring DiagCrashDir();
