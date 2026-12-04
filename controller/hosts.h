// hosts.h - which program opens a document / script / shortcut sample (see hosts.cpp).
#pragma once
#include <string>
#include <vector>

struct HostPlan {
    std::wstring              host;  // empty: the sample runs itself
    std::vector<std::wstring> args;  // the host's arguments (the sample included)
    std::wstring              how;   // for the banner: "wscript.exe", "opened with WINWORD.EXE", ...
};

bool HostFor(const std::wstring& file, const std::wstring& dllExport, HostPlan* plan, std::wstring* error);
