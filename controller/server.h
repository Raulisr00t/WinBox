// server.h - local HTTP/JSON API (see server.cpp).
#pragma once
#include <string>
#include <vector>

int RunServer(int port, const std::wstring& outDir, const std::vector<std::wstring>& passArgs, const std::wstring& winboxExe);
