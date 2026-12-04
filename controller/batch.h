// batch.h - several samples, several at a time (see batch.cpp).
#pragma once
#include <string>
#include <vector>

// input: a folder (every .exe/.ps1/... in it) or a text file with one path per line.
// passArgs: options handed to every child winbox (timeout, policies, ...).
int RunBatch(const std::wstring& input, int jobs, const std::wstring& outDir, const std::vector<std::wstring>& passArgs,
             const std::wstring& winboxExe);
