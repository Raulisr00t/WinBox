// perebuild.h - a PE image dumped from memory, rebuilt into a loadable file (see perebuild.cpp).
#pragma once
#include <windows.h>
#include <stdint.h>
#include <vector>
#include <string>

// mem: the image as mapped at `base`; process: for naming import slots (may be null).
// out: the file; imports: "rva  dll  module!function" lines for slots without a name entry.
bool RebuildPe(const std::vector<BYTE>& mem, uint64_t base, HANDLE process, std::vector<BYTE>* out, std::wstring* imports);
