// winbox_fakepayload.exe - harmless stand-in that fakenet serves whenever a sample downloads an
// executable. If the dropper writes and starts it, its execution shows up in the WinBox log.
#include <windows.h>
#include <stdio.h>

int wmain(int argc, wchar_t** argv)
{
    wchar_t self[MAX_PATH] = L"";
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    wchar_t msg[600];
    swprintf_s(msg, L"[WinBox] stand-in payload executed: %ls (pid %lu, %d args)", self, GetCurrentProcessId(), argc - 1);
    OutputDebugStringW(msg);
    wprintf(L"%ls\n", msg);
    (void)argv;
    return 0;
}
