// wb_inject.h - LoadLibraryW injection into a (typically suspended, freshly created) process.
// Shared by the controller (root process) and the sensor (child processes).
//
// Works on a process that has not run yet: the remote thread is the first thread to enter
// LdrInitializeThunk, so it performs process initialization (loading kernel32) before
// calling LoadLibraryW. kernel32 is mapped at the same base in every process of a boot.
#pragma once
#include <windows.h>
#include <wchar.h>

// Returns ERROR_SUCCESS or a Win32 error code.
inline DWORD WbInjectDll(HANDLE hProcess, const wchar_t* dllPath, DWORD timeoutMs)
{
    const SIZE_T bytes = (wcslen(dllPath) + 1) * sizeof(wchar_t);
    void* remote = VirtualAllocEx(hProcess, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote)
        return GetLastError();

    DWORD err = ERROR_SUCCESS;
    if (!WriteProcessMemory(hProcess, remote, dllPath, bytes, nullptr)) {
        err = GetLastError();
    } else {
        auto loadLib = (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
        HANDLE th = CreateRemoteThread(hProcess, nullptr, 0, loadLib, remote, 0, nullptr);
        if (!th) {
            err = GetLastError();
        } else {
            if (WaitForSingleObject(th, timeoutMs) != WAIT_OBJECT_0) {
                err = WAIT_TIMEOUT;
            } else {
                DWORD code = 0;  // low 32 bits of the HMODULE; 0 = LoadLibrary failed
                GetExitCodeThread(th, &code);
                if (code == 0)
                    err = ERROR_DLL_INIT_FAILED;
            }
            CloseHandle(th);
        }
    }
    if (err != WAIT_TIMEOUT)  // the thread may still be using the buffer
        VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE);
    return err;
}

// True if the process is an x64-native process (the only kind this build can instrument).
inline bool WbIsX64Process(HANDLE hProcess)
{
    USHORT procMachine = 0, nativeMachine = 0;
    if (!IsWow64Process2(hProcess, &procMachine, &nativeMachine))
        return false;
    return procMachine == IMAGE_FILE_MACHINE_UNKNOWN && nativeMachine == IMAGE_FILE_MACHINE_AMD64;
}
