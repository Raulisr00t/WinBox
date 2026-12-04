// arch.h - the few things the sensor does differently in its x64 and x86 (WoW64) builds.
//
//                     x64 (winbox_hook.dll)               x86 (winbox_hook32.dll, WoW64)
//   syscall stub      mov r10,rcx; mov eax,SSN;           mov eax,SSN; mov edx,Wow64SystemServiceCall;
//                     test [7FFE0308],1; jne; syscall;    call edx; ret N
//                     ret; int 2Eh; ret
//   hook jump         jmp rel32 -> relay slot within      jmp rel32 straight to the target
//                     2 GB -> jmp [rip] absolute          (the whole address space is reachable)
//   per-index thunk   mov r11d, idx ; jmp [rip] entry     push idx ; jmp entry
//   direct syscalls   instrumentation callback            gate in front of wow64cpu's far jump to
//                                                         64-bit mode (every syscall passes it)
#pragma once
#include <windows.h>
#include <winternl.h>
#include <stddef.h>

#ifdef _WIN64
constexpr size_t kTebTlsPointer = 0x58;   // TEB->ThreadLocalStoragePointer
constexpr size_t kJumpBytes = 14;
#else
constexpr size_t kTebTlsPointer = 0x2C;
constexpr size_t kJumpBytes = 5;
#endif

typedef IMAGE_NT_HEADERS WbNtHeaders;  // the native kind for this build
typedef IMAGE_THUNK_DATA WbThunkData;

inline WbNtHeaders* WbNt(uintptr_t base)
{
    return (WbNtHeaders*)(base + ((IMAGE_DOS_HEADER*)base)->e_lfanew);
}

// Unconditional jump to `target`, written at its final address. Returns its length.
inline size_t WbEmitJump(BYTE* at, const void* target)
{
#ifdef _WIN64
    at[0] = 0xFF;  // jmp qword ptr [rip+0]
    at[1] = 0x25;
    *(UINT32*)(at + 2) = 0;
    *(UINT64*)(at + 6) = (UINT64)target;
    return 14;
#else
    at[0] = 0xE9;  // jmp rel32
    *(INT32*)(at + 1) = (INT32)((intptr_t)target - ((intptr_t)at + 5));
    return 5;
#endif
}

// Per-hook thunk: hands `index` to a shared entry routine (generic and pre-call hooks).
// x64: in r11d. x86: pushed, so the entry sees [esp] = index, [esp+4] = return address.
inline void WbEmitIndexThunk(BYTE* at, UINT32 index, const void* entry)
{
#ifdef _WIN64
    at[0] = 0x41;  // mov r11d, imm32
    at[1] = 0xBB;
    *(UINT32*)(at + 2) = index;
    WbEmitJump(at + 6, entry);
#else
    at[0] = 0x68;  // push imm32
    *(UINT32*)(at + 1) = index;
    WbEmitJump(at + 5, entry);
#endif
}

// UniqueProcessId inside SYSTEM_PROCESS_INFORMATION.
constexpr size_t kSpiPidOffset = offsetof(SYSTEM_PROCESS_INFORMATION, UniqueProcessId);
