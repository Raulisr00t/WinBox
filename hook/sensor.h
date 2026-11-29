// sensor.h - internal interfaces of winbox_hook.dll (the in-process sensor).
//
// Rules for anything reachable from a detour:
//   * no heap allocation (a detour may run while the caller holds the heap lock)
//   * no loader calls that can take the loader lock (LoadLibrary, GetProcAddress on unloaded modules)
//   * every read of caller memory goes through the Safe* helpers (SEH-protected)
#pragma once
#include "../common/wb_nt.h"
#include "../common/wb_protocol.h"
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

// ---------------------------------------------------------------- global state
extern HMODULE  g_self;
extern wchar_t  g_selfPath[MAX_PATH];
extern WbConfig g_cfg;
extern volatile LONG g_active;     // 1 once connected + hooks installed

// ---------------------------------------------------------------- reentrancy guard
// Per-thread depth counter in static TLS. Logging happens only at depth 0, so syscalls
// made by the sensor itself (pipe writes, name lookups, injection) are never logged.
bool WbTlsReady();
bool WbTryEnter();    // true (and depth++) only if active, TLS ready and depth == 0
void WbEnterForce();  // depth++ unconditionally (TLS must be ready)
void WbLeave();       // depth--

struct WbGuard {
    bool  ok;
    DWORD lastError;
    WbGuard() : ok(WbTryEnter()), lastError(0) { if (ok) lastError = GetLastError(); }
    ~WbGuard() { if (ok) { SetLastError(lastError); WbLeave(); } }
    explicit operator bool() const { return ok; }
    WbGuard(const WbGuard&) = delete;
    WbGuard& operator=(const WbGuard&) = delete;
};

// ---------------------------------------------------------------- safe memory access
bool   WbSafeCopy(void* dst, const void* src, size_t size);
template <class T> inline bool WbSafeRead(const T* src, T& out) { return src && WbSafeCopy(&out, src, sizeof(T)); }
size_t WbSafeCopyUS(PCUNICODE_STRING us, wchar_t* out, size_t cch);           // returns chars copied
size_t WbSafeCopyWide(const wchar_t* src, size_t maxChars, wchar_t* out, size_t cch);
size_t WbFormatObjectPath(POBJECT_ATTRIBUTES oa, wchar_t* out, size_t cch);   // resolves RootDirectory
bool   WbContainsI(const wchar_t* hay, const wchar_t* needle);
const wchar_t* WbBaseName(const wchar_t* path);

// ---------------------------------------------------------------- module map
struct WbModInfo {
    uintptr_t base;
    bool      plumbing;   // system DLL that only forwards work (kernelbase, advapi32, ...)
    wchar_t   name[64];
};
void WbModulesInit();
void WbModulesOnLoad(uintptr_t base, size_t size, PCUNICODE_STRING baseName);
void WbModulesOnUnload(uintptr_t base);
// Looks up an address: loaded module table first, then MEM_IMAGE mappings.
// Returns false if the address is not backed by any image (private / shellcode memory).
bool WbLookupAddress(const void* addr, WbModInfo* out);
// True if kernelbase!CreateProcessInternalW is on the current call stack.
extern uintptr_t g_createProcessInternalW;
bool WbInCreateProcess();
// Names a handle the table does not know (console, pipe, disk file, directory object...).
bool WbResolveHandle(HANDLE h, wchar_t* out, size_t cch);

// ---------------------------------------------------------------- handle -> name table
enum WbHandleFlags : uint32_t {
    WB_H_REDIRECTED = 0x01,   // handle refers to the sandbox copy of the named object
    WB_H_SHADOWED   = 0x02,   // real key handle whose writes were moved to a shadow key
};
void WbHandlesInit();
void WbHandleSet(HANDLE h, const wchar_t* name, uint32_t flags = 0);
bool WbHandleGet(HANDLE h, wchar_t* out, size_t cch, uint32_t* flags = nullptr);
void WbHandleDel(HANDLE h);

// ---------------------------------------------------------------- isolation (isolation.cpp)
// All functions must be called with the guard held: the file/registry calls they make then
// pass straight through the detours to the real system.
struct WbRedirect {
    bool              redirect = false;  // use oa instead of the caller's attributes
    bool              notFound = false;  // object was deleted inside the sandbox
    bool              toReal = false;    // redirect is to the real object by absolute path (the
                                         // caller's RootDirectory was a sandbox handle)
    ACCESS_MASK       access = 0;        // access mask to pass on (may have write rights removed)
    wchar_t           virt[600];         // the path the program asked for (resolved, absolute)
    wchar_t           target[700];       // sandbox path actually opened
    UNICODE_STRING    us;
    OBJECT_ATTRIBUTES oa;
};
void WbIsolationInit();
bool WbFsActive();
bool WbRegActive();
// Files: disposition uses FILE_* create dispositions (FILE_OPEN for NtOpenFile / queries).
void WbFsPrepare(POBJECT_ATTRIBUTES oa, ACCESS_MASK access, ULONG disposition, ULONG options, WbRedirect* r);
// The container was denied a read-only directory open (e.g. the drive root): point the open at
// the sandbox mirror of that directory instead.
bool WbFsDeniedDirectoryFallback(POBJECT_ATTRIBUTES oa, WbRedirect* r);
// Directory listing for a real directory that has sandbox content: real + sandbox entries,
// sandbox wins, deleted entries hidden. Returns false when the call should go to the system.
bool WbFsQueryDirectory(HANDLE dir, PIO_STATUS_BLOCK iosb, PVOID info, ULONG length, ULONG infoClass,
                        bool single, PUNICODE_STRING pattern, bool restart, NTSTATUS* status);
void WbFsDirectoryClosed(HANDLE dir);
void WbFsMarkDeleted(const wchar_t* virt);
void WbFsUnmarkDeleted(const wchar_t* virt);
bool WbFsTranslate(const wchar_t* virt, wchar_t* out, size_t cch);   // virtual NT path -> sandbox NT path
// Registry
void   WbRegPrepare(POBJECT_ATTRIBUTES oa, ACCESS_MASK access, bool create, WbRedirect* r);
void   WbRegMarkDeleted(const wchar_t* virt);
HANDLE WbRegShadowForHandle(HANDLE key, bool* mustClose);  // write target for a key handle
HANDLE WbRegReadTarget(HANDLE key, bool* mustClose);       // read target for a key handle
bool   WbRegEnumerateMerged(HANDLE key, ULONG index, ULONG infoClass, PVOID info, ULONG length,
                            PULONG resultLength, NTSTATUS* status);

// ---------------------------------------------------------------- ipc
bool WbIpcConnect(const WbHello& hello);   // connects, sends HELLO, receives g_cfg
void WbIpcSend(const void* msg, DWORD size);
// One request/reply exchange on a separate, short-lived connection (guard must be held).
bool WbIpcRequest(const void* request, DWORD requestSize, void* reply, DWORD replySize);

// ---------------------------------------------------------------- hook engine
// Hooks an ntdll syscall stub. *original receives a trampoline that performs the real syscall.
bool WbHookPrepare(const char* name, void* detour, void** original);
int  WbHookCommit();   // patches all prepared stubs, returns number installed
// Re-checks every committed patch; calls onTampered for each overwritten one and restores it.
int  WbHookVerify(void (*onTampered)(const char* name));

// ---------------------------------------------------------------- syscall monitor (monitor.cpp)
void WbSyscallTableInit();     // before hooks are committed: reads the pristine ntdll stubs
void WbSyscallMonitorInit();   // instrumentation callback + watchdog thread
void WbSyscallMonitorOnModule(const wchar_t* baseName, HMODULE module);
const char* WbSyscallNameForStub(const void* stub);

// ---------------------------------------------------------------- event builder
struct WbEv {
    WbEvent e;
    size_t  n;  // chars used in e.detail

    void Begin(const char* api, uint16_t category, NTSTATUS status, void* returnAddress, bool stackWalk = true);
    void Add(const wchar_t* fmt, ...);
    void AddStr(const wchar_t* s);
    void AddUS(PCUNICODE_STRING us);
    void AddHex(const void* p, size_t len, size_t max);
    void AddAscii(const void* p, size_t len, size_t max);
    void AddProcess(DWORD pid);          // " pid=1234(lsass.exe)"
    void Flag(uint32_t f, const wchar_t* tag = nullptr);  // tag is appended as " [tag]"
    void Send();
};

// Emits a sandbox/info event outside of any detour.
void WbInfo(const wchar_t* fmt, ...);

// ---------------------------------------------------------------- DNS (dns.cpp)
void WbDnsInit();                                          // hooks resolvers already loaded
void WbDnsOnModule(HMODULE module, const wchar_t* baseName);  // from the DLL load notification
// Name a fake address was handed out for (simulated DNS), if any.
bool WbFakeNameForIp(const uint8_t ip[4], wchar_t* out, size_t cch);
// ws2_32!getsockopt once ws2_32 is loaded (used to tell TCP from UDP sockets), else null.
typedef int(__stdcall* WbGetSockOpt_t)(uintptr_t s, int level, int optname, char* optval, int* optlen);
extern WbGetSockOpt_t g_getsockopt;

// ---------------------------------------------------------------- detours
int WbInstallDetours(wchar_t* failed, size_t cch);  // returns hooks installed; failed names appended
int WbPrepareGenericHooks();                         // generic.cpp: log-only hooks for the rest
