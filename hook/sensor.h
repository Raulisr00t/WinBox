// sensor.h - internal interfaces of winbox_hook.dll (the in-process sensor).
//
// Rules for anything reachable from a detour:
//   * no heap allocation (a detour may run while the caller holds the heap lock)
//   * no loader calls that can take the loader lock (LoadLibrary, GetProcAddress on unloaded modules)
//   * every read of caller memory goes through the Safe* helpers (SEH-protected)
#pragma once
#include "../common/wb_nt.h"
#include "../common/wb_protocol.h"
#include "arch.h"
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

// ---------------------------------------------------------------- global state
extern HMODULE   g_self;
extern uintptr_t g_selfEnd;            // end of our own image (for "did this come from the sensor?")
extern wchar_t   g_selfPath[MAX_PATH];
extern wchar_t   g_pipeName[64];       // this session's random pipe (from the boot block)
extern wchar_t   g_selfImage[260];     // this process's image path (Win32 form)
extern WbConfig  g_cfg;
extern volatile LONG g_active;     // 1 once connected + hooks installed
inline bool WbIsSelf(uintptr_t a) { return a >= (uintptr_t)g_self && a < g_selfEnd; }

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
    bool      system;     // loaded from the Windows directory
    wchar_t   name[64];
};
void WbModulesInit();
void WbModulesOnLoad(uintptr_t base, size_t size, PCUNICODE_STRING baseName, PCUNICODE_STRING fullName);
void WbModulesOnUnload(uintptr_t base);
// Looks up an address: loaded module table first, then MEM_IMAGE mappings.
// Returns false if the address is not backed by any image (private / shellcode memory).
bool WbLookupAddress(const void* addr, WbModInfo* out);
// True if kernelbase!CreateProcessInternalW is on the current call stack.
extern uintptr_t g_createProcessInternalW;
extern uintptr_t g_createProcessInternalEnd;
bool WbInCreateProcess();
// Names a handle the table does not know (console, pipe, disk file, directory object...).
bool WbResolveHandle(HANDLE h, wchar_t* out, size_t cch);

// ---------------------------------------------------------------- handle -> name table
enum WbHandleFlags : uint32_t {
    WB_H_REDIRECTED = 0x01,   // handle refers to the sandbox copy of the named object
    WB_H_SHADOWED   = 0x02,   // real key handle whose writes were moved to a shadow key
    WB_H_DELETE_ON_CLOSE = 0x04,  // sandbox file opened with FILE_DELETE_ON_CLOSE: soft-deleted at close
    WB_H_SOFT_DELETED    = 0x08,  // the program set delete disposition on this (sandbox) file
    WB_H_IMAGE_SECTION   = 0x10,  // an image section was created from this file handle
    WB_H_DENIED_REAL     = 0x20,  // real directory the container may not list (opened via its sandbox
                                  // mirror); listings come from the controller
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
    bool              vmHidden = false;  // notFound because it is a VM guest artefact (hardware profile)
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
bool WbFsVirtualDevicePath(const wchar_t* virt, wchar_t* out, size_t cch);  // "\??\C:\x" -> "\Device\HarddiskVolumeN\x"
// Registry
void   WbRegPrepare(POBJECT_ATTRIBUTES oa, ACCESS_MASK access, bool create, WbRedirect* r);
void   WbRegMarkDeleted(const wchar_t* virt);
HANDLE WbRegShadowForHandle(HANDLE key, bool* mustClose);  // write target for a key handle
HANDLE WbRegReadTarget(HANDLE key, bool* mustClose, NTSTATUS* failure);  // read target for a key handle
bool   WbRegEnumerateMerged(HANDLE key, ULONG index, ULONG infoClass, PVOID info, ULONG length,
                            PULONG resultLength, NTSTATUS* status);

// ---------------------------------------------------------------- ipc
bool WbIpcConnect(const WbHello& hello);   // connects, sends HELLO, receives g_cfg
void WbIpcStartSender();                   // queue + batching sender thread
void WbIpcDrain(bool final);               // send everything queued now; final = sender is going away
// One request/reply exchange on a separate, short-lived connection (guard must be held).
bool WbIpcRequest(const void* request, DWORD requestSize, void* reply, DWORD replySize);
bool WbIpcRequestVar(const void* request, DWORD requestSize, void* reply, DWORD cap, DWORD* got);
// A real directory entry, from the controller (for folders the container may not list).
// Returns false if it does not exist or the controller cannot tell.
bool WbFsRealEntry(const wchar_t* ntPath, WbDirEntry* out);
// Asks the controller to collect evidence from this process's memory (synchronous).
bool WbIpcCapture(uint32_t kind, const void* addr, uint64_t size, const char* reason, const wchar_t* name,
                  WbCaptureReply* reply = nullptr);

// ---------------------------------------------------------------- export hooks (exports.cpp)
// Redirects an ordinary DLL export (EAT + IATs of already-loaded modules). Fails for forwarders.
bool WbHookExport(HMODULE module, const char* name, void* detour, void** original);
bool WbHookExportByName(const wchar_t* moduleName, const char* name, void* detour, void** original);
void WbPatchImports(void* original, void* detour);
// Is addr on a page of our export stubs? Names the hooked export (what the program believes it patches).
bool WbExportStubAt(const void* addr, const char** name, const wchar_t** module);
bool WbExportName(const void* addr, wchar_t* out, size_t cch);  // "amsi.dll!AmsiScanBuffer"
// Watchdog: restores overwritten export stubs, calls onTampered for each.
int  WbExportStubsVerify(void (*onTampered)(const char* name, const wchar_t* module));

// ---------------------------------------------------------------- extras (extras.cpp)
void WbExtrasInit();                                          // after the syscall hooks: export hooks
void WbOnModuleLoaded(HMODULE module, const wchar_t* baseName);  // loader notification fan-out
void WbAmsiInit();
void WbAmsiOnModule(HMODULE module, const wchar_t* baseName);
void WbRpcInit();
void WbRpcOnModule(HMODULE module, const wchar_t* baseName);
void WbUiInit();
void WbUiOnModule(HMODULE module, const wchar_t* baseName);
void WbTimeInit();
void WbTimeOnModule(HMODULE module, const wchar_t* baseName);

// ---------------------------------------------------------------- hardware profile (hwprofile.cpp)
bool     WbHwActive();
void     WbHwInit();
void     WbEvasionInit();
void     WbIdInit();                                       // identity.cpp
const wchar_t* WbIdComputerName();                         // the session's computer name
uint32_t WbIdValue(uint32_t salt);                         // a stable per-session pseudo-random value
void     WbIdFixValue(const wchar_t* key, PCUNICODE_STRING valueName, ULONG cls, PVOID info, ULONG length);
void     WbIdFixVolume(ULONG cls, PVOID info, ULONG length);
void     WbIdFixMac(BYTE* mac, ULONG len);
void     WbUserInit();                                     // user.cpp: cursor / input / clipboard
void     WbUserOnModule(HMODULE module, const wchar_t* baseName);
// self-protection (selfprotect.cpp): the program may not tamper with the sensor's code or threads
void     WbSelfProtectInit();
void     WbProtectRegion(const void* base, size_t size);
void     WbProtectThread(HANDLE thread);
bool     WbTamperMemory(const char* api, HANDLE process, const void* address, size_t size, void* ret);  // true: refuse
bool     WbTamperThread(const char* api, HANDLE thread, void* ret);                                      // true: refuse
void     WbWmiOnCreated(REFCLSID clsid, void* obj);          // wmi.cpp: a WbemLocator was created
void     WbWmiLogQuery(const char* api, const wchar_t* lang, const wchar_t* query, HRESULT hr, void* ret);  // wmi.cpp
void     WbWmiLogMethod(const wchar_t* path, const wchar_t* method, HRESULT hr, void* ret);
void     WbWmiLogPut(void* instance, HRESULT hr, void* ret);
HRESULT  WbWmiBrokerConnect(const wchar_t* ns, void** services);  // wmibroker.cpp: the emulated machine
void     WbHwScrubW(wchar_t* s, size_t n);                                  // evasion.cpp: VEH registration
void     WbTlsInit();                                      // tlsaccept.cpp
void     WbTlsOnModule(HMODULE module, const wchar_t* baseName);
void     WbCryptInit();                                    // cryptbuf.cpp
void     WbCryptOnModule(HMODULE module, const wchar_t* baseName);
void     WbHwOnModule(HMODULE module, const wchar_t* baseName);
bool     WbHwHiddenPath(const wchar_t* path);              // VM guest artefact (file / key) - does not exist
LONGLONG WbHwUptimeBoost();                                // 100 ns added to tick clocks
void     WbHwFixSystemInformation(ULONG cls, PVOID info, ULONG length);
void     WbHwFixVolumeSize(ULONG cls, PVOID info, ULONG length);
void     WbHwFixValue(ULONG cls, PVOID info, ULONG length);  // registry value data

// ---------------------------------------------------------------- time warp (timewarp.cpp)
// Shortens a relative timeout longer than the configured cap (and at least minMs).
bool     WbTimeCap(const LARGE_INTEGER* timeout, LARGE_INTEGER* out, LONGLONG* requested, LONGLONG minMs);
void     WbTimeAdvance(LONGLONG startVirtual, LONGLONG requested);  // after a shortened wait
LONGLONG WbTimeVirtualNow();                                         // FILETIME units, incl. skew
LONGLONG WbRealNow();                                                // FILETIME units, never warped

// ---------------------------------------------------------------- hook engine
// Hooks a syscall stub of ntdll (WbHookPrepare) or another stub module such as win32u.
// *original receives a trampoline that performs the real syscall.
bool WbHookPrepare(const char* name, void* detour, void** original);
bool WbHookPrepareIn(HMODULE module, const char* name, void* detour, void** original);
int  WbHookCommit();   // patches all prepared stubs (atomically), returns number installed
// Re-checks every committed patch; calls onTampered for each overwritten one and restores it.
int  WbHookVerify(void (*onTampered)(const char* name));
bool WbHookIsHookedStub(uintptr_t stub);  // lock-free, for the instrumentation callback

// ---------------------------------------------------------------- memory evidence (memory.cpp)
void WbOwnRegion(const void* base);    // sensor-owned executable allocation (excluded from scans)
void WbOwnRegionsPublish();            // tells the controller about new ones
bool WbInTrustedRegion(const void* addr);  // sensor-owned or JIT (system-created) executable memory
// Asks the controller to dump the allocation containing addr (once per allocation and reason).
// *file receives the evidence path relative to the session directory.
bool WbDumpRegion(const void* addr, const char* reason, wchar_t* file = nullptr, size_t cch = 0);
void WbExitScan();                     // once per process, before it exits

// ---------------------------------------------------------------- syscall monitor (monitor.cpp)
void WbSyscallTableInit();     // before hooks are committed: reads the pristine ntdll stubs
void WbSyscallMonitorInit();   // instrumentation callback + watchdog thread
void WbSyscallMonitorOnModule(const wchar_t* baseName, HMODULE module);
const char* WbSyscallNameForStub(const void* stub);

// ---------------------------------------------------------------- event builder
struct WbEv {
    WbEvent e;
    size_t  n;  // chars used in e.detail
    bool    systemOrigin;  // every frame up to the first one checked lies in system DLLs
    bool    viaLibrary;    // between the call and its origin lies a system library other than
                           // ntdll / kernelbase / kernel32 (the call was made inside e.g. rpcrt4 or winhttp)

    void Begin(const char* api, uint16_t category, NTSTATUS status, void* returnAddress, bool stackWalk = true);
    void Add(const wchar_t* fmt, ...);
    void AddStr(const wchar_t* s);
    void AddUS(PCUNICODE_STRING us);
    void AddHex(const void* p, size_t len, size_t max);
    void AddAscii(const void* p, size_t len, size_t max);
    void AddProcess(DWORD pid);          // " pid=1234(lsass.exe)"
    // tag is appended as " [tag]"; attack is a MITRE ATT&CK technique id ("T1055.012")
    void Flag(uint32_t f, const wchar_t* tag = nullptr, const char* attack = nullptr);
    void Attack(const char* technique);
    void Send();
};

// Emits a sandbox/info event outside of any detour.
void WbInfo(const wchar_t* fmt, ...);

// ---------------------------------------------------------------- DNS (dns.cpp)
void WbDnsInit();                                          // hooks resolvers already loaded
void WbDnsOnModule(HMODULE module, const wchar_t* baseName);  // from the DLL load notification
// Name a fake address was handed out for (simulated DNS), if any.
bool WbFakeNameForIp(const uint8_t ip[4], wchar_t* out, size_t cch);
// A connection on `sock` to family/addr/port was rewritten to fakenet: getpeername reports this.
void WbNetRememberPeer(uintptr_t sock, uint16_t family, const uint8_t* addr, uint16_t port);
// ws2_32!getsockopt once ws2_32 is loaded (used to tell TCP from UDP sockets), else null.
typedef int(__stdcall* WbGetSockOpt_t)(uintptr_t s, int level, int optname, char* optval, int* optlen);
extern WbGetSockOpt_t g_getsockopt;

// ---------------------------------------------------------------- detours
int WbInstallDetours(wchar_t* failed, size_t cch);  // returns hooks installed; failed names appended
int WbPrepareGenericHooks();                         // generic.cpp: log-only hooks for the rest (ntdll)
int WbGenericHooksForWin32u(HMODULE win32u);         // ... and for every win32u stub (prepare + commit)
void WbGenericSummary();                             // per-syscall call counts, once at process exit
