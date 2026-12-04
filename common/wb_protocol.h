// wb_protocol.h - wire protocol between the in-process sensor (winbox_hook.dll), the fake
// internet (winbox_fakenet.exe) and the controller (winbox.exe).
//
// Transport: a message-mode named pipe whose name is random per session (WbBoot::pipe), so
// several sessions can run side by side and the name is not a fixed sandbox fingerprint.
//
// Trust: everything arriving on the pipe comes from inside the AppContainer and is treated as
// untrusted by the controller. The sender's pid is taken from the pipe (never from the message),
// strings are force-terminated, and fakenet messages are accepted from the fakenet pid only.
#pragma once
#include <stdint.h>
#include <stddef.h>
#include "wb_view.h"

#define WB_PROTOCOL_VERSION 4

enum WbMsgKind : uint16_t {
    WB_MSG_HELLO         = 1,   // sensor -> controller, first message on its event connection
    WB_MSG_CONFIG        = 2,   // controller -> sensor, reply to HELLO
    WB_MSG_EVENTS        = 3,   // sensor -> controller, one or more packed WbEvent records
    WB_MSG_NETREQ        = 4,   // sensor -> controller (own short connection): fake endpoint for a destination
    WB_MSG_NETREPLY      = 5,   // controller -> sensor
    WB_MSG_FAKENET_HELLO = 6,   // fakenet -> controller: its listener ports
    WB_MSG_FAKENET_CTRL  = 7,   // fakenet -> controller: this connection receives MAP messages
    WB_MSG_FAKENET_MAP   = 8,   // controller -> fakenet: listener N now stands for destination D
    WB_MSG_FAKENET_LOG   = 9,   // fakenet -> controller: what a simulated server saw / answered
    WB_MSG_CAPTURE       = 10,  // sensor -> controller (own short connection): collect evidence from my memory
    WB_MSG_CAPTURE_REPLY = 11,  // controller -> sensor
    WB_MSG_DIRLIST       = 12,  // sensor -> controller (own short connection): list a real directory the
                                // AppContainer may not list (names and metadata only, never contents)
    WB_MSG_DIRLIST_REPLY = 13,  // controller -> sensor: WbDirListReply + packed WbDirEntry records
    WB_MSG_INJECT        = 14,  // sensor -> controller (own short connection): instrument my new, suspended
                                // child (one the sensor cannot inject itself: other bitness)
    WB_MSG_INJECT_REPLY  = 15,
    WB_MSG_FETCH         = 16,  // fakenet -> controller (own short connection): download this URL for real
    WB_MSG_FETCH_REPLY   = 17,  // controller -> fakenet: WbFetchReply, then the body in WB_MSG_FETCH_DATA messages
    WB_MSG_FETCH_DATA    = 18,
};

// Fake internet: listener pools of winbox_fakenet.exe.
#define WB_FAKENET_POOL 48
enum WbFakeNetKind : uint32_t { WB_FN_TCP4 = 0, WB_FN_TCP6 = 1, WB_FN_UDP4 = 2, WB_FN_UDP6 = 3, WB_FN_KINDS = 4 };

enum WbCategory : uint16_t {
    WB_CAT_SANDBOX = 0,  // messages from the sensor / controller itself
    WB_CAT_FILE    = 1,
    WB_CAT_REG     = 2,
    WB_CAT_PROC    = 3,
    WB_CAT_MEM     = 4,
    WB_CAT_NET     = 5,
    WB_CAT_SYS     = 6,
    WB_CAT_IMAGE   = 7,
    WB_CAT_UI      = 8,   // keyboard, clipboard, screen, windows (win32u)
    WB_CAT_RPC     = 9,   // RPC interfaces and COM classes
    WB_CAT_SCRIPT  = 10,  // AMSI content (scripts, macros, in-memory .NET)
    WB_CAT_COUNT
};

// Event flags - the "interesting" bits an analyst filters on.
enum WbEventFlags : uint32_t {
    WB_F_UNBACKED   = 0x01,  // a frame in the call stack is not inside any loaded image (shellcode?)
    WB_F_REMOTE     = 0x02,  // operation targets another process
    WB_F_EXEC       = 0x04,  // executable memory involved
    WB_F_SUSPICIOUS = 0x08,  // matches an evasion / injection / persistence heuristic
    WB_F_MODIFIED   = 0x10,  // the sandbox altered the call (e.g. sleep capped)
    WB_F_PRECALL    = 0x20,  // logged before the call (call may not return, status meaningless)
    WB_F_INTERNAL   = 0x40,  // done by system code on behalf of a documented API (e.g. CreateProcess
                             // writing the child's parameters) - recorded, but not an indicator
    WB_F_BLOCKED    = 0x80,  // the sandbox refused the operation (network / DNS policy)
    WB_F_TRACE      = 0x100, // log-only trace of a syscall without a dedicated decoder
    WB_F_EVIDENCE   = 0x200, // evidence was saved for this event (memory dump, script content)
    WB_F_SYSORIGIN  = 0x400, // the code that made the call is a Windows system DLL (e.g. amsi.dll reading
                             // Defender settings inside AmsiInitialize), not the program's own code
};

// Config flags sent by the controller.
enum WbConfigFlags : uint32_t {
    WB_CFG_FOLLOW_CHILDREN = 0x01,
    WB_CFG_STACKWALK       = 0x02,
    WB_CFG_LOG_READS       = 0x04,
    WB_CFG_ISOLATE_FS      = 0x08,   // copy-on-write file system redirection into the session dir
    WB_CFG_ISOLATE_REG     = 0x10,   // copy-on-write registry redirection into a shadow key
    WB_CFG_SYSCALL_MONITOR = 0x20,   // detect syscalls that do not come through ntdll's stubs
    WB_CFG_TRACE_ALL       = 0x40,   // log-only hooks on every remaining Nt* syscall
    WB_CFG_DUMPS           = 0x80,   // dump suspicious executable memory (unpacking)
    WB_CFG_AMSI            = 0x100,  // capture content scanned by AMSI
    WB_CFG_TIMEWARP        = 0x200,  // keep clocks consistent with capped sleeps
    WB_CFG_DNS_NX_RANDOM   = 0x400,  // random-looking names get NXDOMAIN (kill-switch / sandbox checks)
    WB_CFG_UI              = 0x800,  // win32u hooks: keyboard, clipboard, screen capture, window probing
    WB_CFG_RPC             = 0x1000, // RPC interface / COM class logging
    WB_CFG_REAL_LISTINGS   = 0x2000, // directories the container may not list are listed by the controller
    WB_CFG_CLEAN_VIEW      = 0x4000, // hide the user's own files (WbViewRoots): a clean-machine view
    WB_CFG_HW_PROFILE      = 0x8000, // believable hardware (WbConfig::hw*), VM traces hidden
    WB_CFG_BUFFERS         = 0x10000,// save the program's decrypted / decompressed buffers
    WB_CFG_CLICKER         = 0x20000,// answer the program's own dialogs (OK / Yes / Next / Install ...)
    WB_CFG_IDENTITY        = 0x40000,// a different machine identity per session (WbConfig::idSeed)
};

enum WbNetPolicy : uint32_t {
    WB_NET_ALLOW    = 0,
    WB_NET_LOOPBACK = 1,  // only 127.0.0.0/8 and ::1
    WB_NET_NONE     = 2,  // no connections at all
    WB_NET_SIMULATE = 3,  // every connection is served by winbox_fakenet (default)
};

enum WbDnsPolicy : uint32_t {
    WB_DNS_PASS     = 0,
    WB_DNS_SINKHOLE = 1,  // every name resolves to localhost
    WB_DNS_BLOCK    = 2,  // every lookup fails
    WB_DNS_FAKE     = 3,  // every name resolves to a stable fake address (default)
};

enum WbCaptureKind : uint32_t {
    WB_CAP_REGION    = 1,  // dump the allocation containing addr
    WB_CAP_BLOB      = 2,  // save [addr, addr+size) as a file (AMSI content)
    WB_CAP_EXIT_SCAN = 3,  // the process is exiting: scan all of its memory
    WB_CAP_BUFFER    = 5,  // save [addr, addr+size): plaintext of a decryption / decompression
    WB_CAP_OWN_REGIONS = 4,  // addr -> uint64_t[size]: the sensor's own executable allocations
                             // (hook trampolines, stubs), excluded from memory scans
};

#pragma pack(push, 8)

struct WbHeader {
    uint32_t size;      // total message size in bytes
    uint16_t kind;      // WbMsgKind
    uint16_t version;   // WB_PROTOCOL_VERSION
};

// Bootstrap block written into a new process by the injector, next to the import descriptor
// that makes the loader load the sensor. The sensor reads it, restores the original import
// directory and frees the block.
#define WB_BOOT_MAGIC 0x544F4257u  // "WBOT"
struct WbBoot {
    uint32_t magic;
    uint32_t version;
    wchar_t  pipe[64];          // full pipe path, \\.\pipe\<random>
    uint32_t origImportRva;     // the image's own import directory, restored by the sensor
    uint32_t origImportSize;
    uint32_t origBoundRva;
    uint32_t origBoundSize;
    uint64_t blockBase;         // allocation holding this block (freed by the sensor)
};

struct WbHello {
    WbHeader h;
    uint32_t pid;       // informational; the controller uses the pipe's client pid
    uint32_t ppid;
    wchar_t  image[260];
    wchar_t  cmdline[1024];
};

struct WbConfig {
    WbHeader h;
    uint32_t flags;        // WbConfigFlags
    uint32_t sleepCapMs;   // 0 = do not cap sleeps / waits
    uint32_t netPolicy;    // WbNetPolicy
    uint32_t dnsPolicy;    // WbDnsPolicy
    uint32_t fakenetPid;   // hidden from process listings
    uint32_t reserved;
    wchar_t  sessionDir[260];  // Win32 path; files go to <dir>\fs, deletions to <dir>\deleted
    wchar_t  regRoot[300];     // NT path of the registry shadow root
    // Drive letter -> volume device ("\Device\HarddiskVolume3"), resolved by the controller:
    // QueryDosDevice is restricted inside an AppContainer. Empty entry = no such drive.
    wchar_t  volumes[26][48];
    uint32_t traceLimit;       // log-only traces logged per syscall and process (0 = unlimited)
    uint32_t reserved2;
    WbViewRoots view;          // clean-view roots (WB_CFG_CLEAN_VIEW)
    // WB_CFG_HW_PROFILE: what the program is shown at least
    uint32_t hwCores;          // logical processors
    uint32_t hwRamMB;          // physical memory
    uint32_t hwDiskGB;         // volume size
    uint32_t hwUptimeSec;      // time since boot (one random value per session)
    // the fake internet terminates TLS with certificates of this key identifier; the sensor
    // accepts exactly those (all zero: none)
    uint8_t  tlsKeyId[20];
    uint32_t idSeed;           // WB_CFG_IDENTITY: per-session seed of the machine's identity
};

// One observed operation. Sent with a variable size: the record ends after detail[detailLen]
// (the terminating zero is included), see WbEventSize.
struct WbEvent {
    WbHeader h;
    uint32_t pid;
    uint32_t tid;
    uint64_t seq;          // per-process sequence number
    int64_t  time;         // FILETIME (UTC, 100ns)
    int32_t  status;       // NTSTATUS returned by the call
    uint32_t flags;        // WbEventFlags
    uint16_t category;     // WbCategory
    uint16_t detailLen;    // characters in detail, without the terminating zero
    uint32_t targetPid;    // for cross-process operations, else 0
    uint64_t caller;       // immediate return address of the call
    char     api[40];      // e.g. "NtCreateFile"
    char     attack[24];   // MITRE ATT&CK technique ids, comma separated (e.g. "T1055.012")
    wchar_t  origin[96];   // first non-system frame, e.g. "app.exe+0x1a2b" or "unbacked:0x..."
    wchar_t  detail[640];  // human readable arguments
};
inline uint32_t WbEventSize(uint16_t detailLen)
{
    return (uint32_t)(offsetof(WbEvent, detail) + ((size_t)detailLen + 1) * sizeof(wchar_t));
}
#define WB_EVENT_MIN_SIZE ((uint32_t)offsetof(WbEvent, detail) + 2)

struct WbNetRequest {
    WbHeader h;
    uint32_t pid;
    uint16_t family;    // 2 = AF_INET, 23 = AF_INET6
    uint16_t proto;     // 6 = TCP, 17 = UDP
    uint16_t port;      // destination port, host order
    uint16_t reserved;
    uint8_t  addr[16];  // destination address (4 or 16 bytes used)
    wchar_t  host[128]; // name it was resolved from, if known
};

struct WbNetReply {
    WbHeader h;
    int32_t  ok;
    uint16_t port;      // fakenet listener port on loopback (host order)
    uint16_t reserved;
};

struct WbCapture {
    WbHeader h;
    uint32_t kind;      // WbCaptureKind
    uint32_t reserved;
    uint64_t addr;
    uint64_t size;      // WB_CAP_BLOB only
    char     reason[48];
    wchar_t  name[128]; // WB_CAP_BLOB: content name (e.g. script path); informational
};

struct WbCaptureReply {
    WbHeader h;
    int32_t  ok;
    uint32_t files;     // files written
    wchar_t  file[260]; // first file written (relative to the session dir)
};

struct WbDirListRequest {
    WbHeader h;
    uint32_t start;         // index of the first entry wanted (paging)
    uint32_t reserved;
    wchar_t  path[600];     // NT path of the directory, "\??\C:\..."
    wchar_t  pattern[260];  // FindFirstFile pattern, empty = "*"
};

// One directory entry; the name (nameLen characters, no terminator) follows, padded to 8 bytes.
struct WbDirEntry {
    int64_t  creation, access, write, change;  // FILETIME
    int64_t  size, allocation;
    uint32_t attributes;
    uint16_t nameLen;
    uint16_t reserved;
};

struct WbDirListReply {
    WbHeader h;
    int32_t  ok;            // 0: not available (not a directory, policy, error)
    uint32_t count;         // entries in this message
    uint32_t next;          // index to ask for next, 0 = complete
    uint32_t reserved;
};

struct WbInjectRequest {
    WbHeader h;
    uint32_t pid;       // the child; must be in the job and a child of the sender
    uint32_t reserved;
};

struct WbInjectReply {
    WbHeader h;
    int32_t  ok;
    uint32_t error;     // Win32 error when !ok
};

struct WbFakeNetHello {
    WbHeader h;
    uint32_t pid;
    uint32_t reserved;
    uint16_t ports[WB_FN_KINDS][WB_FAKENET_POOL];  // 0 = listener not available
    uint8_t  tlsKeyId[20];   // key identifier of the fake servers' TLS certificates (all zero: no TLS)
    uint32_t reserved2;
};

struct WbFakeNetMap {
    WbHeader h;
    uint32_t kind;      // WbFakeNetKind
    uint32_t index;     // listener index in the pool
    uint32_t requesterPid;
    uint16_t family;
    uint16_t port;      // original destination port
    uint8_t  addr[16];  // original destination address
    wchar_t  host[128];
};

struct WbFakeNetLog {
    WbHeader h;
    uint32_t requesterPid;
    uint32_t flags;     // WbEventFlags
    char     api[40];
    wchar_t  text[1024];
};

// Real downloads (controller/fetch.h).
struct WbFetchRequest {
    WbHeader h;
    uint32_t requesterPid;
    char     method[8];       // GET / HEAD
    wchar_t  url[2048];
    wchar_t  userAgent[256];
    wchar_t  accept[128];
};

struct WbFetchReply {
    WbHeader h;
    int32_t  status;          // HTTP status of the real server; 0 = not fetched
    uint64_t length;          // body bytes that follow in WB_MSG_FETCH_DATA messages
    char     contentType[128];
    wchar_t  sha256[65];
    wchar_t  evidence[260];   // relative to the session folder
    wchar_t  error[160];      // why it was not fetched
};
#define WB_FETCH_CHUNK (60 * 1024)

#pragma pack(pop)

// Largest message the controller accepts (a batch of events).
#define WB_MAX_MESSAGE (64 * 1024)
