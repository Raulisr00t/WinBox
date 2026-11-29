// wb_protocol.h - wire protocol between the in-process sensor (winbox_hook.dll)
// and the controller (winbox.exe). Message-mode named pipe, one struct per message.
#pragma once
#include <stdint.h>

#define WB_PIPE_NAME        L"\\\\.\\pipe\\winbox_events"
#define WB_PROTOCOL_VERSION 2

enum WbMsgKind : uint16_t {
    WB_MSG_HELLO  = 1,   // sensor -> controller, first message on a connection
    WB_MSG_CONFIG = 2,   // controller -> sensor, reply to HELLO
    WB_MSG_EVENT  = 3,   // sensor -> controller, one observed operation
    WB_MSG_NETREQ = 4,   // sensor -> controller (own short connection): fake endpoint for a destination
    WB_MSG_NETREPLY = 5, // controller -> sensor
    WB_MSG_FAKENET_HELLO = 6,  // fakenet -> controller: its listener ports
    WB_MSG_FAKENET_CTRL  = 7,  // fakenet -> controller: this connection receives MAP messages
    WB_MSG_FAKENET_MAP   = 8,  // controller -> fakenet: listener N now stands for destination D
    WB_MSG_FAKENET_LOG   = 9,  // fakenet -> controller: what a simulated server saw / answered
};

// Fake internet: listener pools of winbox_fakenet.exe.
#define WB_FAKENET_POOL 48
enum WbFakeNetKind : uint32_t { WB_FN_TCP4 = 0, WB_FN_TCP6 = 1, WB_FN_UDP4 = 2, WB_FN_UDP6 = 3, WB_FN_KINDS = 4 };

enum WbCategory : uint16_t {
    WB_CAT_SANDBOX = 0,  // messages from the sensor itself
    WB_CAT_FILE    = 1,
    WB_CAT_REG     = 2,
    WB_CAT_PROC    = 3,
    WB_CAT_MEM     = 4,
    WB_CAT_NET     = 5,
    WB_CAT_SYS     = 6,
    WB_CAT_IMAGE   = 7,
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
};

// Config flags sent by the controller.
enum WbConfigFlags : uint32_t {
    WB_CFG_FOLLOW_CHILDREN = 0x01,
    WB_CFG_STACKWALK       = 0x02,
    WB_CFG_LOG_READS       = 0x04,
    WB_CFG_ISOLATE_FS      = 0x08,  // copy-on-write file system redirection into the session dir
    WB_CFG_ISOLATE_REG     = 0x10,  // copy-on-write registry redirection into a shadow key
    WB_CFG_SYSCALL_MONITOR = 0x20,  // detect syscalls that do not come through ntdll's stubs
    WB_CFG_TRACE_ALL       = 0x40,  // log-only hooks on every remaining Nt* syscall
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
    WB_DNS_FAKE     = 3,  // every name resolves to a stable fake address in 198.18.0.0/15 (default)
};

#pragma pack(push, 8)

struct WbHeader {
    uint32_t size;      // total message size in bytes
    uint16_t kind;      // WbMsgKind
    uint16_t version;   // WB_PROTOCOL_VERSION
};

struct WbHello {
    WbHeader h;
    uint32_t pid;
    uint32_t ppid;
    wchar_t  image[260];
    wchar_t  cmdline[1024];
};

struct WbConfig {
    WbHeader h;
    uint32_t flags;        // WbConfigFlags
    uint32_t sleepCapMs;   // 0 = do not cap NtDelayExecution
    uint32_t netPolicy;    // WbNetPolicy
    uint32_t dnsPolicy;    // WbDnsPolicy
    wchar_t  sessionDir[260];  // Win32 path; files go to <dir>\fs, deletions to <dir>\deleted
    wchar_t  regRoot[300];     // NT path of the registry shadow root
};

struct WbEvent {
    WbHeader h;
    uint32_t pid;
    uint32_t tid;
    uint64_t seq;          // per-process sequence number
    int64_t  time;         // FILETIME (UTC, 100ns)
    int32_t  status;       // NTSTATUS returned by the call
    uint32_t flags;        // WbEventFlags
    uint16_t category;     // WbCategory
    uint16_t reserved;
    uint32_t targetPid;    // for cross-process operations, else 0
    uint64_t caller;       // immediate return address of the Nt* call
    char     api[40];      // e.g. "NtCreateFile"
    wchar_t  origin[96];   // first non-system frame, e.g. "app.exe+0x1a2b" or "unbacked:0x..."
    wchar_t  detail[640];  // human readable arguments
};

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

struct WbFakeNetHello {
    WbHeader h;
    uint32_t pid;
    uint32_t reserved;
    uint16_t ports[WB_FN_KINDS][WB_FAKENET_POOL];  // 0 = listener not available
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

#pragma pack(pop)
