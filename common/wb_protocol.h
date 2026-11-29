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
};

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
};

enum WbDnsPolicy : uint32_t {
    WB_DNS_PASS     = 0,
    WB_DNS_SINKHOLE = 1,  // every name resolves to localhost
    WB_DNS_BLOCK    = 2,  // every lookup fails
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

#pragma pack(pop)
