// wb_vmproto.h - the wire protocol between WinBox (host) and its micro-VM agent (guest).
//
// One stream (a Hyper-V socket over VMBus; loopback TCP in the self-test) carries framed
// messages: WbVmFrame + payload. The host drives:
//
//   host -> guest   HELLO    the session token (the agent accepts nothing before it);
//                            "__ping__": answered with DONE, the agent keeps listening (image warm-up)
//                            "__shutdown__": answered with DONE, the guest powers off (image setup)
//                   CLOCK    u64 FILETIME (UTC): the guest's clock is set to it (a VM resumed from
//                            the saved warm state would otherwise wake up at the snapshot's time)
//                   PUT      u16 name length, name (UTF-8, relative path), file bytes
//                   RUN      u32 timeout (s), u32 flags (1 quiet, 2 verbose), then '\0'-separated
//                            UTF-8: sample name, arguments...
//   guest -> host   OUT      console output of the analysis, as it happens
//                   FETCH    a real download wanted by the guest's WinBox: u32 request id,
//                            UTF-8 "METHOD\nURL\nUser-Agent\nAccept"  (relay: the guest has no NIC)
//   host -> guest   FETCHED  u32 request id, i32 HTTP status, u32 type length, content type, body
//   guest -> host   EXIT     i32 exit code of winbox.exe in the guest
//                   FILE_BEGIN  one file of the guest's session folder: u64 size, u16 name length,
//                            UTF-8 relative name ('/' separated); then FILE frames with its bytes
//                            (the host validates every name and size: controller/vmrecv.h)
//                   DONE     the session is complete
//                   ERROR    UTF-8 text; the run failed in the guest
#pragma once
#include <stdint.h>

#define WB_VM_MAGIC 0x4D564257u  // "WBVM"
#define WB_VM_MAX_PAYLOAD (64u << 20)

// {6f1c3a52-8d4e-4b1f-9c2a-57b0e1d0a7c1}: the agent's Hyper-V socket service id
#define WB_VM_SERVICE_ID_STR L"6f1c3a52-8d4e-4b1f-9c2a-57b0e1d0a7c1"

enum WbVmType : uint32_t {
    WB_VM_HELLO = 1,
    WB_VM_PUT = 2,
    WB_VM_RUN = 3,
    WB_VM_OUT = 4,
    WB_VM_FETCH = 5,
    WB_VM_FETCHED = 6,
    WB_VM_EXIT = 7,
    WB_VM_FILE = 8,
    WB_VM_DONE = 9,
    WB_VM_ERROR = 10,
    WB_VM_CLOCK = 11,
    WB_VM_FILE_BEGIN = 12,
};

#pragma pack(push, 1)
struct WbVmFrame {
    uint32_t magic;
    uint32_t type;
    uint64_t length;  // payload bytes that follow
};
#pragma pack(pop)
