// detours_net.cpp - AFD sockets and the redirect to the fake internet (see detours.h).
#include "detours.h"

using namespace wbd;

// ======================================================================= network (AFD)

// A destination found inside an AFD request, with pointers to where it lives in the caller's
// buffer so it can be rewritten.
struct NetDest {
    bool    parsed = false;
    bool    loopback = false;
    USHORT  family = 0;   // 2 / 23
    USHORT  port = 0;     // host order
    BYTE    addr[16] = {};
    BYTE*   portPtr = nullptr;  // big-endian port in caller memory
    BYTE*   addrPtr = nullptr;  // address bytes in caller memory
    wchar_t text[64] = L"";
};

static void FillDest(NetDest& d, USHORT family, const BYTE* addr, USHORT port, BYTE* portPtr, BYTE* addrPtr)
{
    d.parsed = true;
    d.family = family;
    d.port = port;
    memcpy(d.addr, addr, family == 2 ? 4 : 16);
    d.portPtr = portPtr;
    d.addrPtr = addrPtr;
    const BYTE* a = d.addr;
    if (family == 2) {
        d.loopback = a[0] == 127;
        _snwprintf_s(d.text, _TRUNCATE, L"%u.%u.%u.%u:%u", a[0], a[1], a[2], a[3], port);
    } else {
        static const BYTE kLoop6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        const bool mapped = memcmp(a, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12) == 0;
        d.loopback = memcmp(a, kLoop6, 16) == 0 || (mapped && a[12] == 127);
        if (mapped)
            _snwprintf_s(d.text, _TRUNCATE, L"[::ffff:%u.%u.%u.%u]:%u", a[12], a[13], a[14], a[15], port);
        else
            _snwprintf_s(d.text, _TRUNCATE, L"[%x:%x:%x:%x:%x:%x:%x:%x]:%u", (a[0] << 8) | a[1], (a[2] << 8) | a[3],
                         (a[4] << 8) | a[5], (a[6] << 8) | a[7], (a[8] << 8) | a[9], (a[10] << 8) | a[11],
                         (a[12] << 8) | a[13], (a[14] << 8) | a[15], port);
    }
}

// Inline sockaddr inside an AFD connect/bind request. The AFD structures are undocumented and
// differ between IOCTLs, so we scan for a plausible AF_INET / AF_INET6 address.
static void FindSockaddr(BYTE* buf, ULONG len, NetDest& d)
{
    BYTE local[128];
    ULONG take = len < sizeof(local) ? len : sizeof(local);
    if (take < 16 || !WbSafeCopy(local, buf, take))
        return;
    // 2-byte steps: ConnectEx (IOCTL_AFD_SUPER_CONNECT) carries a TDI TRANSPORT_ADDRESS whose
    // AddressType field (2 / 23) sits at offset 10 - same family/port/address order as a sockaddr.
    for (ULONG off = 0; off + 8 <= take; off += 2) {
        USHORT family = *(USHORT*)(local + off);
        USHORT port = (USHORT)((local[off + 2] << 8) | local[off + 3]);
        if (!port)
            continue;
        if (family == 2) {
            const BYTE* a = local + off + 4;
            if (!(a[0] | a[1] | a[2] | a[3]))
                continue;
            FillDest(d, 2, a, port, buf + off + 2, buf + off + 4);
            return;
        }
        if (family == 23 && off + 24 <= take) {
            FillDest(d, 23, local + off + 8, port, buf + off + 2, buf + off + 8);
            return;
        }
    }
}

// UDP sendto: AFD_SEND_INFO_UDP ends with an inline TDI_CONNECTION_INFORMATION whose
// RemoteAddress points at the destination - a plain SOCKADDR (RemoteAddressLength 16 / 28) on
// current Windows, a TDI TRANSPORT_ADDRESS on older stacks. Accept both.
static void FindDatagramTarget(const BYTE* buf, ULONG len, NetDest& d)
{
    BYTE local[0x80];
    ULONG take = len < sizeof(local) ? len : sizeof(local);
    if (take < 16 || !WbSafeCopy(local, buf, take))
        return;
    constexpr ULONG kPtr = sizeof(void*);  // RemoteAddressLength, then RemoteAddress (pointer-aligned)
    for (ULONG off = kPtr; off + kPtr <= take; off += kPtr) {
        BYTE* p = *(BYTE* const*)(local + off);
        const LONG declaredLen = *(const LONG*)(local + off - kPtr);
        if ((uintptr_t)p < 0x10000)
            continue;
        if (declaredLen == 16 || declaredLen == 28) {
            BYTE sa[28];
            if (WbSafeCopy(sa, p, (size_t)declaredLen)) {
                const USHORT family = *(USHORT*)sa;
                const USHORT port = (USHORT)((sa[2] << 8) | sa[3]);
                if (family == 2 && declaredLen == 16) {
                    FillDest(d, 2, sa + 4, port, p + 2, p + 4);
                    return;
                }
                if (family == 23 && declaredLen == 28) {
                    FillDest(d, 23, sa + 8, port, p + 2, p + 8);
                    return;
                }
            }
        }
        // TRANSPORT_ADDRESS { LONG count; TA_ADDRESS { USHORT len; USHORT type; TDI_ADDRESS_IP(6) } }
        BYTE ta[8 + 26];
        if (!WbSafeCopy(ta, p, sizeof(ta)))
            continue;
        const LONG count = *(LONG*)ta;
        const USHORT alen = *(USHORT*)(ta + 4), type = *(USHORT*)(ta + 6);
        const BYTE* a = ta + 8;
        const USHORT port = (USHORT)((a[0] << 8) | a[1]);
        if (count != 1 || !port)
            continue;
        if (type == 2 && alen == 14) {
            FillDest(d, 2, a + 2, port, p + 8, p + 10);
            return;
        }
        if (type == 23 && alen == 24) {
            FillDest(d, 23, a + 6, port, p + 8, p + 14);
            return;
        }
    }
}

// Asks the controller for a fakenet listener standing in for the destination and rewrites the
// caller's request to point at it. Must be called with the guard held.
static bool RedirectToFakeNet(NetDest& d, USHORT proto, wchar_t* host, size_t hostCch)
{
    host[0] = 0;
    const BYTE* v4 = d.family == 2 ? d.addr : d.addr + 12;  // v4-mapped IPv6 carries the IPv4 at the end
    if (d.family == 2 || memcmp(d.addr, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12) == 0)
        WbFakeNameForIp(v4, host, hostCch);

    WbNetRequest req{};
    req.h = {sizeof(req), WB_MSG_NETREQ, WB_PROTOCOL_VERSION};
    req.pid = GetCurrentProcessId();
    req.family = d.family;
    req.proto = proto;
    req.port = d.port;
    memcpy(req.addr, d.addr, sizeof(req.addr));
    wcsncpy_s(req.host, host, _TRUNCATE);
    WbNetReply reply{};
    if (!WbIpcRequest(&req, sizeof(req), &reply, sizeof(reply)) || !reply.ok || !reply.port)
        return false;

    const BYTE port[2] = {(BYTE)(reply.port >> 8), (BYTE)reply.port};
    static const BYTE kLoop4[4] = {127, 0, 0, 1};
    static const BYTE kLoop6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    return WbSafeCopy(d.addrPtr, d.family == 2 ? kLoop4 : kLoop6, d.family == 2 ? 4 : 16) &&
           WbSafeCopy(d.portPtr, port, 2);
}

WbGetSockOpt_t g_getsockopt = nullptr;

static USHORT SocketProtocol(HANDLE socket)
{
    if (!g_getsockopt)
        return 6;
    int type = 0, len = sizeof(type);
    if (g_getsockopt((uintptr_t)socket, 0xFFFF /*SOL_SOCKET*/, 0x1008 /*SO_TYPE*/, (char*)&type, &len) == 0 && type == 2 /*SOCK_DGRAM*/)
        return 17;
    return 6;
}

WB_HOOK(NTSTATUS, NtDeviceIoControlFile, (HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext,
                                          PIO_STATUS_BLOCK IoStatusBlock, ULONG IoControlCode, PVOID InputBuffer,
                                          ULONG InputBufferLength, PVOID OutputBuffer, ULONG OutputBufferLength))
{
    const ULONG code = IoControlCode;
    const bool connect = code == WB_IOCTL_AFD_CONNECT || code == WB_IOCTL_AFD_SUPER_CONNECT;
    const bool sendTo = code == WB_IOCTL_AFD_SEND_DATAGRAM;
    if (!connect && !sendTo && code != WB_IOCTL_AFD_SEND && code != WB_IOCTL_AFD_BIND)
        return O_NtDeviceIoControlFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, IoControlCode,
                                       InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength);

    NetDest d;
    if (connect || code == WB_IOCTL_AFD_BIND)
        FindSockaddr((BYTE*)InputBuffer, InputBufferLength, d);
    else if (sendTo)
        FindDatagramTarget((const BYTE*)InputBuffer, InputBufferLength, d);

    WbGuard g;  // held across the call: the request to the controller must not be logged
    bool blocked = false, simulated = false;
    wchar_t host[128] = L"";
    if ((connect || sendTo) && g_active && !(d.parsed && d.loopback)) {
        if (g_cfg.netPolicy == WB_NET_SIMULATE) {
            // Every outbound connection goes to the fake internet; anything we cannot rewrite
            // (unparsed, or no guard to talk to the controller) is refused, never let through.
            const USHORT proto = sendTo ? 17 : (g ? SocketProtocol(FileHandle) : 6);
            simulated = d.parsed && g && RedirectToFakeNet(d, proto, host, _countof(host));
            blocked = !simulated;
            if (simulated && connect)  // d.addr / d.port still hold the original destination
                WbNetRememberPeer((uintptr_t)FileHandle, d.family, d.addr, d.port);
        } else if (g_cfg.netPolicy != WB_NET_ALLOW) {
            blocked = g_cfg.netPolicy == WB_NET_NONE || !d.parsed || !d.loopback;
        }
    }

    NTSTATUS st;
    if (blocked) {
        st = WB_STATUS_NETWORK_UNREACHABLE;  // synchronous failure: no completion is queued
        IO_STATUS_BLOCK iosb{};
        iosb.Status = st;
        WbSafeCopy(IoStatusBlock, &iosb, sizeof(iosb));
    } else {
        st = O_NtDeviceIoControlFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, IoControlCode,
                                     InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength);
    }
    if (!g)
        return st;

    WbEv ev;
    const wchar_t* where = d.parsed ? d.text : L"<unparsed>";
    if (connect) {
        ev.Begin("AFD.Connect", WB_CAT_NET, st, RET_ADDR);
        ev.AddStr(where);
        if (!d.parsed) {  // keep the raw request so the layout can be decoded offline
            ev.Add(L" ioctl=0x%X len=%lu in=", code, InputBufferLength);
            ev.AddHex(InputBuffer, InputBufferLength, 48);
        }
    } else if (code == WB_IOCTL_AFD_BIND) {
        if (!d.parsed)
            return st;  // bind to port 0 (before ConnectEx) is noise
        ev.Begin("AFD.Bind", WB_CAT_NET, st, RET_ADDR);
        ev.AddStr(where);
    } else if (sendTo) {
        ev.Begin("AFD.SendTo", WB_CAT_NET, st, RET_ADDR);
        ev.Add(L"udp %ls", where);
    } else {
        // AFD_SEND_INFO { AFD_WSABUF* BufferArray; ULONG BufferCount; ... }, AFD_WSABUF { ULONG len; PCHAR buf; }
        struct WsaBuf { ULONG len; const BYTE* buf; };  // natural alignment: pad on x64 only
        const WsaBuf* bufs = nullptr;
        ULONG count = 0;
        if (InputBufferLength < 2 * sizeof(void*) || !WbSafeRead((const WsaBuf* const*)InputBuffer, bufs) ||
            !WbSafeRead((const ULONG*)((const BYTE*)InputBuffer + sizeof(void*)), count))
            return st;
        ev.Begin("AFD.Send", WB_CAT_NET, st, RET_ADDR);
        ULONG total = 0;
        WsaBuf first{};
        for (ULONG i = 0; i < count && i < 16; ++i) {
            WsaBuf b{};
            if (!WbSafeRead(bufs + i, b))
                break;
            if (i == 0)
                first = b;
            total += b.len;
        }
        ev.Add(L"%lu bytes ", total);
        ev.AddAscii(first.buf, first.len, 64);
    }
    if (host[0])
        ev.Add(L" (%ls)", host);
    if (simulated)
        ev.Flag(WB_F_MODIFIED, L"simulated by fakenet");
    if (blocked)
        ev.Flag(WB_F_BLOCKED | WB_F_MODIFIED, L"blocked by network policy");
    ev.Send();
    return st;
}


// ======================================================================= installation table

const WbDetourDef g_netDetours[] = {
    WB_DEF(NtDeviceIoControlFile),
};
const size_t g_netDetourCount = _countof(g_netDetours);
