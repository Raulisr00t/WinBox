// wb_vmchan.h - framed messages (wb_vmproto.h) over a connected socket: AF_HYPERV between the
// host and its micro-VM, AF_INET on loopback in the self-test. Include after winsock2.h.
#pragma once
#include "wb_vmproto.h"
#include <mutex>
#include <string>

class WbVmChannel {
public:
    explicit WbVmChannel(SOCKET s) : s_(s) {}
    SOCKET Socket() const { return s_; }

    // Whole frames; sends from several threads are serialized.
    bool Send(uint32_t type, const void* data, size_t len)
    {
        WbVmFrame f{WB_VM_MAGIC, type, (uint64_t)len};
        std::lock_guard<std::mutex> lock(sendMu_);
        return SendAll(&f, sizeof(f)) && (!len || SendAll(data, len));
    }
    bool Send(uint32_t type, const std::string& s) { return Send(type, s.data(), s.size()); }

    // Next frame; false when the connection ended or the peer broke the protocol.
    bool Receive(uint32_t* type, std::string* payload)
    {
        WbVmFrame f{};
        if (!RecvAll(&f, sizeof(f)) || f.magic != WB_VM_MAGIC || f.length > WB_VM_MAX_PAYLOAD)
            return false;
        payload->resize((size_t)f.length);
        if (f.length && !RecvAll(&(*payload)[0], (size_t)f.length))
            return false;
        *type = f.type;
        return true;
    }

private:
    bool SendAll(const void* p, size_t n)
    {
        const char* c = (const char*)p;
        while (n) {
            const int k = send(s_, c, n > (1u << 20) ? (1 << 20) : (int)n, 0);
            if (k <= 0)
                return false;
            c += k, n -= (size_t)k;
        }
        return true;
    }
    bool RecvAll(void* p, size_t n)
    {
        char* c = (char*)p;
        while (n) {
            const int k = recv(s_, c, n > (1u << 20) ? (1 << 20) : (int)n, 0);
            if (k <= 0)
                return false;
            c += k, n -= (size_t)k;
        }
        return true;
    }
    SOCKET     s_;
    std::mutex sendMu_;
};

// little-endian integers in payloads
inline void WbVmPut32(std::string& s, uint32_t v) { s.append((const char*)&v, 4); }
inline void WbVmPut64(std::string& s, uint64_t v) { s.append((const char*)&v, 8); }
inline uint32_t WbVmGet32(const std::string& s, size_t at) { uint32_t v = 0; if (at + 4 <= s.size()) memcpy(&v, s.data() + at, 4); return v; }
inline uint64_t WbVmGet64(const std::string& s, size_t at) { uint64_t v = 0; if (at + 8 <= s.size()) memcpy(&v, s.data() + at, 8); return v; }
