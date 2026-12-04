// config.h - malware configuration and hidden-indicator extraction from collected evidence.
//
// Runs once at the end of a session over everything the controller collected (memory dumps,
// decrypted buffers, scripts, dropped files) and finds what a sample keeps for later:
//   family configs   Cobalt Strike beacon settings (the XOR-encoded TLV block, keys 0x69 / 0x2E)
//   hidden strings   URLs encoded with single-byte XOR or Base64
//   C2 / exfil       URLs, IP:port endpoints, Telegram bot tokens, Discord webhooks
//   payment          Bitcoin / Ethereum / Monero wallet addresses (clippers, ransom notes)
// Well-known infrastructure (Microsoft, certificate authorities, XML namespaces) is ignored.
#pragma once
#include "evidence.h"
#include <set>
#include <string>
#include <vector>

struct ExtractedConfig {
    std::wstring family;                                            // "CobaltStrike", ...
    std::wstring source;                                            // evidence path
    std::vector<std::pair<std::wstring, std::wstring>> fields;     // name -> value
};

struct ExtractedFinding {
    std::wstring kind;    // "c2-url", "xor-url", "base64-url", "endpoint", "telegram", "discord", "wallet"
    std::wstring value;
    std::wstring source;  // evidence path
    std::wstring detail;  // e.g. "xor key 0x5a"
};

struct Extraction {
    std::vector<ExtractedConfig>  configs;
    std::vector<ExtractedFinding> findings;
};

// items: the session's evidence (paths relative to sessionDir).
Extraction ExtractConfigs(const std::wstring& sessionDir, const std::vector<EvidenceItem>& items);

// exposed for the tests / fuzzer: scans one buffer
void ExtractFromBuffer(const unsigned char* d, size_t n, const std::wstring& source, Extraction* out);
