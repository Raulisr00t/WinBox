// vm.h - the Hyper-V backend: every analysis in a fresh, checkpoint-restored Windows VM.
//
// Switched on by a vm.ini (next to winbox.exe, or %LOCALAPPDATA%\WinBox\vm.ini) - there is no
// command-line option. tools\vmlab-setup.ps1 builds the lab and writes it:
//
//   [hyperv]
//   vms        = WinBox-Win11-1, WinBox-Win11-2   ; a pool: batch runs use one VM per job
//   checkpoint = clean                            ; restored before and after every analysis
//   credential = WinBox/guest                     ; Windows Credential Manager target (cmdkey /generic:...)
//   guest_dir  = C:\WinBox
//   boot_timeout = 300
//
//   [gateway]                                     ; optional: the MikroTik CHR in front of the VMs
//   url         = https://10.66.0.1
//   credential  = WinBox/routeros
//   fingerprint = 3f9a...                         ; SHA-256 of the router's certificate
//   guest_ip    = 10.66.0.10, 10.66.0.11          ; per VM, same order as vms
//   host_ip     = 10.66.0.2                       ; where the router streams the capture to
//   policy      = downloads                       ; isolated | downloads | full
//   capture     = yes
//
// Per analysis (controller/vm.cpp): take a free VM of the pool (a named mutex per VM), set the
// gateway's policy and start its capture, restore the checkpoint and boot, wait for PowerShell
// Direct (VMBus - the guest needs no network for this), copy WinBox and the sample in, run
// WinBox inside the guest (the sandbox inside the VM: AppContainer, sensor, fake internet), copy
// the session back (one tar file), power the VM off and restore the checkpoint again. The host
// session folder is the guest's, plus net\gateway.pcap and vm.json.
#pragma once
#include <windows.h>
#include <string>
#include <vector>
#include "gateway.h"

struct VmConfig {
    std::vector<std::wstring> vms;
    std::wstring              checkpoint = L"clean";
    std::wstring              credential;     // Credential Manager target of the guest account
    std::wstring              guestDir = L"C:\\WinBox";
    DWORD                     bootTimeoutSec = 300;
    bool                      gateway = false;
    GatewayConfig             gw;             // guestIp filled per VM
    std::wstring              gwCredential;
    std::vector<std::wstring> guestIps;
    std::wstring              file;           // the vm.ini that was read
};

// False with an empty *error when there is no vm.ini (local analysis); false with *error when
// there is one that cannot be used.
bool LoadVmConfig(VmConfig* c, std::wstring* error);

// Reads a generic credential from Windows Credential Manager.
bool ReadCredential(const std::wstring& target, std::wstring* user, std::wstring* password);

// The PowerShell that runs one analysis on the host (exposed so the self-test can syntax-check it).
std::wstring VmScript(const VmConfig& c, const std::wstring& vm, const std::wstring& binDir, const std::wstring& sample,
                      const std::vector<std::wstring>& args, unsigned timeoutSec, const std::wstring& sessionDir, bool quiet, bool verbose);

// Runs the analysis in a VM of the pool. Returns winbox's exit code (or 1 with a message).
int RunInVm(const VmConfig& c, const std::wstring& binDir, const std::wstring& sample, const std::vector<std::wstring>& args,
            unsigned timeoutSec, const std::wstring& sessionDir, bool quiet, bool verbose);
