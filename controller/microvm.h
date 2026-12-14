// microvm.h - WinBox's own micro-VM: every analysis in a disposable Hyper-V VM that WinBox creates
// itself through the Host Compute Service (HCS, computecore.dll) - the API Windows Sandbox, WSL 2
// and Hyper-V containers are built on - with no other virtualisation product in between.
//
//   VM         minimal and defined per run by an HCS JSON document (MicroVmDocument): UEFI,
//              2 vCPUs, 2 GB, one SCSI disk; no network adapter, no shared folders, no display;
//              ShouldTerminateOnLastHandleClosed - if WinBox dies, the VM dies with it
//   disk       a differencing VHDX per analysis on a read-only base image (virtdisk.dll), access
//              granted to the VM's worker process (HcsGrantVmAccess), deleted afterwards
//   channel    one Hyper-V socket (AF_HYPERV over VMBus; the service id is in the VM's HvSocket
//              service table) to winbox_guest.exe, the agent in the image (guest\agent.cpp):
//              WinBox and the sample go in, the console and the session come out, real downloads
//              are relayed to the host (wb_vmproto.h)
//   inside     winbox.exe --no-vm: the AppContainer sandbox runs inside the VM
//   image      built once by winbox_image.exe from Windows installation media:
//              %LOCALAPPDATA%\WinBox\microvm\base.vhdx (or microvm\base.vhdx next to winbox.exe)
//
// Used automatically when the machine can (HCS present, base image present, WinBox elevated -
// creating VMs needs administrator rights); otherwise analyses run locally as before.
#pragma once
#include <windows.h>
#include <string>
#include <vector>

struct MicroVm {
    std::wstring baseImage;     // the base VHDX
    bool         hcs = false;   // computecore.dll present (Hyper-V / Virtual Machine Platform)
    bool         elevated = false;
    std::wstring savedState;    // base.vmrs next to the image: the running VM saved after warm-up
                                // (analyses resume it in seconds; without it Windows boots each time)
    std::wstring hypervisor;    // the hypervisor this machine itself runs under ("" = bare metal)
    std::wstring why;           // why it cannot be used, and the fix (console, report)
    // base.json, the image's manifest (winbox_image.exe)
    std::wstring edition, build, serial, expires;
    std::wstring notice;        // a warning worth printing (evaluation expiring, image changed)
    bool Available() const { return hcs && elevated && !baseImage.empty(); }
};

MicroVm DetectMicroVm();

// Reads <image>.json into vm (vm->baseImage set) and checks it against the files: a warm state that
// no longer matches its image is dropped (vm->savedState cleared), an evaluation edition close to or
// past its expiry gives vm->notice. nowUtc: FILETIME (0 = now; the self-test passes its own).
void ReadImageManifest(MicroVm* vm, unsigned long long nowUtc = 0);

// The HCS compute-system document for one analysis (exposed for the self-test).
std::string MicroVmDocument(const std::wstring& diskPath, unsigned memoryMb, unsigned processors,
                            const std::wstring& restoreState = std::wstring(), const std::wstring& serial = std::wstring());

// The host's side of a session with the agent, over any connected stream socket (the Hyper-V
// socket; loopback TCP in the self-test; a SOCKET): sends WinBox and the sample, runs the analysis, relays
// downloads, writes the session into sessionDir. Returns winbox's exit code in the guest, or -1
// with *error.
int RunAgentSession(uintptr_t socket, const std::string& token, const std::wstring& binDir, const std::wstring& sample,
                    const std::vector<std::wstring>& args, unsigned timeoutSec, const std::wstring& sessionDir, bool quiet, bool verbose,
                    std::wstring* error);

// winbox_image.exe: boot the new base image (setup, first logon), then save its warm state.
int PrepareMicroVmImage(const std::wstring& image);

// The whole analysis in a fresh micro-VM. *recorded: the unprivileged session process already put
// it in the analysis database (else the caller does).
int RunInMicroVm(const MicroVm& vm, const std::wstring& binDir, const std::wstring& sample, const std::vector<std::wstring>& args,
                 unsigned timeoutSec, const std::wstring& sessionDir, bool quiet, bool verbose, bool* recorded = nullptr);

// The privilege split. The elevated WinBox only creates, connects and destroys the VM; everything
// the guest sends is handled by `binDir\winbox.exe --vm-session`, started with the caller's token
// restricted (Administrators deny-only, no privileges, medium integrity) in a job (one process, no
// children, 4 GB), given the connected socket (WSADuplicateSocket). Falls back to RunAgentSession
// in this process - saying so - if the socket cannot be handed over. *isolated: it was split.
int RunAgentSessionIsolated(uintptr_t socket, const std::string& token, const std::wstring& binDir, const std::wstring& sample,
                            const std::vector<std::wstring>& args, unsigned timeoutSec, const std::wstring& sessionDir, bool quiet,
                            bool verbose, std::wstring* error, bool* isolated, void* output = nullptr);  // output: a log file (batch)

// One running micro-VM with its agent connected: started by StartMicroVm, used for one analysis,
// destroyed by StopMicroVm (never reused). The pool (vmpool.h) starts them ahead of need.
struct LiveVm {
    std::wstring id, disk, warmError;
    bool         warm = false, pooled = false;
    void*        system = nullptr;                            // HCS_SYSTEM
    uintptr_t    socket = (uintptr_t)~(uintptr_t)0;           // the agent's Hyper-V socket
    unsigned long long started = 0, agentMs = 0;              // GetTickCount64; time to the agent
};
// A differencing disk in diskDir, the VM resumed from the warm state (or booted), the agent
// connected. false: *failure says why (nothing is left behind).
bool StartMicroVm(const MicroVm& vm, const std::wstring& diskDir, LiveVm* out, std::wstring* failure);
void StopMicroVm(LiveVm& vm);  // the VM terminated, its disk deleted
void WriteMicroVmJson(const MicroVm& vm, const LiveVm& v, const std::wstring& sessionDir, int guestExit, const std::wstring& error);
// For winbox.exe --vm-session: the socket the elevated WinBox handed over through `pipe`.
uintptr_t AdoptSessionSocket(void* pipe);  // ~0 (INVALID_SOCKET) if it was not
void CloseSessionSocket(uintptr_t socket);
// "Administrators deny-only, 1 privilege(s), medium integrity" (what this process may do)
std::wstring DescribeOwnToken();
constexpr int kVmSessionFailed = 0x57424F58;  // --vm-session's exit code when the session failed
