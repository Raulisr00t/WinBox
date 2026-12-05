// microvm.h - every analysis in a disposable micro-VM (Windows Sandbox).
//
// Windows Sandbox is a lightweight Hyper-V VM built from the host's own Windows (a dynamic base
// image: no guest image to maintain, memory shared with the host, boots in seconds) and thrown
// away completely when it closes. When the feature is installed (Windows 10/11 Pro or Enterprise,
// "Windows Sandbox" in Windows Features) WinBox uses it for every analysis - no option: the
// AppContainer sandbox then runs inside a VM, two layers between the sample and the machine.
//
// One analysis:
//   host   stage   <session>\microvm\{bin,in,out}: WinBox's binaries and rules (read-only), the
//                  sample and the guest script (read-only), out (the only writable mapping)
//          start   wsb.exe start --config <xml>   (Windows 11 24H2+; else WindowsSandbox.exe x.wsb)
//                  vGPU, clipboard, printer, audio, camera off; ProtectedClient; networking on only
//                  for WinBox's real downloads (the sample itself has no network inside the guest)
//   guest  run.cmd (logon command): copy WinBox to the guest's own disk (the AppContainer grants
//                  cannot be set on a read-only mapping), exclude it from Defender and turn real-
//                  time scanning off (the VM is disposable; otherwise the sample is quarantined
//                  before it runs), run winbox.exe on the sample, tar the session into out
//   host   follow  the guest console is streamed from out\console.txt; out\done.txt ends the run
//          stop    wsb.exe stop (or close the Windows Sandbox window), extract the session
// The host session folder holds the guest's session plus microvm.json. Runs are one at a time
// (older Windows Sandbox versions allow a single instance).
#pragma once
#include <windows.h>
#include <string>
#include <vector>

struct MicroVm {
    std::wstring wsb;      // wsb.exe (CLI), if present
    std::wstring client;   // WindowsSandbox.exe, if present
    bool Available() const { return !wsb.empty() || !client.empty(); }
};

// What this machine offers. Not available: analyse locally.
MicroVm DetectMicroVm();

// The sandbox configuration (exposed for the self-test, which checks it is well-formed XML).
std::wstring MicroVmConfig(const std::wstring& binDir, const std::wstring& inDir, const std::wstring& outDir, unsigned memoryMb);

// The guest's logon script.
std::string MicroVmScript(const std::wstring& sampleName, const std::vector<std::wstring>& args, unsigned timeoutSec, bool quiet,
                          bool verbose);

// Runs the analysis in a fresh micro-VM; the session ends up in sessionDir. Returns winbox's
// exit code in the guest (1 with a message when the VM could not run it).
int RunInMicroVm(const MicroVm& vm, const std::wstring& binDir, const std::wstring& sample, const std::vector<std::wstring>& args,
                 unsigned timeoutSec, const std::wstring& sessionDir, bool quiet, bool verbose);
