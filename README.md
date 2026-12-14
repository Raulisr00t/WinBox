# WinBox

**WinBox is a user-mode application sandbox and behaviour analyser for Windows x64.**
It runs a program inside a disposable AppContainer, gives it a copy-on-write file system and
registry and a simulated internet, observes what it does at the system-call level, collects
evidence (dropped files, unpacked code, deobfuscated scripts, network traffic) and writes a
report with MITRE ATT&CK mapping. The real system is never modified.

```
> winbox dropper.exe

[winbox] sample C:\samples\dropper.exe  sha256 0abbda5c...
[winbox] sensor attached: pid 33744 C:\Users\me\AppData\Local\Temp\ladacqee\dropper.exe
11:01:29.901  33744 SYS   NtQueryInformationProcess  class=7 [anti-debug]  @dropper.exe+0x183b  <T1622>
11:01:30.014  33744 SYS   Syscall.Indirect  jumped to the syscall instruction of hooked NtClose ... [indirect syscall: hook bypassed]  <T1106,T1562.001>
11:01:30.120  33744 SCPT  AMSI.ScanBuffer  app="PowerShell" "IEX (New-Object Net.WebClient).DownloadString(...)"  [evidence\scripts\001_...txt]
11:01:31.188  33744 NET   FakeNet.HTTP  update.example.com (74.230.205.4:80)  GET http://update.example.com/stage2.exe -> 200 WinBox stand-in executable
11:01:31.201  33744 FILE  NtWriteFile  C:\...\Temp\stage2.exe len=144384 data=4D5A9000.. [PE file written] [sandboxed]  <T1105>
11:01:31.255  33744 PROC  NtCreateUserProcess  C:\...\Temp\stage2.exe [runs a file dropped in the sandbox]  <T1204.002>

================ WinBox behaviour summary ================
verdict: malicious behaviour   (score 93/100, 14 indicators)
session: C:\Users\me\AppData\Local\WinBox\sessions\20261201_110129_3f9a   (report.html, report.json, events.jsonl, evidence\, fs\)
```

---

## Contents

- [Who it is for](#who-it-is-for)
- [Quick start](#quick-start)
- [What WinBox does](#what-winbox-does)
- [How it works](#how-it-works)
- [The session folder](#the-session-folder)
- [Command line](#command-line)
- [Detection rules](#detection-rules)
- [Output formats](#output-formats)
- [Testing](#testing)
- [Security model](#security-model)
- [Limitations](#limitations)
- [Troubleshooting](#troubleshooting)
- [Project layout](#project-layout)
- [Roadmap](#roadmap)
- [Safety notes](#safety-notes)

---

## Who it is for

- **Malware analysts.** Run a sample, let its dropper chain play out against a fake internet, and
  get a timeline, a verdict, ATT&CK techniques, the dropped files, the unpacked code and the
  scripts it really executed. Evasion such as direct and indirect syscalls, unhooking, AMSI/ETW
  patching, sleep tricks, VM checks and anti-debugging is detected.
- **Application developers and testers.** See exactly which files, registry keys, network
  endpoints, processes, RPC interfaces and native APIs an application touches - and which code
  made each call - without letting it change the machine.

---

## Quick start

Requirements: Windows 10 or 11 x64, Visual Studio 2022 or later with **Desktop development
with C++** (MSVC, MASM, CMake, Ninja). No administrator rights, no external dependencies.

```bat
build.cmd                                              :: builds everything into build\bin\
build\bin\winbox.exe C:\samples\x.exe   :: analyse a sample
start %LOCALAPPDATA%\WinBox\sessions                    :: open the results
```

Self-test (benign programs that exercise every detection, plus the controller fuzzer):

```bat
powershell -ExecutionPolicy Bypass -File tests\run_tests.ps1
```

---

## What WinBox does

### Isolation tiers (chosen automatically)

| Tier | When | Protects with |
|---|---|---|
| **micro-VM + container** | hardware virtualization, Hyper-V or *Virtual Machine Platform*, the micro-VM image, WinBox run as administrator | a disposable WinBox micro-VM with the container inside it |
| **container** | every other Windows 10 / 11 (Home included, inside other VMs, without admin rights) | AppContainer, job, private desktop, copy-on-write files and registry, the sensor |

Every run says which tier protected it - in the console and in `report.json` / `report.html`
(`isolation`) - and, when the micro-VM was not possible, exactly why and how to enable it: the
machine is itself a VM and needs nested virtualization (VMware, VirtualBox, KVM, Parallels, Xen,
Hyper-V guests are recognised), VT-x / AMD-V is off in the firmware, Virtual Machine Platform is
not installed, the image is missing, or WinBox is not elevated.

**Invisible by default.** Nothing opens on your desktop: the micro-VM has no display, GUI programs
run on a private desktop (Ctrl+Alt+B to look), console programs get a pseudoconsole no window shows
(their output is in `<session>\console.txt`). For the sample, the VM and WinBox are hidden as far
as user mode allows: VMware / VirtualBox / QEMU / Parallels / **Hyper-V** strings in firmware
tables, registry and WMI are replaced, guest-integration drivers / services / keys do not exist,
WinBox's processes are not listed; what cannot be masked (CPUID's hypervisor bit and vendor leaf,
timing) is detected and reported.

### Micro-VM (always on where available)

WinBox runs every analysis in **its own micro-VM** when the machine can: a minimal Hyper-V virtual
machine that WinBox creates itself through the Host Compute Service (`computecore.dll` - the API
Windows Sandbox, WSL 2 and Hyper-V containers are built on), boots from a disposable disk and
destroys afterwards. WinBox's AppContainer sandbox then runs *inside* the VM: two layers between
the sample and your machine.

```
 host  winbox.exe ── HCS: create / start / terminate the VM (JSON document, no other product)
   │              ── virtdisk: a differencing disk per analysis on the read-only base image
   └── Hyper-V socket (VMBus) ──► guest  winbox_guest.exe (agent) ──► winbox.exe --no-vm
         files in, console + session out, real downloads relayed to the host
```

- **Minimal VM**: UEFI, 4 vCPUs, 4 GB (overcommitted: the host backs only what the guest uses),
  one disk - **no network adapter, no shared folders, no display**. Everything crosses one Hyper-V socket that only administrators on the host may
  connect to. `ShouldTerminateOnLastHandleClosed`: if WinBox dies, the VM dies with it.
- **Disposable**: each analysis gets a new differencing disk; the base image is never written.
  The VM and its disk are deleted when the analysis ends.
- **Warm start**: image preparation saves the running, logged-on VM once (`base.vmrs`). Every
  analysis **resumes** that state on its new disk - no Windows boot, the agent answers in seconds;
  the host sets the guest's clock. If resuming fails, WinBox boots the image instead
  (`microvm.json`: `start` warm / cold, `agent_ms`, `warm_error`).
- **Real downloads** still work: the guest's WinBox asks the agent, the host fetches - the guest
  itself has no network. The host applies the public-internet-only rules below, at most 200
  requests / 512 MB per analysis, and logs every request in `relay.jsonl`.
- **Session**: the guest's console is streamed to yours; the session comes back into the usual
  session folder, with `microvm.json` (VM id, duration, errors).
- **Batch mode**: `winbox --batch` keeps micro-VMs resumed ahead of need (`controller/vmpool.h`):
  as many analyses at a time as `--jobs`, up to twice that many VMs at once within free memory
  (about 2 GB each). Every sample still gets a fresh VM that is destroyed after it - none is
  reused - and its `microvm.json` says `"pooled": true`.
- **Privilege split**: creating a VM needs administrator rights, reading what malware produced
  must not have them. The elevated WinBox only creates, connects and destroys the VM; everything
  the guest sends - console, download requests, the session, the report, the database entry - is
  handled by an unprivileged copy (`winbox --vm-session`: the same user with Administrators
  deny-only, no privileges, medium integrity, in a job: one process, no children, 4 GB) that
  receives the connected socket. The session arrives file by file and every entry is validated
  (`controller/vmrecv.h`): no `..`, absolute paths, drive letters, `:` streams, device names
  (`CON`, `NUL`, `COM1` ...), control or wildcard characters, links on the way, existing files,
  more than 16 levels, 4 GB per file or 16 GB / 200,000 files per session - one bad entry and the
  whole session is refused.

Requirements: Hyper-V or *Virtual Machine Platform* (Windows Features), WinBox run as
administrator (creating VMs needs it), and the base image, built once from Windows installation
media:

```bat
build\bin\winbox_image.exe D:\iso\Win11_Enterprise_LTSC_Eval.iso
```

`winbox_image.exe` (asks for administrator rights) is compiled code - no PowerShell, batch or
other script anywhere in the build or in the image: Windows' imaging library (WIMGAPI), the
virtual-disk and registry APIs, and Windows' own `diskpart` / `bcdboot` / `dism` for the new disk.
Options: `--index N` (edition), `--out FILE`, `--size-gb N`, `--apps DIR`, `--force`. The guest's one-time setup
is done by the agent itself (`winbox_guest --first-logon`).

It builds a **curated guest** in `%LOCALAPPDATA%\WinBox\microvm\`:

| Stage | What the image gets |
|---|---|
| Edition | the best one on the media: Enterprise LTSC > IoT Enterprise LTSC > Enterprise > Pro. Windows 11 Enterprise (LTSC) evaluation media are free from Microsoft's Evaluation Center, no product key (90 days - WinBox warns 14 days ahead) |
| Quiet (offline) | no indexing, SysMain, telemetry, Windows Update, Delivery Optimization, error reporting; Xbox / Teams / Copilot / Clipchamp and other background apps removed - less noise in reports, a smaller warm state |
| Safe (offline, from the first boot) | Defender's cloud reporting and sample submission off by policy: samples never reach Microsoft |
| Scrubbed (offline) | Hyper-V integration services that leave traces (KVP exchange, heartbeat, guest interface, PowerShell Direct, time sync, VSS, shutdown) off; the firmware reports a Dell service tag as serial number. The VMBus, the disk and the agent's Hyper-V socket stay |
| Lived-in (first logon) | a random ordinary user and computer name; months-old install date; documents, invoices, statements, photos and downloads whose names and dates agree; recent-file shortcuts |
| Real applications | the installers in `%LOCALAPPDATA%\WinBox\microvm\apps\` (or `--apps DIR`), installed silently at the first logon - runtimes (Visual C++, .NET, Java, Python) first, then Office, then the rest. `.msi` with msiexec; known `.exe` installers with their documented silent switches (Chrome, Firefox, 7-Zip, WinRAR, Acrobat Reader, Notepad++, VLC, Zoom ...); any other with the arguments in `<installer>.args` (never run blindly); `.msix` / `.appx` provisioned before the first boot; Office from an Office Deployment Tool **offline** layout in `apps\office\` (`setup.exe /download` beforehand, plus its `.xml`). The guest has no network: offline installers only. What got installed (name, version) is recorded in `base.json`; nothing is listed that is not really there |
| Defender | **running** (the sample sees a normal protected PC) but excluded from every drive - the exclusions are in an administrators-only key the sandboxed sample cannot read |
| Clean | the agent folder for SYSTEM / administrators only, the unattend files (they hold the password) deleted |
| Warm | booted twice by `winbox_image`; the second, logged-on state saved as `base.vmrs` |
| Versioned | `base.json`: edition, build, expiry, computer / user name, firmware serial, the image's SHA-256 and the image / warm-state fingerprints. WinBox checks it before every analysis: a warm state that no longer matches its image is never resumed |

All three files are read-only. Without Hyper-V, the image or administrator rights, analyses run
directly on the machine as before.

Native Hyper-V only: no VMware, VirtualBox or other product is involved, and none is needed. (A
WinBox-written hypervisor through the Windows Hypervisor Platform API would have to emulate a
whole PC - firmware, storage, interrupt controllers, timers - before Windows could boot in it;
the Host Compute Service already gives WinBox exactly that, from the same hypervisor.)

### Analysis database (always on)

Every analysis is recorded in `%LOCALAPPDATA%\WinBox\winbox.db` (Windows' own SQLite,
`winsqlite3.dll` - nothing to install): the sample's **MD5, SHA-1 and SHA-256**, size and name,
every analysis (time, verdict, score, isolation tier, session), and every **indicator** from
`iocs.txt` (domains, URLs, endpoints, mutexes, JA3, mailbox accounts, SHA-256 of dropped / in-memory
PE files) linked to the samples that showed it. Micro-VM runs are recorded by the host.

- **Known samples answer at once**: `winbox sample.exe` for a sample this build of WinBox (same
  programs, same rules) has analysed before prints the stored verdict and report in milliseconds.
  Analyse again with an explicit `--timeout`, after `winbox --clean`, or with changed rules.
- **Shared indicators**: after every analysis WinBox lists indicators other samples showed too
  (same C2 domain, same mutex, same dropped payload).
- **Lookup**: `winbox <md5 | sha1 | sha256>` shows the sample, its analyses and indicators;
  `winbox <indicator>` (a domain, URL, mutex ...) every sample that showed it. The API serves the
  same as JSON: `GET /lookup?q=...`.

### Isolation (always on)

| Layer | What WinBox does |
|---|---|
| **AppContainer** | Each run gets a fresh container with a random name and no capabilities (no network, no user files). Its profile is archived into the session and deleted afterwards. |
| **Access grants** | The container is granted access to exactly what it needs (the sensor, the sample, the session's sandbox folders) - for **its own SID only** - and every grant is revoked at the end. |
| **File system** | Copy-on-write into `<session>\fs`. Directory listings merge the real and sandboxed views. Opens by device path (`\Device\HarddiskVolumeN\...`) are redirected too. |
| **Clean sandbox view** | The program sees a fresh-looking machine: the real Windows installation (`Windows`, `Program Files`, `ProgramData`), a `C:\` with only the standard folders, and a user profile and `C:\Users\Public` with the standard, empty folders (`Desktop`, `Documents`, `Downloads`, ...) - **none of your own files or folders are visible, listable or openable** (enforced inside the program for listings, opens and attribute queries, and by the controller), and other users do not exist. The rule is defined once in `common/wb_view.h`. Listings of folders the container may not read are supplied by the controller (names and metadata only, never contents). Everything the program writes appears in its view and lands in the session. |
| **Documents** | Office and PDF documents open in the real application when it is installed (Word, Excel, PowerPoint, OneNote, Publisher, Visio, Acrobat / Reader - from App Paths), whatever the default app happens to be; otherwise in the associated program |
| **Sandbox console** | Headless: console programs get a pseudoconsole no window shows; their output is saved to `<session>\console.txt`. |
| **Soft deletes** | A file the program deletes is hidden behind a marker but **its content is kept** - droppers that delete their payload leave it behind as evidence. Overwritten or re-created sandbox files keep their earlier version in `<session>\history`. |
| **Registry** | Copy-on-write into a random shadow key under `HKCU\Software`, hidden from the program's enumeration. Deleted keys are tombstoned. Handles opened earlier - even by Windows before the sensor loaded - follow the key into the sandbox (reads see later writes, a deleted key's handle fails). |
| **Process tree** | A job object contains every process, kills the tree on timeout or Ctrl+C, limits the process count, blocks desktop switching, display/system settings, global atoms, shutdown and reading the user's clipboard, and suppresses crash dialogs. |
| **Sample location** | A sample outside Windows / Program Files runs from a **copy** in a neutral `%TEMP%\<random>` folder, so it never sees the analyst's folder or file names. |

### Simulated internet (always on)

- **DNS answers every name** with a stable, ordinary-looking public address (derived from the
  name, so all processes agree). **Random-looking names (DGA, kill switches, "does gibberish
  resolve?" checks) get NXDOMAIN**, like on the real internet.
- **Every outbound TCP connection and UDP datagram** is rewritten inside
  `NtDeviceIoControlFile` (AFD) to `winbox_fakenet.exe`, which runs in the same container and
  plays the server: HTTP (stand-in executables and scripts for downloads), DNS over UDP,
  a real SMTP dialogue (EHLO, STARTTLS, AUTH LOGIN / PLAIN, DATA - stealers get as far as
  sending their log; the mailbox account they use becomes an IOC with sender, recipients,
  subject and attachment names), FTP/POP3/IMAP/IRC greetings, TLS with JA3 fingerprints, raw capture.
- `getpeername` reports the address the program connected to, not loopback.
- **All traffic is written to `net\traffic.pcap`** as if it had happened on the wire, ready for
  Wireshark, Zeek or Suricata.
- **Real file downloads.** When the program downloads a *file* - a `GET` for a path with a file
  extension (not a server script, no query string), or anything from a file-hosting site
  (pastebin, GitHub raw, Discord CDN, filebin, Dropbox, ...) - the controller fetches it for real,
  outside the sandbox, through your connection and proxy, validating the real server's
  certificate, and the fake internet serves the real bytes (status, type, body; a real 404 stays a
  404). Each one is saved to `evidence\downloads\`, hashed, YARA-scanned and logged. Up to 100 MB
  per file, 1 GB per session; if it cannot be fetched, the stand-in is served instead.
- **Never into your network.** A real download is only fetched from the public internet: `GET` /
  `HEAD` over http(s), internet names only (no `localhost`, single-label intranet names or
  `.local` / `.lan` / `.corp` ...), and every address the name resolves to must be public - no
  loopback, private, carrier-grade NAT, link-local / cloud metadata (`169.254.169.254`),
  documentation, multicast or reserved ranges, IPv6 included. Redirects are followed one by one and
  checked the same way, the address actually connected to is checked again (DNS rebinding), and
  no cookies or Windows credentials are ever sent. A refused download says why in the report.
- **Everything else stays simulated**: check-ins and API calls (query strings, `.php`...), `POST` /
  `PUT` uploads, raw TCP / UDP, mail, IRC, DNS-based channels. The sample itself has no network
  capability; only the controller's downloads reach the internet - so the hosting site sees your
  IP address when a stage is fetched.

### Observation

| Source | What is captured |
|---|---|
| **Every system call** (~480 ntdll + ~1,500 win32u) | Dedicated decoders for files, registry, processes, threads, memory, sections, AFD networking, mutexes, drivers, transactions, anti-debug and GUI spyware; every other `Nt*` / `NtUser*` / `NtGdi*` stub is traced (arguments + status). Only the four control-flow calls that never return (`NtContinue`, `NtCallbackReturn`, ...) and `NtQueryVirtualMemory` (used by the sensor itself) are left alone. The first 25 calls of each syscall are logged in full, the rest counted; a `Trace.Summary` event per process lists the counts. Syscalls made from unbacked memory are always logged and flagged. |
| **Screenshots** | What the sample showed on its (never displayed) desktop: every visible window drawn by itself (`PrintWindow`, child controls included) in z-order, when the windows change and every 15 s while any are open; identical frames dropped, at most 60 - `screenshots\NNNN.png`, a filmstrip in `report.html` ("On screen") and `screenshots` (time, window titles) in `report.json`. The simulated user reads a dialog for 1.5 - 3.5 s before answering it, like a person - an instant answer would be a sandbox tell. |
| **The kernel's own view** (ETW) | When WinBox runs as administrator - always inside its micro-VM - a real-time ETW session on Windows' kernel providers (Kernel-Process, -File, -Registry, -Network) records the sample's process tree from before its first instruction: process start / stop, image loads, file create / new / delete / rename, registry key and value writes, TCP connects - `kernel.jsonl`. The kernel cannot be bypassed from user mode: a process the kernel saw run that the sensor never saw is a high indicator ("ran without WinBox's sensor", T1562.001). |
| **win32u hooks** | Keyboard polling and hooks, raw-input sinks, clipboard reads, screen capture (`BitBlt` from the screen), analysis-tool window probing, `BlockInput`. |
| **AMSI** | Every buffer PowerShell, WSH (JScript/VBScript), Office VBA and .NET hand to AMSI - i.e. the **deobfuscated** code - is saved to `evidence\scripts`. |
| **RPC / COM** | RPC interface + procedure for every NDR client call (service control manager, task scheduler, event log, LSA, SAM, DRSUAPI, ...), COM class activations (WMI, Task Scheduler, BITS, Shell, MMC, UAC-bypass classes, ...). Attempts are recorded even when the sandbox denies them. |
| **DNS resolver** | `GetAddrInfo*`, `gethostbyname`, `DnsQuery*`. |
| **Origin attribution** | Each event names the first non-system frame (`app.exe+0x1a2b`, `jit:0x...` for .NET/script JIT code, or `unbacked:0x...` for shellcode). Calls made by Windows' own DLLs on their own behalf are marked and not treated as the program's intent. |
| **Image loads** | From the loader's DLL notifications. |

### Evasion and tampering detection

| Technique | Detection | ATT&CK |
|---|---|---|
| Direct syscall | Instrumentation callback sees a `syscall` executed outside ntdll / win32u | T1106 |
| **Indirect syscall** (SysWhispers3, HellsHall) | A hooked stub's `syscall` instruction returned somewhere other than the sensor's trampoline; in 32-bit programs the WoW64 gate also checks that a stub's service number is the one being called | T1106, T1562.001 |
| Syscalls from shellcode | An ntdll stub returned into private, non-image memory | T1620 |
| Unhooking | Watchdog verifies every syscall patch and export hook each second, reports and restores them | T1562.001 |
| Clean ntdll copies | `\KnownDlls\ntdll.dll` opened, ntdll mapped from disk, ntdll read out of another process | T1562.001 |
| AMSI / ETW / WLDP patching | Code made writable in `amsi.dll`, at `EtwEventWrite`/`NtTraceEvent`, in `wldp.dll`, or a monitored export patched | T1562.001, T1562.006 |
| Blinding the monitor | Instrumentation-callback replacement attempts ignored; removal via direct syscall noticed by a heartbeat and re-armed | T1562.001 |
| Injection | Cross-process allocate / write / protect / map / thread / APC / context / unmap | T1055.x |
| Process ghosting, doppelgänging, herpaderping | Image sections from delete-pending or transacted files, image files changed after section creation, `NtCreateProcessEx` (those children are followed and instrumented too) | T1055.013 |
| Module stomping / phantom DLLs | Exit scan compares executable image pages with the file on disk (relocations and loader patches excluded); images without a file are reported | T1055 |
| Sleep evasion | Long sleeps, waits and timers; those over 1 s are shortened **and the clocks advanced** (`GetTickCount`, QPC, system time) so the skip is not visible | T1497.003 |
| Timing checks | Code that measures time where the warp cannot reach: `RDTSC` pairs, `RDTSC`-`CPUID`-`RDTSC` (VM-exit cost), direct reads of the `KUSER_SHARED_DATA` clocks - found in the program's image and unpacked code | T1497.001, T1497.003 |
| VM / sandbox / analysis-tool checks | VirtualBox, VMware, QEMU, Sandboxie artefacts, firmware tables, debugger and monitoring-tool window classes | T1497.001, T1622 |
| Anti-debug | Debug port / object / flags queries, `ThreadHideFromDebugger`, debug registers, kernel debugger queries | T1622 |
| Persistence, credential access, discovery, impact | Built-in heuristics plus [detection rules](#detection-rules) (Run keys, services, scheduled tasks, LSASS, browser stores, shadow-copy deletion, LOLBins, ...) | various |

### Evidence collection

Collected by the **controller** (outside the sandbox, in folders the container cannot access):

- **Memory dumps** (`evidence\memory`) when private memory becomes executable, a thread or APC
  starts in private memory, code makes syscalls from private memory, and at process exit
  (all private executable memory, modified image code, images without a file). JIT heaps of
  .NET and script engines are recognised and skipped. Files end in `.bin_` / `.pe_` so they
  cannot be started by accident.
- **Script content** (`evidence\scripts`) from AMSI.
- **Dropped files** - everything in `fs\` and `history\`, hashed (SHA-256), PE files marked.
- **YARA** on all of it, live, with the built-in engine (`rules\*.yar`).
- **Configurations and hidden indicators** in all of it, at the end (`evidence\configs.json`):
  Cobalt Strike beacon settings, URLs hidden with single-byte XOR or Base64, C2 URLs and
  `IP:port` endpoints, Telegram bot tokens, Discord webhooks, Bitcoin / Ethereum / Monero
  wallets. They are added to the IOCs and reported as indicators.

---

## How it works

```
 winbox.exe  (controller, medium integrity)
 ├─ session folder, random registry shadow key, random AppContainer, job object
 ├─ pipe server \\.\pipe\<random>    - every message validated, sender pid from the pipe
 ├─ evidence collector (ReadProcessMemory), rules engine, reports
 │
 └─ AppContainer <random> ─────────────────────────────────────────────────────────────┐
     winbox_fakenet.exe   loopback listeners, plays the servers, writes traffic.pcap   │
                          (hidden from the sample's process list)                      │
     sample.exe   ── winbox_hook.dll  (loaded through the import table, before the     │
       │                               sample's TLS callbacks and DLL initialisers)    │
       │   ntdll + win32u stubs patched atomically -> detours -> trampolines -> syscall │
       │   copy-on-write FS/registry, AFD rewrite -> fakenet, DNS, AMSI, RPC/COM, clocks│
       │   instrumentation callback + watchdog; events batched by a sender thread      │
       └─ child.exe ── winbox_hook.dll  (injected when its first thread is resumed)    │
     ──────────────────────────────────────────────────────────────────────────────────┘
```

**Injection.** Before the target's first thread runs, the controller (or, for children, the
parent's sensor) allocates a block right after the image and points the image's import directory
at it: `[winbox_hook.dll] + the original descriptors` (the technique of Detours'
`DetourUpdateProcessWithDll`). The loader therefore loads the sensor while initialising the
process, on the main thread, **before the program's TLS callbacks and the `DllMain` of the DLLs
it imports**. The sensor restores the original import directory and frees the block. If that is
not possible, a remote `LoadLibraryW` thread is used instead.

**Hooking engine.** Every `Nt*` / `NtUser*` / `NtGdi*` export is the same 32-byte stub. WinBox
replaces its first 8 bytes with `jmp rel32` + the original bytes 5..7 in **one aligned 8-byte
interlocked store** (other threads see the old or the new instruction, never a torn one). The
jump goes to a relay slot within 2 GB of the module; the slot's trampoline re-executes
`mov r10, rcx; mov eax, SSN` and jumps back to the untouched `syscall` in the module, so the
kernel transition still happens from the system DLL's own code. No disassembler, no
third-party library.

**Export hooks** (DNS, AMSI, RPC/COM, clocks, sockets) redirect the export table entry to a
stub near the module and patch already-bound import tables, so `GetProcAddress` and late
imports bind to them as well. The watchdog verifies these stubs too.

**Events.** Detours build variable-length records and put them in an in-process queue; a sender
thread packs them into batches. During process start-up (loader lock held), when the queue is
full, and while the process exits, events are written synchronously - none are dropped.

**Reentrancy.** A per-thread depth counter in static TLS keeps the sensor's own system calls
out of the log and out of the redirection; detours never allocate from the heap and every
read of caller memory is SEH-protected.

---

## The session folder

`%LOCALAPPDATA%\WinBox\sessions\<date>_<time>_<id>\`:

| Path | Contents |
|---|---|
| `report.html` | Human-readable report: verdict, ATT&CK techniques, indicators, process tree, behaviour graph (which process dropped which file, which dropped file ran, what each reached, persisted or injected into), evidence, network, files, registry |
| `report.json` | The same, machine-readable (the graph as `graph.nodes` / `graph.edges`) |
| `iocs.txt` | Domains, URLs, endpoints, mutexes, SHA-256 of PE evidence |
| `events.jsonl` | Every event (see [Output formats](#output-formats)) |
| `evidence\memory\`, `evidence\scripts\` | Memory dumps and AMSI content (collected by the controller) |
| `evidence\configs.json` | Configurations and hidden indicators extracted from all evidence |
| `fs\C\...` | Every file the program created or changed, laid out by drive |
| `deleted\` | Deletion markers (the deleted files themselves stay in `fs\`) |
| `history\` | Earlier versions of files the program overwrote or re-created |
| `net\traffic.pcap` | All simulated network traffic |
| `acprofile\` | Files the program left in its AppContainer profile |
| `session.ini` | What `winbox --clean` needs to remove the session (registry shadow key, temp folder) |

`winbox --clean` removes all stored sessions, including their registry shadow keys.

---

## Command line

There is nothing to configure: every analysis runs with every capability on.

```
winbox <file> [args...]            analyse a program, script, document or shortcut
winbox --batch <folder|list.txt>   analyse many samples in parallel (cached by SHA-256), batch.html
winbox --serve [port]              local HTTP/JSON API on 127.0.0.1 (default 8770, bearer token)
winbox --diff <session> <session>  what changed between two analyses (diff.html)
winbox --clean                     remove all stored sessions
winbox <md5|sha1|sha256|indicator> look it up in the analysis database

--timeout <sec>                    stop after <sec> seconds (default: when the program ends, or Ctrl+C;
                                   batch and API runs: 120 s)
-v | -q                            every event | only what matters
```

What every run does:

| Area | Always on |
|---|---|
| Programs | x64 and 32-bit (WoW64); `.ps1 .js .vbs .hta .bat .msi .chm .lnk .dll` and associated documents (`.docx`, `.pdf` ...) open in their program; a copy runs from a neutral folder unless it is installed software |
| Isolation | own AppContainer, copy-on-write files and registry, job object (no clipboard, no desktop switching), private desktop (Ctrl+Alt+B to look at it; GUI programs are shown), no images from network shares, no legacy extension points |
| Network | simulated internet: DNS, HTTP, TLS terminated (the sample accepts only this session's certificates), mail / FTP / IRC greetings, pcap; random-looking names get NXDOMAIN |
| Anti-evasion | believable hardware (at least 4 cores, 8 GB, 256 GB disk, 2-9 h uptime), VM traces hidden, a different computer name / MachineGuid / volume serials / MACs each session, a used-looking profile, a simulated user (cursor, input, dialogs answered), WMI answered by an emulated Dell desktop (fans, thermal zones, Defender; `Win32_Process.Create` runs in the sandbox), sleeps longer than 1 s shortened with all clocks advanced to match |
| Tracing | every ntdll and win32u syscall, decoded file / registry / process / memory / network / UI / RPC / COM / WMI activity, AMSI content, call-stack origin |
| Detection | direct / indirect syscalls (and the WoW64 gate), unhooking, call-stack and thread-start spoofing, hardware-breakpoint / PAGE_GUARD / VEH hooking, unpacking, sleep obfuscation, injection, honeytokens, ransomware, clippers, detection rules (`rules\default.rules`) |
| Evidence | memory dumps (PE images rebuilt for disassemblers), decrypted / decompressed buffers, scripts, in-memory .NET assemblies, dropped files, YARA (`rules\*.yar`, built-in engine) on all of it |
| Reports | console summary, `report.html`, `report.json`, `report.stix.json`, `report.misp.json`, `iocs.txt`, `events.jsonl`, `net\traffic.pcap`; crashed processes are reported |

## Detection rules

Rules add detections without rebuilding: every `rules\*.rules` file is loaded. `default.rules` ships with ~30 rules (ransomware
notes, shadow-copy deletion, LOLBins, encoded PowerShell, AMSI-bypass strings, persistence,
credential stores, crypto wallets, discovery commands, pastebin / tunnelling hosts, ...).

```
rule:      Shadow copies deleted
api:       NtCreateUserProcess          (wildcards * and ?, several separated by ',')
category:  proc                         (file reg proc mem net sys image ui rpc script)
contains:  vssadmin | delete shadows    (any of these substrings, case-insensitive)
all:       delete | shadows             (all of these substrings)
not:       /?                           (none of these substrings)
severity:  high                         (low | medium | high)
attack:    T1490                        (ATT&CK technique id(s))
origin:    program                      (skip calls made by Windows' own DLLs on their own behalf)
remote:    yes                          (the call targets another process)
```

**Sequences** catch chains no single event shows. `then:` starts the next step; the rule fires
on the event that completes the last one:

```
rule:      Downloaded executable written and started
api:       FakeNet.HTTP
contains:  .exe | stand-in executable
then:
api:       NtWriteFile
contains:  [pe file written]
then:
api:       NtCreateUserProcess
same:      subject                      (the same file as the step before; "target": the same process)
within:    10m                          (first to last step; default 5m)
scope:     process                      (all steps in one process; "session": anywhere)
```

`default.rules` ships sequences for browser credentials read and then sent, a download written
and started, a dropped executable set to autostart, classic allocate-write-thread injection and
process hollowing.

Matching is against the event's `detail` text. Matches appear in the console as
`{rule: name}`, in `events.jsonl` under `rules`, and as indicators in the reports.

---

### Sigma rules

[Sigma](https://sigmahq.io) is how analysts already write detections, so WinBox runs Sigma rules on
every analysis: every `*.yml` under `rules\sigma\` next to `winbox.exe` (sub-folders too). Drop in
your own or the SigmaHQ community's Windows rules. A match is an indicator - severity from
`level`, ATT&CK techniques from `tags` - and counts in the verdict. WinBox ships a few rules of its
own (execution from `%TEMP%`, encoded PowerShell, LOLBin downloads, shadow-copy deletion, Office
starting a shell, scheduled tasks, Run keys, Defender switched off, the Startup folder, AMSI
tampering, paste / chat file hosts).

WinBox's events become Sigma's Windows log sources:

| `logsource: category` | Fields |
|---|---|
| `process_creation` | `Image`, `CommandLine`, `ParentImage`, `ParentCommandLine`, `ProcessId`, `ParentProcessId` - everything the sample starts; the sample's own start only when an application opened it (a document in Word / Reader, parent Explorer) - where you keep a sample is not its behaviour |
| `registry_set` / `registry_add` / `registry_delete` / `registry_event` | `TargetObject` (`HKLM\...`, `HKU\<sid>\...\<value>`), `Details` (string data, `DWORD (0x...)`), `EventType`, `Image` |
| `file_event` / `file_delete` / `file_rename` | `TargetFilename` (`SourceFilename`), `Image` |
| `image_load` | `ImageLoaded`, `Image` |
| `dns_query` | `QueryName`, `QueryResults`, `Image` |
| `network_connection` | `DestinationIp`, `DestinationPort`, `Initiated`, `Protocol`, `Image` |
| `ps_script` | `ScriptBlockText` - the script as AMSI saw it, deobfuscated - and `Path` |

Supported: the modifiers `contains`, `startswith`, `endswith`, `all`, `re`, `windash`, `cidr`
(IPv4), `exists`, `gt` / `gte` / `lt` / `lte`; wildcards `*` `?` (and `\*` `\?`); value lists, inline
lists and `null`; keyword lists; conditions with `and` / `or` / `not`, parentheses, `1 of` /
`all of` `selection*` and `them`. A rule WinBox cannot run faithfully - aggregations (`| count()`),
correlations, `base64offset` / `utf16`, event-log rules (`service: security` with `EventID`), other
platforms - is not loaded; the console says how many and why ("Sigma: 11 rule(s) run, 1 matched,
2 not usable (first: ...)").

## Output formats

### Console

A box at the start says what runs, from where, how it is isolated and what is watched. Then one
line per event, fitted to the window width:

```
‼ 01:14:00  31236  SYS   direct syscall      syscall instruction executed at private memory …  ntdll bypassed  ← unbacked:0x23D1A2C004A  T1106
! 01:14:03  31236  FILE  write file          <sandbox>\Temp\stage2.exe 141 KB  PE file written  sandboxed  T1105
  01:14:03  31236  NET   http request        GET http://winbox-test.invalid/stage2.exe -> 200 WinBox stand-in executable
▶ 01:14:04  36040  PROC  process started     <sandbox>\Temp\stage2.exe  (parent 31236)
```

`‼` high, `!` medium severity; the action is in plain words; paths are shortened (`~` = your
profile, `<sandbox>` = the container's profile, `.` = the working folder, `HKCU` / `HKLM`,
`<container>` for named objects); a status appears only when the call failed (`✗ not found`);
the calling code appears when it matters (`← unbacked:` / `← jit:`; always with `-v`). The
default view leaves out plumbing (thread-pool timers, socket endpoints, console output,
Windows' own mutexes and RPC) - `-v` shows everything, `-q` only what is flagged. Everything is
always in `events.jsonl`.

The summary shows the verdict with a score bar and the report path, then "What it did that
matters" (severity, ATT&CK technique, what and why), the process tree, files, registry, DNS,
what was sent to the simulated internet, connections, mutexes, AMSI content, evidence and the
most frequent calls.

### events.jsonl

```json
{"type":"event","seq":42,"pid":23344,"tid":18200,"cat":5,"api":"FakeNet.HTTP","status":"0x00000000",
 "target_pid":0,"caller":"0x0","time":"2026-12-01T14:55:31.188Z","severity":0,"attack":"",
 "flags":["modified"],"rules":[],"origin":"fakenet",
 "detail":"update.example.com (74.230.205.4:80)  GET http://update.example.com/stage2.exe ..."}
```

| `type` | Meaning |
|---|---|
| `process` | A sensor attached (pid, ppid, image, command line) |
| `event` | One observed operation |
| `detach` | A sensor's process ended |
| `note` | A controller message |

| Flag | Meaning |
|---|---|
| `suspicious` | Matches an evasion / injection / persistence / spyware heuristic |
| `unbacked` | A stack frame lies outside every image and every known JIT region |
| `remote` | Targets another process |
| `exec` | Executable memory involved |
| `modified` / `blocked` | The sandbox altered / refused the operation |
| `internal` | Done by system code for a documented API (e.g. `CreateProcess` writing the child's parameters) |
| `system-origin` | The calling code is a Windows DLL acting on its own behalf |
| `trace` | Log-only syscall trace |
| `precall` | Logged before the call; status is meaningless |
| `evidence` | Evidence was saved for this event |

`severity`: 0 none, 1 low, 2 medium, 3 high. The verdict score adds 12 per high, 4 per medium
and 1 per low indicator (capped at 100): ≥ 50 *malicious behaviour*, ≥ 20 *suspicious*.

---

## Release builds

```bat
build.cmd
cmake --build build --target release          (from a Visual Studio developer prompt)
```

writes `dist\WinBox-<version>-x64\` and `dist\WinBox-<version>-x64.zip`: the programs (with the
32-bit sensor), `rules\`, this README and `winbox_arch.html`, plus

- **`SHA256SUMS.txt`** - every file's SHA-256;
- **`sbom.cdx.json`** - a CycloneDX 1.5 software bill of materials: each binary with its SHA-256 and
  signature state, the build commit, and no third-party components (WinBox uses Windows' own
  libraries only: WinHTTP, winsqlite3, WIMGAPI, HCS, virtdisk, WIC, TDH);
- **Authenticode signatures** when a code-signing certificate is configured:
  `cmake -S . -B build -DWINBOX_SIGN_THUMBPRINT=<thumbprint>` signs every binary with that
  certificate from the Windows certificate store (SHA-256, RFC 3161 timestamp from
  `WINBOX_TIMESTAMP_URL`, DigiCert's by default) and verifies each signature - no key file or
  password on any command line. Unsigned tools that inject DLLs are blocked or flagged by many
  endpoint products; sign what you deploy.

`winbox.exe`, `winbox_image.exe` and `winbox_guest.exe` carry version information (product,
version, build commit). The sensor, the fake internet and the stand-in payload deliberately do
not: a sample can read those files, and "WinBox" in them would give the sandbox away.

## Testing

### AddressSanitizer and fuzzing

WinBox's controller parses what malware controls - the sensor's messages, the fake internet's
traffic, files and reports coming back from the micro-VM, rules - so it is also built and tested
under **AddressSanitizer**, and every parser of untrusted input has a **libFuzzer** target
(`fuzz\fuzz_targets.cpp`), both with the MSVC toolchain, in their own build folders:

```bat
cmake -S . -B build-asan -G Ninja -DCMAKE_BUILD_TYPE=Release -DWINBOX_ASAN=ON   &  cmake --build build-asan
cmake -S . -B build-fuzz -G Ninja -DCMAKE_BUILD_TYPE=Release -DWINBOX_FUZZ=ON   &  cmake --build build-fuzz
```

(from a Visual Studio developer prompt). `build-asan` instruments the controller, `winbox_image`,
the guest agent and the self-tests - never the sensor, which runs inside arbitrary processes - and
the whole suite runs against it: `tests\run_tests.ps1 -Bin build-asan\bin` (copy the 32-bit
sensor and samples from `build\bin`). `build-fuzz` builds nine coverage-guided fuzzers:

| Target | Parser |
|---|---|
| `fuzz_tls` | the fake internet's TLS server (TLS 1.3 / 1.2 handshakes from the client) |
| `fuzz_yara_rules`, `fuzz_yara_scan` | the YARA-lite compiler; the shipped rules over hostile data |
| `fuzz_rules` | the detection-rules parser |
| `fuzz_config` | the configuration extractor (Cobalt Strike, Base64, XOR, URLs ...) |
| `fuzz_sigma_rule`, `fuzz_sigma_events` | the Sigma compiler (YAML, modifiers, conditions); events.jsonl as Sigma events |
| `fuzz_session_name` | names of files coming back from the micro-VM - an accepted name must be safe (checked invariants) |
| `fuzz_wim_xml` | a WIM's description -> editions, the choice, the unattend file, the manifest |

Run one for as long as you like - `build-fuzz\bin\fuzz_sigma_rule.exe corpus\ rules\sigma -max_total_time=3600`
- or let the suite run each for a few seconds (it does when `build-fuzz` exists). A crash, a
sanitizer report, a hang or a broken invariant fails, and the input is kept for reproduction.

| Program | Purpose |
|---|---|
| `behavior_sample.exe` | Benign program performing classic malware behaviour (drops, registry, VM checks, shellcode, direct syscall, unhooking, dropper chain) |
| `evasion_tests.exe` | Benign implementations of evasion and spyware techniques: TLS callback, indirect syscall, KnownDlls / disk ntdll, ETW and AMSI patch patterns, AMSI scan, long waits with clock checks, DGA lookup, `getpeername`, process-list and file-name fingerprints, keylogger patterns, clipboard, screen capture, window probing, service creation, Task Scheduler COM, self-delete |
| `proto_fuzz.exe` | Attacks the controller from inside the sandbox: forged events, duplicate HELLO, fakenet impersonation, unterminated strings, hostile capture requests, garbage and oversized messages |
| `parser_fuzz.exe` | Mutation fuzzing (deterministic, time-boxed) of every parser that reads what a sample controls: TLS ClientHellos, YARA rules and scans (with regex stress), detection rules, the configuration extractor |
| `tls_selftest.exe` | The fake internet's TLS server on loopback, for real clients: Schannel (TLS 1.2 / 1.3) and, when Python is installed, OpenSSL (`tls_clients.py`, every version / suite / curve) |

`tests\run_tests.ps1` runs them (64- and 32-bit) plus `cmd.exe` (copy-on-write), `powershell.exe`
(compatibility, AMSI, WMI), scripts and documents, batch mode, the REST API, a session diff and a
clean-view privacy check - about 130 expected results. It also keeps the **false-positive
baseline**: Windows' own tools (`systeminfo`, `getmac`, `tasklist`, `driverquery`, `ipconfig`,
`whoami`, `certutil`, `tar`) and a harmless script run through batch mode, and none may score as
"suspicious". The suite stays out of this repository (its test programs behave like malware)
and is run locally before pushing. CI (`.github/workflows/ci.yml`, Windows Server 2022 and 2025)
runs everything that is in the repository on every push: the build (x64 and x86), the release
(every hash in `SHA256SUMS.txt`, the SBOM) and each libFuzzer + AddressSanitizer target for a
minute, seeded with the shipped rules; findings are uploaded, as is the release zip.

**Real samples** (`tests\real_samples.ps1`) - the regression stage for actual malware. Put samples
in a folder (never downloaded by the script) with an `expected.txt` next to them:

```
# sha256 or file name   conditions (all must hold)
5f1d...e2               score>=50  attack=T1555,T1041  ioc=smtp.
loader.exe              score>=20  verdict=malicious  rule=Downloaded executable
```

```bat
powershell -ExecutionPolicy Bypass -File tests\real_samples.ps1 -Samples D:\corpus -Jobs 4 -Timeout 180
```

It runs the folder through `--batch` (cached by SHA-256, so re-runs only analyse new samples),
prints PASS / FAIL per sample with the reason, and exits non-zero on any failure. It refuses to
run outside a virtual machine unless `-AllowHost` is given: run real malware only in a
disposable, snapshot-restored VM.

---

## Security model

| Boundary | Guarantee |
|---|---|
| **AppContainer + job** | The enforcement boundary. Even code that bypasses every hook (direct syscalls) cannot write outside the container's granted folders, reach the network, or escape the job. |
| **Sensor** | Runs inside the analysed process. It observes and redirects; a sample can see it and tamper with it. Tampering is detected and reported (unhooking, callback removal, export patching), and evidence is collected outside the sample's reach. |
| **Controller** | Treats everything from the sandbox as hostile: the sender's pid comes from the pipe, only processes of the session's job are accepted, fakenet messages only from the fakenet process, one sensor per process, every record size-checked, every string force-terminated, everything escaped in JSON/HTML. Built with `/sdl /guard:cf`. Verified by `proto_fuzz`. |
| **Evidence** | Memory and scripts are read by the controller with `ReadProcessMemory` and stored in a folder the container cannot access. |

A sample can still forge or suppress events *about itself* (it shares the address space with the
sensor) - an inherent property of in-process user-mode monitoring.

---

## Limitations

- **x64 Windows hosts.** x64 and 32-bit (WoW64) programs are instrumented; ARM64 is not.
  In 32-bit programs, Heaven's Gate code (its own far jump to 64-bit mode) is found by the exit
  scan, not stopped.
- **WMI is emulated, not real.** AppContainers may not reach the WMI service, so local
  `ConnectServer` calls get the sensor's own broker: the common hardware, OS, process, network,
  SecurityCenter2, Defender and thermal classes, WQL with `WHERE`, `Win32_Process.Create`
  (run in the sandbox) and `GetOwner`. Classes outside the model return no instances. The CIM
  cmdlets (`Get-CimInstance`, MI / WinRM) are not emulated and fail with "access denied".
- **The user name is real** (it is part of every profile path); computer name, MachineGuid,
  ProductId, volume serials and MAC addresses are per-session values.
- **The sensor is visible** to a determined sample (loaded module, patched stubs, instrumentation
  callback). It defends itself where it can: the program may not make its code or syscall
  relays writable, write to, free or unmap them, nor suspend, terminate, redirect or queue APCs to
  its threads - such calls are refused and reported (`Sensor.Tamper`, T1562.001); the DLL is
  pinned. Direct syscalls bypass these checks (and are reported by the monitor). WinBox removes the obvious fingerprints (random pipe/container/registry names,
  public-looking fake IPs, NXDOMAIN for random names, real peer addresses, virtual file names
  for sandboxed handles, hidden helper process, neutral sample folder) but cannot hide itself
  from code that looks for it.
- **Direct syscalls are detected, not intercepted.** Isolation for such calls is the
  AppContainer's (writes outside the sandbox fail instead of being redirected).
- **TLS** is terminated for clients that offer TLS 1.3 (`AES_128_GCM` or `CHACHA20_POLY1305`, with a
  HelloRetryRequest when the client's first key share is not x25519 / P-256), TLS 1.2 ECDHE
  (`AES_128_GCM` or `CHACHA20_POLY1305`, x25519 or P-256) or `RSA_WITH_AES_128_GCM_SHA256` - every
  Windows, .NET, OpenSSL and Go client does - and validate certificates through crypt32 or
  leave validation to Schannel (curl and most C / C++ clients: the sensor moves that check into
  the program and accepts only this run's certificate). Programs with their own TLS
  stack and certificate pinning (e.g. bundled OpenSSL) fail the handshake; the SNI is recorded.
- **Clock warp** covers the Win32 / ntdll clock APIs; `RDTSC` and direct reads of
  `KUSER_SHARED_DATA` still show real time. Code that uses them (TSC pairs, `RDTSC`-`CPUID`-`RDTSC`,
  absolute reads of the shared clocks) is found in the program's image and unpacked code and
  reported - together with whether that process had sleeps shortened.
- **Processes started outside the job** (services, WMI providers, the task scheduler, COM
  out-of-process servers) are not monitored - the *request* is recorded through the RPC/COM
  logging, and the AppContainer denies most of them.
- `GetFinalPathNameByHandle` with drive-letter output fails inside any AppContainer (no access
  to the mount manager); `VOLUME_NAME_NT` works and shows the virtual path.

---

## Troubleshooting

**WinBox's own diagnostics.** Every WinBox program (`winbox`, `winbox_image`, the guest agent)
keeps a structured log of what it did - analyses started and finished (sample, SHA-256, session,
isolation, verdict, duration), micro-VM starts (warm / cold), failures, database errors, image
builds - one JSON object per line in `%LOCALAPPDATA%\WinBox\logs\winbox-YYYYMMDD.jsonl` (kept 14
days), and sends the same records to ETW (TraceLogging provider `WinBox`,
`{7c1d6bd2-7c2a-5e0b-9f86-1f6c2f6f0d8a}`). If one of them ever crashes - an exception, a C++
terminate, a CRT invalid parameter, a pure virtual call - it writes a minidump to
`%LOCALAPPDATA%\WinBox\crashes\` and prints its path: attach it and the day's log to a bug report.

- **A program behaves differently under WinBox.** Find the responsible hook with
  `set WINBOX_SKIP_HOOKS=NtCreateFile,NtOpenFile` (comma-separated syscall names left unhooked;
  a trailing `*` matches a prefix, e.g. `NtUser*`), narrowing the list down.
- **"the sensor did not attach"**: the program may be 32-bit, or not readable by the container.
- **Store (packaged) apps** - on Windows 11 also `calc.exe` and `notepad.exe` - are started by a
  Windows broker outside the sandbox, so the container may not launch them; WinBox prints a note
  when a program tries. Classic Win32 programs run normally.
- **MSYS / Cygwin programs** (Git's `usr\bin\*.exe`, e.g. its `whoami.exe`) cannot start in any
  AppContainer (`0xC0000142`); WinBox prints a note. Use the Windows tools (`C:\Windows\System32\whoami.exe`).

---

## Project layout

```
common/       wire protocol, native API definitions, injector, fake addresses / DGA heuristic
controller/   winbox.exe
  main.cpp       options, session / AppContainer / job / grants, injection, end of run, --clean
  session.cpp    pipe server (validated), events, console, summary
  evidence.cpp   memory dumps, exit scans (file comparison), AMSI content, dropped files
  rules.cpp      detection rules engine
  report.cpp     report.html, report.json, iocs.txt
  db.cpp         analysis database (winsqlite3): samples, analyses, indicators, lookups
  microvm.cpp    WinBox's micro-VM: HCS document, warm state, differencing disks, the agent session
  util.cpp       JSON/HTML, SHA-256, random names, per-container access grants
hook/         winbox_hook.dll, the sensor
  dllmain.cpp    bootstrap (boot block from the import table)
  engine.cpp     atomic stub patching for ntdll and win32u, trampolines, verification
  detours.h      dedicated syscall detours, one module per area (decoding, isolation, evasion):
  detours_fs.cpp / _reg / _proc / _mem / _sys / _net, and detours_common.cpp (helpers, installation)
  generic.cpp    log-only hooks for every other Nt* syscall (+ generic_thunk.asm)
  isolation.cpp  copy-on-write file system and registry, soft deletes, history
  dirmerge.cpp   merged directory listings
  exports.cpp    export (EAT/IAT) hooking, stub verification
  dns.cpp        resolver hooks, NXDOMAIN policy, getpeername
  amsi.cpp       AMSI content capture
  rpc.cpp        RPC interfaces and COM classes (+ precall_thunk.asm)
  wmi.cpp        WMI queries, methods, subscriptions (vtable hooks)
  wmibroker.cpp  emulated WMI for the sandbox (IWbemServices, WQL, the machine model)
  ui.cpp         win32u: keyboard, clipboard, screen, window probing
  timewarp.cpp   sleep/wait capping support and clock warp
  memory.cpp     evidence requests, sensor-owned / JIT regions
  monitor.cpp    instrumentation callback (+ monitor_thunk.asm), watchdog, heartbeat
  runtime.cpp    reentrancy guard, safe memory access, module map, handle table
  ipc.cpp        pipe client, event queue and batching sender, event builder
fakenet/      winbox_fakenet.exe (simulated internet, pcap writer), winbox_fakepayload.exe
guest/        winbox_guest.exe, the micro-VM's agent: agent.cpp (Hyper-V socket, sessions),
              firstlogon.cpp (the image's one-time setup: lived-in profile, Defender, logon task)
image/        winbox_image.exe, the micro-VM image builder: main.cpp (disk, WIMGAPI, offline
              curation, first boot), imagebuild.cpp (edition choice, identity, unattend, manifest)
rules/        default.rules
tests/        behavior_sample, evasion_tests, proto_fuzz, run_tests.ps1
```

---

## Roadmap

Done since the first roadmap: TLS termination, 32-bit programs, a private desktop, believable
hardware / identity / used profile, honeytokens, decrypted-buffer capture, unpacking and
sleep-obfuscation detection, call-stack / thread-start spoofing, hook-free bypass detection,
batch mode, a REST API with STIX / MISP export, built-in YARA, documents as samples, run diffs,
a WMI broker.

1. **Kernel components** (the user-mode limits above): image-load notification + kernel APC
   injection, a file-system minifilter and registry callbacks for copy-on-write that direct
   syscalls cannot bypass, a WFP callout for networking, process-creation callbacks to follow
   work started through services / WMI / the task scheduler, `ObRegisterCallbacks` to protect
   the sensor.
2. **ETW consumer** (administrator mode) for processes started outside the job.
3. **MI / CIM emulation**: the WMI broker for `Get-CimInstance` and other MI clients.
4. **Hypervisor-level tracing** in the micro-VM: EPT-based syscall tracing with no artefacts in
   the guest.

---

## Safety notes

- WinBox reduces risk; it is not a guarantee. **Analyse real malware only on a dedicated analysis
  machine or VM** that you can restore, never on a machine holding data you care about.
- File downloads requested by the sample are fetched from the real internet by the controller
  (see [Simulated internet](#simulated-internet-always-on)): the hosting site sees your public IP
  address, and a one-time link is used up. Run analyses on a machine whose connection you are
  prepared to expose (a VM behind a VPN, for example). No other traffic leaves the machine.
- Evidence files are live malware code. They are stored with non-executable extensions
  (`.bin_`, `.pe_`); handle them accordingly.
- The test programs are benign: their network targets are reserved names and addresses, their
  "patches" restore the original protection without changing a byte, hooks are removed at once,
  and everything they create stays inside the sandbox.
