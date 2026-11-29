# WinBox

**WinBox is a user-mode application sandbox and behaviour analyser for Windows x64.**
It runs a program inside a disposable AppContainer and gives it a fully simulated file
system, registry and internet. Every native system call the program makes is observed.
The real system is never modified.

WinBox is built for two audiences:

- **Malware analysts.** You can run a sample, let its dropper chain play out against a fake
  internet, and get a timeline of what it did. Evasion attempts such as direct syscalls,
  unhooking, VM checks, anti-debugging and long sleeps are detected.
- **Application developers.** You can see exactly which files, registry keys, network
  endpoints, processes and NT APIs an application touches, and which code made each call.

```
> winbox --same-console dropper.exe

[winbox] fake internet ready (winbox_fakenet pid 41252)
[winbox] AppContainer WinBox.b6866441b59fa56e6e3c2c6030ca14b2  network: simulated
06:55:31.102  23344 NET   DNS.GetAddrInfoExW  update.example.com -> 198.19.106.53 [fake answer]
06:55:31.140  23344 NET   AFD.Connect  198.19.106.53:80 (update.example.com) [simulated by fakenet]
06:55:31.188  23344 NET   FakeNet.HTTP  GET http://update.example.com/stage2.exe -> 200 WinBox stand-in executable
06:55:31.201  23344 FILE  NtWriteFile  C:\...\Temp\stage2.exe len=144384 data=4D5A9000.. [PE file written] [sandboxed]
06:55:31.255  23344 PROC  NtCreateUserProcess  C:\...\Temp\stage2.exe [runs a file dropped in the sandbox]
06:55:31.270  23344 SYS   Syscall.Direct  syscall instruction executed at private memory 0x... [direct syscall: ntdll bypassed]
```

---

## Contents

- [Features](#features)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Building](#building)
- [Usage](#usage)
- [Output](#output)
- [Project layout](#project-layout)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [Safety notes](#safety-notes)

---

## Features

### Isolation (always on)

| Layer | What WinBox does |
|---|---|
| **AppContainer** | Each run gets a fresh container named `WinBox.<16 random bytes>`. The container has no capabilities, and its profile is deleted when the run ends. |
| **File system** | Copy-on-write. The first write-capable open copies the file into `<session>\fs\...`. Later reads see the sandbox copy. Deletions are recorded under `<session>\deleted\...`, and directory listings merge the real and sandboxed views. |
| **Registry** | Copy-on-write into a shadow key, `HKCU\Software\WinBox\Sessions\<id>\...`. Values are copied on the first write, subkey enumeration is merged, and deleted keys are hidden. |
| **Working directory** | Every process starts in `C:\<AppContainer SID>\WinBox`. This folder is opened to the container, so `cmd`, `dir` and relative paths work. It is removed when the run ends. |
| **Process tree** | Everything runs in a job object. Child processes are followed automatically, including processes created suspended and then hollowed. The tree is killed on timeout or Ctrl+C. |

### Simulated internet (always on)

- **DNS always succeeds.** Every name resolves to a stable fake address in `198.18.0.0/15`
  (RFC 2544 benchmarking range, never routed). The address is derived from the name, so all
  processes agree on it without coordination. DNS answers never resolve to localhost, so
  samples cannot use that to detect the sandbox.
- **Every outbound TCP connect and UDP datagram** is rewritten inside `NtDeviceIoControlFile`
  (AFD) to a listener of `winbox_fakenet.exe`. Fakenet runs inside the *same* AppContainer,
  because loopback between processes of one container is allowed without exemptions or admin
  rights.
- **Fakenet plays the server:**
  - **HTTP:** a plausible `200` response. A request for `.exe`, `.dll`, `.scr`, `.bin`, `.dat`
    or `.msi` receives a harmless stand-in executable, so the dropper's next stage can be
    observed.
  - **DNS over UDP:** queries are answered with the same fake addresses.
  - **SMTP, FTP, POP3, IMAP and IRC:** greetings and acknowledgements, so the client keeps
    talking.
  - **TLS:** the ClientHello SNI is captured.
  - **Other protocols:** data is captured raw.
- Nothing leaves the machine. Even a connection that slipped past the rewrite would be dropped
  by Windows, because the container has no network capabilities.

### Observation

- **427 hooked NT syscalls per process.**
  - About 45 have dedicated decoders for file, registry, process and thread, memory, section,
    network (AFD), mutex, driver and anti-debug calls.
  - Every other standard `Nt*` stub gets a log-only hook through a shared assembly entry. That
    hook logs the name, the first four arguments and the status.
- **Origin attribution.** Each event records the first stack frame outside system DLLs
  (`app.exe+0x1a2b`). Frames in private, unbacked memory are flagged, which marks shellcode.
- **DNS resolver hooks** cover `GetAddrInfoW`, `getaddrinfo`, `GetAddrInfoExW`,
  `gethostbyname` and `DnsQuery_W/_A/_UTF8/Ex`. They are installed through export-table
  redirection, so they also apply to `GetProcAddress` callers and to modules loaded later.
- **Image load and unload events** come from the loader's DLL notifications.

### Evasion detection

| Indicator | Detection |
|---|---|
| Direct syscall | A process instrumentation callback sees a `syscall` instruction executed outside ntdll or win32u. The syscall is named when the classic stub shape is present. |
| Syscall made by unbacked code | An ntdll stub returned into private memory, which usually means shellcode calling ntdll directly. |
| Unhooking | A watchdog verifies every ntdll patch once a second, then reports and restores any that were overwritten. |
| Blinding the monitor | Attempts to replace the instrumentation callback are reported and ignored. |
| Code patching | `NtProtectVirtualMemory` making image code writable is flagged. This catches AMSI and ETW patches and inline unhooking. |
| Injection | Cross-process allocate, write, protect, map, thread creation, APC queuing, context changes and unmapping (hollowing) are flagged. |
| VM and sandbox checks | Lookups of VirtualBox, VMware, QEMU and Sandboxie artifacts in files and the registry, and firmware table queries, are flagged. |
| Anti-debug | `ProcessDebugPort`, `ProcessDebugObjectHandle`, `ProcessDebugFlags`, `ThreadHideFromDebugger`, kernel debugger queries and debug-register changes are flagged. |
| Sleep evasion | Long sleeps are flagged. `--sleep-cap` shortens them. |
| Persistence | Writes to Run keys, Winlogon, IFEO, Services and similar locations are flagged. |
| Dropped executables | PE files written to disk are flagged, and so is starting a process from a file dropped in the sandbox. |

---

## How it works

```
 winbox.exe (controller, medium integrity)
 ├─ creates session dir, registry shadow root, random AppContainer, job object
 ├─ named pipe server  \\.\pipe\winbox_events  (sensors, fakenet, network requests)
 │
 ├─ AppContainer WinBox.<random> ───────────────────────────────────────────────┐
 │   winbox_fakenet.exe        loopback listeners (TCP/UDP, IPv4/IPv6)          │
 │                             plays HTTP / DNS / SMTP / ... servers            │
 │                                                                              │
 │   target.exe  ── winbox_hook.dll (sensor, injected before first instruction) │
 │     │  ntdll Nt* stubs patched → detours → trampolines → original syscall    │
 │     │  copy-on-write FS + registry, AFD rewrite → fakenet, DNS fakes          │
 │     │  instrumentation callback + watchdog                                   │
 │     └─ child.exe ── winbox_hook.dll (injected when its first thread resumes) │
 └──────────────────────────────────────────────────────────────────────────────┘
```

**Hooking engine.** On x64 Windows 10 and 11, every `Nt*` export in ntdll is the same 32-byte
stub (`mov r10, rcx; mov eax, SSN; test [7FFE0308h], 1; jne; syscall; ret; int 2Eh; ret`).
WinBox overwrites its first 14 bytes with an absolute jump to the detour. The trampoline
re-executes the first instructions and jumps back to the untouched `syscall` and `int 2Eh`
tail, so the kernel transition still happens from ntdll's own code. No disassembler or
third-party hooking library is involved.

**Reentrancy.** A per-thread depth counter in static TLS ensures the sensor's own syscalls
(pipe writes, name lookups, file copies) are never logged or redirected. Detours never
allocate from the heap, and every read of caller memory is SEH-protected.

**Child processes.** `NtCreateUserProcess` is forced to create the first thread suspended.
The sensor is injected when that thread is first resumed, which is after any process-hollowing
tampering. The image path attribute is rewritten so that executables dropped into the sandbox
can actually be started.

**Protocol.** The sensors, fakenet and controller exchange fixed-size messages over a
message-mode named pipe (`common/wb_protocol.h`). Network requests use their own short-lived
connections, so they never interleave with the event stream.

---

## Requirements

- Windows 10 or 11, x64.
- Visual Studio 2022 or later with the **Desktop development with C++** workload. The
  workload provides MSVC, MASM, CMake and Ninja.
- No administrator rights are needed to build or run.
- No external dependencies.

---

## Building

```bat
build.cmd
```

The script locates Visual Studio, configures CMake with Ninja (Release, static CRT) and builds
everything into `build\bin\`:

| File | Purpose |
|---|---|
| `winbox.exe` | Controller (run this) |
| `winbox_hook.dll` | In-process sensor |
| `winbox_fakenet.exe` | Simulated internet |
| `winbox_fakepayload.exe` | Harmless stand-in served for downloaded executables |
| `behavior_sample.exe` | Benign test program that exercises every detection |

To build manually from a *Developer Command Prompt*:

```bat
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

---

## Usage

```
winbox [options] <program> [args...]
```

| Option | Description |
|---|---|
| `-o, --out <file>` | JSONL event log (default `winbox_<timestamp>.jsonl`) |
| `--timeout <sec>` | Kill the whole process tree after `<sec>` seconds |
| `--sleep-cap <ms>` | Shorten sleeps longer than `<ms>` (defeats sleep-based evasion) |
| `--same-console` | Run console programs in the current console (default: a new console) |
| `--session-dir <dir>` | Where sandboxed files go (default `%LOCALAPPDATA%\WinBox\sessions\<time>`) |
| `--no-children` | Do not follow child processes |
| `--no-stack` | Disable call-stack origin attribution (faster) |
| `--log-reads` | Also log `NtReadFile` |
| `--no-syscall-monitor` | Disable direct/indirect syscall detection |
| `--no-trace-all` | Only the decoded syscalls, no log-only hooks on the remaining `Nt*` calls |
| `-v, --verbose` | Print every event (the default hides noisy reads, lookups and traces) |
| `-q, --quiet` | Print only flagged events and the summary |

### Examples

```bat
:: Analyse a sample for at most two minutes, defeating sleep-based evasion
winbox --timeout 120 --sleep-cap 100 C:\samples\invoice.exe

:: Interactive, sandboxed shell
winbox --same-console C:\Windows\System32\cmd.exe

:: Profile an application quietly, keep the full trace for later
winbox -q -o app_trace.jsonl "C:\Program Files\MyApp\MyApp.exe" --some-arg

:: Self-test: every detection, the fake internet and a full dropper chain
winbox --same-console --sleep-cap 100 build\bin\behavior_sample.exe
```

> **Note:** the AppContainer can only read files that grant access to *ALL APPLICATION
> PACKAGES*. WinBox grants this automatically for the target executable and its own binaries.
> Other input files the program needs must be placed in the working directory or made
> readable to the container. This is the same boundary that keeps a sample away from your
> personal files.

---

## Output

### Console

There is one line per event:

```
time         pid    category  api  detail  -> status  @origin
```

Lines are coloured by category. Suspicious events, unbacked origins and blocked operations
are highlighted. At the end of the run WinBox prints a behaviour summary with these
sections:

- process tree
- files written, deleted and renamed
- registry values set and deleted
- DNS lookups
- what the sample sent to the fake internet
- network endpoints
- named mutexes
- indicators
- call counts

### JSONL log

Each line is one JSON record:

```json
{"type":"event","seq":42,"pid":23344,"tid":18200,"cat":5,"api":"FakeNet.HTTP",
 "status":"0x00000000","target_pid":0,"caller":"0x0","time":"2026-11-29T14:55:31.188Z",
 "flags":["modified"],"origin":"fakenet",
 "detail":"update.example.com (198.19.106.53:80)  GET http://update.example.com/stage2.exe ..."}
```

| `type` | Meaning |
|---|---|
| `process` | A sensor attached: pid, ppid, image, command line |
| `event` | One observed operation |
| `detach` | A sensor's process ended |
| `note` | A controller message |

**Event flags**

| Flag | Meaning |
|---|---|
| `suspicious` | Matches an evasion, injection or persistence heuristic |
| `unbacked` | A stack frame lies outside every loaded image |
| `remote` | Targets another process |
| `exec` | Executable memory is involved |
| `modified` | WinBox altered the call (sandboxed, faked, capped) |
| `blocked` | WinBox refused the operation |
| `internal` | Done by system code on behalf of a documented API (for example, `CreateProcess` writing the child's parameters) |
| `trace` | Log-only syscall trace |
| `precall` | Logged before the call; the status is meaningless |

### Session artefacts

These are kept after the run for inspection:

- `%LOCALAPPDATA%\WinBox\sessions\<time>\fs\` holds every file the program created or
  modified, including dropped payloads, laid out by drive (`fs\C\Users\...`).
- `%LOCALAPPDATA%\WinBox\sessions\<time>\deleted\` holds markers for files deleted inside the
  sandbox.
- `HKCU\Software\WinBox\Sessions\<time>\` holds the registry shadow tree.

Delete these folders and keys when you no longer need them.

---

## Project layout

```
common/       wire protocol, native API definitions, injector, fake-address function
controller/   winbox.exe: options, AppContainer/job/session setup, pipe server, report
hook/         winbox_hook.dll, the sensor
  engine.cpp        ntdll stub patching, trampolines, patch verification
  detours.cpp       dedicated syscall detours (decoding, isolation, network rewrite)
  generic.cpp       log-only hooks for every other Nt* syscall (+ generic_thunk.asm)
  isolation.cpp     copy-on-write file system and registry
  dirmerge.cpp      merged directory listings
  dns.cpp           resolver hooks (EAT/IAT), fake DNS answers
  monitor.cpp       instrumentation callback (+ monitor_thunk.asm), hook watchdog
  runtime.cpp       reentrancy guard, safe memory access, module map, handle table
  ipc.cpp           pipe client, event builder
  dllmain.cpp       sensor bootstrap
fakenet/      winbox_fakenet.exe (simulated internet) and winbox_fakepayload.exe
tests/        behavior_sample.exe: benign program that triggers every detection
```

---

## Limitations

WinBox is a **user-mode** sandbox. Its sensor runs inside the analysed process, so its
guarantees are bounded accordingly:

- **x64 only.** 32-bit (WoW64) programs are not instrumented.
- **The sensor is visible.** A determined sample can find the injected DLL, the patched
  stubs and the instrumentation callback. Tampering is detected and reported, but it cannot
  be prevented from user mode.
- **Direct syscalls are detected, not intercepted.** File, registry and network isolation
  rely on the ntdll hooks. The AppContainer and job object remain the enforcement boundary
  for anything that bypasses them.
- **HTTPS is not terminated.** Fakenet records the SNI and closes the connection, so
  HTTPS-only droppers stop at that point.
- **The simulated network is visible to `getpeername`,** which returns `127.0.0.1`. `DnsQuery*`
  answers only A records.
- **Processes started outside the job escape monitoring.** Examples are processes started
  through services, WMI, the Task Scheduler or COM servers. Store-app activation (for
  example `notepad.exe` on Windows 11) behaves the same way.
- **Registry handles opened before the sensor loaded** can show stale values after a
  sandboxed write.
- **Some `Ex` variants are traced but not yet decoded,** for example
  `NtAllocateVirtualMemoryEx` and `NtMapViewOfSectionEx`.

---

## Roadmap

1. TLS termination in fakenet (generated certificate, trusted inside the sandbox) so HTTPS
   droppers proceed.
2. Decoders for the remaining `Ex` syscalls, `getpeername` and `getsockname` consistency, and
   IPv6 DNS answers.
3. An ETW-based observer for processes started outside the job (services, WMI, scheduled
   tasks).
4. **Hyper-V micro-VM backend.** Each analysis runs in a disposable, snapshot-restored VM,
   with hypervisor-level (EPT-based) syscall tracing that leaves no artefacts in the guest.

---

## Safety notes

- WinBox reduces risk, but it is not a guarantee. **Analyse real malware only on a dedicated
  analysis machine or VM** that you can restore, never on a machine holding data you care
  about.
- The real internet is never contacted by design. Even so, keep the analysis machine on an
  isolated network.
- `behavior_sample.exe` is benign. Its network tests target unroutable TEST-NET and
  `.invalid` addresses, its "direct syscall" uses an invalid service number, and everything
  it creates is removed or sandboxed.
