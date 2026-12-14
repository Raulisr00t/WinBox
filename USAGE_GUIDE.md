# WinBox usage guide

A practical guide to analysing malware with WinBox, from the first run to batch work, the
micro-VM, your own detection rules and the API. For how WinBox works inside, see `README.md` and
`winbox_arch.html`.

> **Safety first.** WinBox isolates what it analyses, but treat every sample as live malware: keep
> samples in password-protected archives until you analyse them, prefer the micro-VM (below), and
> analyse on a machine that holds nothing you could not lose.

---

## Contents

1. [Install](#1-install)
2. [Your first analysis](#2-your-first-analysis)
3. [Reading the results](#3-reading-the-results)
4. [What you can analyse](#4-what-you-can-analyse)
5. [Options](#5-options)
6. [The micro-VM: the strongest isolation](#6-the-micro-vm-the-strongest-isolation)
7. [Many samples: batch mode](#7-many-samples-batch-mode)
8. [The analysis database: hashes and IOCs](#8-the-analysis-database-hashes-and-iocs)
9. [Comparing two analyses](#9-comparing-two-analyses)
10. [Automation: the REST API](#10-automation-the-rest-api)
11. [Your own detections: rules, Sigma, YARA](#11-your-own-detections-rules-sigma-yara)
12. [Network: what is real, what is simulated](#12-network-what-is-real-what-is-simulated)
13. [Housekeeping and diagnostics](#13-housekeeping-and-diagnostics)
14. [Troubleshooting](#14-troubleshooting)
15. [Quick reference](#15-quick-reference)

---

## 1. Install

**Requirements:** Windows 10 or 11, x64. Building needs Visual Studio 2022 or later with the
*Desktop development with C++* workload (MSVC, CMake, Ninja, Windows SDK).

```bat
git clone https://github.com/Raulisr00t/AppSandBox.git WinBox
cd WinBox
build.cmd
```

Everything lands in `build\bin\`: `winbox.exe` (the tool), the sensor DLLs, the fake internet,
`winbox_image.exe` (micro-VM image builder), `winbox_guest.exe` (the micro-VM's agent) and `rules\`.
Copy that folder wherever you like; nothing is installed system-wide.

For a packaged build (zip with `SHA256SUMS.txt` and a CycloneDX SBOM), see *Release builds* in
the README: `cmake --build build --target release` from a Visual Studio developer prompt.

---

## 2. Your first analysis

```bat
build\bin\winbox.exe C:\samples\invoice.exe
```

That is all - there is nothing to configure; every capability is on. WinBox:

1. picks the strongest isolation this machine allows (micro-VM, or the container) and says which;
2. starts the sample (from a neutral copy, never from your folder) on a private desktop you do
   not see, with its syscalls instrumented and a simulated internet;
3. streams what matters to the console while it runs;
4. stops when the program (and everything it started) ends, or on Ctrl+C;
5. writes the report and prints a verdict and the report's path.

Give it a time limit for samples that never end:

```bat
winbox --timeout 120 C:\samples\invoice.exe
```

Arguments after the file go to the sample: `winbox dropper.exe /install /quiet`.

**Seeing the sample's windows:** GUI programs run on WinBox's private desktop. Press
**Ctrl+Alt+B** to switch to it and back. You do not need to - a simulated user answers dialogs
(after reading them for a couple of seconds, like a person) and WinBox takes screenshots.

**Analysed before?** If this build of WinBox (same programs, same rules) has already analysed the
exact same file, you get the stored result in milliseconds. To analyse it again, give an explicit
`--timeout`, run `winbox --clean`, or change the rules.

---

## 3. Reading the results

Every analysis gets a session folder, by default
`%LOCALAPPDATA%\WinBox\sessions\<date>_<time>_<id>\`. Start with **`report.html`**:

| Section | What it tells you |
|---|---|
| Verdict | score 0-100: *no indicators*, *low risk*, *suspicious*, *malicious behaviour*; and which isolation protected the run |
| What it did | the kill chain - the important steps in order, mapped to MITRE ATT&CK |
| Indicators | every detection, its severity, technique and source (sensor, rules, Sigma, YARA, kernel view) |
| On screen | screenshots of what the sample showed (ransom notes, fake errors, phishing windows) |
| Process tree / behaviour graph | who started whom; what each process wrote, connected to, persisted, injected into |
| Script layers | each script as the script engine really ran it - deobfuscated, layer by layer |
| Extracted | configurations (Cobalt Strike and others), hidden URLs, wallets, tokens |
| Evidence | memory dumps, rebuilt PE images, decrypted buffers, dropped files, downloads - hashed, YARA-scanned |

The other files, for tools and deeper work:

| File | Use |
|---|---|
| `report.json` | everything above, machine-readable |
| `iocs.txt` | domains, URLs, IPs, mutexes, JA3, mail accounts, SHA-256 of dropped / in-memory PE files - ready for blocklists |
| `report.stix.json`, `report.misp.json` | STIX 2.1 bundle and MISP event for your threat-intelligence platform |
| `events.jsonl` | every event (one JSON object per line) - for your own queries |
| `net\traffic.pcap` | all network traffic as if it had crossed the wire - open in Wireshark, Zeek, Suricata |
| `kernel.jsonl` | the kernel's own view (when WinBox ran as administrator, always in the micro-VM) |
| `screenshots\` | the pictures behind the filmstrip |
| `evidence\` | dumps, buffers, scripts, dropped files, real downloads |
| `console.txt` | what a console program printed |
| `fs\`, `deleted\`, `history\` | the sample's file changes (copy-on-write), deleted files, overwritten versions - your real files were never touched |
| `microvm.json`, `relay.jsonl` | micro-VM runs: VM id, warm / cold start, timings; every download the host fetched for the guest |

**Reading a verdict well:** look at *What it did* first, then the high-severity indicators and
their source. An indicator from the **kernel view** ("ran without WinBox's sensor") means the
sample evaded user-mode monitoring - treat the run's absence of other findings with suspicion.

---

## 4. What you can analyse

| Kind | How WinBox runs it |
|---|---|
| `.exe .com .scr` (64- and 32-bit) | directly |
| `.dll .cpl .ocx` | `rundll32 <dll>,<export>` (first export / ordinal 1), 32-bit rundll32 for 32-bit DLLs |
| `.ps1` | PowerShell (`-ExecutionPolicy Bypass`) |
| `.js .jse .vbs .vbe .wsf` | Windows Script Host |
| `.hta` | `mshta` |
| `.bat .cmd` | `cmd /c` |
| `.msi` | `msiexec /i` |
| `.chm` | `hh` |
| `.lnk` | its target and arguments, as a double-click would run them |
| Office, PDF and other documents | the real application when installed (Word, Excel, PowerPoint, Acrobat / Reader ...), otherwise the associated program |

For documents the application must be installed where the analysis runs. In the micro-VM, put
offline installers next to the image before building it (see 6.3).

---

## 5. Options

The command line is deliberately small:

| Option | Meaning |
|---|---|
| `--timeout <sec>` | stop after this many seconds (default: when the program ends, or Ctrl+C; batch / API: 120 s) |
| `-v` | show every event on the console |
| `-q` | show only what matters |

Everything else - isolation, tracing, evidence, YARA, Sigma, screenshots, the database - is always
on.

---

## 6. The micro-VM: the strongest isolation

### 6.1 What it gives you

With the micro-VM, the whole analysis runs inside a disposable Hyper-V virtual machine that WinBox
creates itself: no network adapter, no shared folders, a fresh disk per analysis, destroyed
afterwards. The container is still there, inside the VM: two layers between the sample and your
machine. Everything the guest sends back is handled by an unprivileged process and validated.

### 6.2 Requirements

- hardware virtualization enabled (Intel VT-x / AMD-V in the firmware);
- *Hyper-V* or *Virtual Machine Platform* turned on (Windows Features);
- the base image (built once, 6.3);
- WinBox run **as administrator**.

If any is missing, WinBox runs the analysis in the container and tells you exactly why, e.g.
`isolation: container only - hardware virtualization is off - enable Intel VT-x / AMD-V (SVM) in
the BIOS / UEFI settings`. Running WinBox inside VMware / VirtualBox? Enable nested virtualization
for that VM.

### 6.3 Building the image (once)

Get Windows installation media - **Windows 11 Enterprise LTSC evaluation** from Microsoft's
Evaluation Center is recommended (free, no product key, 90 days) - then, as administrator:

```bat
build\bin\winbox_image.exe D:\iso\Win11_Enterprise_LTSC_Eval.iso
```

It takes a while (applying Windows, two boots). It produces `%LOCALAPPDATA%\WinBox\microvm\`:
`base.vhdx` (the image), `base.vmrs` (the warm state analyses resume from) and `base.json`
(edition, build, expiry, fingerprints).

| Option | Meaning |
|---|---|
| `--index N` | a specific edition from the media (default: Enterprise LTSC > IoT LTSC > Enterprise > Pro) |
| `--out FILE` | another location for the image |
| `--size-gb N` | disk size (default 128, dynamic - the file grows only as used) |
| `--apps DIR` | real applications to install (default: `microvm\apps\` next to the image) |
| `--force` | replace an existing image |

**Real applications in the guest** - document malware needs the application it targets. Put
**offline** installers (the guest has no network) in `%LOCALAPPDATA%\WinBox\microvm\apps\`:

- `.msi` files - installed silently;
- common installers by their usual names - Chrome standalone, Firefox, 7-Zip, WinRAR, Acrobat
  Reader, Notepad++, VLC, Zoom, Visual C++ redistributables, .NET, Java, Python;
- any other installer **with its silent switches in a file next to it**: `tool.exe` +
  `tool.exe.args` containing e.g. `/VERYSILENT /NORESTART` (installers without either are skipped,
  never run blindly);
- `.msix` / `.appx` - provisioned into the image;
- **Office**: an Office Deployment Tool offline layout in `apps\office\` (`setup.exe /download
  config.xml` done beforehand, plus that `config.xml`). Licensing is yours.

What got installed is recorded in `base.json`. Evaluation editions expire after 90 days; WinBox
warns two weeks ahead - rebuild with `--force`.

### 6.4 Using it

Nothing changes: run `winbox sample.exe` **as administrator** and the analysis goes into the
micro-VM (the console says `resumed from the warm state - agent connected after ...`). The
session folder gets `microvm.json` and the report says `isolation: micro-VM + container`.

---

## 7. Many samples: batch mode

```bat
winbox --batch C:\samples                          every program / script in the folder
winbox --batch list.txt                            one path per line
winbox --batch C:\samples --jobs 4 --out D:\results --timeout 180
```

- `--jobs N` analyses at a time (default: about half the CPU cores, at most 4);
- `--out DIR` where the sessions go (default `%LOCALAPPDATA%\WinBox\batch`);
- samples already analysed (same SHA-256 in that output folder) are not analysed again.

Each sample gets its own session folder and log; the overview is `batch.html` / `batch.json`,
sorted by score. With the micro-VM (as administrator), batch mode keeps VMs resumed ahead of need -
each sample still gets a fresh VM that is destroyed afterwards.

---

## 8. The analysis database: hashes and IOCs

Every analysis is recorded in `%LOCALAPPDATA%\WinBox\winbox.db`: each sample's MD5, SHA-1 and
SHA-256, every analysis, and every indicator linked to the samples that showed it.

```bat
winbox 44d88612fea8a8f36de82e1278abb02f            a sample by MD5, SHA-1 or SHA-256
winbox evil-c2.example.com                         every sample that showed this domain / URL / mutex ...
```

After each analysis WinBox also lists the indicators other samples showed too
(`seen in other samples: domain evil-c2.example.com - 3 other samples`) - the quickest way to
link a new sample to a known campaign.

---

## 9. Comparing two analyses

```bat
winbox --diff %LOCALAPPDATA%\WinBox\sessions\<first> %LOCALAPPDATA%\WinBox\sessions\<second>
```

Shows what changed between two runs (indicators, processes, files, registry, network) and writes
`diff.html`. Useful for two versions of a family, or the same sample with a longer timeout.

---

## 10. Automation: the REST API

```bat
winbox --serve                  http://127.0.0.1:8770
winbox --serve 9000 --out D:\api-sessions
```

Listens on loopback only. It prints a **bearer token** (also saved as `serve.token` in the output
folder); send it with every request.

| Request | Answer |
|---|---|
| `POST /analyze?path=C:\samples\x.exe&timeout=120` | `{"id": "...", "status": "running"}` |
| `GET /status/<id>` | `{"status": "running" \| "done", "score": n, "verdict": "..."}` |
| `GET /report/<id>` | `report.json` |
| `GET /stix/<id>`, `GET /misp/<id>` | STIX 2.1 bundle, MISP event |
| `GET /sessions` | every analysis this server knows |
| `GET /lookup?q=<hash or indicator>` | what the analysis database knows |

PowerShell example:

```powershell
$h   = @{ Authorization = "Bearer $(Get-Content $env:LOCALAPPDATA\WinBox\api\serve.token -Raw)" }
$job = Invoke-RestMethod -Method Post -Headers $h "http://127.0.0.1:8770/analyze?path=C:\samples\x.exe&timeout=120"
do { Start-Sleep 5; $st = Invoke-RestMethod -Headers $h "http://127.0.0.1:8770/status/$($job.id)" } until ($st.status -eq 'done')
Invoke-RestMethod -Headers $h "http://127.0.0.1:8770/stix/$($job.id)" | ConvertTo-Json -Depth 20 > x.stix.json
```

---

## 11. Your own detections: rules, Sigma, YARA

All three live in `rules\` next to `winbox.exe` and are loaded on every analysis - no rebuild.

| Kind | Files | When it matches |
|---|---|---|
| WinBox detection rules | `rules\*.rules` (`default.rules` ships with ~30) | while the sample runs: single events or sequences ("A then B within 10 s, same process") |
| **Sigma** | `rules\sigma\*.yml` (sub-folders too) | at the end, on the events mapped to Sigma's Windows log sources |
| YARA | `rules\*.yar` (built-in engine) | on memory dumps, buffers, dropped files and downloads |

**Sigma** is the easiest way to reuse what you already have: drop SigmaHQ's Windows rules (or your
own) into `rules\sigma\`. WinBox maps its events to `process_creation`, `registry_set` /
`registry_add` / `registry_delete` / `registry_event`, `file_event` / `file_delete` /
`file_rename`, `image_load`, `dns_query`, `network_connection` and `ps_script` (the deobfuscated
script AMSI saw). A rule WinBox cannot run faithfully (aggregations like `| count()`, `base64offset`,
event-log rules with `EventID`) is skipped, and the console tells you how many and why:

```
» Sigma: 214 rule(s) run, 2 matched, 17 not usable (first: proc_x.yml - aggregations (| count() ...) are not supported)
```

A match becomes an indicator with the rule's `level` and ATT&CK `tags`, and counts in the verdict.

---

## 12. Network: what is real, what is simulated

- The sample has **no network access**. Its traffic goes to WinBox's simulated internet: DNS,
  HTTP, TLS (decrypted - WinBox makes the sample accept its certificates), SMTP (credentials and
  mail captured), FTP / IRC greetings. Command-and-control traffic is always simulated.
- **File downloads are real**: when the sample downloads a *file* (a path with a file extension, or
  from a file-hosting site), WinBox fetches it for real, outside the sandbox, saves it as
  evidence and hands it to the sample - so multi-stage droppers show their next stage.
  The hosting server sees **your** IP address.
- Real downloads come **only from the public internet**: never from `localhost`, intranet names,
  private / link-local addresses or cloud metadata (`169.254.169.254`); `GET` / `HEAD` only;
  redirects checked hop by hop; no cookies or Windows credentials sent. A refused download says
  why in the report.

If even real downloads are unacceptable for a sample, analyse it on a machine without internet
access: the stand-in content is served instead.

---

## 13. Housekeeping and diagnostics

```bat
winbox --clean            remove all stored sessions (and their registry shadow keys)
```

WinBox's own records - not the sample's:

| Where | What |
|---|---|
| `%LOCALAPPDATA%\WinBox\logs\winbox-YYYYMMDD.jsonl` | what WinBox did: analyses started / finished, micro-VM starts, failures (kept 14 days; also sent to ETW provider `WinBox`) |
| `%LOCALAPPDATA%\WinBox\crashes\*.dmp` | a minidump if a WinBox program ever crashes - its path is printed |
| `%LOCALAPPDATA%\WinBox\winbox.db` | the analysis database (delete it to start over) |

Reporting a problem: attach the session's `report.json` and `events.jsonl`, the day's log, and
any crash dump.

---

## 14. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `isolation: container only - ...` | the micro-VM is not available; the message says why and how to fix it (6.2) |
| `micro-VM image changed after it was built` | the base image was modified; rebuild with `winbox_image --force` |
| `evaluation Windows expires in N days / expired` | rebuild the image from fresh evaluation media |
| A document "opens" in nothing / the wrong program | the application is not installed where the analysis ran; in the micro-VM, add its installer (6.3) |
| `known sample ... analysed ... by this build` | the stored result; use `--timeout <sec>` to analyse again |
| A download was `refused: ... not a public internet address` | working as intended: the sample tried to reach your network |
| The program shows nothing | console programs' output is in `console.txt`; GUI windows are on the private desktop (Ctrl+Alt+B) and in the screenshots |
| `kernel view: not available - needs administrator rights` (`-v`) | run WinBox as administrator (automatic in the micro-VM) |
| Store apps cannot run as the document's program | install the classic desktop version of the application |
| Anything else | the day's log in `%LOCALAPPDATA%\WinBox\logs\` usually says what happened |

---

## 15. Quick reference

```bat
winbox <file> [args...]                    analyse (program, script, document, shortcut)
winbox --timeout <sec> <file>              with a time limit
winbox -v | -q <file>                      every event | only what matters
winbox --batch <folder|list.txt> [--jobs N] [--out DIR] [--timeout S]
winbox --serve [port] [--out DIR]          REST API on 127.0.0.1
winbox --diff <session> <session>          compare two analyses
winbox <md5|sha1|sha256|indicator>         look it up in the database
winbox --clean                             remove stored sessions
winbox_image <iso|wim|esd> [--index N] [--out FILE] [--size-gb N] [--apps DIR] [--force]
                                           build the micro-VM image (administrator)
```

| Shortcut | Action |
|---|---|
| Ctrl+Alt+B | switch to the sandbox's private desktop and back |
| Ctrl+C | stop the analysis (the report is still written) |