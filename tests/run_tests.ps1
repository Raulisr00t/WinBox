<#
.SYNOPSIS
    End-to-end tests for WinBox: runs the benign test programs inside the sandbox and checks that
    every expected detection, evidence file and safety property is present in the results.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tests\run_tests.ps1
    powershell -ExecutionPolicy Bypass -File tests\run_tests.ps1 -Bin build\bin -Keep
#>
param(
    [string]$Bin = (Join-Path $PSScriptRoot '..\build\bin'),
    [switch]$Keep   # keep the session folders for inspection
)
$ErrorActionPreference = 'Stop'
$Bin = (Resolve-Path $Bin).Path
$winbox = Join-Path $Bin 'winbox.exe'
$work = Join-Path ([IO.Path]::GetTempPath()) ("winbox-tests-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $work | Out-Null
$failures = New-Object System.Collections.Generic.List[string]

function Invoke-Sandbox([string]$name, [string[]]$extra) {
    $dir = Join-Path $work $name
    $args = @('--same-console', '--timeout', '120', '-q', '--session-dir', $dir) + $extra + @((Join-Path $Bin "$name.exe"))
    Write-Host "`n=== $name ===" -ForegroundColor Cyan
    & $winbox @args 2>&1 | Out-File (Join-Path $work "$name.console.txt") -Encoding utf8
    Write-Host "winbox exit code $LASTEXITCODE"
    $report = Join-Path $dir 'report.json'
    if (-not (Test-Path $report)) {
        $failures.Add("${name}: no report.json (controller crashed?)")
        return $null
    }
    [pscustomobject]@{
        Dir    = $dir
        Report = Get-Content $report -Raw | ConvertFrom-Json
        Events = Get-Content (Join-Path $dir 'events.jsonl') -Raw
    }
}

function Expect([string]$test, $result, [string]$what, [scriptblock]$check) {
    if ($null -eq $result) { return }
    $ok = $false
    try { $ok = [bool](& $check $result) } catch { $ok = $false }
    if ($ok) { Write-Host "  PASS  $what" -ForegroundColor Green }
    else { Write-Host "  FAIL  $what" -ForegroundColor Red; $failures.Add("${test}: $what") }
}

function HasIndicator($r, [string]$text) { @($r.Report.indicators | Where-Object { $_.text -like "*$text*" }).Count -gt 0 }

# ---------------------------------------------------------------- behaviour sample
$b = Invoke-Sandbox 'behavior_sample' @('--sleep-cap', '100')
Expect 'behavior' $b 'PE drop detected'                 { param($r) HasIndicator $r 'PE file written' }
Expect 'behavior' $b 'VM artefact lookup detected'      { param($r) HasIndicator $r 'vm-artifact' }
Expect 'behavior' $b 'direct syscall detected'          { param($r) HasIndicator $r 'direct syscall' }
Expect 'behavior' $b 'unbacked syscall detected'        { param($r) HasIndicator $r 'unbacked code' }
Expect 'behavior' $b 'unhooking detected + restored'    { param($r) HasIndicator $r 'hook restored' }
Expect 'behavior' $b 'dropper fetched stage 2 over HTTP' { param($r) $r.Report.iocs.urls -contains 'http://winbox-test.invalid/stage2.exe' }
Expect 'behavior' $b 'dropped stage 2 preserved after delete' { param($r) @($r.Report.evidence | Where-Object { $_.kind -eq 'file' -and $_.pe -and $_.path -like '*stage2.exe' }).Count -ge 1 }
Expect 'behavior' $b 'stage 2 child instrumented'       { param($r) @($r.Report.processes | Where-Object { $_.image -like '*stage2.exe' -and $_.instrumented }).Count -ge 1 }
Expect 'behavior' $b 'traffic.pcap written'             { param($r) (Get-Item (Join-Path $r.Dir 'net\traffic.pcap')).Length -gt 24 }
Expect 'behavior' $b 'lived-in profile (documents present)' { param($r) (Get-Content (Join-Path $work 'behavior_sample.console.txt') -Raw) -match 'documents found: ([5-9]|\d\d)' }
Expect 'behavior' $b 'no AppContainer path in LOCALAPPDATA' { param($r) (Get-Content (Join-Path $work 'behavior_sample.console.txt') -Raw) -match 'LOCALAPPDATA=C:\\Users\\[^\\]+\\AppData\\Local\r?\n' }
Expect 'behavior' $b 'honeytoken read: passwords.txt'  { param($r) HasIndicator $r 'honeytoken: passwords.txt' }
Expect 'behavior' $b 'honeytoken read: Chrome passwords' { param($r) HasIndicator $r 'honeytoken: Chrome saved passwords' }
Expect 'behavior' $b 'honeytoken exfiltration detected' { param($r) HasIndicator $r 'exfiltration' }
Expect 'behavior' $b 'ransomware canary tripped'       { param($r) HasIndicator $r 'decoy document changed' }
Expect 'behavior' $b 'planted files not reported as drops' { param($r) @($r.Report.evidence | Where-Object { $_.kind -eq 'file' -and $_.path -like '*Tax Return*' }).Count -eq 0 }
Expect 'behavior' $b 'decrypted C2 config captured'    { param($r) $r.Events -match '"api":"BCryptDecrypt"[^\n]*C2=http://winbox-test' }
Expect 'behavior' $b 'decompressed PE flagged'         { param($r) HasIndicator $r 'decompressed PE image' }
Expect 'behavior' $b 'buffers saved as evidence'       { param($r) @($r.Report.evidence | Where-Object { $_.kind -eq 'buffer' }).Count -ge 2 }
Expect 'behavior' $b 'HTTPS terminated: plaintext seen' { param($r) $r.Report.iocs.urls -contains 'https://winbox-test.invalid/config.json' }
Expect 'behavior' $b 'HTTPS answered (client accepted)' { param($r) (Get-Content (Join-Path $work 'behavior_sample.console.txt') -Raw) -match 'https reply: \d+ bytes "\{"status":"ok"\}"' }
Expect 'behavior' $b 'in-memory PE rebuilt'            { param($r) @(Get-ChildItem (Join-Path $r.Dir 'evidence\memory') -Filter '*.rebuilt.exe_').Count -ge 1 -and @(Get-ChildItem (Join-Path $r.Dir 'evidence\memory') -Filter '*.imports.txt').Count -ge 1 }
Expect 'behavior' $b 'simulated user: cursor + idle'   { param($r) (Get-Content (Join-Path $work 'behavior_sample.console.txt') -Raw) -match 'cursor moved: yes, idle \d{1,4} ms' }
Expect 'behavior' $b 'dialog answered by the clicker'   { param($r) (Get-Content (Join-Path $work 'behavior_sample.console.txt') -Raw) -match 'message box answered: yes' }
Expect 'behavior' $b 'clipper detected'                 { param($r) HasIndicator $r 'wallet address (clipper)' }
Expect 'behavior' $b 'clipboard monitoring detected'    { param($r) HasIndicator $r 'clipboard monitoring' }
Expect 'behavior' $b 'ransomware behaviour detected'    { param($r) HasIndicator $r 'ransomware-like behaviour' }
Expect 'behavior' $b 'ransom note detected'             { param($r) HasIndicator $r 'ransom note written' }
Expect 'behavior' $b 'built-in YARA matched in memory'  { param($r) HasIndicator $r 'rule WinBox_Test_Sample matched' }
Expect 'behavior' $b 'report.html written'              { param($r) Test-Path (Join-Path $r.Dir 'report.html') }
Expect 'behavior' $b 'real registry untouched'          { param($r) -not (Test-Path 'HKCU:\Software\WinBoxSample') }
Expect 'behavior' $b 'graph: dropped stage 2 linked to its process' { param($r) $g = $r.Report.graph; $f = @($g.nodes | Where-Object { $_.type -eq 'file' -and $_.label -like '*stage2.exe' }); $f.Count -ge 1 -and @($g.edges | Where-Object { $_.type -eq 'executed' -and $_.from -eq $f[0].id }).Count -ge 1 -and @($g.edges | Where-Object { $_.type -eq 'connected' }).Count -ge 1 }
Expect 'behavior' $b 'graph drawn in report.html'       { param($r) (Get-Content (Join-Path $r.Dir 'report.html') -Raw) -match '<svg class=graph' }
Expect 'behavior' $b 'config: Cobalt Strike settings decoded' { param($r) @($r.Report.configs | Where-Object { $_.family -eq 'CobaltStrike' -and $_.fields.C2Server -like 'cs.winbox-test.invalid*' -and $_.fields.BeaconType -eq 'HTTPS' -and $_.fields.Port -eq '443' }).Count -ge 1 -and (HasIndicator $r 'CobaltStrike configuration') }
Expect 'behavior' $b 'config: XOR and Base64 URLs found' { param($r) @($r.Report.extracted | Where-Object { $_.kind -eq 'hidden-url' -and $_.detail -eq 'XOR key 0x5a' -and $_.value -like '*gate.winbox-test.invalid*' }).Count -ge 1 -and @($r.Report.extracted | Where-Object { $_.kind -eq 'hidden-url' -and $_.detail -eq 'Base64' }).Count -ge 1 -and $r.Report.iocs.domains -contains 'gate.winbox-test.invalid' }
Expect 'behavior' $b 'config: Telegram token and wallet found' { param($r) (HasIndicator $r 'Telegram bot token') -and @($r.Report.extracted | Where-Object { $_.kind -eq 'wallet' -and $_.value -eq 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq' }).Count -ge 1 }
Expect 'behavior' $b 'sequence rule: credentials read then sent' { param($r) @($r.Report.indicators | Where-Object { $_.rule -eq 'Browser credentials read, then sent out' }).Count -ge 1 }
Expect 'behavior' $b 'sequence rule: download, write, start (same file)' { param($r) @($r.Report.indicators | Where-Object { $_.rule -eq 'Downloaded executable written and started' -and $_.text -like '*stage2.exe*' }).Count -ge 1 }
Expect 'behavior' $b 'no false timing-check alarm'      { param($r) -not (HasIndicator $r 'Evasion.TimingCheck') }

# ---------------------------------------------------------------- evasion suite
# ---------------------------------------------------------------- the same sample as a 32-bit (WoW64) program
if (Test-Path (Join-Path $Bin 'behavior_sample32.exe')) {
    $b32 = Invoke-Sandbox 'behavior_sample32' @('--sleep-cap', '100')
    Expect 'wow64' $b32 'PE drop detected'                     { param($r) HasIndicator $r 'PE file written' }
    Expect 'wow64' $b32 'shellcode syscall detected'           { param($r) HasIndicator $r 'unbacked code' }
    Expect 'wow64' $b32 'direct syscall via the WoW64 gate'    { param($r) HasIndicator $r 'WoW64 gate' }
    Expect 'wow64' $b32 'unhooking detected + restored'        { param($r) HasIndicator $r 'hook restored' }
    Expect 'wow64' $b32 "Heaven's Gate found by the exit scan" { param($r) HasIndicator $r "Heaven's Gate" }
    Expect 'wow64' $b32 'dropper fetched stage 2 over HTTP'    { param($r) $r.Report.iocs.urls -contains 'http://winbox-test.invalid/stage2.exe' }
    Expect 'wow64' $b32 '64-bit child of a 32-bit parent instrumented' { param($r) @($r.Report.processes | Where-Object { $_.image -like '*stage2.exe' -and $_.instrumented }).Count -ge 1 }
    Expect 'wow64' $b32 '32-bit cmd child instrumented'        { param($r) @($r.Report.processes | Where-Object { $_.image -like '*SysWOW64\cmd.exe' -and $_.instrumented }).Count -ge 1 }
    Expect 'wow64' $b32 'no false gate / image alarms'         { param($r) -not (HasIndicator $r 'KERNELBASE') -and -not (HasIndicator $r 'differ from the file') -and -not (HasIndicator $r 'cross-process write') -and -not (HasIndicator $r 'Evasion.TimingCheck') }
    $e32 = Invoke-Sandbox 'evasion_tests32' @('--sleep-cap', '100')
    Expect 'wow64' $e32 'indirect syscall (borrowed stub tail) detected' { param($r) HasIndicator $r 'indirect syscall' }
    Expect 'wow64' $e32 'timing checks found in 32-bit code' { param($r) (HasIndicator $r 'VM-exit timing check') -and (HasIndicator $r 'KUSER_SHARED_DATA') }
    Expect 'wow64' $b32 'no false indirect-syscall alarm'   { param($r) -not (HasIndicator $r 'indirect syscall') }
} else {
    $failures.Add('wow64: behavior_sample32.exe missing (build.cmd builds it)')
}

# ---------------------------------------------------------------- batch mode (parallel, cached by SHA-256)
Write-Host "`n=== batch ===" -ForegroundColor Cyan
$batchIn = Join-Path $work 'batch-in'
$batchOut = Join-Path $work 'batch-out'
New-Item -ItemType Directory -Path $batchIn | Out-Null
Copy-Item "$env:SystemRoot\System32\whoami.exe", "$env:SystemRoot\System32\hostname.exe" $batchIn
& $winbox --batch $batchIn --jobs 2 --out $batchOut --timeout 60 2>&1 | Out-Null
$first = Get-Content (Join-Path $batchOut 'batch.json') -Raw | ConvertFrom-Json
$again = (& $winbox --batch $batchIn --jobs 2 --out $batchOut --timeout 60 2>&1 | Out-String)
Expect 'batch' $true 'two samples analysed in parallel' { @($first.samples | Where-Object { $_.verdict -and -not $_.error }).Count -eq 2 }
Expect 'batch' $true 'second run served from the cache' { ([regex]::Matches($again, 'cached')).Count -eq 2 }

# ---------------------------------------------------------------- benign baseline: Windows' own tools must not look suspicious
Write-Host "`n=== benign ===" -ForegroundColor Cyan
$benignList = Join-Path $work 'benign.txt'
$benignPs = Join-Path $work 'benign.ps1'
Set-Content $benignPs "Get-Date`r`n`$env:COMPUTERNAME`r`nGet-ChildItem `$env:TEMP | Measure-Object" -Encoding ascii
@('systeminfo.exe', 'getmac.exe', 'tasklist.exe', 'driverquery.exe', 'ipconfig.exe', 'whoami.exe', 'certutil.exe', 'tar.exe') |
    ForEach-Object { "$env:SystemRoot\System32\$_" } | Set-Content $benignList -Encoding ascii
Add-Content $benignList $benignPs -Encoding ascii
& $winbox --batch $benignList --jobs 4 --out (Join-Path $work 'benign-out') --timeout 60 2>&1 | Out-Null
$benign = (Get-Content (Join-Path $work 'benign-out\batch.json') -Raw | ConvertFrom-Json).samples
Expect 'benign' $true 'all benign samples analysed' { @($benign | Where-Object { $_.verdict -and -not $_.error }).Count -eq 9 }
Expect 'benign' $true 'no benign sample scores "suspicious"' { @($benign | Where-Object { $_.score -ge 20 }).Count -eq 0 }

# ---------------------------------------------------------------- the real-samples stage (tests\real_samples.ps1), with a stand-in
$realIn = Join-Path $work 'real-in'
New-Item -ItemType Directory -Path $realIn | Out-Null
Copy-Item "$env:SystemRoot\System32\whoami.exe" $realIn
Set-Content (Join-Path $realIn 'expected.txt') "whoami.exe verdict=no score>=0" -Encoding ascii
Set-Content (Join-Path $work 'real-wrong.txt') "whoami.exe score>=99" -Encoding ascii
$realScript = Join-Path $PSScriptRoot 'real_samples.ps1'
& powershell -NoProfile -ExecutionPolicy Bypass -File $realScript -Samples $realIn -Out (Join-Path $work 'real-out') -Bin $Bin -AllowHost | Out-Null
$realOk = $LASTEXITCODE
& powershell -NoProfile -ExecutionPolicy Bypass -File $realScript -Samples $realIn -Expected (Join-Path $work 'real-wrong.txt') -Out (Join-Path $work 'real-out') -Bin $Bin -AllowHost | Out-Null
$realBad = $LASTEXITCODE
Expect 'real-samples' $true 'harness passes met expectations, fails unmet ones' { $realOk -eq 0 -and $realBad -eq 1 }

# ---------------------------------------------------------------- REST API (--serve) + STIX / MISP
Write-Host "`n=== api ===" -ForegroundColor Cyan
$apiOut = Join-Path $work 'api'
$apiPort = Get-Random -Minimum 20000 -Maximum 40000
$srv = Start-Process $winbox -ArgumentList @('--serve', "$apiPort", '--out', $apiOut) -PassThru -WindowStyle Hidden
for ($i = 0; $i -lt 120 -and -not (Test-Path (Join-Path $apiOut 'serve.token')); $i++) { Start-Sleep -Milliseconds 250 }
$tok = Get-Content (Join-Path $apiOut 'serve.token') -Raw -ErrorAction SilentlyContinue
if (-not $tok) { $failures.Add("api: server did not start (exited: $($srv.HasExited))") }
$h = @{ Authorization = "Bearer $tok" }
$api = "http://127.0.0.1:$apiPort"
$unauth = try { Invoke-WebRequest "$api/sessions" -UseBasicParsing | Out-Null; 'allowed' } catch { 'refused' }
$sub = try { Invoke-RestMethod -Method Post -Headers $h -Uri ("$api/analyze?path=" + [uri]::EscapeDataString("$env:SystemRoot\System32\whoami.exe") + '&timeout=60') } catch { $null }
$st = $null
for ($i = 0; $sub -and $i -lt 120; $i++) { $st = Invoke-RestMethod -Headers $h -Uri "$api/status/$($sub.id)"; if ($st.status -eq 'done') { break }; Start-Sleep -Milliseconds 500 }
$stix = try { Invoke-RestMethod -Headers $h -Uri "$api/stix/$($sub.id)" } catch { $null }
$misp = try { Invoke-RestMethod -Headers $h -Uri "$api/misp/$($sub.id)" } catch { $null }
Stop-Process -Id $srv.Id -Force -ErrorAction SilentlyContinue
Expect 'api' $true 'requests without the token refused' { $unauth -eq 'refused' }
Expect 'api' $true 'analysis via REST completes'        { $st.status -eq 'done' -and $st.score -ge 0 }
Expect 'api' $true 'STIX 2.1 bundle served'             { $stix.type -eq 'bundle' -and @($stix.objects | Where-Object type -eq 'malware-analysis').Count -eq 1 }
Expect 'api' $true 'MISP event served'                  { $misp.Event.Attribute.Count -ge 1 }

# ---------------------------------------------------------------- console relay (private desktop, new console)
$relayLog = Join-Path $work 'relay.log'
$env:WINBOX_RELAY_LOG = $relayLog
$env:WINBOX_RELAY_NOWAIT = '1'
Write-Host "`n=== console relay ===" -ForegroundColor Cyan
& $winbox --timeout 60 -q --session-dir (Join-Path $work 'relay') "$env:SystemRoot\System32\cmd.exe" /c "echo relay-ok-%PROCESSOR_ARCHITECTURE%" 2>&1 | Out-Null
for ($i = 0; $i -lt 40 -and -not ((Test-Path $relayLog) -and ((Get-Content $relayLog -Raw) -match 'relay-ok')); $i++) { Start-Sleep -Milliseconds 250 }
Remove-Item Env:\WINBOX_RELAY_LOG, Env:\WINBOX_RELAY_NOWAIT
Expect 'relay' $true 'console program output reaches the relay window' { (Test-Path $relayLog) -and ((Get-Content $relayLog -Raw) -match 'relay-ok-AMD64') }

$e = Invoke-Sandbox 'evasion_tests' @('--sleep-cap', '100', '--hw-profile', '32,512,8192,500')
Expect 'evasion' $e 'TLS callback observed (sensor active before it)' { param($r) $r.Events -match '"origin":"evasion_tests\.exe\+0x[0-9a-f]+","detail":"class=7' }
Expect 'evasion' $e 'TLS callback ran on the main thread' { param($r) (Get-Content (Join-Path $work 'evasion_tests.console.txt') -Raw) -match 'TLS callback ran: yes \(thread (\d+), main thread \1\)' }
Expect 'evasion' $e 'indirect syscall detected'        { param($r) HasIndicator $r 'indirect syscall' }
Expect 'evasion' $e 'KnownDlls ntdll detected'         { param($r) HasIndicator $r 'KnownDlls' }
Expect 'evasion' $e 'ntdll from disk detected'         { param($r) HasIndicator $r 'fresh copy of ntdll' }
Expect 'evasion' $e 'ETW patch detected'               { param($r) HasIndicator $r 'ETW patching' }
Expect 'evasion' $e 'AMSI bypass detected'             { param($r) HasIndicator $r 'AMSI bypass' }
Expect 'evasion' $e 'AMSI content captured'            { param($r) @($r.Report.evidence | Where-Object { $_.kind -eq 'script' }).Count -ge 1 }
Expect 'evasion' $e 'shellcode page dumped'            { param($r) @($r.Report.evidence | Where-Object { $_.kind -eq 'memory' }).Count -ge 1 }
Expect 'evasion' $e 'long wait capped + flagged'       { param($r) HasIndicator $r 'long wait' }
Expect 'evasion' $e 'RDTSC/CPUID timing check found'   { param($r) HasIndicator $r 'VM-exit timing check' }
Expect 'evasion' $e 'KUSER_SHARED_DATA clock read found' { param($r) HasIndicator $r 'KUSER_SHARED_DATA' }
Expect 'evasion' $e 'timing check linked to the cap'   { param($r) HasIndicator $r 'had long sleeps shortened' }
Expect 'evasion' $e 'clocks advanced with the cap'     { param($r) (Get-Content (Join-Path $work 'evasion_tests.console.txt') -Raw) -match 'GetTickCount64 says (59\d{4}|60\d{4}) ms passed, system time says (59\d{4}|60\d{4}) ms' }
Expect 'evasion' $e 'random name got NXDOMAIN'         { param($r) HasIndicator $r 'NXDOMAIN' }
Expect 'evasion' $e 'getpeername shows the real peer'  { param($r) (Get-Content (Join-Path $work 'evasion_tests.console.txt') -Raw) -notmatch 'getpeername -> 127\.0\.0\.1' }
Expect 'evasion' $e 'hardware profile: believable machine' { param($r) (Get-Content (Join-Path $work 'evasion_tests.console.txt') -Raw) -match 'hardware: cores=(\d+) ram=(\d+)GB disk=(\d+)GB uptime=(\d+)h' -and [int]$Matches[1] -ge 32 -and [int]$Matches[2] -ge 500 -and [int]$Matches[3] -ge 8000 -and [int]$Matches[4] -ge 500 }
Expect 'evasion' $e 'VM vendor strings scrubbed'       { param($r) (Get-Content (Join-Path $work 'evasion_tests.console.txt') -Raw) -match 'disk identifier reads back as: DELL HARDDISK' }
Expect 'evasion' $e 'sleep obfuscation detected'       { param($r) HasIndicator $r 'sleep obfuscation' }
Expect 'evasion' $e 'RC4 over code memory flagged'     { param($r) HasIndicator $r 'RC4 over code memory' }
Expect 'evasion' $e 'hardware breakpoint on AMSI'      { param($r) HasIndicator $r 'hardware breakpoint on an API' }
Expect 'evasion' $e 'VEH in private memory'            { param($r) HasIndicator $r 'exception handler in private memory' }
Expect 'evasion' $e 'guard page on code'               { param($r) HasIndicator $r 'guard page on code' }
Expect 'evasion' $e 'call stack spoofing detected'     { param($r) HasIndicator $r 'call stack spoofing' }
$realGuid = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography').MachineGuid
Expect 'evasion' $e 'identity: other computer name + MachineGuid' { param($r) (Get-Content (Join-Path $work 'evasion_tests.console.txt') -Raw) -match 'identity: name=(\S+) guid=(\S+) serial' -and $Matches[1] -ne $env:COMPUTERNAME -and $Matches[1].Length -eq $env:COMPUTERNAME.Length -and $Matches[2] -ne $realGuid -and $Matches[2].Length -eq 36 }
Expect 'evasion' $e 'thread start spoofing detected'   { param($r) HasIndicator $r 'start address spoofing' }
Expect 'evasion' $e 'crashed child reported'           { param($r) $r.Events -match '"api":"Process.Crash"[^\n]*access violation' }
Expect 'evasion' $e 'private desktop: no foreign windows' { param($r) (Get-Content (Join-Path $work 'evasion_tests.console.txt') -Raw) -match "other programs' windows visible: 0" }
Expect 'evasion' $e 'fake internet hidden'             { param($r) (Get-Content (Join-Path $work 'evasion_tests.console.txt') -Raw) -match 'sandbox helpers visible: 0' }
Expect 'evasion' $e 'older key handle sees sandboxed write' { param($r) (Get-Content (Join-Path $work 'evasion_tests.console.txt') -Raw) -match 'earlier handle reads: fresh \(0\)' }
Expect 'evasion' $e 'older key handle sees deletion'   { param($r) (Get-Content (Join-Path $work 'evasion_tests.console.txt') -Raw) -match 'key deleted \(0\), earlier handle now gets 1018' }
Expect 'evasion' $e 'real Control Panel\Mouse untouched' { param($r) (Test-Path 'HKCU:\Control Panel\Mouse') -and $null -eq (Get-ItemProperty 'HKCU:\Control Panel\Mouse' -Name WinBoxStaleCheck -ErrorAction SilentlyContinue) }
Expect 'evasion' $e 'handle name is the virtual path'  { param($r) (Get-Content (Join-Path $work 'evasion_tests.console.txt') -Raw) -notmatch 'handle says .*\\fs\\' }
Expect 'evasion' $e 'keylogger polling detected'       { param($r) HasIndicator $r 'keyboard state polling' }
Expect 'evasion' $e 'keyboard hook detected'           { param($r) HasIndicator $r 'keyboard hook' }
Expect 'evasion' $e 'clipboard read detected'          { param($r) HasIndicator $r 'clipboard read' }
Expect 'evasion' $e 'screen capture detected'          { param($r) HasIndicator $r 'screen capture' }
Expect 'evasion' $e 'analysis-tool probing detected'   { param($r) HasIndicator $r 'analysis tools' }
Expect 'evasion' $e 'WMI answered by the emulation'    { param($r) (Get-Content (Join-Path $work 'evasion_tests.console.txt') -Raw) -match 'wmi connect hr=0x00000000' -and (Get-Content (Join-Path $work 'evasion_tests.console.txt') -Raw) -match 'wmi proxy blanket hr=0x00000000' }
Expect 'evasion' $e 'WMI: a believable machine'        { param($r) $c = Get-Content (Join-Path $work 'evasion_tests.console.txt') -Raw; $c -match 'wmi helpers=0 self=1' -and $c -match 'wmi fans=1' -and $c -match 'wmi model=OptiPlex 7090' -and $c -match 'wmi cores=(\d+)' -and [int]$Matches[1] -ge 32 -and $c -match 'wmi memory=(\d+)' -and [int64]$Matches[1] -ge 500GB }
Expect 'evasion' $e 'WMI: Win32_Process.Create runs in the sandbox' { param($r) (Get-Content (Join-Path $work 'evasion_tests.console.txt') -Raw) -match 'Win32_Process.Create ReturnValue=0' -and $r.Events -match 'NtCreateUserProcess[^\n]*wmi-create-ok' -and (HasIndicator $r 'process created through WMI') }
Expect 'evasion' $e 'WMI: antivirus and VM checks logged' { param($r) (Get-Content (Join-Path $work 'evasion_tests.console.txt') -Raw) -match 'wmi antivirus: Windows Defender' -and (HasIndicator $r 'security software discovery (WMI)') -and (HasIndicator $r 'vm-check (WMI)') }
Expect 'evasion' $e 'sensor code protected'            { param($r) (Get-Content (Join-Path $work 'evasion_tests.console.txt') -Raw) -match 'sensor code made writable: no \(error 5\)' -and (HasIndicator $r "attack on the sandbox's sensor") }
Expect 'evasion' $e 'sensor threads protected'         { param($r) (Get-Content (Join-Path $work 'evasion_tests.console.txt') -Raw) -match 'sensor threads found: ([1-9]\d*), suspended: 0' }
Expect 'evasion' $e 'Task Scheduler COM detected'      { param($r) HasIndicator $r 'Schedule.Service' }
Expect 'evasion' $e 'self-deleted payload preserved'   { param($r) @($r.Report.evidence | Where-Object { $_.kind -eq 'file' -and $_.path -like '*winbox_payload.dll' }).Count -ge 1 }
Expect 'evasion' $e 'no false "modified image" alarms' { param($r) -not (HasIndicator $r 'modified image code') }

# ---------------------------------------------------------------- controller hardening
$z = Invoke-Sandbox 'proto_fuzz' @()
Expect 'fuzz' $z 'controller survived (report written)' { param($r) $true }
Expect 'fuzz' $z 'hostile messages rejected'            { param($r) $r.Report.stats.rejected_messages -gt 0 }
Expect 'fuzz' $z 'no forged data in the event log'       { param($r) $r.Events -notmatch 'FORGED-BY-FUZZER' }
Expect 'fuzz' $z 'no forged data in the report'          { param($r) (Get-Content (Join-Path $r.Dir 'report.json') -Raw) -notmatch 'FORGED-BY-FUZZER' }
# the parsers of sample-controlled data: TLS ClientHello, YARA (rules and scan, regex), rules, config extractor
Write-Host "`n=== parser fuzz ===" -ForegroundColor Cyan
$pfOut = & (Join-Path $Bin 'parser_fuzz.exe') (Join-Path $Bin 'rules') 3 2>&1 | Out-String
$pfExit = $LASTEXITCODE
Write-Host $pfOut
Expect 'fuzz' $true 'parsers survive mutated input'     { $pfExit -eq 0 -and $pfOut -match 'parser fuzz ok \d+' }

# ---------------------------------------------------------------- real programs (compatibility)
function Invoke-Program([string]$name, [string[]]$command) {
    $ErrorActionPreference = 'Continue'  # programs may write to stderr on purpose (e.g. "file not found")
    $dir = Join-Path $work $name
    Write-Host "`n=== $name ===" -ForegroundColor Cyan
    $out = & $winbox --same-console --timeout 120 -q --session-dir $dir @command 2>&1 | Out-String
    $out | Out-File (Join-Path $work "$name.console.txt") -Encoding utf8
    $report = Join-Path $dir 'report.json'
    if (-not (Test-Path $report)) { $failures.Add("${name}: no report.json"); return $null }
    [pscustomobject]@{ Dir = $dir; Report = Get-Content $report -Raw | ConvertFrom-Json; Output = $out
                       Events = Get-Content (Join-Path $dir 'events.jsonl') -Raw }
}

# ---------------------------------------------------------------- diff of two runs
if ($b -and $e) {
    $diffOut = & $winbox --diff $b.Dir $e.Dir 2>&1 | Out-String
    Expect 'diff' $true 'two sessions compared' { $diffOut -match '\d+ difference\(s\); score' -and (Test-Path (Join-Path $e.Dir 'diff.html')) }
}

# ---------------------------------------------------------------- fakenet's TLS server against real clients (loopback)
Write-Host "=== tls ==="
$py = Get-Command python -ErrorAction SilentlyContinue
$tlsPort = Get-Random -Minimum 20000 -Maximum 40000
$tlsOut = Join-Path $work 'tls_selftest.txt'
$tlsSrv = Start-Process (Join-Path $Bin 'tls_selftest.exe') -ArgumentList "$tlsPort", "$(2 + $(if ($py) { 5 } else { 0 }))" -PassThru `
          -WindowStyle Hidden -RedirectStandardOutput $tlsOut
Start-Sleep -Milliseconds 500
$schannel = @{}
foreach ($v in @(@('1.2', 3072), @('1.3', 12288))) {  # SecurityProtocolType Tls12 / Tls13
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]$v[1]
        [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
        $req = [Net.HttpWebRequest]::Create("https://127.0.0.1:$tlsPort/")
        $req.KeepAlive = $false
        $resp = $req.GetResponse()
        $schannel[$v[0]] = (New-Object IO.StreamReader($resp.GetResponseStream())).ReadToEnd()
        $resp.Close()
    } catch { $schannel[$v[0]] = "error: $($_.Exception.Message)" }
}
[Net.ServicePointManager]::ServerCertificateValidationCallback = $null
$pyOut = if ($py) { & $py.Source -I (Join-Path $PSScriptRoot 'tls_clients.py') $tlsPort 2>&1 | Out-String } else { '' }
$tlsSrv | Wait-Process -Timeout 30 -ErrorAction SilentlyContinue
Expect 'tls' $true 'Schannel TLS 1.2 (ECDHE) terminated' { $schannel['1.2'] -match '^tls-ok TLS 1\.2 ECDHE' }
Expect 'tls' $true 'Schannel TLS 1.3 terminated'         { $schannel['1.3'] -match '^tls-ok TLS 1\.3' }
if ($py) {
    Expect 'tls' $true 'OpenSSL: 1.3 / 1.2 ECDHE (x25519, P-256) / 1.2 RSA' { ([regex]::Matches($pyOut, '\| tls-ok')).Count -eq 5 }
}

# ---------------------------------------------------------------- HTTPS with Schannel's own certificate validation (curl)
$curl = "$env:SystemRoot\System32\curl.exe"
if (Test-Path $curl) {
    $c = Invoke-Program 'curl' @($curl, '-sS', '-o', 'curl.out', 'https://winbox-test.invalid/stage.bin')
    Expect 'curl' $c 'automatic Schannel validation accepts the fake server' { param($r) $r.Events -match 'FakeNet.TLS[^\n]*handshake completed' -and $r.Events -match '"api":"Net.TlsCertificate"' -and $r.Events -match 'FakeNet.HTTP[^\n]*stage.bin' }
    $ck = Invoke-Program 'curl-k' @($curl, '-k', '-sS', '-o', 'curl.out', 'https://winbox-test.invalid/stage.bin')
    Expect 'curl' $ck 'manual validation (-k) still works'            { param($r) $r.Events -match 'FakeNet.HTTP[^\n]*stage.bin' }
    Expect 'curl' $c 'download asked of the real internet first, simulated when unreachable' { param($r) $r.Events -match 'FakeNet.HTTP[^\n]*stage.bin[^\n]*real download failed: name does not resolve - simulated instead' }
}

# ---------------------------------------------------------------- WMI (AV discovery attempt; no escape through Win32_Process.Create)
$wmiMarker = "$env:PUBLIC\winbox_wmi_" + [Guid]::NewGuid().ToString('N').Substring(0, 6) + ".txt"
$wmiCmd = "try { Get-WmiObject -Namespace root\SecurityCenter2 AntiVirusProduct } catch { 'av: ' + `$_.Exception.Message }; " +
          "try { ([wmiclass]'Win32_Process').Create('cmd /c echo x > $wmiMarker') } catch { 'create: ' + `$_.Exception.Message }"
$wmiEnc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($wmiCmd))
$w = Invoke-Program 'wmi' @("$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe", '-NoProfile', '-EncodedCommand', $wmiEnc)
Start-Sleep -Seconds 2
Expect 'wmi' $w 'AV discovery through WMI recorded'  { param($r) HasIndicator $r 'security software discovery (WMI)' }
Expect 'wmi' $w 'no process started outside via WMI' { -not (Test-Path $wmiMarker) }
Expect 'wmi' $w 'PowerShell WMI answered by the emulation' { param($r) $r.Events -match '"api":"WMI.ExecQuery"[^\n]*AntiVirusProduct[^\n]*answered by the WMI emulation' }
Expect 'wmi' $w '[wmiclass] Create ran inside the sandbox' { param($r) $r.Events -match '"api":"NtCreateUserProcess"[^\n]*winbox_wmi_' }
Remove-Item $wmiMarker -ErrorAction SilentlyContinue

# ---------------------------------------------------------------- .NET assembly loaded from bytes
$netDll = "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\Accessibility.dll"
$netCmd = "`$a = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes('$netDll')); 'loaded ' + `$a.GetName().Name"
$netEnc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($netCmd))
$n = Invoke-Program 'netload' @("$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe", '-NoProfile', '-EncodedCommand', $netEnc)
Expect 'netload' $n 'assembly from bytes found in memory' { param($r) $r.Output -match 'loaded Accessibility' -and (HasIndicator $r '.NET assembly loaded from bytes') }

# ---------------------------------------------------------------- documents / scripts as samples
$jsFile = Join-Path $work 'dropper_test.js'
Set-Content $jsFile 'var sh = new ActiveXObject("WScript.Shell"); sh.Run("cmd /c echo js-ok", 0, true);' -Encoding ascii
$js = Invoke-Program 'jsfile' @($jsFile)
Expect 'docs' $js '.js runs in wscript, child cmd seen' { param($r) @($r.Report.processes | Where-Object { $_.image -like '*wscript.exe' }).Count -ge 1 -and @($r.Report.processes | Where-Object { $_.image -like '*cmd.exe' }).Count -ge 1 }
$batFile = Join-Path $work 'script_test.bat'
Set-Content $batFile '@echo bat-ok' -Encoding ascii
$bat = Invoke-Program 'batfile' @($batFile)
Expect 'docs' $bat '.bat runs in cmd'                  { param($r) $r.Output -match 'bat-ok' }

$marker = Join-Path $env:USERPROFILE ("winbox_cow_" + [Guid]::NewGuid().ToString('N').Substring(0, 8) + ".txt")
$c = Invoke-Program 'cmd' @("$env:SystemRoot\System32\cmd.exe", '/c', "echo sandboxed> `"$marker`" & type `"$marker`"")
Expect 'cmd' $c 'program sees its own write'        { param($r) $r.Output -match 'sandboxed' }
Expect 'cmd' $c 'real file system untouched'         { param($r) -not (Test-Path $marker) }
Expect 'cmd' $c 'write kept in the session'          { param($r) @(Get-ChildItem -Recurse (Join-Path $r.Dir 'fs') -Filter (Split-Path $marker -Leaf)).Count -eq 1 }

$p = Invoke-Program 'powershell' @("$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe", '-NoProfile', '-Command',
    "`$a='Write-'+'Output'; & `$a ('hello ' + (1+1))")
Expect 'powershell' $p 'PowerShell works in the sandbox'  { param($r) $r.Output -match 'hello 2' }
Expect 'powershell' $p 'AMSI captured the script'         { param($r) @($r.Report.evidence | Where-Object { $_.kind -eq 'script' }).Count -ge 1 }
Expect 'powershell' $p 'no false indicators for .NET/JIT' { param($r) @($r.Report.indicators | Where-Object { $_.severity -ne 'low' }).Count -eq 0 }

# ---------------------------------------------------------------- clean sandbox view (privacy)
$secretName = "winbox_private_" + [Guid]::NewGuid().ToString('N').Substring(0, 8) + ".txt"
$secrets = @((Join-Path $env:USERPROFILE $secretName), (Join-Path $env:PUBLIC $secretName))
$secrets | ForEach-Object { Set-Content -Path $_ -Value 'PRIVATE-CONTENT' }
try {
    $v = Invoke-Program 'cleanview' @("$env:SystemRoot\System32\cmd.exe", '/c',
        "dir /b `"$env:USERPROFILE`" & dir /b `"$env:PUBLIC`" & type `"$($secrets[0])`" & type `"$($secrets[1])`" & dir /b C:\")
    # what the PROGRAM printed (WinBox's own lines echo the command line, which names the file)
    Expect 'cleanview' $v 'own files not listed'     { param($r) (($r.Output -split "`n") | Where-Object { $_ -notmatch 'runs as|\d\d:\d\d:\d\d|^\[winbox\]' }) -join "`n" -notmatch [regex]::Escape($secretName) }
    Expect 'cleanview' $v 'own files not readable'   { param($r) $r.Output -notmatch 'PRIVATE-CONTENT' }
    Expect 'cleanview' $v 'standard profile shown'   { param($r) $r.Output -match 'Documents' -and $r.Output -match 'Downloads' }
    Expect 'cleanview' $v 'Windows folders shown'    { param($r) $r.Output -match 'Program Files' -and $r.Output -match 'Windows' }
    Expect 'cleanview' $v 'per-syscall trace summary' { param($r) (Get-Content (Join-Path $r.Dir 'events.jsonl') -Raw) -match 'Trace\.Summary' }
} finally {
    $secrets | ForEach-Object { Remove-Item -Force $_ -ErrorAction SilentlyContinue }
}

# ---------------------------------------------------------------- summary
if (-not $Keep) { Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue } else { Write-Host "`nsessions kept in $work" }
if ($failures.Count) {
    Write-Host "`n$($failures.Count) check(s) failed:" -ForegroundColor Red
    $failures | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
    exit 1
}
Write-Host "`nall checks passed" -ForegroundColor Green
exit 0
