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
Expect 'behavior' $b 'report.html written'              { param($r) Test-Path (Join-Path $r.Dir 'report.html') }
Expect 'behavior' $b 'real registry untouched'          { param($r) -not (Test-Path 'HKCU:\Software\WinBoxSample') }

# ---------------------------------------------------------------- evasion suite
$e = Invoke-Sandbox 'evasion_tests' @('--sleep-cap', '100')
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
Expect 'evasion' $e 'clocks advanced with the cap'     { param($r) (Get-Content (Join-Path $work 'evasion_tests.console.txt') -Raw) -match 'GetTickCount64 says (59\d{4}|60\d{4}) ms passed, system time says (59\d{4}|60\d{4}) ms' }
Expect 'evasion' $e 'random name got NXDOMAIN'         { param($r) HasIndicator $r 'NXDOMAIN' }
Expect 'evasion' $e 'getpeername shows the real peer'  { param($r) (Get-Content (Join-Path $work 'evasion_tests.console.txt') -Raw) -notmatch 'getpeername -> 127\.0\.0\.1' }
Expect 'evasion' $e 'fake internet hidden'             { param($r) (Get-Content (Join-Path $work 'evasion_tests.console.txt') -Raw) -match 'sandbox helpers visible: 0' }
Expect 'evasion' $e 'handle name is the virtual path'  { param($r) (Get-Content (Join-Path $work 'evasion_tests.console.txt') -Raw) -notmatch 'handle says .*\\fs\\' }
Expect 'evasion' $e 'keylogger polling detected'       { param($r) HasIndicator $r 'keyboard state polling' }
Expect 'evasion' $e 'keyboard hook detected'           { param($r) HasIndicator $r 'keyboard hook' }
Expect 'evasion' $e 'clipboard read detected'          { param($r) HasIndicator $r 'clipboard read' }
Expect 'evasion' $e 'screen capture detected'          { param($r) HasIndicator $r 'screen capture' }
Expect 'evasion' $e 'analysis-tool probing detected'   { param($r) HasIndicator $r 'analysis tools' }
Expect 'evasion' $e 'Task Scheduler COM detected'      { param($r) HasIndicator $r 'Schedule.Service' }
Expect 'evasion' $e 'self-deleted payload preserved'   { param($r) @($r.Report.evidence | Where-Object { $_.kind -eq 'file' -and $_.path -like '*winbox_payload.dll' }).Count -ge 1 }
Expect 'evasion' $e 'no false "modified image" alarms' { param($r) -not (HasIndicator $r 'modified image code') }

# ---------------------------------------------------------------- controller hardening
$z = Invoke-Sandbox 'proto_fuzz' @()
Expect 'fuzz' $z 'controller survived (report written)' { param($r) $true }
Expect 'fuzz' $z 'hostile messages rejected'            { param($r) $r.Report.stats.rejected_messages -gt 0 }
Expect 'fuzz' $z 'no forged data in the event log'       { param($r) $r.Events -notmatch 'FORGED-BY-FUZZER' }
Expect 'fuzz' $z 'no forged data in the report'          { param($r) (Get-Content (Join-Path $r.Dir 'report.json') -Raw) -notmatch 'FORGED-BY-FUZZER' }

# ---------------------------------------------------------------- real programs (compatibility)
function Invoke-Program([string]$name, [string[]]$command) {
    $ErrorActionPreference = 'Continue'  # programs may write to stderr on purpose (e.g. "file not found")
    $dir = Join-Path $work $name
    Write-Host "`n=== $name ===" -ForegroundColor Cyan
    $out = & $winbox --same-console --timeout 120 -q --session-dir $dir @command 2>&1 | Out-String
    $out | Out-File (Join-Path $work "$name.console.txt") -Encoding utf8
    $report = Join-Path $dir 'report.json'
    if (-not (Test-Path $report)) { $failures.Add("${name}: no report.json"); return $null }
    [pscustomobject]@{ Dir = $dir; Report = Get-Content $report -Raw | ConvertFrom-Json; Output = $out }
}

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
