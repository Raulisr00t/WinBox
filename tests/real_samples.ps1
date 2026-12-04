<#
.SYNOPSIS
    Regression stage for real samples: runs a folder of samples through winbox --batch and checks
    each result against what is expected of it.

.DESCRIPTION
    WinBox runs samples on the machine it is started on. Real malware belongs in a disposable,
    snapshot-restored VM with no access to anything you care about - this script refuses to run
    on a machine that does not look like a VM unless -AllowHost is given. It never downloads
    anything: put the samples (e.g. from MalwareBazaar, with their SHA-256 as file name) in a
    folder yourself.

    Expectations file (default: <samples>\expected.txt), one sample per line, '#' comments:

        <sha256 | file name>  [score>=N] [verdict=malicious|suspicious|...] [attack=T1055,T1105]
                              [rule=<rule name fragment>] [ioc=<domain / url / endpoint fragment>]

        # AgentTesla, 2026-11 campaign
        5f1d...e2  score>=50  attack=T1555,T1041  ioc=smtp.
        loader.exe score>=20 rule=Downloaded executable

    Every condition on a line must hold. Samples without a line are run and listed, not judged.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tests\real_samples.ps1 -Samples D:\corpus
    powershell -ExecutionPolicy Bypass -File tests\real_samples.ps1 -Samples D:\corpus -Out D:\results -Jobs 4 -Timeout 180
#>
param(
    [Parameter(Mandatory = $true)][string]$Samples,
    [string]$Expected = '',
    [string]$Out = '',
    [string]$Bin = '',
    [int]$Jobs = 2,
    [int]$Timeout = 120,
    [switch]$AllowHost
)
$ErrorActionPreference = 'Stop'
if (-not $Bin) { $Bin = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) '..\build\bin' }

function Test-VirtualMachine {
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
    $bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue
    $text = "$($cs.Manufacturer) $($cs.Model) $($bios.Manufacturer) $($bios.SerialNumber) $($bios.Version)"
    return ($text -match 'VMware|VirtualBox|innotek|QEMU|KVM|Xen|Virtual Machine|Hyper-V|Parallels|Bochs') -or $cs.HypervisorPresent -and $cs.Model -match 'Virtual'
}

if (-not $AllowHost -and -not (Test-VirtualMachine)) {
    Write-Host "This machine does not look like a VM. Run real samples in a disposable VM, or pass -AllowHost" -ForegroundColor Red
    Write-Host "if the samples in $Samples are known to be harmless." -ForegroundColor Red
    exit 3
}
$Samples = (Resolve-Path $Samples).Path
if (-not $Expected) { $Expected = Join-Path $Samples 'expected.txt' }
if (-not $Out) { $Out = Join-Path $Samples '..\winbox-results' }
$winbox = Join-Path $Bin 'winbox.exe'
if (-not (Test-Path $winbox)) { Write-Host "winbox.exe not found in $Bin (run build.cmd)" -ForegroundColor Red; exit 2 }

# ---- expectations
$expect = @{}
if (Test-Path $Expected) {
    foreach ($line in Get-Content $Expected) {
        $l = ($line -replace '#.*$', '').Trim()
        if (-not $l) { continue }
        $parts = $l -split '\s+'
        $e = [ordered]@{ key = $parts[0].ToLower(); minScore = $null; verdict = $null; attack = @(); rule = @(); ioc = @() }
        foreach ($p in $parts | Select-Object -Skip 1) {
            if ($p -match '^score>=(\d+)$') { $e.minScore = [int]$Matches[1] }
            elseif ($p -match '^verdict=(.+)$') { $e.verdict = $Matches[1] }
            elseif ($p -match '^attack=(.+)$') { $e.attack = $Matches[1] -split ',' }
            elseif ($p -match '^rule=(.+)$') { $e.rule += $Matches[1] }
            elseif ($p -match '^ioc=(.+)$') { $e.ioc += $Matches[1] }
            else { Write-Host "expected.txt: cannot read '$p' in: $line" -ForegroundColor Red; exit 2 }
        }
        $expect[$e.key] = $e
    }
}

# ---- run (cached by SHA-256 in $Out: a second run only analyses new samples)
Write-Host "running $Samples -> $Out ($Jobs at a time, $Timeout s each)" -ForegroundColor Cyan
& $winbox --batch $Samples --jobs $Jobs --out $Out --timeout $Timeout 2>&1 | Out-Host
$batch = Get-Content (Join-Path $Out 'batch.json') -Raw | ConvertFrom-Json

# ---- judge
$failures = 0; $judged = 0
foreach ($s in $batch.samples) {
    $name = Split-Path $s.sample -Leaf
    $e = $expect[$s.sha256.ToLower()]
    if (-not $e) { $e = $expect[$name.ToLower()] }
    $line = '{0,3}  {1,-22} {2}' -f $s.score, $s.verdict, $name
    if (-not $e) { Write-Host "  ----  $line (no expectation)"; continue }
    $judged++
    $why = @()
    if ($s.error) { $why += "error: $($s.error)" }
    $r = $null
    $reportPath = Join-Path $s.session 'report.json'
    if (Test-Path $reportPath) { $r = Get-Content $reportPath -Raw | ConvertFrom-Json } else { $why += 'no report' }
    if ($null -ne $e.minScore -and $s.score -lt $e.minScore) { $why += "score $($s.score) < $($e.minScore)" }
    if ($e.verdict -and $s.verdict -notlike "$($e.verdict)*") { $why += "verdict '$($s.verdict)'" }
    if ($r) {
        foreach ($t in $e.attack) {
            if (-not ($r.attack_techniques | Where-Object { $_ -eq $t -or $_ -like "$t.*" })) { $why += "no $t" }
        }
        foreach ($f in $e.rule) {
            if (-not ($r.indicators | Where-Object { $_.rule -like "*$f*" })) { $why += "rule '$f' did not fire" }
        }
        $iocs = @($r.iocs.domains) + @($r.iocs.urls) + @($r.iocs.endpoints)
        foreach ($f in $e.ioc) {
            if (-not ($iocs | Where-Object { $_ -like "*$f*" })) { $why += "no IOC '$f'" }
        }
    }
    if ($why.Count) {
        $failures++
        Write-Host "  FAIL  $line - $($why -join '; ')" -ForegroundColor Red
    } else {
        Write-Host "  PASS  $line" -ForegroundColor Green
    }
}
Write-Host ""
Write-Host "$judged judged, $failures failed; report per sample in $Out, overview in $(Join-Path $Out 'batch.html')"
exit ([int]($failures -gt 0))
