<#
.SYNOPSIS
    First logon inside WinBox's micro-VM image (run once by the unattend file, elevated, as the
    auto-logon account). Makes the guest look like a used office PC, keeps Defender running but out
    of the way, starts the agent, and removes the setup's traces.

.DESCRIPTION
    Copied into the image by tools\microvm-image.ps1 (C:\WinBoxGuest\setup\firstlogon.ps1) and
    deleted by itself at the end. -Root / -NoSystem are for the test suite: plant the profile into a
    folder, change nothing else.
#>
param(
    [string]$Root = $env:USERPROFILE,   # the profile to fill
    [switch]$NoSystem,                  # only the profile files (tests): no registry, Defender, tasks
    [int]$Seed = 0
)
$ErrorActionPreference = 'Continue'
$rng = if ($Seed) { New-Object Random $Seed } else { New-Object Random }
function Pick($list) { $list[$rng.Next($list.Count)] }
$now = Get-Date

# a date between minDays and maxDays ago, during office hours
function Past([int]$minDays, [int]$maxDays) {
    $d = $now.AddDays(-$rng.Next($minDays, $maxDays)).Date
    while ($d.DayOfWeek -eq 'Saturday' -or $d.DayOfWeek -eq 'Sunday') { $d = $d.AddDays(-1) }
    $d.AddHours($rng.Next(8, 18)).AddMinutes($rng.Next(60)).AddSeconds($rng.Next(60))
}
function Stamp([string]$path, [datetime]$created, [datetime]$modified) {
    $i = Get-Item -LiteralPath $path -Force
    $i.CreationTime = $created; $i.LastWriteTime = $modified; $i.LastAccessTime = $modified
}

# ================================================================== the machine's age
$installed = Past 240 520          # the PC was set up this long ago; everything below is younger
$ageDays = [int]($now - $installed).TotalDays

# ================================================================== documents, photos, downloads
$docs = Join-Path $Root 'Documents'
$desk = Join-Path $Root 'Desktop'
$down = Join-Path $Root 'Downloads'
$pics = Join-Path $Root 'Pictures'
$recent = Join-Path $Root 'AppData\Roaming\Microsoft\Windows\Recent'
foreach ($d in $docs, $desk, $down, $pics, $recent, (Join-Path $docs 'Work'), (Join-Path $docs 'Personal'), (Join-Path $pics 'Camera Roll')) {
    New-Item -ItemType Directory -Force $d | Out-Null
}

$months = 'January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'
$clients = 'Northwind', 'Contoso', 'Fabrikam', 'Litware', 'Adatum', 'Tailspin', 'Woodgrove', 'Proseware'
$planted = New-Object System.Collections.Generic.List[string]

# a date at most maxAge days old (and younger than the machine)
function Within([int]$maxAge) { Past 1 ([Math]::Max(2, [Math]::Min($maxAge, $ageDays))) }

# created at $c, last edited a little later (never in the future)
function New-Doc([string]$path, [string]$text, [datetime]$c) {
    Set-Content -LiteralPath $path -Value $text -Encoding UTF8
    $m = $c.AddDays($rng.Next(0, [Math]::Min(20, [Math]::Max(1, [int]($now - $c).TotalDays))))
    if ($m -gt $now) { $m = $now.AddHours(-$rng.Next(2, 72)) }
    Stamp $path $c $m
    $planted.Add($path)
}

# a small valid PDF with one line of text
function New-Pdf([string]$path, [string]$line, [datetime]$c) {
    $t = $line -replace '[()\\]', ''
    $content = "BT /F1 14 Tf 72 720 Td ($t) Tj ET"
    $objs = @(
        '<< /Type /Catalog /Pages 2 0 R >>',
        '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>',
        "<< /Length $($content.Length) >>`nstream`n$content`nendstream",
        '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>'
    )
    $sb = New-Object Text.StringBuilder
    [void]$sb.Append("%PDF-1.4`n")
    $offsets = @()
    for ($i = 0; $i -lt $objs.Count; $i++) {
        $offsets += $sb.Length
        [void]$sb.Append("$($i + 1) 0 obj`n$($objs[$i])`nendobj`n")
    }
    $xref = $sb.Length
    [void]$sb.Append("xref`n0 $($objs.Count + 1)`n0000000000 65535 f `n")
    foreach ($o in $offsets) { [void]$sb.Append(('{0:D10} 00000 n `n' -f $o)) }
    [void]$sb.Append("trailer`n<< /Size $($objs.Count + 1) /Root 1 0 R >>`nstartxref`n$xref`n%%EOF`n")
    [IO.File]::WriteAllText($path, $sb.ToString(), [Text.Encoding]::ASCII)
    Stamp $path $c $c
    $planted.Add($path)
}

# ---- work documents
for ($i = 0; $i -lt 9; $i++) {
    $client = Pick $clients
    $c = Within 400
    $month = $months[$c.Month - 1]                    # this month's meeting / letter
    $last = $months[$c.AddMonths(-1).Month - 1]       # budgets and invoices cover the month before
    $file = $null
    switch ($rng.Next(4)) {
        0 {
            $rows = "Item,Qty,Unit price,Total`r`n" + ((1..$rng.Next(5, 14) | ForEach-Object { $q = $rng.Next(1, 40); $p = $rng.Next(5, 900); "Line $_,$q,$p,$($q * $p)" }) -join "`r`n")
            $file = Join-Path $docs "Work\$client budget $last.csv"
            if (-not (Test-Path -LiteralPath $file)) { New-Doc $file $rows $c }
        }
        1 {
            $rtf = "{\rtf1\ansi\deff0{\fonttbl{\f0 Calibri;}}\f0\fs22 Dear $client team,\par\par Please find attached the figures for $last. Let me know if anything needs to change before the review.\par\par Best regards\par}"
            $file = Join-Path $docs "Work\Letter to $client - $month.rtf"
            if (-not (Test-Path -LiteralPath $file)) { New-Doc $file $rtf $c }
        }
        2 { New-Pdf (Join-Path $docs "Work\$client invoice $($c.ToString('yyMM'))-$($rng.Next(100, 999)).pdf") "Invoice for $client - $last $($c.AddMonths(-1).Year)" $c }
        3 {
            $file = Join-Path $docs "Work\Meeting notes $($c.ToString('yyyy-MM-dd')).txt"
            New-Doc $file "Attendees: $(Pick $clients), $(Pick $clients)`r`n- follow up on Q$([int][Math]::Ceiling($c.Month / 3)) numbers`r`n- send the draft by Friday`r`n- book the room for next week" $c
        }
    }
}
# ---- personal
New-Doc (Join-Path $docs 'Personal\shopping list.txt') "milk`r`neggs`r`ncoffee`r`nbatteries (AA)`r`nbirthday card" (Within 120)
New-Doc (Join-Path $docs 'Personal\wifi and router.txt') "router admin page: 192.168.1.1`r`nguest network: ask at reception" (Within 500)
New-Pdf (Join-Path $docs 'Personal\Lease agreement.pdf') 'Residential lease agreement' (Within 500)
$c = Within 30
New-Doc (Join-Path $desk 'todo.txt') "- call the bank`r`n- renew parking permit`r`n- expenses for $($months[$c.AddMonths(-1).Month - 1])" $c
# ---- downloads: statements arrive early in the month, for the month before
for ($k = 1; $k -le 3; $k++) {
    $m = $now.AddMonths(-$k + 1)
    $c = (Get-Date -Year $m.Year -Month $m.Month -Day $rng.Next(2, 8)).Date.AddHours($rng.Next(8, 22)).AddMinutes($rng.Next(60))
    if ($c -lt $now -and $c -gt $installed) { New-Pdf (Join-Path $down "statement_$($c.AddMonths(-1).ToString('yyyy_MM')).pdf") 'Account statement' $c }
}
New-Pdf (Join-Path $down "boarding-pass-$($rng.Next(100000, 999999)).pdf") 'Boarding pass' (Within 200)
$c = Within 90
New-Doc (Join-Path $down 'export (1).csv') "Date,Description,Amount`r`n$($c.AddDays(-$rng.Next(1, 20)).ToString('yyyy-MM-dd')),Card payment,$($rng.Next(5, 300)).$($rng.Next(10, 99))" $c
# ---- photos: Windows' own pictures, renamed like a phone's
$wall = @(Get-ChildItem "$env:SystemRoot\Web" -Recurse -Include *.jpg -ErrorAction SilentlyContinue | Select-Object -First 12)
foreach ($w in $wall) {
    $when = Past 3 $ageDays
    $when = $when.Date.AddHours($rng.Next(7, 21)).AddMinutes($rng.Next(60)).AddSeconds($rng.Next(60))   # any day, waking hours
    $dst = Join-Path $pics ("Camera Roll\IMG_{0}.jpg" -f $when.ToString('yyyyMMdd_HHmmss'))
    Copy-Item -LiteralPath $w.FullName $dst -ErrorAction SilentlyContinue
    if (Test-Path $dst) { Stamp $dst $when $when; $planted.Add($dst) }
}
# ---- recently opened: shortcuts in Recent, newest last
$shell = New-Object -ComObject WScript.Shell
foreach ($f in ($planted | Where-Object { $_ -notmatch 'Camera Roll' } | Get-Random -Count ([Math]::Min(10, $planted.Count)))) {
    $lnk = Join-Path $recent ([IO.Path]::GetFileName($f) + '.lnk')
    $s = $shell.CreateShortcut($lnk)
    $s.TargetPath = $f
    $s.Save()
    $t = (Get-Item -LiteralPath $f).LastWriteTime
    Stamp $lnk $t $t
}
# the profile was created with the machine
foreach ($d in $Root, $docs, $desk, $down, $pics) { (Get-Item -LiteralPath $d -Force).CreationTime = $installed }
Write-Host "lived-in profile: $($planted.Count) files in $Root"
if ($NoSystem) { return }

# ================================================================== the system (only inside the image)
# ---- install date: the machine is $ageDays days old
$nt = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Set-ItemProperty $nt -Name InstallDate -Type DWord -Value ([int]([DateTimeOffset]$installed).ToUnixTimeSeconds())
Set-ItemProperty $nt -Name InstallTime -Type QWord -Value $installed.ToFileTimeUtc()
Set-ItemProperty $nt -Name RegisteredOwner -Value ((Get-LocalUser $env:USERNAME).FullName, $env:USERNAME | Where-Object { $_ } | Select-Object -First 1)
Set-ItemProperty $nt -Name RegisteredOrganization -Value (Pick $clients)

# ---- software an office PC has (Programs and Features)
$apps = @(
    @('Google Chrome', 'Google LLC', "13$($rng.Next(0, 2)).0.$($rng.Next(6000, 6999)).$($rng.Next(10, 200))"),
    @('7-Zip 24.08 (x64)', 'Igor Pavlov', '24.08'),
    @('Adobe Acrobat Reader (64-bit)', 'Adobe', "24.00$($rng.Next(1, 4)).2$($rng.Next(1000, 9999))"),
    @('Zoom Workplace (64-bit)', 'Zoom Communications, Inc.', "6.$($rng.Next(0, 4)).$($rng.Next(1, 12))"),
    @('Notepad++ (64-bit x64)', 'Notepad++ Team', "8.$($rng.Next(5, 8)).$($rng.Next(1, 9))"),
    @('VLC media player', 'VideoLAN', "3.0.$($rng.Next(18, 22))")
)
foreach ($a in $apps) {
    $k = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$($a[0])"
    New-Item $k -Force | Out-Null
    Set-ItemProperty $k -Name DisplayName -Value $a[0]
    Set-ItemProperty $k -Name Publisher -Value $a[1]
    Set-ItemProperty $k -Name DisplayVersion -Value $a[2]
    Set-ItemProperty $k -Name InstallDate -Value ((Past 5 $ageDays).ToString('yyyyMMdd'))
    Set-ItemProperty $k -Name EstimatedSize -Type DWord -Value ($rng.Next(5, 600) * 1024)
}

# ---- Defender: running (a sample sees a normal, protected PC) but blind to the analysis, and
# never sending anything to Microsoft. Exclusions live in an administrators-only key.
Set-MpPreference -SubmitSamplesConsent 2 -MAPSReporting 0 -DisableBlockAtFirstSeen $true -PUAProtection 0 -ErrorAction SilentlyContinue
Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Root -match '^[A-Z]:\\$' } | ForEach-Object {
    Add-MpPreference -ExclusionPath $_.Root -ErrorAction SilentlyContinue
}

# ---- the agent: elevated at every logon; its folder for SYSTEM and administrators only
schtasks /create /tn WinBoxGuest /tr C:\WinBoxGuest\agent\winbox_guest.exe /sc onlogon /rl highest /f | Out-Null
icacls C:\WinBoxGuest /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /q | Out-Null
attrib +h +s C:\WinBoxGuest

# ---- setup traces: the unattend files hold the account's password
foreach ($f in "$env:SystemRoot\Panther\unattend.xml", "$env:SystemRoot\Panther\Unattend\unattend.xml",
               "$env:SystemRoot\System32\Sysprep\unattend.xml", "$env:SystemRoot\Panther\UnattendGC") {
    Remove-Item -LiteralPath $f -Recurse -Force -ErrorAction SilentlyContinue
}
Clear-RecycleBin -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $Root 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\*') -Force -ErrorAction SilentlyContinue

schtasks /run /tn WinBoxGuest | Out-Null
Remove-Item -LiteralPath $MyInvocation.MyCommand.Path -Force -ErrorAction SilentlyContinue
