#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Builds the base image of WinBox's micro-VM (controller/microvm.h) from Windows installation media:
    a curated guest - trimmed, lived-in, scrubbed, pre-warmed and versioned.

.DESCRIPTION
    1. Disk     a new dynamic VHDX (GPT: EFI, MSR, Windows) - the only disk this script touches
    2. Windows  the best edition on the media (Enterprise LTSC > IoT Enterprise LTSC > Enterprise >
                Pro), applied with DISM, made bootable (bcdboot, UEFI)
    3. Offline  while the image is mounted, before it ever runs:
                - quiet: indexing, SysMain, telemetry, Windows Update, Delivery Optimization, Xbox /
                  consumer extras off; background apps removed
                - safe: Defender's cloud reporting and sample submission off by policy from the
                  first boot (samples never reach Microsoft)
                - scrubbed: Hyper-V guest integration services (KVP exchange, heartbeat, guest
                  interface, PowerShell Direct, time sync, VSS, shutdown) off - the VMBus, the disk
                  and the agent's Hyper-V socket stay
    4. Guest    the agent, an unattend file (random computer and user name, auto-logon) and
                tools\guest\firstlogon.ps1: a used office PC (documents, photos, recent files,
                installed software, install date months ago), Defender running but excluded,
                the agent folder for administrators only, the setup's password files removed
    5. Prepare  winbox --microvm-prepare: first boot (setup, first logon), then a second boot
                saved as the warm state (base.vmrs) that analyses resume in seconds
    6. Manifest base.json: edition, build, evaluation expiry, firmware serial, image and warm-state
                fingerprints (WinBox refuses a warm state that no longer matches its image)

    Windows 11 Enterprise (LTSC) evaluation media are free from Microsoft's Evaluation Center and
    need no product key (90 days; WinBox warns before the image expires).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\microvm-image.ps1 -Source D:\iso\Win11_Enterprise_LTSC_Eval.iso
    powershell -ExecutionPolicy Bypass -File tools\microvm-image.ps1 -Source D:\sources\install.wim -Index 6 -Force
#>
param(
    [Parameter(Mandatory = $true)][string]$Source,   # .iso, .wim or .esd
    [int]$Index = 0,                                  # edition; 0 = the best one on the media
    [string]$Out = "$env:LOCALAPPDATA\WinBox\microvm\base.vhdx",
    [int]$SizeGB = 128,                               # dynamic: the file grows only as used (~15-20 GB)
    [string]$Bin = '',
    [switch]$Force
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Bin) { $Bin = Join-Path $here '..\build\bin' }
$Bin = (Resolve-Path $Bin).Path
foreach ($f in (Join-Path $Bin 'winbox.exe'), (Join-Path $Bin 'winbox_guest.exe'), (Join-Path $here 'guest\firstlogon.ps1')) {
    if (-not (Test-Path $f)) { throw "$f not found (run build.cmd)" }
}
if ((Test-Path $Out) -and -not $Force) { throw "$Out exists (use -Force to replace it)" }
New-Item -ItemType Directory -Force (Split-Path $Out) | Out-Null
$State = [IO.Path]::ChangeExtension($Out, '.vmrs')      # the saved warm state (written by --microvm-prepare)
$Manifest = [IO.Path]::ChangeExtension($Out, '.json')
foreach ($f in @($Out, $State, $Manifest)) { if (Test-Path $f) { Set-ItemProperty $f -Name IsReadOnly -Value $false; Remove-Item $f -Force } }

function Get-RandomText([string]$chars, [int]$n) { -join (1..$n | ForEach-Object { $chars[(Get-Random -Maximum $chars.Length)] }) }

# ---- who the PC belongs to: random, ordinary
$firstNames = 'James', 'Maria', 'David', 'Laura', 'Michael', 'Anna', 'Daniel', 'Sarah', 'Robert', 'Emily', 'Thomas', 'Julia', 'Kevin', 'Olivia', 'Mark', 'Sophie'
$lastNames = 'Miller', 'Lopez', 'Johnson', 'Kim', 'Brown', 'Garcia', 'Wilson', 'Martin', 'Clark', 'Walker', 'Young', 'Hall', 'Allen', 'Wright', 'Scott', 'Turner'
$fn = Get-Random $firstNames
$ln = Get-Random $lastNames
$User = ($fn.Substring(0, 1) + $ln).ToLower()
$FullName = "$fn $ln"
$Password = Get-RandomText 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789' 20
$Computer = 'DESKTOP-' + (Get-RandomText 'ABCDEFGHJKLMNPQRSTUVWXYZ0123456789' 7)
$Serial = Get-RandomText 'BCDFGHJKLMNPQRSTVWXYZ0123456789' 7   # a Dell service tag (firmware serial numbers)

# ---- the installation image
$iso = $null
$wim = $Source
if ($Source -match '\.iso$') {
    $iso = Mount-DiskImage -ImagePath (Resolve-Path $Source).Path -PassThru
    $letter = ($iso | Get-Volume).DriveLetter
    $wim = @("${letter}:\sources\install.wim", "${letter}:\sources\install.esd") | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $wim) { throw "no sources\install.wim / install.esd on $Source" }
}
$editions = @(Get-WindowsImage -ImagePath $wim)
if ($Index -eq 0) {
    $pick = $null
    foreach ($pattern in 'Enterprise LTSC', 'IoT Enterprise LTSC', 'Enterprise( Evaluation)?$', 'Pro$') {
        $pick = $editions | Where-Object { $_.ImageName -match $pattern -and $_.ImageName -notmatch ' N( |$)' } | Select-Object -First 1
        if ($pick) { break }
    }
    if (-not $pick) { $pick = $editions | Select-Object -First 1 }
    $Index = $pick.ImageIndex
}
$info = Get-WindowsImage -ImagePath $wim -Index $Index
$evaluation = "$($info.EditionId) $($info.ImageName)" -match 'Eval'
Write-Host "edition: $($info.ImageName) ($($info.Version), index $Index)$(if ($evaluation) { ' - evaluation, 90 days' })"

function Get-FreeLetter([string[]]$exclude) {
    $used = (Get-PSDrive -PSProvider FileSystem).Name + $exclude
    [char[]]([int][char]'R'..[int][char]'Z') | Where-Object { $used -notcontains [string]$_ } | Select-Object -First 1
}
$sys = Get-FreeLetter @()
$win = Get-FreeLetter @("$sys")
$dp = Join-Path $env:TEMP "winbox-vhd-$PID.txt"

# offline registry: reg.exe on a loaded hive (no PowerShell handles keep it open)
function Set-Offline([string]$key, [string]$name, [string]$type, [string]$value) {
    reg add $key /v $name /t $type /d $value /f | Out-Null
    if ($LASTEXITCODE) { Write-Warning "could not set $key\$name" }
}

try {
    # ================================================================ 1-2. disk and Windows
    Write-Host "creating $Out ($SizeGB GB, dynamic)"
    @"
create vdisk file="$Out" maximum=$($SizeGB * 1024) type=expandable
select vdisk file="$Out"
attach vdisk
convert gpt
create partition efi size=260
format quick fs=fat32 label="System"
assign letter=$sys
create partition msr size=16
create partition primary
format quick fs=ntfs label="Windows"
assign letter=$win
"@ | Set-Content $dp -Encoding ascii
    diskpart /s $dp | Out-Null
    if (-not (Test-Path "${win}:\")) { throw "the new disk was not prepared (diskpart)" }

    Write-Host "applying Windows - this takes a while"
    dism /Apply-Image /ImageFile:$wim /Index:$Index /ApplyDir:"${win}:\" | Out-Null
    if ($LASTEXITCODE) { throw "DISM failed ($LASTEXITCODE)" }
    bcdboot "${win}:\Windows" /s "${sys}:" /f UEFI | Out-Null
    if ($LASTEXITCODE) { throw "bcdboot failed ($LASTEXITCODE)" }

    # ================================================================ 3. offline: quiet, safe, scrubbed
    Write-Host "curating the image offline"
    # background apps nobody misses in an analysis VM (the visible everyday apps stay)
    $drop = 'Xbox', 'GamingApp', 'Clipchamp', 'MicrosoftTeams', 'MSTeams', 'Copilot', 'BingNews', 'GetHelp', 'Getstarted',
            'PowerAutomateDesktop', 'MicrosoftSolitaireCollection', 'YourPhone', 'OutlookForWindows', 'MicrosoftOfficeHub', 'WindowsFeedbackHub'
    Get-AppxProvisionedPackage -Path "${win}:\" | Where-Object { $n = $_.DisplayName; $drop | Where-Object { $n -match $_ } } | ForEach-Object {
        Remove-AppxProvisionedPackage -Path "${win}:\" -PackageName $_.PackageName -ErrorAction SilentlyContinue | Out-Null
    }
    reg load HKLM\WB_SYSTEM "${win}:\Windows\System32\config\SYSTEM" | Out-Null
    reg load HKLM\WB_SOFTWARE "${win}:\Windows\System32\config\SOFTWARE" | Out-Null
    try {
        $svc = 'HKLM\WB_SYSTEM\ControlSet001\Services'
        # quiet: no indexing, prefetch training, telemetry, updates or downloads during an analysis
        foreach ($s in 'WSearch', 'SysMain', 'DiagTrack', 'dmwappushservice', 'wuauserv', 'UsoSvc', 'DoSvc', 'MapsBroker',
                       'XblAuthManager', 'XblGameSave', 'XboxNetApiSvc', 'XboxGipSvc', 'WerSvc', 'PcaSvc', 'RetailDemo') {
            Set-Offline "$svc\$s" 'Start' 'REG_DWORD' '4'
        }
        # scrubbed: Hyper-V integration services that leave traces (VMBus, storvsc, hvsocket stay)
        foreach ($s in 'vmickvpexchange', 'vmicheartbeat', 'vmicguestinterface', 'vmicvmsession', 'vmictimesync',
                       'vmicvss', 'vmicshutdown', 'vmicrdv') {
            Set-Offline "$svc\$s" 'Start' 'REG_DWORD' '4'
        }
        $pol = 'HKLM\WB_SOFTWARE\Policies\Microsoft'
        # safe from the first boot: Defender never reports to the cloud or submits samples
        Set-Offline "$pol\Windows Defender\Spynet" 'SpynetReporting' 'REG_DWORD' '0'
        Set-Offline "$pol\Windows Defender\Spynet" 'SubmitSamplesConsent' 'REG_DWORD' '2'
        Set-Offline "$pol\Windows\DataCollection" 'AllowTelemetry' 'REG_DWORD' '0'
        Set-Offline "$pol\Windows\CloudContent" 'DisableWindowsConsumerFeatures' 'REG_DWORD' '1'
        Set-Offline "$pol\Windows\Windows Error Reporting" 'Disabled' 'REG_DWORD' '1'
        Set-Offline "$pol\Windows\OneDrive" 'DisableFileSyncNGSC' 'REG_DWORD' '1'
        Set-Offline "$pol\Windows\WindowsUpdate\AU" 'NoAutoUpdate' 'REG_DWORD' '1'
        Set-Offline "$pol\Windows\Windows Search" 'AllowCortana' 'REG_DWORD' '0'
        # no "let's finish setting up your device" nags over the first analyses
        Set-Offline "$pol\Windows\OOBE" 'DisablePrivacyExperience' 'REG_DWORD' '1'
    } finally {
        [gc]::Collect(); Start-Sleep -Milliseconds 500
        reg unload HKLM\WB_SOFTWARE | Out-Null
        reg unload HKLM\WB_SYSTEM | Out-Null
    }

    # ================================================================ 4. the agent and the first logon
    New-Item -ItemType Directory -Force "${win}:\WinBoxGuest\agent", "${win}:\WinBoxGuest\setup" | Out-Null
    Copy-Item (Join-Path $Bin 'winbox_guest.exe') "${win}:\WinBoxGuest\agent\"
    Copy-Item (Join-Path $here 'guest\firstlogon.ps1') "${win}:\WinBoxGuest\setup\"
    $pw = [Security.SecurityElement]::Escape($Password)
    $usr = [Security.SecurityElement]::Escape($User)
    $full = [Security.SecurityElement]::Escape($FullName)
    $first = 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\WinBoxGuest\setup\firstlogon.ps1'
    $arch = 'processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State"'
    $unattend = @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" $arch>
      <ComputerName>$Computer</ComputerName>
      <RegisteredOwner>$full</RegisteredOwner>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" $arch>
      <InputLocale>en-US</InputLocale><SystemLocale>en-US</SystemLocale><UILanguage>en-US</UILanguage><UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" $arch>
      <OOBE>
        <HideEULAPage>true</HideEULAPage><HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens><HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
      <UserAccounts><LocalAccounts>
        <LocalAccount wcm:action="add"><Name>$usr</Name><DisplayName>$full</DisplayName><Group>Administrators</Group>
          <Password><Value>$pw</Value><PlainText>true</PlainText></Password></LocalAccount>
      </LocalAccounts></UserAccounts>
      <AutoLogon><Enabled>true</Enabled><Username>$usr</Username><LogonCount>999999</LogonCount>
        <Password><Value>$pw</Value><PlainText>true</PlainText></Password></AutoLogon>
      <FirstLogonCommands>
        <SynchronousCommand wcm:action="add"><Order>1</Order><CommandLine>$([Security.SecurityElement]::Escape($first))</CommandLine></SynchronousCommand>
      </FirstLogonCommands>
    </component>
  </settings>
</unattend>
"@
    New-Item -ItemType Directory -Force "${win}:\Windows\Panther" | Out-Null
    Set-Content "${win}:\Windows\Panther\unattend.xml" $unattend -Encoding utf8
} finally {
    "select vdisk file=`"$Out`"`r`ndetach vdisk" | Set-Content $dp -Encoding ascii
    diskpart /s $dp | Out-Null
    Remove-Item $dp -ErrorAction SilentlyContinue
    if ($iso) { Dismount-DiskImage -ImagePath $iso.ImagePath | Out-Null }
}

# ================================================================ 5-6. manifest, first boot, warm state
$created = Get-Date
function Write-Manifest([bool]$final) {
    $m = [ordered]@{
        tool       = 'winbox-microvm-image'
        version    = 2
        created    = $created.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        edition    = $info.ImageName
        edition_id = $info.EditionId
        build      = "$($info.Version)"
        evaluation = $evaluation
        expires    = if ($evaluation) { $created.AddDays(90).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { '' }
        computer   = $Computer
        user       = $User
        serial     = $Serial
    }
    if ($final) {
        $img = Get-Item $Out
        $m.image = [ordered]@{ size = $img.Length; modified = $img.LastWriteTimeUtc.ToFileTimeUtc(); sha256 = (Get-FileHash $Out).Hash.ToLower() }
        if (Test-Path $State) {
            $st = Get-Item $State
            $m.state = [ordered]@{ size = $st.Length; modified = $st.LastWriteTimeUtc.ToFileTimeUtc() }
        }
    }
    ($m | ConvertTo-Json -Depth 4) | Set-Content $Manifest -Encoding ascii
}
Write-Manifest $false   # --microvm-prepare reads the firmware serial from it

Write-Host "first boot (Windows setup, first logon, lived-in profile, agent), then the warm state"
& (Join-Path $Bin 'winbox.exe') --microvm-prepare $Out
if ($LASTEXITCODE) { throw "the image did not finish its first boot" }
Write-Host "fingerprinting the image (SHA-256)"
Write-Manifest $true
foreach ($f in @($Out, $State, $Manifest)) { if (Test-Path $f) { Set-ItemProperty $f -Name IsReadOnly -Value $true } }
Write-Host ""
Write-Host "micro-VM image ready: $Out" -ForegroundColor Green
Write-Host "  $($info.ImageName) $($info.Version)  -  $Computer, user $User ($FullName)"
if (Test-Path $State) { Write-Host "  warm state: $State (analyses resume it instead of booting)" }
if ($evaluation) { Write-Host "  evaluation edition: rebuild before $($created.AddDays(90).ToString('yyyy-MM-dd'))" }
Write-Host "Analyses now run in the micro-VM when WinBox runs as administrator."
