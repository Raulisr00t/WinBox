#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Builds the base image of WinBox's micro-VM (controller/microvm.h) from Windows installation media.

.DESCRIPTION
    Creates a new VHDX (GPT: EFI, MSR, Windows), applies a Windows edition from an ISO / WIM / ESD
    with DISM, makes it bootable (bcdboot, UEFI), puts WinBox's guest agent in it with an unattend
    file (local administrator with auto-logon, the agent started at logon, Defender told never to
    submit samples), then boots it once through WinBox itself (winbox --microvm-prepare) so Windows
    setup and the first logon are done before the first analysis. The finished image is made
    read-only: analyses run on differencing disks and never change it.

    Only the VHDX this script creates is partitioned or written. Requires administrator rights and
    the Host Compute Service (Hyper-V or "Virtual Machine Platform" in Windows Features).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\microvm-image.ps1 -Source D:\iso\Win11_24H2.iso
    powershell -ExecutionPolicy Bypass -File tools\microvm-image.ps1 -Source D:\sources\install.wim -Index 6 -SizeGB 60
#>
param(
    [Parameter(Mandatory = $true)][string]$Source,   # .iso, .wim or .esd
    [int]$Index = 0,                                  # edition; 0 = Pro if present, else the first
    [string]$Out = "$env:LOCALAPPDATA\WinBox\microvm\base.vhdx",
    [int]$SizeGB = 40,
    [string]$User = 'jsmith',                         # an ordinary-looking local administrator
    [string]$Password = '',                           # random when empty
    [string]$Bin = '',
    [switch]$Force
)
$ErrorActionPreference = 'Stop'
if (-not $Bin) { $Bin = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) '..\build\bin' }
$Bin = (Resolve-Path $Bin).Path
foreach ($f in 'winbox.exe', 'winbox_guest.exe') {
    if (-not (Test-Path (Join-Path $Bin $f))) { throw "$f not found in $Bin (run build.cmd)" }
}
if ((Test-Path $Out) -and -not $Force) { throw "$Out exists (use -Force to replace it)" }
if (-not $Password) {
    $chars = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
    $Password = -join (1..20 | ForEach-Object { $chars[(Get-Random -Maximum $chars.Length)] })
}
New-Item -ItemType Directory -Force (Split-Path $Out) | Out-Null
$State = [IO.Path]::ChangeExtension($Out, '.vmrs')   # the saved warm state (written by --microvm-prepare)
foreach ($f in @($Out, $State)) { if (Test-Path $f) { Set-ItemProperty $f -Name IsReadOnly -Value $false; Remove-Item $f -Force } }

# ---- the installation image
$iso = $null
$wim = $Source
if ($Source -match '\.iso$') {
    $iso = Mount-DiskImage -ImagePath (Resolve-Path $Source).Path -PassThru
    $letter = ($iso | Get-Volume).DriveLetter
    $wim = @("${letter}:\sources\install.wim", "${letter}:\sources\install.esd") | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $wim) { throw "no sources\install.wim / install.esd on $Source" }
}
if ($Index -eq 0) {
    $editions = Get-WindowsImage -ImagePath $wim
    $pick = $editions | Where-Object { $_.ImageName -match 'Pro$' } | Select-Object -First 1
    if (-not $pick) { $pick = $editions | Select-Object -First 1 }
    $Index = $pick.ImageIndex
    Write-Host "edition: $($pick.ImageName) (index $Index)"
}

function Get-FreeLetter([string[]]$exclude) {
    $used = (Get-PSDrive -PSProvider FileSystem).Name + $exclude
    [char[]]([int][char]'R'..[int][char]'Z') | Where-Object { $used -notcontains [string]$_ } | Select-Object -First 1
}
$sys = Get-FreeLetter @()
$win = Get-FreeLetter @("$sys")
$dp = Join-Path $env:TEMP "winbox-vhd-$PID.txt"

try {
    # ---- disk: only the new VHDX is touched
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

    Write-Host "applying Windows (index $Index) - this takes a while"
    dism /Apply-Image /ImageFile:$wim /Index:$Index /ApplyDir:"${win}:\" | Out-Null
    if ($LASTEXITCODE) { throw "DISM failed ($LASTEXITCODE)" }
    bcdboot "${win}:\Windows" /s "${sys}:" /f UEFI | Out-Null
    if ($LASTEXITCODE) { throw "bcdboot failed ($LASTEXITCODE)" }

    # ---- the agent and the unattended first boot
    New-Item -ItemType Directory -Force "${win}:\WinBoxGuest\agent" | Out-Null
    Copy-Item (Join-Path $Bin 'winbox_guest.exe') "${win}:\WinBoxGuest\agent\"
    $computer = 'DESKTOP-' + (-join (1..7 | ForEach-Object { 'ABCDEFGHJKLMNPQRSTUVWXYZ0123456789'[(Get-Random -Maximum 34)] }))
    $pw = [Security.SecurityElement]::Escape($Password)
    $usr = [Security.SecurityElement]::Escape($User)
    $first = @(
        # samples analysed here must never reach Microsoft's cloud; the agent's folder is excluded
        'powershell -NoProfile -ExecutionPolicy Bypass -Command "Set-MpPreference -SubmitSamplesConsent 2 -MAPSReporting 0; Add-MpPreference -ExclusionPath C:\WinBoxGuest"',
        'schtasks /create /tn WinBoxGuest /tr C:\WinBoxGuest\agent\winbox_guest.exe /sc onlogon /rl highest /f',
        'sc config wuauserv start= disabled',
        'schtasks /run /tn WinBoxGuest'
    )
    $cmds = ''
    for ($i = 0; $i -lt $first.Count; $i++) {
        $cmds += "        <SynchronousCommand wcm:action=`"add`"><Order>$($i + 1)</Order><CommandLine>$([Security.SecurityElement]::Escape($first[$i]))</CommandLine></SynchronousCommand>`r`n"
    }
    $arch = 'processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State"'
    $unattend = @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" $arch>
      <ComputerName>$computer</ComputerName>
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
        <LocalAccount wcm:action="add"><Name>$usr</Name><Group>Administrators</Group>
          <Password><Value>$pw</Value><PlainText>true</PlainText></Password></LocalAccount>
      </LocalAccounts></UserAccounts>
      <AutoLogon><Enabled>true</Enabled><Username>$usr</Username><LogonCount>999999</LogonCount>
        <Password><Value>$pw</Value><PlainText>true</PlainText></Password></AutoLogon>
      <FirstLogonCommands>
$cmds      </FirstLogonCommands>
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

# ---- the first boot, through WinBox itself; then the image is frozen
Write-Host "first boot (Windows setup, first logon, agent start)"
& (Join-Path $Bin 'winbox.exe') --microvm-prepare $Out
if ($LASTEXITCODE) { throw "the image did not finish its first boot" }
Set-ItemProperty $Out -Name IsReadOnly -Value $true
if (Test-Path $State) { Set-ItemProperty $State -Name IsReadOnly -Value $true; Write-Host "warm state: $State (analyses resume it instead of booting)" }
Write-Host ""
Write-Host "micro-VM image ready: $Out" -ForegroundColor Green
Write-Host "guest account: $User (auto-logon). Analyses now run in the micro-VM when WinBox runs as administrator."
