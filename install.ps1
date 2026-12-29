<#
  install.ps1 - install the zstdpoc driver (memory-compression zstd patch set) on this machine.
  Run as Administrator.

  Requirements: test signing ON, Secure Boot OFF, PatchGuard disabled (e.g. EfiGuard), and a
  validly signed zstdpoc.sys (see BUILD.md).

  Steps:
    1. checks: test signing, Secure Boot / VBS+HVCI / BitLocker state, driver signature
    2. enable test signing if it is not already on (reboot, then run again)
    3. copy zstdpoc.sys to %SystemRoot%\System32\drivers\zstdpoc.sys
    4. create/update the kernel service (ImagePath = \SystemRoot\System32\drivers\zstdpoc.sys, Start=0)
    5. derive + write the dynamic size parameters (patch_sizes.ps1, based on RAM)
#>
param(
  [string]$Driver = (Join-Path $PSScriptRoot 'build\zstdpoc.sys'),
  [int]$RamMB = 0
)
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run as Administrator'
}

# --- environment checks (report only; the user decides) -------------------------------------
# Secure Boot
try { $sb = Confirm-SecureBootUEFI -ErrorAction Stop; Write-Host "Secure Boot : $sb" } catch { $sb = $null; Write-Host 'Secure Boot : unknown (legacy BIOS or not supported)' }
if ($sb -eq $true) { Write-Warning 'Secure Boot is ON: a test-signed driver will NOT load. Turn Secure Boot off first.' }
# VBS / HVCI
try {
  $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop
  $vbs = switch ($dg.VirtualizationBasedSecurityStatus) { 0 { 'off' } 1 { 'enabled (not running)' } 2 { 'running' } default { "unknown($($dg.VirtualizationBasedSecurityStatus))" } }
  $hvci = ($dg.SecurityServicesRunning -contains 2)
  Write-Host "VBS         : $vbs   HVCI : $(if ($hvci) { 'ON' } else { 'off' })"
  if ($hvci) { Write-Warning 'HVCI (memory integrity) is ON: patching ntoskrnl .text may be blocked.' }
} catch { Write-Host 'VBS/HVCI    : unknown' }
# BitLocker (informational: the driver does not touch storage, but a BSOD test VM may pause BitLocker)
try {
  $bl = Get-BitLockerVolume -MountPoint "$env:SystemDrive" -ErrorAction Stop
  Write-Host "BitLocker   : $($bl.ProtectionStatus) ($($bl.VolumeStatus))"
} catch { Write-Host 'BitLocker   : unknown (Get-BitLockerVolume unavailable)' }
# driver signature
if (Test-Path $Driver) {
  $sig = Get-AuthenticodeSignature -FilePath $Driver
  Write-Host "Signature   : $($sig.Status)  signer: $($sig.SignerCertificate.Subject)"
  if ($sig.Status -ne 'Valid') { Write-Warning "driver signature status is $($sig.Status): with test signing ON + Secure Boot OFF a test-signed file shows 'UnknownError' on some systems - check the trust of the signing certificate" }
} else {
  Write-Host "Signature   : (driver not found yet: $Driver)"
}

# --- test signing (language independent: the bcdedit element name is localized, so

#     accept the English name or the zh-CN name and both Yes/是 values) ------------------------
$bcd = (& bcdedit /enum '{current}' 2>&1 | Out-String)
$tsOn = $false
foreach ($line in ($bcd -split "`r?`n")) {
  if ($line -match '^\s*(testsigning|测试签名|測試簽名)\s+(\S+)') {
    $v = $Matches[2].Trim()
    if ($v -match '^(Yes|是|1)$') { $tsOn = $true }
  }
}
if (-not $tsOn) {
  & bcdedit /set testsigning on | Out-Null
  Write-Host 'testsigning enabled - reboot, then run this script again'
  exit 0
}
if (-not (Test-Path $Driver)) { throw "driver not found: $Driver  (build it first, see BUILD.md)" }
$dst = Join-Path $env:SystemRoot 'System32\drivers\zstdpoc.sys'
Copy-Item $Driver $dst -Force
$svc = 'HKLM:\SYSTEM\CurrentControlSet\Services\zstdpoc'
if (-not (Test-Path $svc)) {
  & sc.exe create zstdpoc type= kernel start= demand binPath= $dst | Out-Null
}
Set-ItemProperty $svc -Name ImagePath -Value '\SystemRoot\System32\drivers\zstdpoc.sys'
Set-ItemProperty $svc -Name Start -Value 0 -Type DWord
& (Join-Path $PSScriptRoot 'patch_sizes.ps1') -RamMB $RamMB
"installed: $dst  (Start=0, ImagePath=\SystemRoot\System32\drivers\zstdpoc.sys). Reboot, then run zstdctl.exe."
