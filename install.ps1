<#
  install.ps1 - install the zstdpoc driver (memory-compression zstd patch set) on this machine.
  Run as Administrator.

  Requires: test signing ON, Secure Boot OFF, PatchGuard disabled (e.g. EfiGuard), and a
  signed zstdpoc.sys (see BUILD.md).

  Steps:
    1. enable test signing if it is not already on (reboot, then run again)
    2. copy zstdpoc.sys to %SystemRoot%\System32\drivers\zstdpoc.sys
    3. create/update the kernel service (ImagePath = \SystemRoot\System32\drivers\zstdpoc.sys, Start=0)
    4. derive + write the dynamic size parameters (patch_sizes.ps1, based on RAM)
#>
param(
  [string]$Driver = (Join-Path $PSScriptRoot 'build\zstdpoc.sys'),
  [int]$RamMB = 0
)
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run as Administrator'
}
$ts = (& bcdedit /enum '{current}' | Select-String 'testsigning' | Out-String)
if ($ts -notmatch 'Yes') {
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
