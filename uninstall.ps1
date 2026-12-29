# zstdpoc uninstall (run as Administrator)
#
# NOTE: the driver has no DriverUnload routine (DriverUnload = NULL) on purpose - unloading it
# while compressed-store pages still reference the zstd code would bugcheck (0x12B).  Therefore
# 'sc stop zstdpoc' does NOT unload the running driver; the kernel stays patched until the next
# reboot.  This script removes the service, files and all parameters/status values (both new
# names and legacy names StoreCapMB/VspfCapPages/LZ4Only and KeepInRam); reboot afterwards to restore an
# unpatched kernel.
param()
$ErrorActionPreference = 'Continue'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run as Administrator'
}

$svc = 'HKLM:\SYSTEM\CurrentControlSet\Services\zstdpoc'
$dst = Join-Path $env:SystemRoot 'System32\drivers\zstdpoc.sys'

sc.exe stop zstdpoc 2>$null | Out-Null
$delOut = (& sc.exe delete zstdpoc 2>&1 | Out-String).Trim()
$delRc = $LASTEXITCODE

# Remove registry parameters and status values explicitly even if the service key is pending deletion.
$par = "$svc\Parameters"
if (Test-Path $par) {
  foreach ($n in @('StoreCapMB', 'VspfCapPages', 'LZ4Only', 'MaxStoreSizeMB', 'MaxStorePagefilePages', 'UseOriginalLz4', 'KeepInRam')) {
    Remove-ItemProperty -Path $par -Name $n -Force -ErrorAction SilentlyContinue
  }
  Remove-Item $par -Recurse -Force -ErrorAction SilentlyContinue
}
Remove-ItemProperty -Path $svc -Name BootStatus -Force -ErrorAction SilentlyContinue
Remove-Item 'HKLM:\SOFTWARE\ZstdPoc' -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item $svc -Recurse -Force -ErrorAction SilentlyContinue

$fileState = 'absent'
if (Test-Path $dst) {
  try {
    Remove-Item $dst -Force -ErrorAction Stop
    $fileState = 'removed_now'
  } catch {
    # Driver image file may still be mapped by the running kernel; schedule deletion at next reboot.
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class ZpMoveFile {
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  public static extern bool MoveFileEx(string lpExistingFileName, string lpNewFileName, uint dwFlags);
}
"@ -ErrorAction SilentlyContinue
    $ok = [ZpMoveFile]::MoveFileEx($dst, $null, 4)  # MOVEFILE_DELAY_UNTIL_REBOOT = 0x4
    $fileState = $(if ($ok) { 'scheduled_delete_on_reboot' } else { "delete_failed_win32_$([Runtime.InteropServices.Marshal]::GetLastWin32Error())" })
  }
}
$fileState = $(if (Test-Path $dst) { $fileState + ' (still on disk until reboot)' } else { 'removed_now_or_absent' })

Write-Host "sc delete exit code: $delRc  ($delOut)"
Write-Host "service/Parameters/BootStatus/HKLM\SOFTWARE\ZstdPoc cleaned; driver file state: $fileState"
Write-Host 'The running driver stays loaded until reboot (DriverUnload is NULL). Reboot to restore an unpatched kernel.'
Write-Host 'Optional: bcdedit /set testsigning off'
