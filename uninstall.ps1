# zstdmem uninstall (also cleans pre-rename legacy installation; run as Administrator)
#
# NOTE: the driver has no DriverUnload routine (DriverUnload = NULL) on purpose - unloading it
# while compressed-store pages still reference the zstd code would bugcheck (0x12B).  Therefore
# 'sc stop zstdmem' does NOT unload the running driver; the kernel stays patched until the next
# reboot.  This script removes the service, files and all parameters/status values (both current
# names and legacy names StoreCapMB/VspfCapPages/LZ4Only and KeepInRam); reboot afterwards to restore an
# unpatched kernel.
#
# File removal rule: if the driver image is in use, rename it inside the drivers directory to
# <name>.prev.<random>.sys FIRST and schedule MoveFileEx(MOVEFILE_DELAY_UNTIL_REBOOT) only on that
# renamed .prev path (with a real NULL lpNewFileName via IntPtr.Zero). Never schedule deletion of the
# original zstdmem.sys name: if the user reinstalls before rebooting, a pending delete on the original
# name would delete the newly installed driver at reboot.
param()
$ErrorActionPreference = 'Continue'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run as Administrator'
}

if (-not ('ZpMoveFile' -as [type])) {
  Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class ZpMoveFile {
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "MoveFileExW")]
  private static extern bool MoveFileExW(string lpExistingFileName, IntPtr lpNewFileName, uint dwFlags);
  // MOVEFILE_DELAY_UNTIL_REBOOT (0x4) with a real NULL lpNewFileName deletes on reboot. In PowerShell, passing
  // $null to a C# string parameter marshals as "" (empty string), which makes MoveFileEx fail with error 3.
  // GetLastWin32Error is read immediately inside this method so PowerShell cannot overwrite it.
  public static bool ScheduleDeleteOnReboot(string path, out uint win32Error) {
    bool ok = MoveFileExW(path, IntPtr.Zero, 4);
    win32Error = ok ? 0u : (uint)Marshal.GetLastWin32Error();
    return ok;
  }
}
"@
}

# Remove a driver image file without ever scheduling deletion of its original name.
# Returns a short state string. Sets $script:fileCleanupFailed on unrecoverable failure.
function Remove-DriverImageFile([string]$Path, [string]$PrevPrefix) {
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return 'absent' }
  try {
    Remove-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (-not (Test-Path -LiteralPath $Path)) { return 'removed_now' }
  } catch {
    # In use (or otherwise not directly removable): fall through to rename-inside-drivers.
  }
  $dir = Split-Path -Parent $Path
  $oldImg = Join-Path $dir ($PrevPrefix + '.prev.' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.sys')
  try {
    Move-Item -LiteralPath $Path -Destination $oldImg -Force -ErrorAction Stop
  } catch {
    $script:fileCleanupFailed = $true
    Write-Warning "Could not remove or rename $Path ($($_.Exception.Message)). NOT scheduling deletion of the original name; remove it manually after reboot."
    return 'in_use_rename_failed_manual_removal_needed'
  }
  [uint32]$win32 = 0
  $delOk = [ZpMoveFile]::ScheduleDeleteOnReboot($oldImg, [ref]$win32)
  if ($delOk) {
    return "renamed_to_prev_and_scheduled_reboot_delete ($oldImg)"
  }
  # Scheduling failed: try immediate removal of the renamed .prev file (still never schedule $Path).
  try { Remove-Item -LiteralPath $oldImg -Force -ErrorAction Stop } catch {}
  if (-not (Test-Path -LiteralPath $oldImg)) {
    return "renamed_to_prev_and_removed_now_after_schedule_failed_win32_$win32"
  }
  $script:fileCleanupFailed = $true
  Write-Warning "MoveFileEx reboot deletion of renamed image $oldImg failed (Win32 error $win32) and immediate delete failed. Original name is free; remove $oldImg manually."
  return "renamed_to_prev_schedule_failed_win32_$win32"
}

$ErrorActionPreference = 'Continue'
$dstDir = Join-Path $env:SystemRoot 'System32\drivers'
$script:fileCleanupFailed = $false

function Clear-OneInstallation([string]$SvcName, [string]$RegSwPath, [string]$SwValueName) {
  $svcKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\' + $SvcName
  $dstFile = Join-Path $dstDir ($SvcName + '.sys')
  sc.exe stop $SvcName 2>$null | Out-Null
  $delOut = (& sc.exe delete $SvcName 2>&1 | Out-String).Trim()
  $delRc = $LASTEXITCODE
  $par = "$svcKey\Parameters"
  if (Test-Path -LiteralPath $par) {
    foreach ($n in @('StoreCapMB', 'VspfCapPages', 'LZ4Only', 'MaxStoreSizeMB', 'MaxStorePagefilePages', 'UseOriginalLz4', 'KeepInRam')) {
      Remove-ItemProperty -Path $par -Name $n -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath $par -Recurse -Force -ErrorAction SilentlyContinue
  }
  Remove-ItemProperty -Path $svcKey -Name BootStatus -Force -ErrorAction SilentlyContinue
  if ($RegSwPath) {
    if ($SwValueName) { Remove-ItemProperty -Path $RegSwPath -Name $SwValueName -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $RegSwPath -Recurse -Force -ErrorAction SilentlyContinue
  }
  Remove-Item -LiteralPath $svcKey -Recurse -Force -ErrorAction SilentlyContinue

  $fileState = Remove-DriverImageFile -Path $dstFile -PrevPrefix $SvcName
  foreach ($f in @(Get-ChildItem -LiteralPath $dstDir -Filter ($SvcName + '.prev.*.sys') -File -ErrorAction SilentlyContinue)) {
    $st = Remove-DriverImageFile -Path $f.FullName -PrevPrefix $SvcName
    if ($st -like '*schedule_failed*' -or $st -like '*rename_failed*') { $script:fileCleanupFailed = $true }
  }
  Write-Host ("[$SvcName] sc delete exit code: " + $delRc + "  (" + $delOut + ")")
  Write-Host ("[$SvcName] service/Parameters/BootStatus/" + $RegSwPath + " cleaned; driver file state: " + $fileState)
}

# Clean the current zstdmem installation.
Clear-OneInstallation -SvcName 'zstdmem' -RegSwPath 'HKLM:\SOFTWARE\ZstdMem' -SwValueName 'Status'

# === BEGIN legacy cleanup block (clean legacy pre-rename names alongside current names) ===
$legacySvcName = 'zstdpoc'
Clear-OneInstallation -SvcName $legacySvcName -RegSwPath 'HKLM:\SOFTWARE\ZstdPoc' -SwValueName 'Status'
# === END legacy cleanup block ===

Write-Host 'Both current and legacy installations were cleaned where present. The running driver stays loaded until reboot (DriverUnload is NULL). Reboot to restore an unpatched kernel.'
Write-Host 'Optional: bcdedit /set testsigning off'
if ($script:fileCleanupFailed) { exit 1 }
