<#
  install.ps1 - install the zstdmem driver (memory-compression zstd patch set) on this machine.
  Run as Administrator.

  Requirements: test signing ON, Secure Boot OFF, PatchGuard disabled (e.g. EfiGuard), and a
  validly signed zstdmem.sys (see BUILD.md).

  Steps:
    1. checks: test signing, Secure Boot / VBS+HVCI / BitLocker state, driver signature
    2. enable test signing if it is not already on (reboot, then run again)
    3. copy zstdmem.sys to %SystemRoot%\System32\drivers\zstdmem.sys (direct overwrite; only if the
       target file is confirmed locked/in use: rename it inside drivers\, write the new file
       (renaming the old one back on copy failure), and MoveFileEx-delete the renamed old image
       at next reboot - never move it to TEMP)
    4. create/update the kernel service (ImagePath = \SystemRoot\System32\drivers\zstdmem.sys, Start=0)
    5. clean legacy parameter values (StoreCapMB, VspfCapPages, LZ4Only) and stale BootStatus
    6. derive + write the dynamic size parameters (patch_sizes.ps1, based on RAM:
       MaxStoreSizeMB and MaxStorePagefilePages)
    7. migrate a pre-rename legacy installation if detected (preserve UseOriginalLz4 and
       KeepInRam, remove legacy service/registry/files, prompt that a reboot is required)
#>
param(
  [string]$Driver = (Join-Path $PSScriptRoot 'build\zstdmem.sys'),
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
$dst = Join-Path $env:SystemRoot 'System32\drivers\zstdmem.sys'
$dstDir = Split-Path -Parent $dst
if (-not ('ZpMoveFile' -as [type])) {
  Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class ZpMoveFile {
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "MoveFileExW")]
  private static extern bool MoveFileExW(string lpExistingFileName, IntPtr lpNewFileName, uint dwFlags);
  // MOVEFILE_DELAY_UNTIL_REBOOT (0x4) with a real NULL lpNewFileName deletes on reboot. In PowerShell, passing
  // $null to a C# string parameter marshals as "" (empty string), which makes MoveFileEx fail with error 3.
  public static bool ScheduleDeleteOnReboot(string path, out uint win32Error) {
    bool ok = MoveFileExW(path, IntPtr.Zero, 4);
    win32Error = ok ? 0u : (uint)Marshal.GetLastWin32Error();
    return ok;
  }
}
"@
}
# Only Win32 file-occupancy codes (FACILITY_WIN32 0x8007xxxx) count as "target file in use":
#   32   (0x80070020) ERROR_SHARING_VIOLATION   - opened by another process without write sharing
#   1224 (0x800704C8) ERROR_USER_MAPPED_FILE    - section mapped against the file
# Everything else (ERROR_ACCESS_DENIED=5, ERROR_DISK_FULL=112, etc.) is rethrown untouched.
function Test-FileLockError([System.Exception]$Ex) {
  $cur = $Ex
  while ($null -ne $cur) {
    # .NET Framework 4.x Win32Exception puts Win32 code in NativeErrorCode (HResult stays 0x80004005)
    if ($cur -is [System.ComponentModel.Win32Exception] -and ($cur.NativeErrorCode -eq 32 -or $cur.NativeErrorCode -eq 1224)) { return $true }
    $hr = [int64]$cur.HResult -band [int64]0xFFFFFFFF
    if (($hr -band [int64]0xFFFF0000) -eq 0x80070000) {
      $w32 = $hr -band 0xFFFF
      if ($w32 -eq 32 -or $w32 -eq 1224) { return $true }
    }
    $cur = $cur.InnerException
  }
  return $false
}
# Remove a driver image file without ever scheduling deletion of its original name.
# Direct delete is tried first; when the file is occupied (Remove-Item fails) it is renamed
# inside the same drivers directory to <prefix>.prev.<8hex>.sys and MoveFileEx(MOVEFILE_DELAY_UNTIL_REBOOT)
# with a true NULL (IntPtr.Zero) is scheduled ONLY on the renamed .prev path.
# Returns a short state string and sets $script:drvImageCleanupFailed on unrecoverable failure.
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
    $script:drvImageCleanupFailed = $true
    Write-Warning "Could not remove or rename $Path ($($_.Exception.Message)). NOT scheduling deletion of the original name; remove it manually after reboot."
    return 'in_use_rename_failed_manual_removal_needed'
  }
  [uint32]$win32 = 0
  $delOk = [ZpMoveFile]::ScheduleDeleteOnReboot($oldImg, [ref]$win32)
  if ($delOk) {
    return "renamed_to_prev_and_scheduled_reboot_delete ($oldImg)"
  }
  try { Remove-Item -LiteralPath $oldImg -Force -ErrorAction Stop } catch {}
  if (-not (Test-Path -LiteralPath $oldImg)) {
    return "renamed_to_prev_and_removed_now_after_schedule_failed_win32_$win32"
  }
  $script:drvImageCleanupFailed = $true
  Write-Warning "MoveFileEx reboot deletion of renamed image $oldImg failed (Win32 error $win32) and immediate delete failed. Original name is free; remove $oldImg manually."
  return "renamed_to_prev_schedule_failed_win32_$win32"
}
$script:drvImageCleanupFailed = $false

# === BEGIN legacy migration block (old pre-rename names allowed only in this block) ===
$legacySvcName = 'zstdpoc'
$legacyRegBase = 'HKLM:\SYSTEM\CurrentControlSet\Services\zstdpoc'
$legacySwKey = 'HKLM:\SOFTWARE\ZstdPoc'
$legacyDst = Join-Path $env:SystemRoot 'System32\drivers\zstdpoc.sys'
$legacyMigrated = $false
$savedUOL = $null
$savedKIR = $null
$legacyFileStates = @()

$prevEapLeg = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
& sc.exe query $legacySvcName 2>&1 | Out-Null
$legacyScQueryRc = $LASTEXITCODE
$legacyRegExists = Test-Path -LiteralPath $legacyRegBase
if ($legacyScQueryRc -eq 0 -or $legacyRegExists) {
  $legacyMigrated = $true
  Write-Host "Legacy pre-rename service detected (sc query rc=$legacyScQueryRc, registry key exists=$legacyRegExists): migrating to zstdmem."

  # 1) Preserve user settings UseOriginalLz4 and KeepInRam from legacy Parameters (absent stays $null).
  $legacyParPath = "$legacyRegBase\Parameters"
  if (Test-Path -LiteralPath $legacyParPath) {
    $lp = Get-ItemProperty -Path $legacyParPath -ErrorAction SilentlyContinue
    if ($null -ne $lp -and $null -ne $lp.PSObject.Properties['UseOriginalLz4']) {
      $savedUOL = [uint32]([int64]$lp.UseOriginalLz4 -band 0xFFFFFFFFL)
    }
    if ($null -ne $lp -and $null -ne $lp.PSObject.Properties['KeepInRam']) {
      $savedKIR = [uint32]([int64]$lp.KeepInRam -band 0xFFFFFFFFL)
    }
  }

  # 2) Stop and delete legacy service in SCM (driver stays resident in memory until reboot).
  & sc.exe stop $legacySvcName 2>&1 | Out-Null
  $legacyDelOut = (& sc.exe delete $legacySvcName 2>&1 | Out-String).Trim()
  $legacyDelRc = $LASTEXITCODE
  Write-Host "Legacy sc delete exit code: $legacyDelRc  ($legacyDelOut)"

  # 3) Remove legacy registry: Parameters values and subkey, BootStatus, service key, HKLM\SOFTWARE\ZstdPoc.
  if (Test-Path -LiteralPath $legacyParPath) {
    foreach ($vn in @('StoreCapMB', 'VspfCapPages', 'LZ4Only', 'MaxStoreSizeMB', 'MaxStorePagefilePages', 'UseOriginalLz4', 'KeepInRam')) {
      Remove-ItemProperty -Path $legacyParPath -Name $vn -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath $legacyParPath -Recurse -Force -ErrorAction SilentlyContinue
  }
  Remove-ItemProperty -Path $legacyRegBase -Name BootStatus -Force -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath $legacyRegBase -Recurse -Force -ErrorAction SilentlyContinue
  Remove-ItemProperty -Path $legacySwKey -Name Status -Force -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath $legacySwKey -Recurse -Force -ErrorAction SilentlyContinue

  # 4) Remove legacy driver file(s). Occupied ones are renamed inside drivers\ to .prev.<random>.sys
  #    and scheduled for reboot deletion on the .prev path ONLY (never on legacy original .sys name).
  $legacyFileStates += (Remove-DriverImageFile -Path $legacyDst -PrevPrefix 'zstdpoc')
  foreach ($f in @(Get-ChildItem -LiteralPath $dstDir -Filter 'zstdpoc.prev.*.sys' -File -ErrorAction SilentlyContinue)) {
    $legacyFileStates += (Remove-DriverImageFile -Path $f.FullName -PrevPrefix 'zstdpoc')
  }
}
$ErrorActionPreference = $prevEapLeg
# === END legacy migration block ===

$targetLocked = $false
try {
  Copy-Item -LiteralPath $Driver -Destination $dst -Force -ErrorAction Stop
} catch {
  # Confirm that the TARGET ($dst) itself is occupied - never guess from the exception alone
  # (a locked source file also raises 0x80070020, and disk-full/ACL errors must never move $dst).
  # A write-open of $dst with FileShare.None only fails with 0x80070020/0x800704C8 when $dst is in use.
  if (Test-Path -LiteralPath $dst -PathType Leaf) {
    try {
      $fsProbe = [System.IO.File]::Open($dst, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
      $fsProbe.Close()
      $fsProbe.Dispose()
    } catch {
      if (Test-FileLockError $_.Exception) { $targetLocked = $true }
    }
  }
  if (-not $targetLocked) { throw }
}
if ($targetLocked) {
  $oldHashBefore = (Get-FileHash -LiteralPath $dst -Algorithm SHA256 -ErrorAction Stop).Hash
  # Rename inside the same drivers directory (same NTFS volume -> rename works on loaded images,
  # no cross-volume copy, nothing left in TEMP). The running driver keeps executing from memory.
  $oldImg = Join-Path $dstDir ('zstdmem.prev.' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.sys')
  Move-Item -LiteralPath $dst -Destination $oldImg -Force -ErrorAction Stop
  try {
    Copy-Item -LiteralPath $Driver -Destination $dst -Force -ErrorAction Stop
  } catch {
    $innerCopyMsg = $_.Exception.Message
    try {
      # Remove any partial new file first: PS 5.1 Move-Item -Force does NOT overwrite an existing file.
      if (Test-Path -LiteralPath $dst) { Remove-Item -LiteralPath $dst -Force -ErrorAction Stop }
      Move-Item -LiteralPath $oldImg -Destination $dst -Force -ErrorAction Stop
      $restoredHash = (Get-FileHash -LiteralPath $dst -Algorithm SHA256 -ErrorAction Stop).Hash
      if ($restoredHash -ne $oldHashBefore) { throw "restored hash $restoredHash != original $oldHashBefore" }
    } catch {
      throw "New driver copy to $dst failed ($innerCopyMsg) and restoring the previous image from $oldImg to $dst also failed: $($_.Exception.Message). Previous driver image is preserved at $oldImg."
    }
    throw "New driver copy to $dst failed ($innerCopyMsg); previous driver image was renamed back to $dst (no file left in TEMP or under .prev)."
  }
  # New file is in place: schedule reboot deletion of the renamed old image (no TEMP residue).
  [uint32]$win32 = 0
  $delOk = [ZpMoveFile]::ScheduleDeleteOnReboot($oldImg, [ref]$win32)
  if (-not $delOk) {
    Remove-Item -LiteralPath $oldImg -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $oldImg) {
      throw "New driver copied to $dst, but MoveFileEx reboot deletion of $oldImg failed (Win32 error $win32) and immediate delete also failed. Remove $oldImg manually."
    }
    Write-Warning "MoveFileEx reboot-delete scheduling failed (Win32 error $win32); removed previous image $oldImg immediately instead."
  } else {
    Write-Warning "Previous driver image was locked: renamed in place to $oldImg and scheduled for deletion at next reboot via MoveFileEx (old driver stays in memory until reboot)."
  }
}
$svc = 'HKLM:\SYSTEM\CurrentControlSet\Services\zstdmem'
# Register with SCM if SCM does not know the service yet. If an uninstall just deleted a running
# zstdmem service without rebooting, SCM returns ERROR_SERVICE_MARKED_FOR_DELETE (1072) until the
# next reboot; in that specific case write the boot-start registry entry directly (kernel boot-start
# loader reads the registry at boot) and warn that a reboot clears the stale SCM record.
$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
& sc.exe query zstdmem 2>&1 | Out-Null
$svcKnownToScm = ($LASTEXITCODE -eq 0)
$scCreateRc = 0
$scCreateOut = ''
if (-not $svcKnownToScm) {
  $scCreateOut = (& sc.exe create zstdmem type= kernel start= demand binPath= $dst 2>&1 | Out-String)
  $scCreateRc = $LASTEXITCODE
}
$ErrorActionPreference = $prevEap
$scmDeletePendingFallback = $false
if (-not $svcKnownToScm -and $scCreateRc -ne 0) {
  $scOutLower = $scCreateOut.ToLowerInvariant()
  if ($scCreateRc -eq 1072 -or $scOutLower -match '1072' -or $scOutLower -match 'marked for delete' -or $scCreateOut -match '标记为删除') {
    $scmDeletePendingFallback = $true
    Write-Warning "SCM reports zstdmem is marked for deletion (exit $scCreateRc) until reboot; writing boot-start registry key directly (loads on next boot)."
  } else {
    throw "sc.exe create zstdmem failed (exit $scCreateRc): $($scCreateOut.Trim())"
  }
}
if (-not (Test-Path $svc)) { New-Item -Path $svc -Force | Out-Null }
Set-ItemProperty $svc -Name Type -Value 1 -Type DWord
Set-ItemProperty $svc -Name ErrorControl -Value 1 -Type DWord
Set-ItemProperty $svc -Name ImagePath -Value '\SystemRoot\System32\drivers\zstdmem.sys' -Type ExpandString
Set-ItemProperty $svc -Name Start -Value 0 -Type DWord
if (-not $scmDeletePendingFallback) {
  $ErrorActionPreference = 'Continue'
  & sc.exe query zstdmem 2>&1 | Out-Null
  $scPostQueryRc = $LASTEXITCODE
  $ErrorActionPreference = $prevEap
  if ($scPostQueryRc -ne 0) { throw "service zstdmem is not visible to SCM after registration (sc query exit $scPostQueryRc)" }
}
# Remove stale BootStatus from an earlier install and all legacy parameter names so the new
# build never inherits old settings (UseOriginalLz4 and KeepInRam are current parameters and are left alone).
Remove-ItemProperty -Path $svc -Name BootStatus -Force -ErrorAction SilentlyContinue
$parKey = "$svc\Parameters"
if (-not (Test-Path $parKey)) { New-Item -Path $parKey -Force | Out-Null }
foreach ($legacy in @('StoreCapMB', 'VspfCapPages', 'LZ4Only')) {
  Remove-ItemProperty -Path $parKey -Name $legacy -Force -ErrorAction SilentlyContinue
}
& (Join-Path $PSScriptRoot 'patch_sizes.ps1') -RamMB $RamMB | Out-Host
if ($legacyMigrated) {
  # Restore user's preserved UseOriginalLz4 and KeepInRam into the new zstdmem Parameters key.
  if (-not (Test-Path $parKey)) { New-Item -Path $parKey -Force | Out-Null }
  if ($null -ne $savedUOL) {
    Set-ItemProperty -Path $parKey -Name UseOriginalLz4 -Value ([uint32]$savedUOL) -Type DWord -Force
  }
  if ($null -ne $savedKIR) {
    Set-ItemProperty -Path $parKey -Name KeepInRam -Value ([uint32]$savedKIR) -Type DWord -Force
  }
  $uolDisp = $(if ($null -ne $savedUOL) { [string][int]$savedUOL } else { 'absent' })
  $kirDisp = $(if ($null -ne $savedKIR) { [string][int]$savedKIR } else { 'absent' })
  Write-Host "Legacy migration parameter preservation: UseOriginalLz4=$uolDisp KeepInRam=$kirDisp (written to $parKey)"
  Write-Host "Legacy file cleanup states: $($legacyFileStates -join '; ')"
  Write-Warning 'REBOOT REQUIRED: legacy installation migrated. You MUST reboot before using the new driver; the previous kernel remains patched in memory until reboot.'
  Write-Host 'REBOOT REQUIRED: reboot now. After reboot only zstdmem loads (zstdmemctl.exe shows live stats).'
  Write-Host "migration_summary: legacy_migrated=1 UseOriginalLz4_preserved=$uolDisp KeepInRam_preserved=$kirDisp REBOOT_REQUIRED=1"
}
if ($script:drvImageCleanupFailed) {
  throw 'Driver file cleanup failed for an occupied image (see warnings above). Nothing was scheduled for deletion under an original driver file name.'
}
"installed: $dst  (Start=0, ImagePath=\SystemRoot\System32\drivers\zstdmem.sys, MaxStoreSizeMB/MaxStorePagefilePages written, legacy parameter values cleaned). Reboot, then run zstdmemctl.exe (default mode normal; 'zstdmemctl.exe mode keep-in-ram' switches trim mode without rewriting .text)."
