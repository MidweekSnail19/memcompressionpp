# zstdpoc uninstall (run as Administrator)
#
# NOTE: the driver has no DriverUnload routine (DriverUnload = NULL) on purpose - unloading it
# while compressed-store pages still reference the zstd code would bugcheck (0x12B).  Therefore
# 'sc stop zstdpoc' does NOT unload the running driver; the kernel stays patched until the next
# reboot.  This script removes the service/files/parameters; reboot afterwards to restore an
# unpatched kernel.
sc.exe stop zstdpoc 2>$null | Out-Null
sc.exe delete zstdpoc 2>$null | Out-Null
Remove-Item (Join-Path $env:SystemRoot 'System32\drivers\zstdpoc.sys') -Force -ErrorAction SilentlyContinue
Remove-Item 'HKLM:\SYSTEM\CurrentControlSet\Services\zstdpoc\Parameters' -Recurse -Force -ErrorAction SilentlyContinue
Write-Host 'service removed; the driver stays loaded until reboot (DriverUnload is NULL).'
Write-Host 'Reboot to restore an unpatched kernel. Optional: bcdedit /set testsigning off'
