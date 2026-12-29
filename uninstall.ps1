# zstdpoc uninstall (run as Administrator)
sc.exe stop zstdpoc 2>$null | Out-Null
sc.exe delete zstdpoc 2>$null | Out-Null
Remove-Item (Join-Path $env:SystemRoot 'System32\drivers\zstdpoc.sys') -Force -ErrorAction SilentlyContinue
Remove-Item 'HKLM:\SYSTEM\CurrentControlSet\Services\zstdpoc\Parameters' -Recurse -Force -ErrorAction SilentlyContinue
Write-Host 'service removed. Reboot to restore an unpatched kernel. Optional: bcdedit /set testsigning off'
