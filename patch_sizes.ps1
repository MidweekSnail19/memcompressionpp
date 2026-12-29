<#
  patch_sizes.ps1 - dynamically size the two storage-backed limits of the zstdpoc driver.

  The driver reads these two DWORDs from
      HKLM\SYSTEM\CurrentControlSet\Services\zstdpoc\Parameters
  at boot (DriverEntry) and falls back to its compiled defaults when absent:
      StoreCapMB     per-process keyed store size in MB      (default 0x20000 = 131072 MB = 128 GB)
      VspfCapPages   Virtual Store Paging File cap in pages  (default 0x400000 = 4M pages = 16 GB)

  Both limits are backed by metadata whose size grows with the limit, so this script derives
  them from the machine's RAM instead of using one fixed number everywhere:
      StoreCapMB    = clamp(max(128 GB, 16 x RAM), 1 TB)      -> region pointer table = StoreCapMB*8 regions * 8 B = MB*64 B
      VspfCapPages  = round_up_1GB(max(16 GB, 4 x RAM))       -> VSPF free-space bitmap  = pages/8 B
  The count clamp / validation immediate are derived inside the driver: clamp = StoreCapMB*8, check = clamp-1.

  Memory cost of the lifted StoreCapMB: the region pointer table lives in non-paged pool
  (the store's SmAllocEx calls ExAllocatePool2 with POOL_FLAG_NON_PAGED = 0x40, tag 'SmSt').
  Per store (one compressed store per process), the table is StoreCapMB * 8 pointers x 8 bytes:
      128 GB (default) -> 1,048,576 regions ->  8 MB   non-paged
      512 GB (32 GB RAM, 16x)  -> 4,194,304 regions -> 32 MB non-paged
      1 TB   (>=64 GB RAM, cap) -> 8,388,608 regions -> 64 MB non-paged
  On a 32 GB+ machine the default StoreCapMB therefore reserves 32-64 MB of non-paged pool per
  started store; lower StoreCapMB or pass -StoreCapMB explicitly if that is too much.
#>
param(
  [int]$RamMB = 0,
  [int]$StoreCapMB = 0,
  [long]$VspfCapPages = 0
)
$ErrorActionPreference = 'Stop'
$key = 'HKLM:\SYSTEM\CurrentControlSet\Services\zstdpoc\Parameters'
if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }

if ($RamMB -le 0) { $RamMB = [int]((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1MB) }

if ($StoreCapMB -le 0) {
  $v = [long]$RamMB * 16
  if ($v -lt 131072) { $v = 131072 }          # floor 128 GB
  if ($v -gt 1048576) { $v = 1048576 }        # cap 1 TB (region table 64 MB per started store)
  $StoreCapMB = [int]$v
}
if ($VspfCapPages -le 0) {
  $maxVspf = [long]4294967294                 # 0xFFFFFFFE pages (~16 TB) - PowerShell parses 0xFFFFFFFE as Int32 -2, so use decimal
  $ramPages = [long]$RamMB * 256              # MB -> 4 KB pages
  $v = $ramPages * 4
  if ($v -lt [long]4194304) { $v = [long]4194304 }        # floor 16 GB (0x400000 pages)
  $v = [long]([Math]::Ceiling($v / 262144) * 262144)      # round up to 1 GB steps (0x40000 pages)
  if ($v -gt $maxVspf) { $v = $maxVspf }                  # 32-bit ceiling (~16 TB)
  $VspfCapPages = $v
}
# The driver stores both as 32-bit DWORDs (StoreCapMB <= 0x100000, VspfCapPages <= 0xFFFFFFFE):
# cast explicitly to [uint32] so values above Int32.MaxValue are not rejected by the DWord conversion.
if ($StoreCapMB -lt 256 -or $StoreCapMB -gt 1048576) { throw "StoreCapMB out of range (256..1048576): $StoreCapMB" }
if ($VspfCapPages -lt 262144 -or $VspfCapPages -gt 4294967294) { throw "VspfCapPages out of range (262144..4294967294): $VspfCapPages" }
Set-ItemProperty $key -Name StoreCapMB   -Value ([uint32]$StoreCapMB)    -Type DWord
Set-ItemProperty $key -Name VspfCapPages -Value ([uint32]$VspfCapPages)  -Type DWord

$count = [long]$StoreCapMB * 8
$vspfGB = $VspfCapPages * 4 / 1048576
"RAM MB            : $RamMB"
"StoreCapMB        : $StoreCapMB MB  (count = $count regions x 128 KB = $([Math]::Round($count*128/1048576,1)) GB, region table = $([Math]::Round($count*8/1MB,1)) MB non-paged per store)"
"VspfCapPages      : $VspfCapPages pages = $([Math]::Round($vspfGB,1)) GB  (bitmap ~ $([Math]::Round($VspfCapPages/8/1MB,2)) MB)"
"written to        : $key"
