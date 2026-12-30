# Third-party components

This repository does not vendor third-party source code; `build.sh` compiles against
sources you fetch yourself.

| component | version | license | used as |
|---|---|---|---|
| [zstd](https://github.com/facebook/zstd) | 1.6.0 | BSD-3-Clause OR GPL-2.0 (dual) | static library linked into `zstdmem.sys` |
| [Zydis](https://github.com/zyantific/zydis) | 4.x (with zycore) | MIT | static library linked into `zstdmem.sys` (decoder only) |

If you redistribute a built `zstdmem.sys`, include the zstd BSD-3-Clause notice
(and the Zydis MIT notice) as required by those licenses.
