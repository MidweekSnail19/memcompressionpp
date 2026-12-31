# offset_finder — 离线内核位置与偏移查找工具（纯用户态）

`offset_finder` 是一个只在 Windows 用户态离线分析 `ntoskrnl.exe` 命令行小工具，用于核对
MemCompression++（`zstdmem`）内核驱动打补丁/挂钩所需要的位置、结构偏移、立即数与代码填充洞。

> **重要边界声明（必读）**
> - **“工具判支持”不等于“驱动已支持”。** 驱动在 `DriverEntry` 首先按 CodeView RSDS
>   `GUID + Age`（`g_rsds_want`）核验内核版本，写死只认 `10.0.26100.10248`
>   （`21A72870-B43D-E2BD-731D-CBDAA3A5643F`，Age `1`）；任何其它内核即使 `offset_finder`
>   判“支持”，**驱动也会返回 `status=KERNEL_BUILD_MISMATCH` 并拒绝做任何修改**。
> - **任何内核适配都必须先在专用测试 VM 中验证**（测试签名、关闭 Secure Boot 与 PatchGuard，
>   确认快照可用后再加载）。本工具的“支持”只表示在当前规则下，所检查的指令形态、参数准备、
>   基线指纹、驱动写死常量约束与本地 PDB 复核之间没有发现不一致，不构成在真机加载的保证。

## 1. 安全边界与离线保证

- **只在用户态读取普通文件**：不加载任何驱动、不调用内核调试接口、不执行 `ntoskrnl.exe` 的任何代码
  （只按 PE 节映射到内存作为只读字节缓冲区），不访问 VM 或来宾系统，不修改输入文件。
- **PDB 严格离线**：DbgHelp 仅以 `SymInitializeW(..., fInvadeProcess=FALSE)` 加载本地 `--pdb-dir`
  目录中的 PDB。`--pdb-dir` 参数中只要出现 `srv*`（符号服务器路径前缀）即被**拒绝**，工具自身
  不会发起任何网络请求。微软符号缓存/下载若需要，请用户在工具之外自行提前准备好对应版本的
  `ntkrnlmp.pdb`。
- **进程低优先级**：工具启动第一行调用 `SetPriorityClass(..., BELOW_NORMAL_PRIORITY_CLASS)`。
- **隐私与仓库整洁**：源码、构建脚本、文档中不含个人用户名或本机路径；Zydis 路径、构建目录一律通过
  环境变量传入。工具不提交 `ntoskrnl.exe`、PDB 或任何微软文件（测试脚本中的 PE 变异样本只写入系统
  临时目录并在测试结束时自动删除）。

## 2. 编译方法

依赖：Zydis v4 源码树（含 `dependencies/zycore`）和 MinGW-w64 `gcc`（使用系统 `dbghelp.dll`/`-ldbghelp`）。
不需要联网拉取子模块。

```bash
export ZYDIS_DIR=/path/to/Zydis
export BUILD_DIR=/path/to/build/out
export CC=gcc                  # 可选，默认 gcc

# 方式一：build.sh
./build.sh
# 产物：$BUILD_DIR/offset_finder.exe

# 方式二：make
make -f Makefile ZYDIS_DIR="$ZYDIS_DIR" BUILD_DIR="$BUILD_DIR"
```

编译参数固定包含 `-O2 -Wall -Wextra -Werror -DZYCORE_STATIC_BUILD -DZYDIS_STATIC_BUILD`，
要求零警告通过。

## 3. 命令行参数、三种运行模式与退出码

```
offset_finder.exe --pe <ntoskrnl.exe> --pdb-dir <本地PDB目录> --json-out <结果.json>
                  [--label <版本标签>] [--profile-out <导出.profile>] [--baseline-profile <基线.profile>]
```

| 模式 `evaluation_mode` | 命令行组合 | `verdict` | `supported` | 说明 |
|---|---|---|---|---|
| `baseline_generation` | 传了 `--profile-out`，**不传** `--baseline-profile` | **`仅生成基线，未判定`** | **`false`** | 仅把当前映像推导出的参数准备指纹与容量常量导出为 `OF_PROFILE_V2` 基线文件，**本趟不做“支持”判定** |
| `evaluation` | **传了** `--baseline-profile` | **`支持`** 或 **`不支持`** | `true` 或 `false` | 对 `--baseline-profile` 做严格格式与完整性校验并逐槽比对；基线缺失、读取失败、内容不完整/损坏、或任何必检项不通过，一律判 **`不支持`** |
| `evaluation` | 既不传 `--baseline-profile` 也不传 `--profile-out` | **`不支持`** | **`false`** | 没有基线可比对，一律判 **`不支持`**（`baseline_profile.error` 写明“未提供 --baseline-profile 参数”） |

退出码约定：
- **`0`**：分析正常完成并成功写出 JSON（`verdict` 可以是 `支持`、`仅生成基线，未判定` 或 `不支持`）。
  脚本调用方**必须读取 JSON 的 `supported` / `verdict` 字段**，不能只看退出码。
- **`2`**：命令行参数错误、输入 PE 无效或无法加载、写 profile 或写 JSON 文件失败。
- 典型基线自举两趟流程：
  ```bash
  # 趟 1：生成基线（输出 verdict 必为“仅生成基线，未判定”）
  offset_finder.exe --pe /cache/10248/ntoskrnl.exe --pdb-dir /cache/10248 \
    --profile-out /tmp/baseline.profile --json-out /tmp/pass1.json --label 10.0.26100.10248

  # 趟 2：携带基线 profile 正式判定
  offset_finder.exe --pe /cache/10248/ntoskrnl.exe --pdb-dir /cache/10248 \
    --baseline-profile /tmp/baseline.profile --json-out /tmp/baseline.json --label 10.0.26100.10248

  # 其它版本必须使用同一个基线 profile 做比对
  offset_finder.exe --pe /cache/10068/ntoskrnl.exe --pdb-dir /cache/10068 \
    --baseline-profile /tmp/baseline.profile --json-out /tmp/other.json --label 10.0.26100.10068
  ```

## 4. 基线 profile 格式与严格完整性校验（`OF_PROFILE_V2`）

profile 为 UTF-8 制表符分隔纯文本，严格结构如下：
1. 首行：`OF_PROFILE_V2`（`V1` 或未知版本号一律拒绝）；
2. 第 2 行：`cap\t<大写HEX>\t1\t1`（容量常量值与 found/unique 标志，恰好 1 行）；
3. 6 个调用点各 9 行（共 54 行）：1 行 `s\t<i>\tdstcap\t<0或1>\t<槽位或-1>` 加 8 行
   `s\t<i>\tslot\t<s>\t<槽位canonical指纹>`（每个 `i=0..5`、`s=0..7` 必须恰好出现一次，不得缺失或重复）；
4. 最后一行（尾标记）：`end\tOF_PROFILE_V2\t55`（55 为 1+54 行负载行数）。

`validate_profile_completeness` 校验全部满足才认为 `baseline_profile.valid = true`：
- 非空行总数恰好 **57**（1 头 + 55 负载 + 1 尾）；
- 尾标记精确为 `end\tOF_PROFILE_V2\t55` 且其后无其它非空白内容；
- 压缩调用点（`i = 0, 1, 4, 5`）的 `dstcap` 必须为 `flag=1` 且槽位在 `4..7`；解压调用点（`i = 2, 3`）
  必须为 `flag=0, slot=-1`；
- 每个 `slot` 的 canonical 字符串非空、含 `;entry=` 与 `;callstop=`、且不含 `NO_SITE`/`NO_CFG`/`NO_FUNC`；
- 不含多余/未知行、重复行、超长行或内嵌 NUL 字节；不允许把 `cap` 写成 `found=0` 或 `unique=0` 导出空基线。

以下损坏在负面测试中均已实测判 `不支持`：篡改任一槽位文本（即使 profile 本身结构合法，`valid=true`
也会因槽位比对不一致判 `不支持`）、改 `cap` 值（如 `F90` 改为 `1000`）、截断最后两行、删掉某一行同时
保留原尾标记、把文件头改成 `OF_PROFILE_V1`、写入含 NUL 的二进制垃圾。

## 5. 输出 JSON 字段与整体判定规则

顶层关键字段：
- `verdict` / `supported` / `evaluation_mode` / `baseline_profile`（`provided`、`valid`、`error`）；
- `driver_rsds_whitelist_match`（布尔值）：当前 PE 的 RSDS 20 字节（GUID + Age）是否等于驱动写死的
  `g_rsds_want`（`.10248` 为 `true`；`.10068`、`.1742` 均为 `false`）。它如实提示驱动是否会在
  RSDS 门禁处拒绝加载，不参与工具偏移查找层面的 `overall_supported` 计算；
- `items[]`：共 **29** 项（原 28 项 + 新增 `IDX_CAVE_TS`），其中非辅助**必检项 27 项**（原 26 项 + 新增 `cave_ts`），
  附加参考项（`auxiliary=true`）2 项（`aux_SmpGetProcessPartition_fn`、`aux_PartitionObject_off`，只报告不进整体门槛）。
  每项含 `value`、`found`、`unique`、`section_ok`、`pdb_value`、`pdb_found`、`pdb_unique`、
  `consistent`、`status`、`ok`、`source`、`pdb_source`；
- `compress_capacity`：容量常量推导值（基线 `0xF90`）、`found/unique` 与完整溯源链文本；
- `param_prep_checks[6]`：每个调用点 8 个参数槽的到达定义指纹、与基线比对结果 `param_prep_consistent`
  以及不匹配原因 `param_diff`；
- `driver_hard_checks[]` 与 `driver_hard_checks_ok`：第 6 节逐项列出的全部驱动硬约束核对记录
  （`passed`、`expected`、`actual`、`detail`、`src_ref`）。

`items[i].status` 取值：
- `一致`：Zydis 唯一命中 + PDB 独立来源唯一命中且数值相等（`cave` / `cave_ts` 的 PDB 侧为符号表与
  `.pdata` 边界佐证，见 `pdb_source` 的如实说明）；
- `仅单一来源`：仅 2 个私有结构偏移 `SmPartition_offset`（`0x18`）与 `SmPartition_store_size_off`（`0x8B4`）。
  微软公开 PDB 不含对应私有分区类型成员（已检查 10 个候选私有类型名均不存在），因此 `single_source_only=true`，
  要求 Zydis 主规则唯一且满足驱动写死值硬核对；
- `找不到` / `不唯一` / `驱动硬约束或节驻留不符` / `PDB侧未找到` / `PDB侧不唯一` / `不一致`：该项 `ok=false`。

**判 `支持` 必须同时满足**：
1. `evaluation` 模式且 `baseline_profile.valid == true`；
2. PDB 成功加载且通过严格 RSDS 身份核验（`SymType == SymPdb`、`PdbSig70` GUID 与 `PdbAge` 与 PE
   CodeView `RSDS` 完全一致、`PdbUnmatched == 0`）；
3. 全部 **27 个非辅助必检项** `ok == true`（含 `cave_ts`；`site` 项还要求 `param_prep_consistent == true`）；
4. 压缩容量常量（驱动注释中的 `0xF90`）由双角色交集唯一推导出来，且与基线 profile 的 `cap` 精确相等；
5. `driver_hard_checks_ok == true`（全部驱动硬约束核对通过）。

任何一项找不到、不唯一、两边不一致、违反驱动写死字节/寄存器/立即数/偏移约束、或缺少有效基线 profile，
工具都判 **`不支持`**，不猜测、不放宽。

## 6. 驱动写死依赖 vs 工具核对对照表（`src/zstdmem.c`）

下表逐项列出驱动在 `src/zstdmem.c` 中写死的字节序列、寄存器、立即数或偏移，以及本工具如何核对它们
（对应代码在 `of_rules.c` 的 `run_driver_hard_assumptions()` 和三个共享形状匹配函数中）：

| 项目 | 驱动源码位置 | 驱动写死 / 硬编码内容 | 之前工具的放宽点 | 现在工具的强制核对 |
|---|---|---|---|---|
| RSDS 白名单 | `91-95`, `744-767` (`g_rsds_want`) | 20 字节 GUID+Age 固定为 `.10248`（`70 28 A7 21 ... 01 00 00 00`）；不匹配直接 `KERNEL_BUILD_MISMATCH` 返回失败 | 只比对 PE 与 PDB 的 RSDS 互相同，没报告与驱动 `g_rsds_want` 的关系 | JSON 顶层输出 `driver_rsds_whitelist_match` 并在 README/汇报中明确提示；该项是驱动加载门槛而非偏移查找门槛 |
| `site[0..5]` 调用点字节 | `820-822`, `1386-1391` (`zp_patch_hook`) | 覆写 `site` 处 **5 字节**为 `E8 rel32`（`E9` 仅用于 `r_ts`）；写入前校验原字节 `site[0]==0xE8` 且 `site+5+old == expect_rva` | 已核对 Zydis `site` 调用 `fn`，未单独核对不跨页 | 必须位于 `.text`、5 字节长 `E8 rel32`、不跨 4KB 页（`(rva&0xFFF) <= 0xFFB`） |
| `site` / `fn` 定位唯一性 | `870-891` (`find_caller`), `926-935` (`find_site`), `1289-1305` | 在 `.text` 找 `p_fast`/`p_dictc`/`p_dictd`/`p_hc`/`p_hcp` 字节特征作为目标函数，再要求调用它且紧跟 `pre_*` 字节前缀的 `E8` **唯一**（`n==1`） | 工具只用自己的 Zydis 语义模板找 `fn`/`site`，不验证驱动的 `pre_*`/`p_*` 原算法是否指向同一位置 | **完整复刻驱动 `find_site` / `find_caller`（含 `pre_*` 唯一匹配）** 独立计算 6 个 `site` 与 6 个 `fn`，要求与工具 Zydis 结果 **逐一相等**，否则该项 `section_ok=0` |
| 解压双点相邻关系 | `1305-1313` | `site_decompress = site_decompress_dict_prefix + 12`，且要求 `site_decompress_dict_prefix+5` 起 7 字节精确为 `EB 0A 48 89 44 24 20`，`+12` 处为 `0xE8`，`fn_decompress` 由 `q+13` 的 rel32 解出 | 工具用 Zydis 模板和 `jmp` 目标做结构核对，未直接核对精确字节 | 按驱动 `q[5..16]` 原始字节序列与 rel32 精确模拟，结果 `ds[2]`、`df[2]` 必须与 Zydis 一致且满足 `ds[2]==ds[3]+12` |
| 容量常量 `0xF90` | `318-326`, `338-393` (`if (cap > 0xF90) cap = 0xF90`) | 4 个压缩 wrapper 都把目标容量 `dstCap` 上限截断在 `0xF90`（3984） | 已做双角色交集推导并与基线 `cap` 比对 | 保留并收紧：基线无 `cap` 或 `cap` 记录损坏、`cap != 基线 cap` 一律 `不支持` |
| `r_clamp` 位置与指令字节 | `1196,1208`（写 `r_clamp+1` 的 4 字节）、`1329`（`s_clamp`）、`1340`（Zydis 解码检查）、`1358`（`PAGE` 节检查） | 原指令必须是 5 字节 `MOV r32, imm32`（`B9` = `mov ecx`），imm 在 `r_clamp+1` 且原值 `== 0x40000`；`s_clamp` 首命中即 `r_clamp`；**必须在 `PAGE` 节**（驱动只锁 `PAGE`） | 形状匹配只约束 `len==5 MOV r32,imm`，未限定无 REX `B8+r` 编码（如 `41 B8` 长 6 字节 imm 在 `+2` 会被写歪），也未核对 `imm==0x40000` 与 `s_clamp` 首命中 | 强制核对：位于 `PAGE` 节、首字节 `0xB8..0xBF` 且指令长 5、原 imm32 `== 0x40000`、且驱动 `zp_sig(s_clamp)` 模拟首命中等于工具 `r_clamp` |
| `r_chk` 位置与指令字节 | `1197,1212-1213`（写 `r_chk+3` 的 4 字节 `nv-1`）、`1330`（`s_cmp`）、`1342`、`1359` | `r_chk` 指向 2 字节 `DEC`（`FF C8`），`r_chk+2` 必须是 5 字节 `CMP`（`3D` = `cmp eax, imm32`），imm 在 `r_chk+3` 且原值 `== 0x3FFFF`（满足 `imm_chk+1 == imm_clamp`）；**必须在 `.text` 节** | `of_match_rchk_shape` 只查 `DEC len=2` 和 `CMP len=5`，未排除 `41 FF C0` / `41 3D` 等带 REX 的 3/6 字节编码（导致 imm 不在 `r_chk+3`），也未在主侧核对 `0x3FFFF` | 强制核对：位于 `.text`、首字节 `0xFF` 且 `r_chk[2] == 0x3D`、`DEC` 长 2 且 `CMP` 长 5、原 imm `== 0x3FFFF` 且 `kimm + 1 == r_clamp_imm`、`zp_sig(s_cmp)` 模拟首命中等于工具 `r_chk` |
| **`r_vspf` 覆写目标寄存器** | `1201-1206,1217`（`nv7 = {0xB8, imm32..., 0x90, 0x90}`）、`1331`（`s_vspf`）、`1344`、`1360` | **在 `r_vspf` 处固定覆写 7 字节 `B8 imm32 90 90`（即 `mov eax, imm32`）**，因此原指令目标寄存器**必须是 `RAX`**，且指令长度必须恰为 **7 字节**（覆写覆盖原 REX 前缀），位于 **`.text` 节** | 原形状匹配只写“7 字节 `MOV r64, [rbase+disp]`”，若目标是 `r11` 等其它 64 位寄存器，覆写 `mov eax,...` 会改错寄存器并残留对原寄存器的后续引用，导致严重逻辑/内存错误 | **`of_match_vspf_shape` 形状匹配后由 `run_driver_hard_assumptions` 严格核对并回写 `section_ok`**：首指令 `MOV` 长度恰 7、宽度 64、目标寄存器必须为 `RAX`（`ZYDIS_REGISTER_RAX`），机器码必须精确 `48 8B` 且 `ModRM.reg == 0`，后续下一条指令必须正好在 `r_vspf+7`，位于 `.text`；并核对 `zp_sig(s_vspf)` 首命中一致。目标非 `RAX` 一律 `不支持` |
| **`r_ts` 入口前 5 字节** | `966`（`p_orig = {0x48,0x89,0x5C,0x24,0x10}`）、`979`、`1323`（`s_trim`）、`1346`、`1361`、`1466-1474` | **trim 跳板 `orig` 标签固定重放 5 字节 `48 89 5C 24 10`（`mov [rsp+0x10], rbx`）**，随后跳回 `r_ts+5`；入口 `r_ts` 覆写 5 字节 `E9 rel32`（`jmp cave_ts`） | 原 `r_ts` 模板第一条 `MOV [rsp+imm], reg` 把寄存器与栈槽位移都通配了，若入口是 `mov [rsp+0x18], rbp` 等其它形式，跳板仍重放 `rbx` 会破坏原栈帧保存 | **`r_ts` 候选过滤强制要求入口前 5 字节逐字节等于 `48 89 5C 24 10` 且为单条 5B 指令、位于 `.text`**；`find_r_ts_and_ws` 先套语义模板再按这 5 字节硬过滤，要求过滤后唯一，否则 `不支持`；并核对 `zp_sig(s_trim)` 首命中一致 |
| `PspSystemPartition` | `1078`（`g_nt + 0xFC7EE0`）、`1350` | **驱动根本不使用工具算出的 `PspSystemPartition` 值**，而是写死解引用 `g_nt + 0xFC7EE0` 读取 8 字节全局指针 | 工具只要求 Zydis 找到的全局符号地址与 PDB 一致，哪怕它是 `0xFC4E98`（如 `.1742`）也会标 `一致` | 要求工具算出的 `PspSystemPartition` **必须精确等于 `0xFC7EE0`**，且落在非可执行映射数据节内、8 字节可读；否则 `不支持` |
| `SmPartition` 偏移 | `1078`, `1351`（`psp + 0x18`） | 写死偏移 **`0x18`** | 只比对 Zydis 与单一来源一致性 | **必须精确等于 `0x18`**，否则 `不支持`（保持 PDB 侧“仅单一来源”如实标注） |
| `+0x8B4` store size 偏移 | `1079`, `1199`, `1221-1222`（`smp + 0x8B4`） | 写死偏移 **`0x8B4`**（4 字节 `ULONG`，单位 MB） | 只比对 Zydis 与单一来源一致性 | **必须精确等于 `0x8B4`**，否则 `不支持`（保持 PDB 侧“仅单一来源”如实标注） |
| `WorkingSetType` 偏移与掩码 | `962`（`p0 = {0xF6,0x81,0xB8,0x00,0x00,0x00,0x0F}` 即 `test byte [rcx+0xB8], 0xF`）、`970` | 跳板写死访问 `[rcx + 0xB8]` 并测试掩码 **`0x0F`**（`rcx` 为 `m`） | 从 `r_ts` 指令读出 `disp`/`mask` 后只检查 PDB 一致，若结构偏移或位宽变为 `0xB8`/`0x1F` 或别的值工具也报支持 | **`WorkingSetType_offset` 必须精确 `== 0xB8` 且 `WorkingSetType_mask` 必须精确 `== 0x0F`**，否则 `不支持` |
| `MemCompression` 偏移与掩码（相对 `m`） | `963`（`p1 = {0x8B,0x81,0xFC,0x01,0x00,0x00, 0xA9,0x00,0x00,0x00,0x40}` 即 `mov eax,[rcx+0x1FC]` / `test eax,0x40000000`）、`972` | 跳板写死访问 `[rcx + 0x1FC]`（`rcx` 为 `m`）并测试 **`0x40000000`**（`EPROCESS.Flags3` bit 30） | 通过 `D_mc - m_base` 计算 `rel_m` 后只检查 Zydis/PDB 一致 | **`MemCompression_offset_rel_m` 必须精确 `== 0x1FC` 且 `MemCompression_mask` 必须精确 `== 0x40000000`**；另外核对 `m_base_offset_rel_eprocess + MC_rel_m == MC_offset_rel_eprocess` 结构自洽（自洽失败拉低整体 `driver_hard_checks_ok`） |
| `m_base` / `MemCompression` 相对 EPROCESS 偏移 | 跳板未直接用绝对 EPROCESS 偏移（跳板用 `m` 相对值） | 驱动不直接补丁这些值，仅作文档与交叉验证参考 | 原有 Zydis + PDB UDT 链比对 | 保留 Zydis 与 PDB UDT 双重一致核对 + 上方 `m_base + rel_m == rel_eprocess` 自洽核对（不强求 `m_base` 等于某写死常数，避免误伤不影响跳板的变动） |
| **`cave`（第一段）** | `869`（`find_cave(96)` 从 `g_text_start` 找首个 `>=96B` `0xCC`）、`1320`、`1354`、`1411-1419`（写 96B，6 个 16B 槽各放 `48 B8 imm64 FF E0`） | `.text` 内从 `.text` 起点开始的第一段连续 `>=96` 字节 `0xCC` 填充洞；`g_any_hook_written==0` 失败路径会恢复这 96B | 只检查在 `.text` 和长度 `>=96`，未查 `.pdata` | 必须位于 `.text`、连续 `>=96B` `0xCC`、**不与任何 `.pdata` `RUNTIME_FUNCTION` 重叠**，PDB 侧同时要求区间内无 PDB 公共符号地址 |
| **`cave_ts`（第二段独立空位）** | `1264`（`cave_ts` 变量）、`1325`（`cave_ts = find_cave_from(0x6CF2F7, 96)`）、`1354`（`cave_ts < cave + 96 && cave_ts + 96 > cave` 拒绝）、`1465-1467`（写 69B 跳板） | 驱动从 **`0x6CF2F7`** 起在 `.text` 找第一段连续 `>=96B` 的 `0xCC` 作为 `cave_ts`，并要求不与第一段 `cave` 重叠 | 之前工具**根本没有 `cave_ts` 项**，完全不核对第二段洞 | **新增非辅助必检项 `IDX_CAVE_TS`**：严格按驱动 `find_cave_from(0x6CF2F7, 96)` 定位（与驱动实际写入地址一致），且要求位于 `.text`、连续 `>=96B` `0xCC`、与第一段 `cave` 的 `[cave, cave+96)` 不重叠、**且不与任何 `.pdata` `RUNTIME_FUNCTION` 重叠**（比驱动多一层 `.pdata` 保护），PDB 侧也做同样边界佐证 |

### 关于 `cave_ts` 定位规则的特别说明

在基线 `.10248` 的 `.text` 里，一共有 **4 段**连续长度 `>=96` 的 `0xCC` 区域：
1. `0x6C4F95`（107 字节）—— 这是 `cave`（驱动 `find_cave(96)` 的第一段，写 6 个 codec 跳转桩）；
2. `0x6CEE95`（107 字节）—— 位于 `0x6CF2F7` 之前；
3. `0x6CF297`（105 字节）—— 从 `0x6CF2F7` 起继续累计的连续 `0xCC` 只有 9 字节就遇到非 `0xCC` 代码，凑不够 96；
4. `0x6CFB8A`（118 字节）—— 从 `0x6CF2F7` 往后扫描遇到的第一段满足 `>=96` 的 `0xCC`，即**驱动 `find_cave_from(0x6CF2F7, 96)` 实际返回并写入 69 字节跳板的地址**。

`cave_ts` 是驱动变量名（`cave` 对应第一段主洞，`cave_ts` 对应驱动实际选用的第二段独立洞），工具与驱动保持
同一取值规则（即驱动真正打补丁的位置），再额外加上“不与第一段 `cave` 重叠、不与任何 `.pdata` 函数重叠”
的严格核对，保证工具报告的地址就是驱动真正会写跳板的地址。

## 7. Zydis 主来源原理（不写死随版本变化的操作数）

### 7.1 CFG 真实指令起点位图 `g_valid`

工具只用 `.pdata` 中 `RUNTIME_FUNCTION` 的起始地址作为种子做控制流图（CFG）递归下降解码，并在可执行节内
补充全量 `0xE8` 直接调用目标的 CFG 遍历（以及 `0xCC` 填充之后的函数叶子入口恢复），建立 `g_valid[rva]`
指令起点位图。所有扫描循环只遍历 `g_valid[r]==1` 的真实指令起点，并用 Zydis 精确解码核对指令长度，
不会把指令中间的操作数立即数字节误当成下一条指令开头。

### 7.2 语义模板与参数准备指纹

- **6 个 codec 入口模板**（`fn[0..5]`）：用助记符序列、操作数宽度与类型（寄存器/内存/立即数）、寄存器角色
  依赖关系定位 `.pdata` 函数入口，栈帧大小、结构体内部位移、跳转目标通配；再由唯一 `fn` 枚举全可执行节
  直接 `E8` 调用点唯一确定 `site`。
- **参数准备 `compute_slot_prep`**：对每个 `site` 前的 8 个槽（`rcx, rdx, r8, r9` 及
  `[rsp+0x20..0x38]`）做 CFG 逆向 BFS 到达定义分析（支持帧指针归一化，如把 `[r11-0x58]` 还原为
  `[rsp+0x20]`），将每条到达路径的指令形式归一为 `<mn>:w<width>:<src>`，distinct 排序拼接为
  `canonical` 指纹，再与基线 profile 精确字符串比对。`;entry=1` 表示路径一直回溯到外层函数入口（未在内层
  改写该参数），`;callstop=1` 表示被中间 `CALL` 截断（易失寄存器不再追过调用）。
- **压缩容量常量**：对 `SmStoreCompressBuffer` 全部直接调用点的 `r9d`（第 4 参）做 CFG 逆向 BFS 收集
  立即数来源集合 A（其中包含主分支 `0xF90` 和另一分支 `0x2000`），再收集同一 `.pdata` 函数内 `call` 之后
  对输出字节数做无符号上限比较的 `CMP r32, imm` + `JBE/JNBE` 立即数集合 B，取交集 `A ∩ B`（不硬编码数值，
  基线交集唯一为 `0xF90`）。

## 8. PDB 独立来源方法与“仅单一来源”

PDB 侧由 `of_pdb.c` 用 DbgHelp 离线加载，先严格验证 `SymType == SymPdb`、GUID、`Age` 与 `PdbUnmatched == 0`。
各项 PDB 来源如实分为以下几类：

| 类别 | 项目 | PDB 侧方法 |
|---|---|---|
| 精确符号名 | 6 `fn`（精确名 `LZ4_compress_fast_extState_fastReset`、`RtlLz4CompressDictPrefix`、`RtlLz4Decompress`、`RtlLz4DecompressDict`、`RtlLz4HCCompress`、`RtlLz4HCCompressDictPrefix`）、`PspSystemPartition`、`MiTrimOrAgeWorkingSet`（`r_ts`） | `SymEnumSymbolsW` 收集全部符号后做区分大小写 `strcmp` 精确匹配（`count == 1`），函数项还要求 `RVA` 等于 `.pdata` `BeginAddress` |
| 符号目标调用点 | 6 `site` | 用 PDB 独立得到的 `fn_pdb[i]` 扫直接 `E8` 调用点（唯一），并用 `SymFromAddrW` 验证其所在函数符号名为 `SmStoreCompressBuffer`（0/1/4/5）或 `SmStoreDecompressBuffer`（2/3） |
| PDB 区间限定 Zydis 匹配 | `r_clamp`（在 `SmpDirtyStoreCreate` 区间内）、`r_chk`（在 `*SmStStart*` 子串匹配的唯一符号区间内，且 CMP imm+1 == PDB 区间 r_clamp imm）、`r_vspf`（在 `MiStoreExtendVirtualPagefile` 区间内） | 函数区间来自 PDB 符号名与 `.pdata` 边界，区间内用共享的指令形状函数独立匹配，区间值与主来源独立计算 |
| PDB UDT 结构体字段 | `WorkingSetType_offset`/`mask`（`_MMSUPPORT_FULL.Instance.Flags.WorkingSetType`）、`MemCompression_offset_rel_eprocess`/`mask`/`rel_m`（`_EPROCESS.MemoryCompressionProcess` 位域与 `.Vm` 基址）、`m_base_offset_rel_eprocess`（`_EPROCESS.Vm`）、`aux_PartitionObject_off` | `SymEnumTypesW` 取 UDT 类型 ID 后调用 `TI_GET_OFFSET`/`TI_GET_CHILDRENCOUNT`/`TI_FINDCHILDREN`/`TI_GET_LENGTH`/`TI_GET_BITPOSITION`（严格区分位域与非位域，位域要求宽度 1..64） |
| PDB 符号/边界佐证（非符号直算） | `cave`、`cave_ts` | 公开 PDB 没有 code-cave 符号，工具**不谎称由 PDB 符号直接算出洞地址**；而是用 PDB 符号表和 `.pdata` `RUNTIME_FUNCTION` 区间证明目标区间是一段不与任何函数或公共符号重叠的独立 `0xCC` 填充区，并在 `pdb_source` 中明确写明该佐证方式 |
| 仅单一来源 | `SmPartition_offset`、`SmPartition_store_size_off` | 微软公开 PDB 不含对应私有分区结构定义（检查了 10 个候选私有类型名），明确标 `pdb_found=false`、`pdb_source` 写明“仅单一来源” |

## 9. 负面测试（自包含脚本 `tests/test_negative.py`）

`tests/test_negative.py` 是纯 Python 3 标准库脚本，只在系统临时目录（或 `--work-dir` 指定的仓库外目录）
生成被修改的 PE/profile 副本，测试结束自动删除（`--keep-work` 可保留调试，但请勿放入 Git 仓库目录）。
它使用 `subprocess.run(..., creationflags=CREATE_NO_WINDOW)` 调用工具，自身不弹窗、不联网、不碰驱动或 VM。

运行方法：

```bash
python tools/offset_finder/tests/test_negative.py \
  --exe /path/to/offset_finder.exe \
  --baseline-pe /path/to/baseline/ntoskrnl.exe \
  --baseline-pdb-dir /path/to/baseline/pdb_dir
# 退出码 0 表示全部通过；任何一项未按预期拒绝都会返回非 0 并打印 FAIL 项
```

覆盖的测试用例（共 16 项）：

| # | 测试项 | 变异方式 | 预期结果（实测均 PASS） |
|---|---|---|---|
| 0a | 纯生成基线模式标识 | `--profile-out` 不带 `--baseline-profile` | `verdict="仅生成基线，未判定"`、`supported=false` |
| 0b | 正向自检 | 用刚生成的基线跑原封未动的基线 PE | `verdict="支持"`、`non_aux_ok=27/27` |
| 1a | **换寄存器（RAX → RDX）** | 把 `r_vspf` 处 ModRM 字节（`r_vspf+2`）从 `0x81` 改为 `0x82`（目标寄存器 `rax` → `rdx`） | 必须判 `不支持`，`r_vspf.ok=false` |
| 1b | **换寄存器（RAX → R8）** | 把 `r_vspf` 处 REX 前缀 `0x48` 改为 `0x4C`（REX.W + REX.R，`mov r8, [rcx+...]`，仍为 7 字节） | 必须判 `不支持`，`r_vspf.ok=false` |
| 2 | **改 `r_ts` 入口字节** | 把入口第 5 字节 `0x10` 改为 `0x18`（`mov [rsp+0x10],rbx` → `mov [rsp+0x18],rbx`，其余函数体不变） | 必须判 `不支持`，`r_ts.ok=false` |
| 3a | **缺第二段空位 `cave_ts`** | 保留第一段 `cave` 的 `0xCC`，把 `0x6CF2F7` 之后 `.text` 内所有 `0xCC` 改为 `0x90` | 必须判 `不支持`，`cave_ts.found=false`、`cave.found=true` |
| 3b | **`cave_ts` 与 `.pdata` 重叠** | 在 `0x6CF2F7` 之后某 `.pdata` 函数内部涂出 96 字节 `0xCC` 并抹掉更前面的候选段 | 必须判 `不支持`，`cave_ts.section_ok=false` |
| 4a | **缺基线（完全不带参数）** | 不传 `--baseline-profile` 也不传 `--profile-out` | 必须判 `不支持` |
| 4b | **缺基线（文件不存在）** | 指向不存在的 profile 路径（读取失败） | 必须判 `不支持`，`baseline_profile.valid=false` |
| 5a | **损坏基线（篡改槽位）** | 把 `s\t0\tslot\t0\t` 的值加上 `TAMPERED_` 前缀（行数格式仍合法） | 必须判 `不支持`，`prep[0].param_prep_consistent=false` |
| 5b | **损坏基线（截断）** | 删掉最后 2 行（含尾标记） | 必须判 `不支持`，`baseline_profile.valid=false` |
| 5c | **损坏基线（缺行但保留假尾标记）** | 删除 1 行槽位但保留 `end\tOF_PROFILE_V2\t55` | 必须判 `不支持`（行数 56 ≠ 57） |
| 5d | **损坏基线（旧/错文件头）** | 把首行改为 `OF_PROFILE_V1` | 必须判 `不支持` |
| 5e | **损坏基线（改容量常量）** | 把 `cap\tF90\t1\t1` 改为 `cap\t1000\t1\t1` | 必须判 `不支持` |
| 5f | **损坏基线（二进制垃圾）** | 写入含 NUL 字节的二进制垃圾 | 必须判 `不支持` |
| 加 | `r_clamp` 立即数篡改 | 把 `r_clamp+1` 的 `0x40000` 改成 `0x80000` | 必须判 `不支持`（驱动 `ABORT_DEC` 同款检查） |

## 10. 三版本重跑结果对比（实测）

基线 `10.0.26100.10248` 生成 `baseline.profile`（趟 1 `verdict="仅生成基线，未判定"`），趟 2 及两个其它版本
全部使用同一个 `--baseline-profile` 判定：

| 内核版本 | 修改前判定 | 修改后判定 | 必检项通过数 | 参数准备通过数 | 驱动硬核对通过数 | `driver_rsds_whitelist_match` | `cave` | `cave_ts` |
|---|---|---|---|---|---|---|---|---|
| `10.0.26100.10248`（基线） | `支持`（26/26） | **`支持`** | **27/27** | 6/6 | **37/37** | `true` | `0x6C4F95` | **`0x6CFB8A`** |
| `10.0.26100.10068` | `支持`（26/26） | **`支持`** | **27/27** | 6/6 | **37/37** | **`false`** | `0x6C4905` | **`0x6CF58A`** |
| `10.0.26100.1742` | `不支持`（9/26） | **`不支持`** | **7/27** | 0/6 | 9/37 | `false` | `0x687E95` | **`0x0`（找不到）** |

逐项变化说明：
- **`10.0.26100.10248`（基线）**：判 `支持` 保持不变；新增 `cave_ts = 0x6CFB8A`（与 PDB 边界佐证一致），
  原有的 `r_vspf`（`0x4F6B88`，`mov rax,[rcx+0x41C8]`）、`r_ts`（`0x2BA760`，前 5 字节 `48 89 5C 24 10`）、
  各偏移与跳板常量本来就满足驱动写死约束，故全部照旧通过。
- **`10.0.26100.10068`**：工具仍判 `支持`（`cave_ts = 0x6CF58A` 新通过），因为它的代码布局只是基线的轻微
  位移，`r_vspf` 仍是写 `RAX` 的 7 字节 `MOV`、`r_ts` 前 5 字节仍是 `48 89 5C 24 10`、`PspSystemPartition` 仍是
  `0xFC7EE0`、`s_*` 与 `p_*`/`pre_*` 特征仍一致。**但它的 `driver_rsds_whitelist_match` 为 `false`**
  （RSDS GUID `d9499da3-4cf9-30a1-ae6c-5b9b7d5bb9fb` age 1 不在驱动 `g_rsds_want` 白名单里），
  所以**驱动在 `.10068` 上依然会拒绝加载**——这就是“工具判支持不等于驱动已支持”的直接实例。该工具结果
  未加入驱动。
- **`10.0.26100.1742`**：整体仍判 `不支持`，但非辅助通过项从旧版 **9/26 变为 7/27**（分子分母都变）：
  - 新增必检项 `cave_ts` **找不到**：`.1742` 的 `.text` 在 `0x6C44B1` 结束，全部 3 段 `>=96B` `0xCC` 空位
    （`0x687E95`、`0x688297`、`0x688B8A`）都在 `0x6CF2F7` 之前，驱动写死的 `find_cave_from(0x6CF2F7, 96)`
    也会返回 `NULL`（驱动会报 `ABORT_CAVE`）；
  - 原 `r_chk` 从 `一致` 变为 `驱动硬约束或节驻留不符`：Zydis 与 PDB 虽在 `0x5C6A38` 找到了同形结构，
    但驱动写死的 `s_cmp` 字节特征在该版本**找不到首命中**（`zp_sig(s_cmp)=0`），驱动的 `r_chk` 实际为 0；
  - 原 `PspSystemPartition` 从 `一致` 变为 `驱动硬约束或节驻留不符`：该版本真实的 `PspSystemPartition` 在
    `0xFC4E98`（Zydis 与 PDB 一致），但驱动写死读 `0xFC7EE0`（相差 `0x2012` 字节），强行加载会读错内存；
  - 其余原有失败项（6 `site`、6 `fn`、`r_ts`、`WorkingSetType_offset`/`mask`、`MemCompression_offset_rel_m`、`m_base` 等）
    与之前一致仍为 `找不到`；另外派生自洽项 `m_base + rel_m == rel_eprocess` 因 `m_base` 找不到未通过。
