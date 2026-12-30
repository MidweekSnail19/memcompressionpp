# offset_finder — 离线内核位置与偏移查找工具（纯用户态）

`offset_finder` 是一个纯用户态离线分析工具：输入一个 `ntoskrnl.exe` 文件路径和一个本地 PDB 目录，找出内存压缩 store 驱动定位所需的全部函数调用点、补丁位置与结构体字段偏移/位掩码，给出 Zydis 指令主来源与微软 PDB 独立来源的双边结果，并对任何缺失、不唯一或两边不一致的项给出整体判定 **`不支持`**（绝不猜测取值）。

## 1. 安全边界与离线保证

- **只在用户态离线分析静态文件**：
  - 不加载驱动、不创建设备句柄、不读写内核内存、不调用 `LoadLibrary` 加载 `ntoskrnl.exe`、绝不执行任何内核代码字节，也完全不访问或操作任何虚拟机。
  - PE 映像由 `of_load_pe` 按节映射到进程私有的 `VirtualAlloc`/`calloc` 数据缓冲区 `g_img`（索引为 RVA），只作为字节数据被 Zydis 解码。
  - 传给 DbgHelp 的模块内存同样是一份私有数据拷贝，PDB 文件只从命令行给定的本地目录读取。
- **运行时不联网**：
  - 工具不会向微软符号服务器发起任何下载。若要把某版本 `ntkrnlmp.pdb` 准备到本地，需要用户事先通过微软符号服务器按该 `ntoskrnl.exe` 的 CodeView RSDS GUID + Age 自行下载，并把下载到的 `ntkrnlmp.pdb` 放在 `--pdb-dir` 指定的本地目录下。
  - DbgHelp 初始化 `SymInitializeW(hp, wdir, FALSE)` 只把 `--pdb-dir` 作为搜索目录（不含 `srv*` 符号服务器语法）；程序还会**主动拒绝**包含 `srv*`（不区分大小写）的 `--pdb-dir` 参数，从机制上杜绝联网回退。
  - 进程启动第一件事即调用 `SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS)`，保持较低 CPU 调度优先级。

## 2. 编译方法

依赖：支持 C11 的 MinGW-w64 `gcc`（Windows x86-64）、Windows SDK / mingw `dbghelp` 库（`-ldbghelp`），以及本地已有的 **Zydis v4** 源码目录（工具静态编译所需 Zydis/Zycore `.c` 文件，不依赖动态库）。

路径一律通过环境变量或 make 变量指定，仓库内不包含任何个人路径：

```bash
# 方式一：build.sh
export ZYDIS_DIR="<你的 Zydis v4 源码目录>"
export BUILD_DIR="<仓库外构建输出目录>"   # 可选，默认 ./build
./tools/offset_finder/build.sh            # 产物写到 $BUILD_DIR/offset_finder.exe

# 方式二：make
make -C tools/offset_finder ZYDIS_DIR="<你的 Zydis v4 源码目录>" BUILD_DIR="<输出目录>"
```

编译选项固定为 `-O2 -Wall -Wextra -Werror -DZYCORE_STATIC_BUILD -DZYDIS_STATIC_BUILD`，链接 `-ldbghelp`。构建产物（`.exe`）不应放进 Git 仓库跟踪范围。

## 3. 命令行参数与退出码

```bash
offset_finder.exe \
  --pe <path-to-ntoskrnl.exe> \
  --pdb-dir <local-dir-containing-ntkrnlmp.pdb> \
  --json-out <result.json> \
  [--label <version-label>] \
  [--profile-out <out.profile>] \
  [--baseline-profile <baseline.profile>]
```

| 参数 | 说明 |
|---|---|
| `--pe` | 输入的 `ntoskrnl.exe` 文件路径（只读）。 |
| `--pdb-dir` | 包含匹配 `ntkrnlmp.pdb` 的本地目录（不允许带 `srv*`）。 |
| `--json-out` | 结果 JSON 输出路径（UTF-8）。JSON 中只记录 `ntoskrnl.exe` / `ntkrnlmp.pdb` 的**文件名（basename）**，不写完整本机路径。 |
| `--label` | 报告标签（一般填版本号，如 `10.0.26100.10248`），仅用于展示。 |
| `--profile-out` | 导出本次算出的 6 个调用点参数准备指纹与压缩容量常量到 `.profile` 文件（行文本、Tab 分隔）。 |
| `--baseline-profile` | 读入基线 `.profile` 文件，逐项精确比对参数准备指纹与 `0xF90` 容量常量。 |

**退出码约定**（与整体判定结果解耦，便于批量收集其它版本试跑结果）：

- `0`：分析流程已执行完成且结果 JSON 已成功写出。此时 `verdict` 可能是 `"支持"`，也可能是 `"不支持"`，以 JSON 内字段为准。
- `2`：命令行参数缺失/未知、输入文件不是有效 x86-64 PE、PE 映射失败或输出文件写入失败。PDB 加载失败、RSDS 不匹配不会返回 `2`，而是写入 JSON（`pdb.error` 或各项 `pdb_source` 说明原因）并判 `verdict = "不支持"`。

## 4. 输出 JSON 结构与判定规则

顶层主要字段：

- `verdict`（`"支持"` / `"不支持"`）、`supported`（布尔）、`verdict_reasons`（不通过原因汇总）。
- `pe`：PE TimeDateStamp、SizeOfImage、ImageBase、RSDS GUID（紧凑大写 hex）、RSDS 原始 20 字节 hex、RSDS Age、`.pdata` 函数数。
- `pdb`：`loaded`、`verified`（`SymType == SymPdb` 且 `PdbSig70 == PE RSDS GUID` 且 `PdbAge == PE RSDS Age` 且 `PdbUnmatched == 0`）、`pdb_sig70`、`pdb_age`、`pdb_unmatched`、`pdb_name_base`、`total_symbols`、`error`。
- `compress_capacity`：从指令立即数推导出的压缩容量常量（基线 `0xF90` = 3984）、`found`、`unique` 与完整数据流溯源/上限校验证据链 `provenance_trace`。
- `items`：每个位置/偏移一项，包含：
  - `key`、`label`、`value` / `value_hex`、`found`、`unique`、`candidate_count`（支持该结论的指令位置数或匹配候选数）、`section_ok`（所在节驻留期望是否满足）；
  - `single_source_only`（是否为 PDB 无记录的私有结构字段）、`auxiliary`（附加交叉印证项，不纳入整体门槛）；
  - `source`（Zydis 主来源文字说明与指令证据）、`pdb_value` / `pdb_value_hex`、`pdb_found`、`pdb_unique`、`pdb_source`（PDB 侧来源方法类型与证据，如实说明是符号直接定位、PDB 函数范围内匹配、UDT 字段类型信息还是边界佐证）；
  - `consistent`（是否一致）、`status`（状态中文标签）、`ok`（该项是否通过）。
- `param_prep_checks`：6 个调用点各自的 8 个参数槽到达定义指纹（`canonical` 用于比较、`pretty` 便于人工阅读）、`dstcap_slot_idx`/`dstcap_from_r9d`、`param_prep_consistent`、`param_diff` 与调用点前约 12 条指令的证据文本 `evidence`。

**逐项 `status` 取值与判定规则**：

1. Zydis 主来源 `!found` → `status = "找不到"`；`!unique` → `"不唯一"`；`section_ok == 0` → `"节驻留或结构校验不符"`（包含解压双调用相邻 `JMP`/`MOV`/`CALL` 结构交叉校验不通过的情况）。以上均 `consistent = 0`、`ok = 0`。
2. 私有结构字段项（`single_source_only == 1`，仅 `SmPartition_offset` 和 `SmPartition_store_size_off` 两项）：公开 PDB 不导出对应私有结构体字段（工具会实际枚举 PDB 类型记录核实并在 `pdb_source` 写明）。当 Zydis 主来源 `found && unique && section_ok` 时，`consistent = 1`、`status = "仅单一来源"`、`ok = 1`；若主来源找不到或不唯一，同样判 `不支持`。它们会在结果中显著区别于双源一致的项（`status` 与 `single_source_only` 字段同时标明）。
3. 其余非 `auxiliary` 项要求 PDB 独立来源 `pdb_found && pdb_unique` 且 `value == pdb_value`：
   - PDB 未找到 → `status = "PDB侧未找到"`；
   - PDB 侧不唯一 → `status = "PDB侧不唯一"`；
   - 两边数值不等 → `status = "不一致"`；
   - 满足全部条件 → `consistent = 1`、`status = "一致"`、`ok = 1`（`cave` 走 PDB 符号表与 `.pdata` 函数边界独立佐证模式，`pdb_source` 明确写明 PDB 没有 cave 符号）。
4. 6 个调用点（`site_*`）的 `ok` 除上述值一致外，还必须满足对应 `param_prep_consistent == 1`（8 个参数槽与基线 profile 一致 + 4 个压缩调用点的容量常量 `0xF90` 与基线一致且自身唯一）。
5. `auxiliary == true` 的 2 个交叉印证附加项（`aux_SmpGetProcessPartition_fn`、`aux_PartitionObject_off`）照常输出 `value`/`pdb_value`/`status`/`ok`，但不参与整体判定门槛。
6. 任一非 `auxiliary` 项 `ok == 0`、任一 `param_prep_consistent == 0` 或 PDB 身份核验未通过 → `overall_supported = 0`、`verdict = "不支持"`，并在 `verdict_reasons` 逐条列出原因。**任何情况下不取候选均值、不选“最像”的值、不写死基线答案兜底。**

## 5. 参数准备指纹与 `.profile` 两趟自举用法

驱动的 6 个 codec 包装函数（`src/zstdmem.c`）依赖调用点的参数准备方式一致。工具对每个 `site` 用所在 `.pdata` 函数的 CFG 做逐参数槽逆向到达定义（reaching definitions）分析，分析 8 个参数槽：4 个寄存器（`rcx`、`rdx`、`r8`、`r9`）和 4 个栈参数槽（call 点处 `rsp+0x20`、`rsp+0x28`、`rsp+0x30`、`rsp+0x38`，即 `arg5`..`arg8`）：

- 栈地址统一换算为相对 call 点前 `rsp` 的有符号偏移，并通过逐节点跟踪 `rsp`/`rbp`/`r11` 等帧指针偏移，使 `mov [r11-0x58], r9d` 与 `mov [rsp+0x20], r9d` 这类等价写法归一化为同一槽位与来源。
- 每个槽位的指纹 `canonical` 由规范化到达定义集合排序拼接（`mnemonic:width:来源`），来源区分为 `zero`、`imm=0x...`（32 位写入掩码到 32 位）、`reg=<寄存器>`、`stkoff=<相对 call rsp 偏移>`、`lea_stk`、`mem[<base>]`、`lea[<base>]`、`mem_glob` 等，并追加 `;entry=<是否可达函数入口未写> ;callstop=<是否遇 call 截断>`。寄存器大小写、帧布局偏移、结构体内部字段位移均被归一化或通配，只保留调用约定相关的参数来源与位置差异。

`.profile` 格式（纯 ASCII、Tab 分隔）：

```
OF_PROFILE_V1
cap	<F90十六进制(不带0x)>	<found 0/1>	<unique 0/1>
s	<0..5>	dstcap	<dstcap_from_r9d 0/1>	<dstcap_slot_idx>
s	<0..5>	slot	<0..7>	<canonical 字符串>
...（每个 site 8 行 slot）
```

推荐两趟流程：

1. **趟 1（生成基线指纹）**：对基线 `10.0.26100.10248` 加 `--profile-out baseline.profile` 导出指纹。此时未提供 `--baseline-profile`，各 `param_prep_consistent` 采用结构自检（site 唯一且 8 槽均可分析、压缩点 `dstCap` 槽来自 `r9d` 且容量常量唯一）。
2. **趟 2（统一对照基线正式比对）**：对基线以及所有其它试跑版本，全部传入同一个 `--baseline-profile baseline.profile` 运行，逐项精确比较指纹与容量常量。工具源码中不硬编码任何基线数值答案，基线期望值断言由外部测试脚本完成。

## 6. Zydis 主来源原理（不写死随版本变化的操作数）

### 6.1 CFG 真实指令起点位图 `g_valid`

整段线性 `cur += len` 扫描会撞进函数内嵌跳转表而错位，且只扫 `.text` 会漏掉 `PAGE` 等可执行节中的调用。本工具：

1. 解析 PE `.pdata` 的 `RUNTIME_FUNCTION`（去重排序），对每个函数区间 `[BeginAddress, EndAddress)` 做递归下降 CFG 遍历，跟随 `COND_BR` 目标与 fall-through、`JMP` 目标，遇 `RET`/`JMP`/`INT3`/`HLT`/`UD2` 停止（跳转目标必须落在合法区间内）。
2. 再以连续 `>=2` 个 `0xCC` 之后的代码块作为补充种子遍历叶子小块，得到全可执行节的有效指令起点位图 `g_valid[rva]`。
3. `of_next_ins` / `of_prev_ins` 只在 `g_valid` 指令起点之间衔接；查找对目标函数 `fn` 的直接调用时，先用字节 `0xE8 + rel32` 预筛，再要求 `g_valid[p]` 且 Zydis 在 `p` 精确解码出长度 5 的 `CALL`（覆盖全部 `IMAGE_SCN_MEM_EXECUTE` 节）。

### 6.2 语义模板与操作数直读

所有偏移、掩码、RVA 均从匹配到的指令操作数中读取（`mem.disp.value`、`imm.value.u`、`of_abs_target` 等）。匹配模板只约束助记符、操作数类型（寄存器/内存/立即数）、位宽与寄存器数据流角色绑定；**栈帧大小、结构体内部偏移立即数、常量立即数、`call/jcc` 相对目标全部通配**。

非循环推导 DAG（每一步只依赖已确定的更前步骤）：

1. **6 个 codec 目标函数 `fn[0..5]`**（索引顺序与 `src/zstdmem.c` 的 `g_hk[0..5]` 一致）：
   - `[0]` `LZ4_compress_fast_extState_fastReset`（入口 `mov rax,rsp` home-space 保存序列）
   - `[1]` `RtlLz4CompressDictPrefix`
   - `[2]` `RtlLz4Decompress`
   - `[3]` `RtlLz4DecompressDict`（驱动里符号/注释记作 dict-prefix 解压包装对应目标）
   - `[4]` `RtlLz4HCCompress`
   - `[5]` `RtlLz4HCCompressDictPrefix`
   各自入口语义模板在全部 `.pdata` 函数入口中匹配（基线要求候选数恰为 1）得到 `fn[i]`。
2. **6 个 codec 调用点 `site[i]`**：扫描全可执行节中对 `fn[i]` 的直接 `E8` 调用点，要求恰为 1 个且位于 `.text`。另外对解压对 `[3]`/`[2]` 独立验证相邻控制流结构：`site[3]` 后紧跟 `JMP` → 一条 `mov [rsp+d], reg` → `site[2]`，且 `JMP` 目标 == `site[2]` 之后的下一条指令、`site[2]` 的调用目标等于独立模板查到的 `fn[2]`（不写死 `12` 字节偏移或 `EB 0A`）。`site` 与 `fn` 的 PDB 核对也独立按 PDB 函数符号重新计算。
3. **`r_clamp`**：5 字节 `MOV r32,imm32` + `CMP r64,r64`（含同寄存器）+ `CMOVNB r64,r64` + `XOR r32`，`imm` 从 `MOV` 立即数操作数读出（基线 `0x40000`），要求全可执行段唯一且在 `PAGE` 节（`strcmp` 精确匹配节名 `"PAGE"`，避免误配 `PAGEVRFD`）。
4. **`r_chk`**：2 字节 `DEC r32`（`r_chk` 指向 `DEC` 本身，驱动写 `r_chk+3`）+ 5 字节 `CMP r32,imm`（`r_chk+2`）+ `Jcc`，要求 `imm + 1 == r_clamp` 的 `imm`（基线 `0x3FFFF + 1 == 0x40000`），位于 `.text`。
5. **`r_vspf`**：10 步数据流模板（7 字节 `MOV r64,[rbase+disp]` + `MOV r32,[rbase+disp2]` + `ADD` + `AND` + `CMP` + `CMOVBE` + `CMP r32,r32` + `Jcc` + `CMP dword [rbase+disp3],imm` + `Jcc`），位移与立即数全通配，位于 `.text`。
6. **`r_ts` 与 `WorkingSetType` 偏移/掩码**：匹配 `MiTrimOrAgeWorkingSet` 入口约 20 步寄存器编排模板（home-space 保存 + 7 `PUSH` + `SUB rsp` + `[rcx+disp]` 标志装载 → `shr`/`cmp` 分支 → `test` 低 8 位掩码分支）。`r_ts` 取入口地址；`WorkingSetType_offset` 从 `[rcx+disp]` 指令的 `mem.disp` 读出，`WorkingSetType_mask` 从 `TEST` 指令 `imm` 读出。
7. **`SmPartition` 指针偏移（`d_smp`）与 `+0x8B4` 容量偏移（`D_cap`）**：
   - `F_dirty` = 包含 `r_clamp` 的 `.pdata` 函数（`SmpDirtyStoreCreate`）。
   - 在 `F_dirty` 全部调用点内回溯，匹配 `call F_getpart` → 在 `RAX` 未覆写时 `MOV rCapReg32, [RAX+D_cap]` → `TEST rCapReg` → 在 `call F_dirty` 前最后以 `mov edx/rdx, rCapReg` 把该值作为第 2 参数（跨 `CALL` 跟踪易失性寄存器截断）的传参序列。要求收集到的所有不同 `(F_getpart, D_cap)` 组合中 `F_getpart` 唯一且 `D_cap` 唯一（`D_cap` 从指令位移读出）。
   - 验证 `F_getpart` 函数体恰为 3 条指令叶函数：`MOV rTmp64, [RCX+d1]` → `MOV rax64, [rTmp64+d_smp]` → `RET`。从第二条 `MOV` 读 `d_smp`，第一条读 `d1`（分区对象指针在 `EPROCESS` 的偏移，作为附加项 `aux_PartitionObject_off`）。
8. **`PspSystemPartition` 全局 RVA**：Rule A 两级链式解引用：`MOV rG64, [RIP+disp]`（`G` 位于非可执行节）→ 限定条数内 `MOV rS64, [rG+d_smp]`（`d_smp` 取上面推得的偏移）→ `rS` 未覆写前访问 `[rS+D_cap]` 或 `[rS+(D_cap-4)]` 的 32 位字段。要求不同 `G` 值数量恰为 1（允许有多处指令引用同一个 `G` 相互印证）。
9. **`MemCompression` 标志相对 `EPROCESS` 偏移（`D_mc`）与掩码（`M_mc`）**：在 `F_getpart` 全部直接调用点前后各 160 条真实 `g_valid` 指令范围内，筛选非栈基址（排除 `RSP`/`RBP`/`R11`/`R12`）32 位单比特 `TEST [reg+disp], imm`（`disp > 0x100`，`imm` 为 2 的幂）。按不同 `(disp, mask)` 组合统计，要求组合数恰为 1。
10. **`m`（工作集结构）相对 `EPROCESS` 基址偏移 `m_base` 与 `MemCompression` 相对 `m` 偏移**：扫描 `LEA rM, [rEP + D]` → 随后以 `MOV RCX, rM` 把 `rM` 作为第一参数 → `CALL` 到访问 `[RCX + disp_ws]`（`disp_ws` 为已推导的 `WorkingSetType` 偏移）的工作集处理函数，且外层函数中以 `rEP` 访问过 `D_mc` 或 `d1` 字段（确认 `rEP` 是 `EPROCESS` 指针）。要求不同 `D` 值恰为 1 得 `m_base`；`MemCompression_offset_rel_m = D_mc - m_base`（附加项 `m_base_offset_rel_eprocess` 直接输出 `m_base` 供核对）。
11. **`cave`**：`.text` 节 `[VA, VA+vsize)` 内首个连续 `>= 96` 个 `0xCC` 的填充段起始 RVA，与驱动 `find_cave(96)` 规则定义一致（首匹配规则本身唯一确定，不随机挑选其它洞）。

## 7. PDB 独立来源方法与“仅单一来源”如实说明

所有 PDB 核查在确认 `PdbSig70 == PE RSDS GUID`、`PdbAge == RSDS Age`、`PdbUnmatched == 0`、`SymType == SymPdb` 之后才执行。PDB 侧**不读取** Zydis 主来源推导出的数值作为输入（`site` 用 PDB 自己的 `fn` 符号地址找调用点，`r_chk` 用 PDB 自己区间找到的 `r_clamp` 立即数做 `imm+1` 核对）。各来源方法类型在 `pdb_source` 中如实写明：

| 项目 | PDB 侧方法类型 | 说明 |
|---|---|---|
| `fn[0..5]` | PDB 公共函数符号精确名 | 精确 `strcmp` 查 `LZ4_compress_fast_extState_fastReset`、`RtlLz4CompressDictPrefix`、`RtlLz4Decompress`、`RtlLz4DecompressDict`、`RtlLz4HCCompress`、`RtlLz4HCCompressDictPrefix`（要求命中数 = 1），并核对地址恰为 `.pdata` `BeginAddress`。 |
| `site[0..5]` | PDB 函数符号目标地址 + `E8` 调用点扫描 + `SymFromAddrW` enclosing 符号核对 | 目标地址来自 PDB 的 `fn` 符号，调用点必须在 `SmStoreCompressBuffer` 或 `SmStoreDecompressBuffer` 内且唯一。 |
| `PspSystemPartition` | PDB 全局数据符号精确名 | 直接 `strcmp` 精确匹配。 |
| `r_ts` | PDB 函数符号精确名 `MiTrimOrAgeWorkingSet` | 直接 `strcmp` 精确匹配。 |
| `r_clamp` | PDB 函数符号 `SmpDirtyStoreCreate` 限定 `.pdata` 区间 + 区间内独立 Zydis 匹配 | 区间边界来自 PDB 符号，不是 Zydis 全镜像结果；`pdb_source` 如实写明这一点。 |
| `r_chk` | PDB `*SmStStart*` 符号（`SMKM_STORE<SM_TRAITS>::SmStStart`）限定 `.pdata` 区间 + 区间内独立匹配 | 精确名 `SmStStart` 不存在，故按子串匹配并要求符号数 = 1；`CMP` 立即数与 PDB 侧 `r_clamp` 立即数满足 `imm+1` 关系。 |
| `r_vspf` | PDB 函数符号 `MiStoreExtendVirtualPagefile` 限定 `.pdata` 区间 + 区间内独立匹配 | 同上。 |
| `WorkingSetType_offset` / `WorkingSetType_mask` | PDB UDT 字段偏移与位域属性（不读任何指令） | `_MMSUPPORT_FULL.Instance` → `_MMSUPPORT_INSTANCE.Flags` → `_MMSUPPORT_FLAGS.WorkingSetType`（位域用 `TI_GET_LENGTH` 有效返回且位宽 >0 判定，掩码 `((1<<bits)-1)<<bitpos`）。 |
| `m_base_offset_rel_eprocess`、`MemCompression_offset_rel_eprocess`、`MemCompression_mask`、`MemCompression_offset_rel_m` | PDB `_EPROCESS` UDT 字段/位域属性 | `Vm` 偏移得 `m_base`；位域 `MemoryCompressionProcess` 的 `TI_GET_OFFSET`（与 `Flags3` 字段偏移交叉核对）得 EPROCESS 偏移，`bitpos`/`bits` 得掩码；两者相减得相对 `m` 偏移。 |
| `cave` | PDB 无 code-cave 符号，采用 PDB 符号表与 `.pdata` 函数边界独立佐证 | 证明 `[cave, cave+run_len)` 内不含任何 PDB 公共符号地址、不与任何 `.pdata` 函数区间重叠、位于 `.text` 内，并在 `pdb_source` 给出前后最近 PDB 符号名与地址。 |
| `SmPartition_offset`、`SmPartition_store_size_off` | 公开 PDB 不含该私有结构字段 → **仅单一来源** | 工具实际用 `SymEnumTypesW` 枚举类型记录确认候选私有分区结构名不存在，明确标 `status = "仅单一来源"`，不伪造 PDB 值。 |
| 附加项 `aux_*` | PDB 函数符号 `SmpGetProcessPartition` / `_EPROCESS` 成员 `PartitionObject` 偏移 | 交叉印证 `F_getpart` 与 `d1`（`+0x758`）确为进程分区访问路径。 |

## 8. 已知待改项（本次按任务要求不改驱动源码）

`src/zstdmem.c` 第 893 行的注释：

```c
/* ---- Zydis-based dynamic site location (build-independent patching) ---- */
```

其中 **“build-independent patching” 表述不准确**。驱动当前实际上只对 `g_rsds_want` 白名单锁定的单一内核构建有效，除使用 Zydis 做打补丁前指令长度校验外，定位逻辑大量依赖写死的地址、裸字节特征（含未通配的结构偏移/立即数）和固定字节位移：

1. **RSDS 白名单绑定单一构建**：`g_rsds_want`（`src/zstdmem.c` 约第 91–95 行）写死 `10.0.26100.10248` 的 20 字节 RSDS 标识；`zp_check_rsds`（约第 760–763 行）不匹配即拒绝，`DriverEntry` 在约第 1280 行返回 `STATUS_REVISION_MISMATCH`。
2. **关键全局与私有结构偏移直接写死**：
   - `PspSystemPartition` 全局 RVA `0xFC7EE0` 写死（`DriverEntry` 约第 1350 行，统计 IOCTL 中约第 1078 行同样写死）；
   - `SmPartition` 指针偏移 `+0x18`（约第 1351、1078 行）与容量字段偏移 `+0x8B4`（`zp_apply_store_caps` 约第 1199、1221、1222 行及约第 1079 行）写死，源码注释自己也承认 “tied to the RSDS-validated kernel build”（约第 37–38 行）。
3. **6 个 codec 调用点依赖裸字节 `memcmp` 前缀且未通配结构偏移/立即数**：`p_fast`/`p_dictc`/`p_dictd`/`p_hc`/`p_hcp` 与 `pre_*`（约第 1289–1299 行）由 `find_site`/`find_caller`（约第 870–891 行、第 926–935 行）在 `.text` 做裸字节 `memcmp`。特征中含写死的结构体字段位移（如 `0x4028`、`0x440`）和精确指令编码；Zydis 只用于事后长度/助记符验证，不用于从操作数推导。
4. **解压非 dict 调用点由固定字节偏移 `+12` 推出**：约第 1305–1312 行硬编码 `q[5..12]` 等于 `EB 0A 48 89 44 24 20 E8` 并写死 `site_decompress = site_decompress_dict_prefix + 12`。
5. **其余补丁点裸字节特征含写死立即数与起点偏移**：
   - `s_trim`（约第 1323 行）含 `WorkingSetType` 位移 `0xB8` 字节；`cave_ts` 起点 `0x6CF2F7` 写死（约第 1325 行 `find_cave_from(0x6CF2F7, 96)`），不是版本无关推导。
   - `s_clamp`、`s_cmp`、`s_vspf`（约第 1329–1331 行）把 `0x40000`、`0x3FFFF` 等上限立即数以及 `+0x41C8`/`+0x4BC` 字段位移写进裸字节特征；约第 1340–1347 行 decode 检查里 `0x40000`/`0x3FFFF` 也写死。
   - `cave`/`r_clamp`/`r_chk`/`r_vspf`/`r_ts` 扫描范围与默认 `.text` 边界常量 `g_text_start`/`g_text_end` 初值（约第 107 行）也是基线固定值（虽 `zp_text_init` 会更新节边界，但扫描仍限 `.text`/`zp_sig` 特定范围）。
6. **trim 跳板字节模板写死结构偏移与掩码**：`zp_build_ts_tramp`（约第 960–966 行）把 `+0xB8`、`0xF`（`WorkingSetType`）、`+0x1FC`（`MemCompression` 相对 `m` 偏移）、`0x40000000`（标志位掩码）直接写进跳板机器码常量，并用 `r_ts + 5` 固定首指令长度回填（约第 1466 行）。

**结论**：上述定位方式是 **“RSDS 锁定特定构建 + 裸字节特征匹配”**，不是 `build-independent`。注释宜改为如实描述（例如 `RSDS-pinned baseline site location (byte signatures + Zydis length checks)`），若未来要做到跨构建支持，可复用本目录 `offset_finder` 验证过的“语义模板 + 操作数直读 + PDB 双边核验”方法替换裸字节特征与写死偏移。**本次任务仅记录该待改项，未修改 `src/zstdmem.c` 任何内容。**
