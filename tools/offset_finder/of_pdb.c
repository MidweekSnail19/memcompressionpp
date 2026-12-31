#include "of_pdb.h"
#include <stdarg.h>
#include <wchar.h>

/* SymTagUDT numeric value in Microsoft cvconst.h SymTagEnum (mingw dbghelp.h omits SymTagEnum). */
#define OF_SYMTAG_UDT 11

typedef struct {
    uint64_t rva;
    uint64_t addr;
    char name[256];
} OF_SYM_ENT;

static HANDLE g_hp = NULL;
static uint64_t g_modbase = 0;      /* DbgHelp module base VA */
static void *g_vbase = NULL;        /* Private mapped data copy for DbgHelp (never executed) */
static OF_SYM_ENT *g_syms = NULL;
static size_t g_nsym = 0;
static SYMBOL_INFOW *g_symbuf = NULL;

static int contains_srv_nocase(const char *s) {
    size_t n = strlen(s);
    for (size_t i = 0; i + 4 <= n; ++i) {
        if (_strnicmp(s + i, "srv*", 4) == 0) return 1;
    }
    return 0;
}

static int mb_to_w(const char *src, WCHAR *dst, int dst_chars) {
    int n = MultiByteToWideChar(CP_UTF8, 0, src, -1, dst, dst_chars);
    if (n <= 0) n = MultiByteToWideChar(CP_ACP, 0, src, -1, dst, dst_chars);
    if (n <= 0) return 0;
    dst[dst_chars - 1] = 0;
    return 1;
}

static void w_to_mb_n(const WCHAR *src, int nchars, char *dst, size_t dst_sz) {
    if (!dst_sz) return;
    dst[0] = 0;
    if (!src || nchars <= 0) return;
    int n = WideCharToMultiByte(CP_UTF8, 0, src, nchars, dst, (int)dst_sz - 1, NULL, NULL);
    if (n < 0) n = 0;
    if ((size_t)n >= dst_sz) n = (int)dst_sz - 1;
    dst[n] = 0;
}

static BOOL CALLBACK sym_enum_cb(PSYMBOL_INFOW si, ULONG size, PVOID ctx) {
    (void)size;
    (void)ctx;
    if (!si) return TRUE;
    g_syms = (OF_SYM_ENT *)realloc(g_syms, (g_nsym + 1) * sizeof(OF_SYM_ENT));
    if (!g_syms) return FALSE;
    OF_SYM_ENT *e = &g_syms[g_nsym++];
    e->addr = (uint64_t)si->Address;
    e->rva = (e->addr >= g_modbase) ? (e->addr - g_modbase) : 0;
    int nch = (int)si->NameLen;
    if (nch <= 0 || nch > 1024) {
        WideCharToMultiByte(CP_UTF8, 0, si->Name, -1, e->name, (int)sizeof(e->name) - 1, NULL, NULL);
        e->name[sizeof(e->name) - 1] = 0;
    } else {
        w_to_mb_n(si->Name, nch, e->name, sizeof(e->name));
    }
    return TRUE;
}

static int cmp_sym_rva(const void *a, const void *b) {
    uint64_t x = ((const OF_SYM_ENT *)a)->rva, y = ((const OF_SYM_ENT *)b)->rva;
    return (x > y) ? 1 : (x < y ? -1 : 0);
}

static OF_SYM_ENT *sym_by_exact_name(const char *name, int *count_out) {
    OF_SYM_ENT *first = NULL;
    int c = 0;
    for (size_t i = 0; i < g_nsym; ++i) {
        if (strcmp(g_syms[i].name, name) == 0) {
            if (!first) first = &g_syms[i];
            c++;
        }
    }
    *count_out = c;
    return first;
}

static const char *sym_enclosing_name(uint64_t rva, uint64_t *disp_out) {
    if (!g_symbuf) return "";
    DWORD64 disp = 0;
    if (SymFromAddrW(g_hp, g_modbase + rva, &disp, g_symbuf)) {
        if (disp_out) *disp_out = (uint64_t)disp;
        static char buf[512];
        int nch = (int)g_symbuf->NameLen;
        if (nch < 0 || nch > 1024) nch = (int)wcslen(g_symbuf->Name);
        w_to_mb_n(g_symbuf->Name, nch, buf, sizeof(buf));
        return buf;
    }
    if (disp_out) *disp_out = 0;
    return "";
}

/* ---------- UDT type queries ---------- */

typedef struct {
    const WCHAR *targets[16];
    int ntargets;
    struct { DWORD tid; int tidx; } hits[256];
    int nhits;
} TYPE_ENUM_CTX;

static BOOL CALLBACK type_enum_cb(PSYMBOL_INFOW si, ULONG size, PVOID ctx) {
    (void)size;
    TYPE_ENUM_CTX *tc = (TYPE_ENUM_CTX *)ctx;
    if (!tc || !si) return TRUE;
    WCHAR tmp[256];
    int nch = (int)si->NameLen;
    if (nch < 0 || nch > 255) nch = (int)wcsnlen(si->Name, 255);
    wcsncpy(tmp, si->Name, (size_t)nch);
    tmp[nch] = 0;
    for (int i = 0; i < tc->ntargets; ++i) {
        if (wcscmp(tmp, tc->targets[i]) == 0) {
            if (tc->nhits < 256) {
                tc->hits[tc->nhits].tid = si->TypeIndex;
                tc->hits[tc->nhits].tidx = i;
                tc->nhits++;
            }
        }
    }
    return TRUE;
}

static int get_udt_ids_for_target(int target_index, TYPE_ENUM_CTX *tc, DWORD *out_ids, int max_out) {
    DWORD tmp[128];
    int ntmp = 0;
    for (int i = 0; i < tc->nhits; ++i) {
        if (tc->hits[i].tidx != target_index) continue;
        DWORD tid = tc->hits[i].tid;
        int dup = 0;
        for (int k = 0; k < ntmp; ++k) if (tmp[k] == tid) dup = 1;
        if (dup) continue;
        DWORD tag = 0;
        BOOL ok = SymGetTypeInfo(g_hp, g_modbase, tid, TI_GET_SYMTAG, &tag);
        if (ok && tag != OF_SYMTAG_UDT && tag != 0) continue;
        if (ntmp < 128) tmp[ntmp++] = tid;
    }
    int nout = ntmp < max_out ? ntmp : max_out;
    for (int k = 0; k < nout; ++k) out_ids[k] = tmp[k];
    return nout;
}

static DWORD resolve_to_udt(DWORD tid) {
    for (int hop = 0; hop < 8 && tid; ++hop) {
        DWORD tag = 0;
        if (SymGetTypeInfo(g_hp, g_modbase, tid, TI_GET_SYMTAG, &tag) && tag == OF_SYMTAG_UDT) return tid;
        DWORD next = 0;
        if (!SymGetTypeInfo(g_hp, g_modbase, tid, TI_GET_TYPE, &next) || !next || next == tid) return 0;
        tid = next;
    }
    return 0;
}

/* Look up a named member of a UDT. want_bf=1 matches only bitfields (TI_GET_LENGTH + TI_GET_BITPOSITION valid, width>0).
 * Returns number of matching members found (exact match_count needed by callers to assert uniqueness). */
static int member_lookup(DWORD udt, const char *mname, int want_bf,
                         uint64_t *off_out, uint64_t *mask_out, DWORD *type_out, int *bitpos_out, int *bits_out) {
    DWORD ccnt = 0;
    if (!SymGetTypeInfo(g_hp, g_modbase, udt, TI_GET_CHILDRENCOUNT, &ccnt) || ccnt == 0 || ccnt > 16384) return 0;
    size_t sz = sizeof(TI_FINDCHILDREN_PARAMS) + (size_t)ccnt * sizeof(ULONG);
    TI_FINDCHILDREN_PARAMS *fcp = (TI_FINDCHILDREN_PARAMS *)calloc(1, sz);
    if (!fcp) return 0;
    fcp->Count = ccnt;
    int matches = 0;
    if (SymGetTypeInfo(g_hp, g_modbase, udt, TI_FINDCHILDREN, fcp)) {
        for (DWORD i = 0; i < ccnt; ++i) {
            DWORD child = fcp->ChildId[i];
            WCHAR *wname = NULL;
            if (!SymGetTypeInfo(g_hp, g_modbase, child, TI_GET_SYMNAME, &wname) || !wname) {
                if (wname) LocalFree(wname);
                continue;
            }
            char nb[256];
            w_to_mb_n(wname, (int)wcslen(wname), nb, sizeof(nb));
            LocalFree(wname);
            if (strcmp(nb, mname) != 0) continue;

            ULONG off = 0, bitpos = 0xFFFFFFFF, bits = 0;
            BOOL ok_o = SymGetTypeInfo(g_hp, g_modbase, child, TI_GET_OFFSET, &off);
            BOOL ok_l = SymGetTypeInfo(g_hp, g_modbase, child, TI_GET_LENGTH, &bits);
            BOOL ok_b = SymGetTypeInfo(g_hp, g_modbase, child, TI_GET_BITPOSITION, &bitpos);
            int is_bf = (ok_l && ok_b && bits > 0 && bits <= 64 && bitpos < 64);
            if (!ok_o) continue;
            if (want_bf && !is_bf) continue;
            if (!want_bf && is_bf) continue;

            matches++;
            if (matches == 1) {
                if (off_out) *off_out = (uint64_t)off;
                if (mask_out) {
                    uint64_t bm = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
                    *mask_out = bm << bitpos;
                }
                if (type_out) {
                    DWORD t = 0;
                    SymGetTypeInfo(g_hp, g_modbase, child, TI_GET_TYPE, &t);
                    *type_out = t;
                }
                if (bitpos_out) *bitpos_out = (int)bitpos;
                if (bits_out) *bits_out = (int)bits;
            }
        }
    }
    free(fcp);
    return matches;
}

static void set_pdb(OF_ITEM *it, int found, int unique, uint64_t val, const char *fmt, ...) {
    it->pdb_found = found;
    it->pdb_unique = unique;
    it->pdb_value = val;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(it->pdb_source, sizeof(it->pdb_source), fmt, ap);
    va_end(ap);
}

static int find_rf_by_begin(uint64_t begin, uint64_t *end_out) {
    for (int i = 0; i < g_nrf; ++i) {
        if (g_rf[i].begin == begin) {
            if (end_out) *end_out = g_rf[i].end;
            return i;
        }
    }
    return -1;
}

/* ---------- PDB independent checks ---------- */


static void check_cave_boundary_pdb(OF_ITEM *it, uint64_t cv, uint64_t other_cave, const char *cave_label, int require_no_cave_overlap, uint64_t other_end) {
    uint64_t run_len = 0;
    if (it->found && cv < g_imgsz) {
        while (cv + run_len < g_imgsz && g_img[cv + run_len] == 0xCC) run_len++;
    }
    uint64_t prev_rva = 0, next_rva = 0;
    static char prev_nb[256], next_nb[256];
    prev_nb[0] = next_nb[0] = 0;
    const char *prev_name = "-";
    int syms_inside = 0;
    if (cv && run_len) {
        size_t prev_idx = 0; int has_prev = 0;
        for (size_t i = 0; i < g_nsym; ++i) {
            uint64_t sr = g_syms[i].rva;
            if (sr < cv) { prev_idx = i; has_prev = 1; }
            if (sr >= cv && sr < cv + run_len) syms_inside++;
        }
        if (has_prev) {
            snprintf(prev_nb, sizeof(prev_nb), "%s", g_syms[prev_idx].name);
            prev_name = prev_nb;
            prev_rva = g_syms[prev_idx].rva;
        }
        for (size_t i = 0; i < g_nsym; ++i) {
            if (g_syms[i].rva >= cv + run_len) {
                next_rva = g_syms[i].rva;
                snprintf(next_nb, sizeof(next_nb), "%s", g_syms[i].name);
                break;
            }
        }
    }
    int rf_overlap = 0;
    for (int i = 0; i < g_nrf; ++i) {
        if (cv && run_len && g_rf[i].begin < cv + run_len && g_rf[i].end > cv) rf_overlap++;
    }
    int sec_ok = (cv && run_len) ? of_rva_in_sec(cv, ".text") : 0;
    int overlap_cave = 0;
    if (require_no_cave_overlap && other_cave) {
        if (cv < other_end && other_cave < cv + run_len) overlap_cave = 1;
    }
    int ok_boundary = (it->found && cv != 0 && run_len >= 96 && syms_inside == 0 && rf_overlap == 0 && sec_ok && overlap_cave == 0);
    set_pdb(it, ok_boundary, ok_boundary, ok_boundary ? cv : 0,
            "PDB 无 code-cave 符号（代码洞不是 PDB 命名实体，本工具不谎称 PDB 直接算出洞地址）；采用 PDB 符号表 + 函数区间边界独立佐证（方法类型：PDB 符号表与 .pdata 边界证明区间为主代码外的未归属填充区）。目标：%s。PDB 符号总数=%zu，区间 [0x%llX, 0x%llX)（连续 0xCC 长度=%llu 字节，需 >=96）内含 PDB 公共符号地址数=%d（要求 0），与 .pdata RUNTIME_FUNCTION 重叠区间数=%d（要求 0），位于 .text 内=%d，与另一段 cave 重叠=%d（要求 0）。前向最近 PDB 符号：%s (RVA=0x%llX)，后向最近 PDB 符号：%s (RVA=0x%llX)。结合 RSDS GUID/Age 与 PE 严格一致，证明该洞确为同一已核验映像 .text 中不被任何函数体/公共符号占用的填充洞首址。",
            cave_label, g_nsym, (unsigned long long)cv, (unsigned long long)(cv + run_len), (unsigned long long)run_len,
            syms_inside, rf_overlap, sec_ok, overlap_cave, prev_name, (unsigned long long)prev_rva, next_nb, (unsigned long long)next_rva);
}

int of_run_pdb_checks(OF_RESULTS *res, const char *pe_path, const char *pdb_dir,
                      OF_PDB_STATUS *st, char *err, size_t errcap) {
    memset(st, 0, sizeof(*st));
    st->pdb_name_base[0] = 0;
    if (err && errcap) err[0] = 0;

    if (contains_srv_nocase(pdb_dir)) {
        snprintf(err, errcap, "pdb_dir 不允许包含 srv* 符号服务器缓存路径（本工具严格离线运行）");
        return 0;
    }

    g_hp = GetCurrentProcess();
    g_modbase = (uint64_t)VirtualAlloc(NULL, (SIZE_T)g_imgsz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    g_vbase = (void *)g_modbase;
    if (!g_vbase) {
        snprintf(err, errcap, "VirtualAlloc for DbgHelp mapping failed: %lu", GetLastError());
        return 0;
    }
    memcpy(g_vbase, g_img, (size_t)g_imgsz);

    WCHAR wdir[2048];
    WCHAR wpe[2048];
    if (!mb_to_w(pdb_dir, wdir, 2048) || !mb_to_w(pe_path, wpe, 2048)) {
        snprintf(err, errcap, "UTF-8 path conversion failed");
        return 0;
    }

    SymSetOptions(SYMOPT_EXACT_SYMBOLS);
    if (!SymInitializeW(g_hp, wdir, FALSE)) {
        snprintf(err, errcap, "SymInitializeW failed (err=%lu). 请确认本地 pdb_dir 目录有效。", GetLastError());
        return 0;
    }
    DWORD64 modbase = SymLoadModuleExW(g_hp, NULL, wpe, NULL, g_modbase, (DWORD)g_imgsz, NULL, 0);
    if (!modbase) {
        snprintf(err, errcap, "SymLoadModuleExW failed (err=%lu)", GetLastError());
        SymCleanup(g_hp);
        return 0;
    }
    st->loaded = 1;

    IMAGEHLP_MODULEW64 mi;
    memset(&mi, 0, sizeof(mi));
    mi.SizeOfStruct = sizeof(mi);
    if (SymGetModuleInfoW64(g_hp, g_modbase, &mi)) {
        st->sym_type = (int)mi.SymType;
        st->pdb_age = (unsigned long)mi.PdbAge;
        st->pdb_unmatched = (int)mi.PdbUnmatched;
        snprintf(st->pdb_sig70_compact, sizeof(st->pdb_sig70_compact),
                 "%08X%04X%04X%02X%02X%02X%02X%02X%02X%02X%02X",
                 (unsigned)mi.PdbSig70.Data1, (unsigned)mi.PdbSig70.Data2, (unsigned)mi.PdbSig70.Data3,
                 (unsigned)mi.PdbSig70.Data4[0], (unsigned)mi.PdbSig70.Data4[1],
                 (unsigned)mi.PdbSig70.Data4[2], (unsigned)mi.PdbSig70.Data4[3],
                 (unsigned)mi.PdbSig70.Data4[4], (unsigned)mi.PdbSig70.Data4[5],
                 (unsigned)mi.PdbSig70.Data4[6], (unsigned)mi.PdbSig70.Data4[7]);
        char full_pdb[520];
        w_to_mb_n(mi.LoadedPdbName, (int)wcsnlen(mi.LoadedPdbName, 512), full_pdb, sizeof(full_pdb));
        const char *bn = strrchr(full_pdb, '\\');
        if (!bn) bn = strrchr(full_pdb, '/');
        bn = bn ? bn + 1 : full_pdb;
        snprintf(st->pdb_name_base, sizeof(st->pdb_name_base), "%s", bn);
        st->verified = (st->sym_type == (int)SymPdb &&
                        strcmp(st->pdb_sig70_compact, g_rsds_guid_compact) == 0 &&
                        st->pdb_age == (unsigned long)g_rsds_age &&
                        st->pdb_unmatched == 0) ? 1 : 0;
    }

    if (!st->verified) {
        for (int i = 0; i < IDX_COUNT; ++i) {
            set_pdb(&res->items[i], 0, 0, 0,
                    "PDB 身份核验未通过，未执行 PDB 交叉核查（要求 SymType=SymPdb=%d、PdbSig70==PE RSDS GUID、PdbAge==PE Age、PdbUnmatched=0；实际 SymType=%d PdbSig70=%s PdbAge=%lu PdbUnmatched=%d）。整体按不支持处理，不猜测。",
                    (int)SymPdb, st->sym_type, st->pdb_sig70_compact, st->pdb_age, st->pdb_unmatched);
        }
        SymCleanup(g_hp);
        return 1;
    }

    SymEnumSymbolsW(g_hp, g_modbase, L"*", sym_enum_cb, NULL);
    if (g_nsym > 1) qsort(g_syms, g_nsym, sizeof(OF_SYM_ENT), cmp_sym_rva);
    st->total_symbols = g_nsym;
    g_symbuf = (SYMBOL_INFOW *)calloc(1, sizeof(SYMBOL_INFOW) + 1024 * sizeof(WCHAR));
    if (g_symbuf) {
        g_symbuf->SizeOfStruct = sizeof(SYMBOL_INFOW);
        g_symbuf->MaxNameLen = 1024;
    }

    /* Single-pass UDT enumeration for target structs & private-structure absence proof */
    TYPE_ENUM_CTX tc;
    memset(&tc, 0, sizeof(tc));
    const WCHAR *targets[16] = {
        L"_EPROCESS",                    /* 0 */
        L"_MMSUPPORT_FULL",              /* 1 */
        L"PS_PARTITION",                 /* 2 */
        L"_PS_PARTITION",                /* 3 */
        L"PS_SYSTEM_PARTITION",          /* 4 */
        L"_PS_SYSTEM_PARTITION",         /* 5 */
        L"SM_PARTITION",                 /* 6 */
        L"_SM_PARTITION",                /* 7 */
        L"SYSTEM_PARTITION",             /* 8 */
        L"_SYSTEM_PARTITION",            /* 9 */
        L"SM_STORE_PARTITION",           /* 10 */
        L"_SM_STORE_PARTITION"           /* 11 */
    };
    tc.targets[0] = targets[0]; tc.targets[1] = targets[1]; tc.targets[2] = targets[2]; tc.targets[3] = targets[3];
    tc.targets[4] = targets[4]; tc.targets[5] = targets[5]; tc.targets[6] = targets[6]; tc.targets[7] = targets[7];
    tc.targets[8] = targets[8]; tc.targets[9] = targets[9]; tc.targets[10] = targets[10]; tc.targets[11] = targets[11];
    tc.ntargets = 12;
    SymEnumTypesW(g_hp, g_modbase, type_enum_cb, &tc);

    /* --- 1) 6 codec fn symbols (direct PDB function symbols) --- */
    static const char *fn_names[6] = {
        "LZ4_compress_fast_extState_fastReset", "RtlLz4CompressDictPrefix", "RtlLz4Decompress",
        "RtlLz4DecompressDict", "RtlLz4HCCompress", "RtlLz4HCCompressDictPrefix"
    };
    uint64_t fn_pdb[6] = {0};
    int fncnt_pdb[6] = {0};
    for (int i = 0; i < 6; ++i) {
        int cnt = 0;
        OF_SYM_ENT *s = sym_by_exact_name(fn_names[i], &cnt);
        fncnt_pdb[i] = cnt;
        uint64_t rva = s ? s->rva : 0;
        fn_pdb[i] = (cnt == 1) ? rva : 0;
        int begin_ok = 0;
        if (rva && cnt == 1) {
            int rfi = of_find_enclosing_rf(rva);
            if (rfi >= 0 && g_rf[rfi].begin == rva) begin_ok = 1;
        }
        set_pdb(&res->items[IDX_FN_0 + i], (cnt > 0), (cnt == 1 && begin_ok), rva,
                "PDB 公共函数符号直接定位（方法类型：PDB 函数符号精确名）：在 PDB 符号表（共 %zu 个公共符号）按精确符号名 \"%s\" 做区分大小写 strcmp 精确查找，命中数=%d（要求=1），得到函数起始 RVA=0x%llX。并独立校验该地址恰为 .pdata 某个 RUNTIME_FUNCTION 的 BeginAddress=%d。PDB 身份（RSDS GUID/Age）已与 PE 严格核对一致。",
                g_nsym, fn_names[i], cnt, (unsigned long long)rva, begin_ok);
    }

    /* --- 2) 6 call sites: use PDB-derived fn[i] RVA to find E8 calls + PDB enclosing symbol check --- */
    for (int i = 0; i < 6; ++i) {
        OF_ITEM *it = &res->items[IDX_SITE_0 + i];
        const char *exp_enc = (i == 0 || i == 1 || i == 4 || i == 5) ? "SmStoreCompressBuffer" : "SmStoreDecompressBuffer";
        if (!fn_pdb[i]) {
            set_pdb(it, 0, 0, 0, "PDB 函数符号 \"%s\" 未唯一命中（命中数=%d），无法以 PDB 目标地址定位调用点（不猜测）。",
                    fn_names[i], fncnt_pdb[i]);
            continue;
        }
        uint64_t sites[128];
        int ns = of_find_all_calls_to(fn_pdb[i], sites, 128);
        uint64_t sval = (ns >= 1) ? sites[0] : 0;
        uint64_t disp = 0;
        const char *enc = sval ? sym_enclosing_name(sval, &disp) : "";
        char enc_copy[256];
        snprintf(enc_copy, sizeof(enc_copy), "%.255s", enc ? enc : "");
        int enc_ok = (sval && strcmp(enc_copy, exp_enc) == 0);
        set_pdb(it, (ns > 0), (ns == 1 && enc_ok), sval,
                "PDB 函数符号定位调用点（方法类型：PDB 函数符号目标地址 + 全可执行节 E8 扫描）：先由 PDB 独立查到目标函数 %s 的地址 fn_pdb=0x%llX，再扫描全部可执行节中对 0x%llX 的 0xE8 rel32 直接调用并用 CFG 起点位图+Zydis 解码确认，共 %d 个调用点。另用 SymFromAddrW 核对调用点所属 PDB 函数符号为 %s（偏移 +0x%llX；期望 %s，一致=%d）。不使用 Zydis 主来源给出的 fn 或 site 数值。",
                fn_names[i], (unsigned long long)fn_pdb[i], (unsigned long long)fn_pdb[i], ns,
                enc_copy, (unsigned long long)disp, exp_enc, enc_ok);
    }

    /* --- 3) Direct global/function symbols --- */
    struct { int idx; const char *name; const char *desc; } direct_syms[] = {
        { IDX_PSP_SYSPART, "PspSystemPartition", "PDB 全局数据符号精确名（方法类型：PDB 全局符号）" },
        { IDX_R_TS, "MiTrimOrAgeWorkingSet", "PDB 函数符号精确名（方法类型：PDB 函数符号）" },
        { IDX_AUX_GETPART_FN, "SmpGetProcessPartition", "PDB 函数符号精确名（方法类型：PDB 函数符号，附加项）" }
    };
    for (int k = 0; k < 3; ++k) {
        int cnt = 0;
        OF_SYM_ENT *s = sym_by_exact_name(direct_syms[k].name, &cnt);
        uint64_t rva = s ? s->rva : 0;
        set_pdb(&res->items[direct_syms[k].idx], (cnt > 0), (cnt == 1), rva,
                "%s：在 PDB 公共符号表按精确符号名 \"%s\" 做区分大小写精确查找，命中 %d 个，RVA=0x%llX。PDB RSDS GUID/Age 已与 PE 核对一致。",
                direct_syms[k].desc, direct_syms[k].name, cnt, (unsigned long long)rva);
    }

    /* --- 4) Function-range PDB-bound Zydis matching for r_clamp / r_chk / r_vspf --- */
    /* r_clamp within PDB SmpDirtyStoreCreate range */
    uint64_t pdb_rclamp_imm = 0;
    {
        OF_ITEM *it = &res->items[IDX_R_CLAMP];
        int cnt = 0;
        OF_SYM_ENT *s = sym_by_exact_name("SmpDirtyStoreCreate", &cnt);
        uint64_t end = 0;
        int rfi = (cnt == 1 && s) ? find_rf_by_begin(s->rva, &end) : -1;
        uint64_t cand[64];
        uint64_t cimm[64];
        int nc = 0;
        if (cnt == 1 && rfi >= 0) {
            uint64_t b = g_rf[rfi].begin, e = g_rf[rfi].end;
            for (uint64_t p = b; p < e; ++p) {
                if (!g_valid[p]) continue;
                uint64_t im = 0;
                if (of_match_rclamp_shape(p, &im)) {
                    if (nc < 64) { cand[nc] = p; cimm[nc] = im; }
                    nc++;
                }
            }
            if (nc >= 1) pdb_rclamp_imm = cimm[0];
            char b0[120], b1[120];
            if (nc >= 1) { of_fmt(cand[0], b0, sizeof(b0)); of_fmt(of_next_ins(cand[0] + 5), b1, sizeof(b1)); }
            else { snprintf(b0, sizeof(b0), "-"); snprintf(b1, sizeof(b1), "-"); }
            set_pdb(it, (nc > 0), (nc == 1), (nc >= 1) ? cand[0] : 0,
                    "PDB 函数范围限定 + 独立 Zydis 区间匹配（方法类型：PDB 函数符号 SmpDirtyStoreCreate + .pdata 函数边界 + 范围内独立指令结构匹配）：PDB 符号 SmpDirtyStoreCreate 给出函数起始 0x%llX，对应 .pdata 区间 [0x%llX, 0x%llX)。只在该区间内由 Zydis 独立匹配 5字节 MOV r32,imm + CMP r64,r64 + CMOVNB + XOR r32（寄存器与立即数通配），区间候选数=%d。从该区间匹配指令读出的立即数 imm=0x%llX（该 imm 进一步用于下方 PDB 区间 r_chk 的 imm+1 交叉关系校验）。证据：@0x%llX %s ; %s。注：区间边界与目标定位由 PDB 提供，不依赖 Zydis 主规则全镜像扫描的位置。",
                    (unsigned long long)(s ? s->rva : 0), (unsigned long long)b, (unsigned long long)e, nc,
                    (unsigned long long)pdb_rclamp_imm, (unsigned long long)((nc >= 1) ? cand[0] : 0), b0, b1);
        } else {
            set_pdb(it, 0, 0, 0, "PDB 符号 SmpDirtyStoreCreate 未唯一命中（count=%d）或无对应 .pdata 起始区间（rfi=%d），无法在 PDB 函数区间内匹配 r_clamp（不猜测）。", cnt, rfi);
        }
    }

    /* r_chk within PDB *SmStStart* range(s) */
    {
        OF_ITEM *it = &res->items[IDX_R_CHK];
        uint64_t sym_rvas[16];
        const char *sym_names[4];
        int nsub = 0, nname_saved = 0;
        for (size_t k = 0; k < g_nsym; ++k) {
            if (strstr(g_syms[k].name, "SmStStart") != NULL) {
                if (nsub < 16) sym_rvas[nsub] = g_syms[k].rva;
                if (nname_saved < 4) sym_names[nname_saved++] = g_syms[k].name;
                nsub++;
            }
        }
        uint64_t cand[64], cimm[64];
        int nc = 0;
        uint64_t used_b[16];
        int nused = 0;
        for (int si = 0; si < nsub && si < 16; ++si) {
            uint64_t end = 0;
            int rfi = find_rf_by_begin(sym_rvas[si], &end);
            if (rfi < 0) continue;
            uint64_t b = g_rf[rfi].begin, e = g_rf[rfi].end;
            int bdup = 0;
            for (int u = 0; u < nused; ++u) if (used_b[u] == b) bdup = 1;
            if (bdup) continue;
            used_b[nused++] = b;
            for (uint64_t p = b; p < e; ++p) {
                if (!g_valid[p]) continue;
                uint64_t im = 0;
                if (!of_match_rchk_shape(p, &im)) continue;
                if (!pdb_rclamp_imm || (im + 1 != pdb_rclamp_imm)) continue;
                int dup = 0;
                for (int c = 0; c < nc && c < 64; ++c) if (cand[c] == p) dup = 1;
                if (dup) continue;
                if (nc < 64) { cand[nc] = p; cimm[nc] = im; }
                nc++;
            }
        }
        char b0[120], b1[120];
        if (nc >= 1) { of_fmt(cand[0], b0, sizeof(b0)); of_fmt(cand[0] + 2, b1, sizeof(b1)); }
        else { snprintf(b0, sizeof(b0), "-"); snprintf(b1, sizeof(b1), "-"); }
        set_pdb(it, (nc > 0), (nc == 1 && nsub == 1), (nc >= 1) ? cand[0] : 0,
                "PDB 函数范围限定 + 独立 Zydis 区间匹配（方法类型：PDB 类方法函数符号 *SmStStart* 子串匹配 + .pdata 函数边界 + 范围内独立指令结构匹配）：精确名 SmStStart 在公开 PDB 中不存在，需按子串 SmStStart 匹配 PDB 符号，命中符号数=%d（示例符号 %s），对应 .pdata 起始区间数=%d。在这些区间内独立匹配 DEC r32(len=2) + CMP r32,imm(len=5) + Jcc，并要求 CMP imm+1 == PDB 侧 r_clamp 立即数（0x%llX，来自 PDB 区间 r_clamp 而非 Zydis 主来源数值），区间候选数=%d，CMP imm=0x%llX。证据：@0x%llX %s ; %s。",
                nsub, nname_saved ? sym_names[0] : "-", nused,
                (unsigned long long)pdb_rclamp_imm, nc, (unsigned long long)((nc >= 1) ? cimm[0] : 0),
                (unsigned long long)((nc >= 1) ? cand[0] : 0), b0, b1);
    }

    /* r_vspf within PDB MiStoreExtendVirtualPagefile range */
    {
        OF_ITEM *it = &res->items[IDX_R_VSPF];
        int cnt = 0;
        OF_SYM_ENT *s = sym_by_exact_name("MiStoreExtendVirtualPagefile", &cnt);
        uint64_t end = 0;
        int rfi = (cnt == 1 && s) ? find_rf_by_begin(s->rva, &end) : -1;
        uint64_t cand[64];
        int nc = 0;
        if (cnt == 1 && rfi >= 0) {
            uint64_t b = g_rf[rfi].begin, e = g_rf[rfi].end;
            for (uint64_t p = b; p < e; ++p) {
                if (!g_valid[p]) continue;
                if (of_match_vspf_shape(p)) {
                    if (nc < 64) cand[nc] = p;
                    nc++;
                }
            }
            char b0[120], b1[120];
            if (nc >= 1) { of_fmt(cand[0], b0, sizeof(b0)); of_fmt(of_next_ins(cand[0]), b1, sizeof(b1)); }
            else { snprintf(b0, sizeof(b0), "-"); snprintf(b1, sizeof(b1), "-"); }
            set_pdb(it, (nc > 0), (nc == 1), (nc >= 1) ? cand[0] : 0,
                    "PDB 函数范围限定 + 独立 Zydis 区间匹配（方法类型：PDB 函数符号 MiStoreExtendVirtualPagefile + .pdata 函数边界 + 范围内独立指令结构匹配）：PDB 符号给出函数起始 0x%llX，对应 .pdata 区间 [0x%llX, 0x%llX)。只在该区间内独立匹配 10 步数据流形状（7B MOV rax,[rbase] 目标必须 RAX、机器码 48 8B ModRM.reg=0 + MOV + ADD + AND + CMP + CMOVBE + CMP + Jcc + CMP [rbase],imm + Jcc），区间候选数=%d。证据：@0x%llX %s 起。",
                    (unsigned long long)(s ? s->rva : 0), (unsigned long long)(rfi >= 0 ? g_rf[rfi].begin : 0),
                    (unsigned long long)(rfi >= 0 ? end : 0), nc,
                    (unsigned long long)((nc >= 1) ? cand[0] : 0), b0);
            (void)b1;
        } else {
            set_pdb(it, 0, 0, 0, "PDB 符号 MiStoreExtendVirtualPagefile 未唯一命中（count=%d）或无对应 .pdata 区间，无法匹配 r_vspf（不猜测）。", cnt);
        }
    }

    /* --- 5) PDB UDT type layout for WorkingSetType offset/mask (independent type info) --- */
    {
        DWORD udt_ids[32];
        int nu = get_udt_ids_for_target(1, &tc, udt_ids, 32); /* _MMSUPPORT_FULL */
        uint64_t v_off[32] = {0}, v_mask[32] = {0};
        int v_ok[32] = {0};
        int nvalid = 0;
        for (int u = 0; u < nu; ++u) {
            uint64_t off_inst = 0, off_flags = 0, off_sub = 0, msk = 0;
            DWORD t_inst = 0, t_flags = 0;
            int mc = 0, bp = 0, bits = 0;
            mc = member_lookup(udt_ids[u], "Instance", 0, &off_inst, NULL, &t_inst, NULL, NULL);
            if (mc != 1) { nvalid++; continue; }
            DWORD inst_udt = resolve_to_udt(t_inst);
            mc = member_lookup(inst_udt, "Flags", 0, &off_flags, NULL, &t_flags, NULL, NULL);
            if (mc != 1) { nvalid++; continue; }
            DWORD flags_udt = resolve_to_udt(t_flags);
            mc = member_lookup(flags_udt, "WorkingSetType", 1, &off_sub, &msk, NULL, &bp, &bits);
            if (mc != 1 || off_sub != 0) { nvalid++; continue; }
            v_off[nvalid] = off_inst + off_flags + off_sub;
            v_mask[nvalid] = msk;
            v_ok[nvalid] = 1;
            nvalid++;
        }
        int all_ok = (nu >= 1);
        for (int u = 0; u < nu; ++u) if (!v_ok[u]) all_ok = 0;
        int unan = all_ok;
        for (int u = 1; u < nu; ++u) if (v_off[u] != v_off[0] || v_mask[u] != v_mask[0]) unan = 0;

        /* Re-read first UDT chain details for source description */
        uint64_t oi = 0, oflg = 0, os = 0, mk = 0; DWORD ti = 0, tf = 0; int bp = 0, bits = 0;
        if (nu >= 1) {
            member_lookup(udt_ids[0], "Instance", 0, &oi, NULL, &ti, NULL, NULL);
            member_lookup(resolve_to_udt(ti), "Flags", 0, &oflg, NULL, &tf, NULL, NULL);
            member_lookup(resolve_to_udt(tf), "WorkingSetType", 1, &os, &mk, NULL, &bp, &bits);
        }
        int found = (nu >= 1 && all_ok);
        uint64_t woff = found ? v_off[0] : 0;
        uint64_t wmsk = found ? v_mask[0] : 0;
        set_pdb(&res->items[IDX_WS_TYPE_OFF], found, (found && unan), woff,
                "PDB UDT 类型布局独立核查（方法类型：PDB UDT 字段偏移类型信息，不读任何内核指令）：通过 SymEnumTypesW 定位 UDT _MMSUPPORT_FULL（匹配实例数=%d，全部实例结果一致=%d），用 SymGetTypeInfo(TI_FINDCHILDREN/TI_GET_OFFSET) 逐级读取字段字节偏移：_MMSUPPORT_FULL.Instance 偏移 +0x%llX → 成员类型 _MMSUPPORT_INSTANCE.Flags 偏移 +0x%llX（合计 0x%llX）→ _MMSUPPORT_FLAGS 内位域 WorkingSetType 字段存储单元内偏移 +0x%llX（bitpos=%d, bits=%d），总字节偏移=0x%llX。driver 内 m 即指向 _MMSUPPORT_FULL 起始，故相对 m 偏移即该累计偏移。",
                nu, unan, (unsigned long long)oi, (unsigned long long)oflg, (unsigned long long)(oi + oflg),
                (unsigned long long)os, bp, bits, (unsigned long long)woff);
        set_pdb(&res->items[IDX_WS_TYPE_MASK], found, (found && unan), wmsk,
                "PDB UDT 位域类型信息独立核查（方法类型：PDB UDT 位域 bitpos/bits 信息）：沿 _MMSUPPORT_FULL.Instance → _MMSUPPORT_INSTANCE.Flags → _MMSUPPORT_FLAGS.WorkingSetType 读取位域属性（TI_GET_BITPOSITION 返回 bitpos=%d，TI_GET_LENGTH 返回值有效且位宽 bits=%d），计算掩码 ((1<<bits)-1)<<bitpos = 0x%llX（存储单元内偏移 +0x%llX 与字节偏移字段独立累加核对）。",
                bp, bits, (unsigned long long)wmsk, (unsigned long long)os);
    }

    /* --- 6) PDB _EPROCESS UDT layout for m_base, MemCompression (EP/m/mask) and PartitionObject --- */
    {
        DWORD udt_ids[32];
        int nu = get_udt_ids_for_target(0, &tc, udt_ids, 32); /* _EPROCESS */
        uint64_t v_vm[32] = {0}, v_mcep[32] = {0}, v_mmc[32] = {0};
        int v_ok[32] = {0}, v_flags3_ok[32] = {0};
        int mbp = 0, mbits = 0;
        for (int u = 0; u < nu; ++u) {
            uint64_t ovm = 0, omcep = 0, ommc = 0, of3 = 0;
            int c1 = member_lookup(udt_ids[u], "Vm", 0, &ovm, NULL, NULL, NULL, NULL);
            int c2 = member_lookup(udt_ids[u], "MemoryCompressionProcess", 1, &omcep, &ommc, NULL, &mbp, &mbits);
            int c3 = member_lookup(udt_ids[u], "Flags3", 0, &of3, NULL, NULL, NULL, NULL);
            v_vm[u] = ovm; v_mcep[u] = omcep; v_mmc[u] = ommc;
            v_flags3_ok[u] = (c3 == 1 && omcep == of3) ? 1 : 0;
            v_ok[u] = (c1 == 1 && c2 == 1 && ovm <= omcep && c3 == 1) ? 1 : 0;
        }
        int all_ok = (nu >= 1);
        for (int u = 0; u < nu; ++u) if (!v_ok[u]) all_ok = 0;
        int unan = all_ok;
        for (int u = 1; u < nu; ++u)
            if (v_vm[u] != v_vm[0] || v_mcep[u] != v_mcep[0] || v_mmc[u] != v_mmc[0]) unan = 0;

        uint64_t ovm = nu ? v_vm[0] : 0, omcep = nu ? v_mcep[0] : 0, ommc = nu ? v_mmc[0] : 0;
        uint64_t omc_m = (all_ok && omcep >= ovm) ? (omcep - ovm) : 0;

        set_pdb(&res->items[IDX_M_BASE_OFF], all_ok, (all_ok && unan), ovm,
                "PDB UDT 字段偏移独立核查（方法类型：PDB UDT 类型布局 TI_GET_OFFSET，不读指令）：从 PDB UDT _EPROCESS（实例数=%d，全部一致=%d）直接读取非位域成员 Vm 的字节偏移 TI_GET_OFFSET=0x%llX。驱动中 m 指向工作集结构 m（MMSUPPORT），该偏移即 EPROCESS 内工作集结构 Vm/m 的基址偏移。",
                nu, unan, (unsigned long long)ovm);
        set_pdb(&res->items[IDX_MC_OFF_EP], all_ok, (all_ok && unan), omcep,
                "PDB UDT 位域类型信息独立核查（方法类型：PDB UDT 位域偏移/位置/位宽）：在 PDB UDT _EPROCESS 成员枚举中直接定位位域成员 MemoryCompressionProcess（TI_GET_OFFSET=0x%llX，并由其所属存储成员 Flags3 的 TI_GET_OFFSET 交叉印证一致=%d），同时读取位掩码与位宽。与指令扫描得到的 disp 独立。",
                (unsigned long long)omcep, (nu ? v_flags3_ok[0] : 0));
        set_pdb(&res->items[IDX_MC_MASK], all_ok, (all_ok && unan), ommc,
                "PDB UDT 位域类型信息独立核查（方法类型：PDB 位域 bitpos/bits 计算掩码）：_EPROCESS.MemoryCompressionProcess 位域 bitpos=%d、bits=%d（由 TI_GET_BITPOSITION/TI_GET_LENGTH 读出并用于计算），掩码 ((1<<bits)-1)<<bitpos = 0x%llX。",
                mbp, mbits, (unsigned long long)ommc);
        set_pdb(&res->items[IDX_MC_OFF_M], all_ok, (all_ok && unan), omc_m,
                "由两个 PDB UDT 独立偏移相减得到（方法类型：PDB UDT 类型布局差值）：MemoryCompressionProcess 在 _EPROCESS 内的字节偏移 (0x%llX，Flags3 位域) 减去 Vm（工作集结构 m）在 _EPROCESS 内的字段偏移 (0x%llX) = 0x%llX（相对 m 的 MemCompression 标志偏移）。",
                (unsigned long long)omcep, (unsigned long long)ovm, (unsigned long long)omc_m);

        /* aux: PartitionObject offset */
        uint64_t v_po[32]; int ok_po = (nu >= 1);
        for (int u = 0; u < nu; ++u) {
            uint64_t o = 0;
            int c = member_lookup(udt_ids[u], "PartitionObject", 0, &o, NULL, NULL, NULL, NULL);
            if (c != 1) ok_po = 0;
            v_po[u] = o;
        }
        for (int u = 1; u < nu; ++u) if (v_po[u] != v_po[0]) ok_po = 0;
        set_pdb(&res->items[IDX_AUX_EP_PART_OFF], ok_po, ok_po, ok_po ? v_po[0] : 0,
                "PDB UDT 字段偏移独立核查（方法类型：PDB UDT TI_GET_OFFSET，附加交叉印证项）：读取 PDB _EPROCESS 非位域成员 PartitionObject 的字段偏移 = 0x%llX，用于印证指令主来源中分区访问函数第一条 MOV 的 [RCX+disp] 位移确实对应进程分区对象指针字段。",
                (unsigned long long)(ok_po ? v_po[0] : 0));
    }

    /* --- 7) Private structure fields absent in public PDB: explicit single-source status --- */
    {
        int priv_tidx[4] = {2, 4, 6, 8}; /* representative candidates (also check all 2..11 below) */
        (void)priv_tidx;
        int found_priv_types = 0;
        for (int ti = 2; ti < 12; ++ti) {
            for (int h = 0; h < tc.nhits; ++h) if (tc.hits[h].tidx == ti) found_priv_types++;
        }
        const char *msg_fmt =
            "PDB 私有字段缺失独立核查（已实际用 DbgHelp SymEnumTypesW 遍历 PDB 类型记录核实）：在公开内核 PDB 中检索 SmPartition 所属私有分区结构候选类型名（PS_PARTITION / _PS_PARTITION / PS_SYSTEM_PARTITION / _PS_SYSTEM_PARTITION / SM_PARTITION / _SM_PARTITION / SYSTEM_PARTITION / SM_STORE_PARTITION 等），命中类型记录数=%d。公开 PDB 不导出这些 SmPartition 私有结构字段布局，故 PDB 无法独立给出该偏移数值。按任务第 3/5 点规则显式标注为「仅单一来源」（仅 Zydis 指令主来源；主来源已要求不同指令位置推导值一致唯一，未猜测）。";
        set_pdb(&res->items[IDX_SM_PART_OFF], 0, 1, 0, msg_fmt, found_priv_types);
        set_pdb(&res->items[IDX_STORE_CAP_OFF], 0, 1, 0, msg_fmt, found_priv_types);
    }

    /* --- 8) cave & cave_ts: PDB has no code-cave symbol; independent boundary confirmation --- */
    check_cave_boundary_pdb(&res->items[IDX_CAVE], res->items[IDX_CAVE].value, 0, "cave（第一段）", 0, 0);
    check_cave_boundary_pdb(&res->items[IDX_CAVE_TS], res->items[IDX_CAVE_TS].value,
                            res->items[IDX_CAVE].value, "cave_ts（第二段独立填充洞，按驱动 find_cave_from(0x6CF2F7,96) 规则）",
                            1, (uint64_t)(res->items[IDX_CAVE].value + 96));

    if (g_symbuf) { free(g_symbuf); g_symbuf = NULL; }
    SymCleanup(g_hp);
    if (g_vbase) { VirtualFree(g_vbase, 0, MEM_RELEASE); g_vbase = NULL; g_modbase = 0; }
    if (g_syms) { free(g_syms); g_syms = NULL; g_nsym = 0; }
    return 1;
}
