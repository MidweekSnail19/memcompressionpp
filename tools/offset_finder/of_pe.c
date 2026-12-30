#include "of_common.h"

unsigned char *g_img = NULL;
unsigned char *g_valid = NULL;
uint64_t g_imgsz = 0;
uint64_t g_imgbase = 0;
uint32_t g_timestamp = 0;
OF_SEC g_secs[64];
int g_nsec = 0;
OF_RF *g_rf = NULL;
int g_nrf = 0;
ZydisDecoder g_dec;
ZydisFormatter g_fmt;

int g_rsds_present = 0;
unsigned char g_rsds_guid[16];
uint32_t g_rsds_age = 0;
char g_rsds_guid_compact[33];
char g_rsds_20_hex[41];
char g_rsds_pdb_name[64];

static uint32_t rd_u32(const unsigned char *p) {
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}
static uint16_t rd_u16(const unsigned char *p) {
    uint16_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}
static uint64_t rd_u64(const unsigned char *p) {
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

ZydisRegister of_fullreg(ZydisRegister r) {
    return ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, r);
}
int of_is_stack_reg(ZydisRegister r) {
    r = of_fullreg(r);
    return r == ZYDIS_REGISTER_RSP || r == ZYDIS_REGISTER_RBP || r == ZYDIS_REGISTER_R11 || r == ZYDIS_REGISTER_R12;
}
int of_is_volatile_reg(ZydisRegister r) {
    r = of_fullreg(r);
    return r == ZYDIS_REGISTER_RAX || r == ZYDIS_REGISTER_RCX || r == ZYDIS_REGISTER_RDX ||
           r == ZYDIS_REGISTER_R8 || r == ZYDIS_REGISTER_R9 || r == ZYDIS_REGISTER_R10 || r == ZYDIS_REGISTER_R11;
}

int of_is_exec_rva(uint64_t r) {
    for (int i = 0; i < g_nsec; ++i) {
        if ((g_secs[i].chars & IMAGE_SCN_MEM_EXECUTE) && r >= g_secs[i].va && r < g_secs[i].va + g_secs[i].vsz) return 1;
    }
    return 0;
}
int of_is_nonexec_rva(uint64_t r) {
    for (int i = 0; i < g_nsec; ++i) {
        if (!(g_secs[i].chars & IMAGE_SCN_MEM_EXECUTE) && r >= g_secs[i].va && r < g_secs[i].va + g_secs[i].vsz) return 1;
    }
    return 0;
}
OF_SEC *of_find_sec(const char *name) {
    for (int i = 0; i < g_nsec; ++i) {
        if (strcmp(g_secs[i].name, name) == 0) return &g_secs[i];
    }
    return NULL;
}
int of_rva_in_sec(uint64_t rva, const char *sec_name) {
    OF_SEC *s = of_find_sec(sec_name);
    if (!s) return 0;
    return rva >= s->va && rva < s->va + s->vsz;
}

int of_dec(uint64_t rva, ZydisDecodedInstruction *ins, ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]) {
    if (rva >= g_imgsz) return 0;
    ZydisDecoderContext ctx;
    ZydisDecodedInstruction ti;
    ZydisDecodedOperand to[ZYDIS_MAX_OPERAND_COUNT];
    ZydisDecodedInstruction *pi = ins ? ins : &ti;
    ZydisDecodedOperand *po = ops ? ops : to;
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&g_dec, &ctx, g_img + rva, g_imgsz - rva, pi))) return 0;
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeOperands(&g_dec, &ctx, pi, po, ZYDIS_MAX_OPERAND_COUNT))) return 0;
    return (int)pi->length;
}

uint64_t of_abs_target(uint64_t rva, const ZydisDecodedInstruction *ins, const ZydisDecodedOperand *op) {
    uint64_t t = 0;
    if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(ins, op, g_imgbase + rva, &t))) return 0;
    if (t < g_imgbase) return 0;
    return t - g_imgbase;
}

void of_fmt(uint64_t rva, char *buf, size_t n) {
    ZydisDecodedInstruction ins;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!of_dec(rva, &ins, ops)) {
        snprintf(buf, n, "<decode-failed>");
        return;
    }
    if (!ZYAN_SUCCESS(ZydisFormatterFormatInstruction(&g_fmt, &ins, ops, ins.operand_count_visible, buf, (ZyanUSize)n, g_imgbase + rva, NULL))) {
        snprintf(buf, n, "<format-failed>");
    }
}

static int cmp_rf(const void *a, const void *b) {
    uint32_t x = ((const OF_RF *)a)->begin;
    uint32_t y = ((const OF_RF *)b)->begin;
    return (x > y) ? 1 : (x < y ? -1 : 0);
}

int of_find_enclosing_rf(uint64_t rva) {
    int lo = 0, hi = g_nrf - 1, best = -1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (g_rf[mid].begin <= rva) {
            best = mid;
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    if (best >= 0 && rva < g_rf[best].end) return best;
    return -1;
}

static int wl_push(uint32_t **buf, size_t *n, size_t *cap, uint32_t v) {
    if (*n >= *cap) {
        size_t ncap = (*cap == 0) ? 65536 : (*cap * 2);
        uint32_t *nb = (uint32_t *)realloc(*buf, ncap * sizeof(uint32_t));
        if (!nb) return 0;
        *buf = nb;
        *cap = ncap;
    }
    (*buf)[(*n)++] = v;
    return 1;
}

static void cfg_run_chunk(uint64_t lo, uint64_t hi, uint32_t **wl_buf, size_t *wl_cap) {
    size_t wn = 0, wi = 0;
    if (!wl_push(wl_buf, &wn, wl_cap, (uint32_t)lo)) return;
    while (wi < wn) {
        uint64_t cur = (*wl_buf)[wi++];
        while (cur < hi) {
            if (!of_is_exec_rva(cur) || g_valid[cur]) break;
            ZydisDecodedInstruction ins;
            ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
            int l = of_dec(cur, &ins, ops);
            if (l <= 0) break;
            g_valid[cur] = 1;
            ZydisMnemonic m = ins.mnemonic;
            int is_jcc = (ins.meta.category == ZYDIS_CATEGORY_COND_BR);
            int is_jmp = (m == ZYDIS_MNEMONIC_JMP);
            int is_ret = (m == ZYDIS_MNEMONIC_RET || m == ZYDIS_MNEMONIC_IRET || m == ZYDIS_MNEMONIC_IRETD || m == ZYDIS_MNEMONIC_IRETQ);
            int is_int3 = (m == ZYDIS_MNEMONIC_INT3 || m == ZYDIS_MNEMONIC_HLT || m == ZYDIS_MNEMONIC_UD2);
            if ((is_jcc || is_jmp) && ins.operand_count_visible >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ops[0].imm.is_relative) {
                uint64_t t = of_abs_target(cur, &ins, &ops[0]);
                if (t >= lo && t < hi && of_is_exec_rva(t) && !g_valid[t]) {
                    wl_push(wl_buf, &wn, wl_cap, (uint32_t)t);
                }
            }
            if (is_jmp || is_ret || is_int3) break;
            cur += (uint64_t)l;
        }
    }
}
static void build_valid_map(uint64_t pdata_va, uint64_t pdata_sz) {
    uint32_t *s_buf = NULL;
    size_t s_cap = 0;
    int rf_cap = (int)(pdata_sz / 12) + 64;
    g_rf = (OF_RF *)calloc((size_t)rf_cap, sizeof(OF_RF));
    if (!g_rf) return;
    g_nrf = 0;
    for (uint64_t off = 0; off + 12 <= pdata_sz; off += 12) {
        uint32_t b = rd_u32(g_img + pdata_va + off);
        uint32_t e = rd_u32(g_img + pdata_va + off + 4);
        uint32_t u = rd_u32(g_img + pdata_va + off + 8);
        if (b == 0 || e <= b || !of_is_exec_rva(b)) continue;
        if (g_nrf >= rf_cap) break;
        g_rf[g_nrf].begin = b;
        g_rf[g_nrf].end = e;
        g_rf[g_nrf].unwind = u;
        g_nrf++;
    }
    qsort(g_rf, (size_t)g_nrf, sizeof(OF_RF), cmp_rf);
    int w = 0;
    for (int i = 0; i < g_nrf; ++i) {
        if (w == 0 || g_rf[w - 1].begin != g_rf[i].begin) {
            g_rf[w++] = g_rf[i];
        } else if (g_rf[i].end > g_rf[w - 1].end) {
            g_rf[w - 1].end = g_rf[i].end;
        }
    }
    g_nrf = w;

    for (int i = 0; i < g_nrf; ++i) cfg_run_chunk(g_rf[i].begin, g_rf[i].end, &s_buf, &s_cap);

    /* Leaf functions outside .pdata: seed after 0xCC padding runs, bounded chunk ends. */
    for (int s = 0; s < g_nsec; ++s) {
        if (!(g_secs[s].chars & IMAGE_SCN_MEM_EXECUTE)) continue;
        uint64_t lo = g_secs[s].va, hi = lo + g_secs[s].vsz;
        for (uint64_t p = lo + 2; p + 2 < hi; ++p) {
            if (!g_valid[p] && g_img[p - 1] == 0xCC && g_img[p - 2] == 0xCC && g_img[p] != 0xCC) {
                uint64_t end = p + 1;
                uint64_t lim = (p + 4096 < hi) ? (p + 4096) : hi;
                while (end + 1 < lim) {
                    if (g_img[end] == 0xCC && g_img[end + 1] == 0xCC) break;
                    end++;
                }
                cfg_run_chunk(p, end, &s_buf, &s_cap);
            }
        }
    }
    free(s_buf);
}

uint64_t of_next_ins(uint64_t cur) {
    int l = of_dec(cur, NULL, NULL);
    if (l <= 0) return 0;
    uint64_t n = cur + (uint64_t)l;
    if (n >= g_imgsz || !g_valid[n]) return 0;
    return n;
}

uint64_t of_prev_ins(uint64_t cur, uint64_t lo_bound) {
    if (cur <= lo_bound) return 0;
    for (int back = 1; back <= 15; ++back) {
        if (cur - (uint64_t)back < lo_bound) break;
        uint64_t q = cur - (uint64_t)back;
        if (!g_valid[q]) continue;
        int l = of_dec(q, NULL, NULL);
        if (l > 0 && q + (uint64_t)l == cur) return q;
    }
    return 0;
}

int of_is_direct_call_at(uint64_t p, uint64_t tgt_rva) {
    if (p >= g_imgsz || !g_valid[p]) return 0;
    ZydisDecodedInstruction ins;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    int l = of_dec(p, &ins, ops);
    if (l != 5 || ins.mnemonic != ZYDIS_MNEMONIC_CALL) return 0;
    if (!ops[0].imm.is_relative || ops[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return 0;
    return of_abs_target(p, &ins, &ops[0]) == tgt_rva;
}

int of_find_all_calls_to(uint64_t tgt_rva, uint64_t *out, int max_out) {
    int n = 0;
    for (int s = 0; s < g_nsec; ++s) {
        if (!(g_secs[s].chars & IMAGE_SCN_MEM_EXECUTE)) continue;
        uint64_t lo = g_secs[s].va, hi = lo + g_secs[s].vsz;
        for (uint64_t p = lo; p + 5 <= hi; ++p) {
            if (g_img[p] != 0xE8 || !g_valid[p]) continue;
            int32_t rel = 0;
            memcpy(&rel, g_img + p + 1, 4);
            if ((uint64_t)((int64_t)p + 5 + (int64_t)rel) != tgt_rva) continue;
            if (of_is_direct_call_at(p, tgt_rva)) {
                if (n < max_out && out) out[n] = p;
                n++;
            }
        }
    }
    return n;
}

uint64_t of_find_first_cc_run(uint64_t from_rva, uint64_t end_rva, uint64_t need, uint64_t *out_run_len) {
    if (end_rva > g_imgsz) end_rva = g_imgsz;
    uint64_t run = 0, start = 0;
    for (uint64_t r = from_rva; r < end_rva; ++r) {
        if (g_img[r] == 0xCC) {
            if (run == 0) start = r;
            run++;
            if (run >= need) {
                /* extend run to full length for reporting */
                uint64_t full = run;
                while (start + full < end_rva && g_img[start + full] == 0xCC) full++;
                if (out_run_len) *out_run_len = full;
                return start;
            }
        } else {
            run = 0;
        }
    }
    return 0;
}

int of_func_cfg_index_of(const OF_FUNC_CFG *fc, uint64_t rva) {
    int lo = 0, hi = fc->n - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (fc->rvas[mid] < rva) lo = mid + 1;
        else if (fc->rvas[mid] > rva) hi = mid - 1;
        else return mid;
    }
    return -1;
}

static void fc_add_edge(OF_FUNC_CFG *fc, int from_idx, int to_idx) {
    if (fc->pred_cnt >= fc->pred_cap) return;
    int k = fc->pred_cnt++;
    fc->pred_to[k] = from_idx;
    fc->pred_next[k] = fc->pred_head[to_idx];
    fc->pred_head[to_idx] = k;
}

int of_reg_slot16(ZydisRegister full_reg) {
    static const ZydisRegister gp[16] = {
        ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_RDX, ZYDIS_REGISTER_RBX,
        ZYDIS_REGISTER_RSP, ZYDIS_REGISTER_RBP, ZYDIS_REGISTER_RSI, ZYDIS_REGISTER_RDI,
        ZYDIS_REGISTER_R8, ZYDIS_REGISTER_R9, ZYDIS_REGISTER_R10, ZYDIS_REGISTER_R11,
        ZYDIS_REGISTER_R12, ZYDIS_REGISTER_R13, ZYDIS_REGISTER_R14, ZYDIS_REGISTER_R15
    };
    for (int i = 0; i < 16; ++i) {
        if (gp[i] == full_reg) return i;
    }
    return -1;
}

static int is_call_or_branch_mnem(ZydisMnemonic m) {
    return m == ZYDIS_MNEMONIC_CALL || m == ZYDIS_MNEMONIC_JMP || m == ZYDIS_MNEMONIC_RET ||
           m == ZYDIS_MNEMONIC_CMP || m == ZYDIS_MNEMONIC_TEST || m == ZYDIS_MNEMONIC_NOP;
}

int of_func_cfg_build(OF_FUNC_CFG *fc, uint64_t lo, uint64_t hi) {
    memset(fc, 0, sizeof(*fc));
    fc->lo = lo;
    fc->hi = hi;
    uint64_t cap = (hi > lo) ? (hi - lo) : 0;
    fc->rvas = (uint64_t *)malloc(sizeof(uint64_t) * (size_t)(cap + 16));
    fc->lens = (int *)malloc(sizeof(int) * (size_t)(cap + 16));
    if (!fc->rvas || !fc->lens) return 0;
    fc->n = 0;
    for (uint64_t cur = lo; cur < hi && fc->n < (int)cap; ++cur) {
        if (!g_valid[cur]) continue;
        int l = of_dec(cur, NULL, NULL);
        if (l <= 0 || cur + (uint64_t)l > hi) continue;
        fc->rvas[fc->n] = cur;
        fc->lens[fc->n] = l;
        fc->n++;
    }
    if (fc->n == 0) return 0;

    fc->pred_cap = fc->n * 2 + 16;
    fc->pred_head = (int *)malloc(sizeof(int) * (size_t)fc->n);
    fc->pred_next = (int *)malloc(sizeof(int) * (size_t)fc->pred_cap);
    fc->pred_to = (int *)malloc(sizeof(int) * (size_t)fc->pred_cap);
    fc->rsp_off = (int64_t *)calloc((size_t)fc->n, sizeof(int64_t));
    fc->rsp_known = (uint8_t *)calloc((size_t)fc->n, 1);
    fc->fp_off = (int64_t *)calloc((size_t)fc->n * 16, sizeof(int64_t));
    fc->fp_known = (uint8_t *)calloc((size_t)fc->n * 16, 1);
    if (!fc->pred_head || !fc->pred_next || !fc->pred_to || !fc->rsp_off || !fc->rsp_known || !fc->fp_off || !fc->fp_known) return 0;
    for (int i = 0; i < fc->n; ++i) fc->pred_head[i] = -1;

    /* BFS over CFG successors for rsp_off and frame-pointer state propagation */
    int *queue = (int *)malloc(sizeof(int) * (size_t)fc->n);
    if (!queue) return 0;
    int qh = 0, qt = 0;
    queue[qt++] = 0;
    fc->rsp_known[0] = 1;
    fc->rsp_off[0] = 0;

    while (qh < qt) {
        int j = queue[qh++];
        uint64_t rva = fc->rvas[j];
        ZydisDecodedInstruction ins;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        int l = of_dec(rva, &ins, ops);
        if (l <= 0) continue;
        ZydisMnemonic m = ins.mnemonic;
        int is_jcc = (ins.meta.category == ZYDIS_CATEGORY_COND_BR);
        int is_jmp = (m == ZYDIS_MNEMONIC_JMP);
        int is_ret = (m == ZYDIS_MNEMONIC_RET || m == ZYDIS_MNEMONIC_IRET || m == ZYDIS_MNEMONIC_IRETD || m == ZYDIS_MNEMONIC_IRETQ);
        int is_int3 = (m == ZYDIS_MNEMONIC_INT3 || m == ZYDIS_MNEMONIC_HLT || m == ZYDIS_MNEMONIC_UD2);

        int64_t next_rsp = fc->rsp_off[j];
        int64_t next_fp_off[16];
        uint8_t next_fp_known[16];
        memcpy(next_fp_off, &fc->fp_off[j * 16], sizeof(next_fp_off));
        memcpy(next_fp_known, &fc->fp_known[j * 16], sizeof(next_fp_known));

        if (m == ZYDIS_MNEMONIC_PUSH) {
            int w = (ops[0].size == 16) ? 2 : 8;
            next_rsp -= w;
        } else if (m == ZYDIS_MNEMONIC_POP) {
            int w = (ops[0].size == 16) ? 2 : 8;
            next_rsp += w;
        } else if ((m == ZYDIS_MNEMONIC_SUB || m == ZYDIS_MNEMONIC_ADD) &&
                   ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && of_fullreg(ops[0].reg.value) == ZYDIS_REGISTER_RSP &&
                   ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            int64_t im = ops[1].imm.value.s;
            next_rsp += (m == ZYDIS_MNEMONIC_SUB) ? -im : im;
        }

        /* Track simple stack-frame pointer derivation (mov rX, rsp / lea rX, [rsp+d] / mov rX, rFrame). */
        for (int oi = 0; oi < ins.operand_count_visible; ++oi) {
            if (!(ops[oi].actions & (ZYDIS_OPERAND_ACTION_WRITE | ZYDIS_OPERAND_ACTION_CONDWRITE))) continue;
            if (ops[oi].type != ZYDIS_OPERAND_TYPE_REGISTER) continue;
            ZydisRegister dr = of_fullreg(ops[oi].reg.value);
            int rs = of_reg_slot16(dr);
            if (rs < 0 || dr == ZYDIS_REGISTER_RSP) continue;
            if (m == ZYDIS_MNEMONIC_MOV && ins.operand_count_visible >= 2 && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                ZydisRegister sr = of_fullreg(ops[1].reg.value);
                int ss = of_reg_slot16(sr);
                if (sr == ZYDIS_REGISTER_RSP) {
                    next_fp_known[rs] = 1;
                    next_fp_off[rs] = next_rsp;
                    continue;
                }
                if (ss >= 0 && next_fp_known[ss]) {
                    next_fp_known[rs] = next_fp_known[ss];
                    next_fp_off[rs] = next_fp_off[ss];
                    continue;
                }
            }
            if (m == ZYDIS_MNEMONIC_LEA && ins.operand_count_visible >= 2 && ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                of_fullreg(ops[1].mem.base) == ZYDIS_REGISTER_RSP && ops[1].mem.index == ZYDIS_REGISTER_NONE) {
                next_fp_known[rs] = 1;
                next_fp_off[rs] = fc->rsp_off[j] + ops[1].mem.disp.value;
                continue;
            }
            if (!is_call_or_branch_mnem(m)) {
                next_fp_known[rs] = 0;
            }
        }
        if (m == ZYDIS_MNEMONIC_CALL) {
            for (int s = 0; s < 16; ++s) {
                ZydisRegister cr = 0;
                /* clear frame-pointer tracking on volatile registers after calls */
                switch (s) {
                    case 0: cr = ZYDIS_REGISTER_RAX; break;
                    case 1: cr = ZYDIS_REGISTER_RCX; break;
                    case 2: cr = ZYDIS_REGISTER_RDX; break;
                    case 9: cr = ZYDIS_REGISTER_R9; break;
                    case 10: cr = ZYDIS_REGISTER_R10; break;
                    case 11: cr = ZYDIS_REGISTER_R11; break;
                    default: break;
                }
                if (cr && of_is_volatile_reg(cr)) next_fp_known[s] = 0;
            }
        }

        int succs[3];
        int ns = 0;
        if (!is_jmp && !is_ret && !is_int3) {
            int fi = of_func_cfg_index_of(fc, rva + (uint64_t)l);
            if (fi >= 0) succs[ns++] = fi;
        }
        if ((is_jcc || is_jmp) && ins.operand_count_visible >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ops[0].imm.is_relative) {
            uint64_t t = of_abs_target(rva, &ins, &ops[0]);
            int ti = of_func_cfg_index_of(fc, t);
            if (ti >= 0 && ns < 3) succs[ns++] = ti;
        }
        for (int k = 0; k < ns; ++k) {
            int s = succs[k];
            fc_add_edge(fc, j, s);
            if (!fc->rsp_known[s] && m != ZYDIS_MNEMONIC_LEAVE) {
                fc->rsp_known[s] = 1;
                fc->rsp_off[s] = next_rsp;
                memcpy(&fc->fp_off[s * 16], next_fp_off, sizeof(next_fp_off));
                memcpy(&fc->fp_known[s * 16], next_fp_known, sizeof(next_fp_known));
                queue[qt++] = s;
            }
        }
    }
    /* Add fallthrough edges that were already rsp_known (crossed via another path) */
    for (int j = 0; j < fc->n; ++j) {
        uint64_t rva = fc->rvas[j];
        ZydisDecodedInstruction ins;
        int l = of_dec(rva, &ins, NULL);
        if (l <= 0) continue;
        ZydisMnemonic m = ins.mnemonic;
        int is_jmp = (m == ZYDIS_MNEMONIC_JMP);
        int is_ret = (m == ZYDIS_MNEMONIC_RET || m == ZYDIS_MNEMONIC_IRET || m == ZYDIS_MNEMONIC_IRETD || m == ZYDIS_MNEMONIC_IRETQ);
        int is_int3 = (m == ZYDIS_MNEMONIC_INT3 || m == ZYDIS_MNEMONIC_HLT || m == ZYDIS_MNEMONIC_UD2);
        if (!is_jmp && !is_ret && !is_int3) {
            int fi = of_func_cfg_index_of(fc, rva + (uint64_t)l);
            if (fi >= 0) {
                /* check if already present in pred list of fi */
                int present = 0;
                for (int e = fc->pred_head[fi]; e != -1; e = fc->pred_next[e]) {
                    if (fc->pred_to[e] == j) { present = 1; break; }
                }
                if (!present) fc_add_edge(fc, j, fi);
            }
        }
    }
    free(queue);
    return 1;
}

void of_func_cfg_free(OF_FUNC_CFG *fc) {
    free(fc->rvas);
    free(fc->lens);
    free(fc->pred_head);
    free(fc->pred_next);
    free(fc->pred_to);
    free(fc->rsp_off);
    free(fc->rsp_known);
    free(fc->fp_off);
    free(fc->fp_known);
    memset(fc, 0, sizeof(*fc));
}

int of_func_cfg_preds(const OF_FUNC_CFG *fc, int idx, int *out_preds, int max_out) {
    int n = 0;
    if (idx < 0 || idx >= fc->n) return 0;
    for (int e = fc->pred_head[idx]; e != -1 && n < max_out; e = fc->pred_next[e]) {
        out_preds[n++] = fc->pred_to[e];
    }
    return n;
}

static void extract_rsds(uint64_t dbg_va, uint64_t dbg_sz) {
    g_rsds_present = 0;
    if (!dbg_va || !dbg_sz || dbg_va + dbg_sz > g_imgsz) return;
    for (uint64_t off = 0; off + 28 <= dbg_sz; off += 28) {
        const unsigned char *d = g_img + dbg_va + off;
        uint32_t type = rd_u32(d + 12);
        uint32_t size = rd_u32(d + 16);
        uint32_t addr_raw = rd_u32(d + 20);
        if (type != 2 /* IMAGE_DEBUG_TYPE_CODEVIEW */) continue;
        if (!size || size < 24 || (uint64_t)addr_raw + size > g_imgsz) continue;
        const unsigned char *p = g_img + addr_raw;
        if (memcmp(p, "RSDS", 4) != 0) continue;
        g_rsds_present = 1;
        memcpy(g_rsds_guid, p + 4, 16);
        g_rsds_age = rd_u32(p + 20);
        uint32_t d1 = rd_u32(g_rsds_guid + 0);
        uint16_t d2 = rd_u16(g_rsds_guid + 4);
        uint16_t d3 = rd_u16(g_rsds_guid + 6);
        snprintf(g_rsds_guid_compact, sizeof(g_rsds_guid_compact),
                 "%08X%04X%04X%02X%02X%02X%02X%02X%02X%02X%02X",
                 d1, d2, d3, g_rsds_guid[8], g_rsds_guid[9], g_rsds_guid[10],
                 g_rsds_guid[11], g_rsds_guid[12], g_rsds_guid[13], g_rsds_guid[14], g_rsds_guid[15]);
        for (int i = 0; i < 20; ++i) snprintf(g_rsds_20_hex + 2 * i, 3, "%02X", p[4 + i]);
        size_t maxn = (size > 24) ? (size - 24) : 0;
        if (maxn >= sizeof(g_rsds_pdb_name)) maxn = sizeof(g_rsds_pdb_name) - 1;
        size_t k = 0;
        while (k < maxn && p[24 + k] != 0) {
            g_rsds_pdb_name[k] = (char)p[24 + k];
            k++;
        }
        g_rsds_pdb_name[k] = 0;
        break;
    }
}

int of_load_pe(const char *pe_path) {
    SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS);
    HANDLE hf = CreateFileA(pe_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    DWORD fsz = GetFileSize(hf, NULL);
    if (fsz == INVALID_FILE_SIZE || fsz < 0x400) { CloseHandle(hf); return 0; }
    unsigned char *raw = (unsigned char *)malloc(fsz);
    if (!raw) { CloseHandle(hf); return 0; }
    DWORD rd = 0;
    BOOL okr = ReadFile(hf, raw, fsz, &rd, NULL);
    CloseHandle(hf);
    if (!okr || rd != fsz) { free(raw); return 0; }

    if (raw[0] != 'M' || raw[1] != 'Z') { free(raw); return 0; }
    uint32_t peoff = rd_u32(raw + 0x3C);
    if (peoff + 24 + 0x108 > fsz) { free(raw); return 0; }
    if (memcmp(raw + peoff, "PE\0\0", 4) != 0) { free(raw); return 0; }
    if (rd_u16(raw + peoff + 4) != 0x8664) { free(raw); return 0; } /* AMD64 only */

    g_imgbase = rd_u64(raw + peoff + 24 + 24);
    g_imgsz = rd_u32(raw + peoff + 24 + 56);
    g_timestamp = rd_u32(raw + peoff + 8);
    uint32_t sizeof_hdr = rd_u32(raw + peoff + 24 + 60);
    int nsec = rd_u16(raw + peoff + 6);
    uint16_t osz = rd_u16(raw + peoff + 20);
    if (g_imgsz < 0x10000 || g_imgsz > 0x20000000 || nsec < 1 || nsec > 64) { free(raw); return 0; }

    g_img = (unsigned char *)calloc(1, g_imgsz);
    if (!g_img) { free(raw); return 0; }
    if (sizeof_hdr > g_imgsz) sizeof_hdr = (uint32_t)g_imgsz;
    if (sizeof_hdr > fsz) sizeof_hdr = fsz;
    memcpy(g_img, raw, sizeof_hdr);

    IMAGE_SECTION_HEADER *sh = (IMAGE_SECTION_HEADER *)(raw + peoff + 24 + osz);
    uint64_t pdata_va = 0, pdata_sz = 0;
    g_nsec = 0;
    for (int i = 0; i < nsec; ++i) {
        uint32_t va = sh[i].VirtualAddress;
        uint32_t vsz = sh[i].Misc.VirtualSize ? sh[i].Misc.VirtualSize : sh[i].SizeOfRawData;
        uint32_t rawsz = sh[i].SizeOfRawData;
        uint32_t rawptr = sh[i].PointerToRawData;
        if ((uint64_t)va + vsz > g_imgsz) vsz = (uint32_t)(g_imgsz - va);
        if (rawptr && rawsz && (uint64_t)rawptr + rawsz <= fsz) {
            uint32_t cp = rawsz < vsz ? rawsz : vsz;
            memcpy(g_img + va, raw + rawptr, cp);
        }
        OF_SEC *s = &g_secs[g_nsec++];
        s->va = va;
        s->vsz = vsz;
        s->raw_size = rawsz;
        s->raw_ptr = rawptr;
        s->chars = sh[i].Characteristics;
        memset(s->name, 0, sizeof(s->name));
        memcpy(s->name, sh[i].Name, 8);
        if (strcmp(s->name, ".pdata") == 0) {
            pdata_va = va;
            pdata_sz = vsz;
        }
    }

    /* Data directories: debug dir is index 6 at OptionalHeader offset 112 + 8*6 */
    uint64_t opt_off = peoff + 24;
    uint64_t dbg_dir_off = opt_off + 112 + 8 * 6;
    uint32_t dbg_va = 0, dbg_sz = 0;
    if (dbg_dir_off + 8 <= fsz) {
        dbg_va = rd_u32(raw + dbg_dir_off);
        dbg_sz = rd_u32(raw + dbg_dir_off + 4);
    }
    free(raw);

    extract_rsds(dbg_va, dbg_sz);

    if (!ZYAN_SUCCESS(ZydisDecoderInit(&g_dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64))) return 0;
    ZydisFormatterInit(&g_fmt, ZYDIS_FORMATTER_STYLE_INTEL);

    g_valid = (unsigned char *)calloc(1, g_imgsz);
    if (!g_valid) return 0;
    build_valid_map(pdata_va, pdata_sz);
    return 1;
}
