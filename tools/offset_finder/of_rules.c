#include "of_rules.h"

/* =========================================================================
 * Zydis main-source rule module.
 * This file NEVER calls DbgHelp / PDB APIs. All offsets, masks, RVAs and capacity
 * constants are read from instruction operands of matched instructions; semantic
 * templates wildcard numeric displacements/immediates and rel32 targets that vary
 * across kernel builds.
 * ========================================================================= */

#define K_ANY 0
#define K_REG 1
#define K_MEM 2
#define K_IMM 3

enum {
    RG_RAX = 0, RG_RCX = 1, RG_RDX = 2, RG_RBX = 3, RG_RSP = 4, RG_RBP = 5, RG_RSI = 6, RG_RDI = 7,
    RG_R8 = 8, RG_R9 = 9, RG_R10 = 10, RG_R11 = 11, RG_R12 = 12, RG_R13 = 13, RG_R14 = 14, RG_R15 = 15,
    RG_D0 = 16, RG_D1 = 17, RG_D2 = 18, RG_D3 = 19
};

typedef struct {
    ZydisMnemonic mnem;
    int cond_br;
    int k0, w0, r0, b0;
    int k1, w1, r1, b1;
    int len;
    int self_xor;
} SStep;

typedef struct {
    int n_cand;
    uint64_t cand_rva[64];
    uint64_t cap_rva[64][24];
} TplSearch;

static void sstep_default_init(SStep *s) {
    memset(s, 0, sizeof(*s));
    s->mnem = ZYDIS_MNEMONIC_INVALID;
    s->r0 = s->b0 = s->r1 = s->b1 = -1;
}

static int match_step_at(uint64_t rva, const SStep *st, ZydisRegister role_reg[20], int role_bound[20]) {
    ZydisDecodedInstruction ins;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    int l = of_dec(rva, &ins, ops);
    if (l <= 0) return 0;
    if (st->len && l != st->len) return 0;
    if (st->cond_br) {
        if (ins.meta.category != ZYDIS_CATEGORY_COND_BR) return 0;
    } else if (st->mnem != ZYDIS_MNEMONIC_INVALID && ins.mnemonic != st->mnem) {
        return 0;
    }
    if (st->self_xor) {
        if (ins.operand_count_visible < 2 || ops[0].type != ZYDIS_OPERAND_TYPE_REGISTER || ops[1].type != ZYDIS_OPERAND_TYPE_REGISTER) return 0;
        if (of_fullreg(ops[0].reg.value) != of_fullreg(ops[1].reg.value)) return 0;
    }
    int kinds[2] = { st->k0, st->k1 };
    int ws[2] = { st->w0, st->w1 };
    int rs[2] = { st->r0, st->r1 };
    int bs[2] = { st->b0, st->b1 };
    for (int i = 0; i < 2; ++i) {
        if (kinds[i] == K_ANY) continue;
        if (ins.operand_count_visible <= (ZyanU8)i) return 0;
        const ZydisDecodedOperand *o = &ops[i];
        if (kinds[i] == K_REG && o->type != ZYDIS_OPERAND_TYPE_REGISTER) return 0;
        if (kinds[i] == K_MEM) {
            if (o->type != ZYDIS_OPERAND_TYPE_MEMORY) return 0;
            if (o->mem.index != ZYDIS_REGISTER_NONE) return 0;
            if (o->mem.base == ZYDIS_REGISTER_RIP || o->mem.base == ZYDIS_REGISTER_NONE) return 0;
        }
        if (kinds[i] == K_IMM && o->type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return 0;
        if (ws[i] && o->size != (ZyanU16)ws[i]) return 0;
        if (rs[i] >= 0) {
            if (o->type != ZYDIS_OPERAND_TYPE_REGISTER) return 0;
            ZydisRegister fr = of_fullreg(o->reg.value);
            if (!role_bound[rs[i]]) { role_reg[rs[i]] = fr; role_bound[rs[i]] = 1; }
            else if (role_reg[rs[i]] != fr) return 0;
        }
        if (bs[i] >= 0) {
            if (o->type != ZYDIS_OPERAND_TYPE_MEMORY) return 0;
            ZydisRegister fb = of_fullreg(o->mem.base);
            if (!role_bound[bs[i]]) { role_reg[bs[i]] = fb; role_bound[bs[i]] = 1; }
            else if (role_reg[bs[i]] != fb) return 0;
        }
    }
    return l;
}

static void run_template_at_pdata_starts(const SStep *steps, int nsteps, TplSearch *out) {
    static const ZydisRegister gp[16] = {
        ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_RDX, ZYDIS_REGISTER_RBX,
        ZYDIS_REGISTER_RSP, ZYDIS_REGISTER_RBP, ZYDIS_REGISTER_RSI, ZYDIS_REGISTER_RDI,
        ZYDIS_REGISTER_R8, ZYDIS_REGISTER_R9, ZYDIS_REGISTER_R10, ZYDIS_REGISTER_R11,
        ZYDIS_REGISTER_R12, ZYDIS_REGISTER_R13, ZYDIS_REGISTER_R14, ZYDIS_REGISTER_R15
    };
    memset(out, 0, sizeof(*out));
    for (int f = 0; f < g_nrf; ++f) {
        uint64_t cur = g_rf[f].begin;
        if (!of_is_exec_rva(cur)) continue;
        ZydisRegister role_reg[20];
        int role_bound[20];
        for (int i = 0; i < 16; ++i) { role_reg[i] = gp[i]; role_bound[i] = 1; }
        for (int i = 16; i < 20; ++i) { role_reg[i] = ZYDIS_REGISTER_NONE; role_bound[i] = 0; }

        int ok = 1;
        uint64_t step_rvas[24];
        for (int s = 0; s < nsteps && s < 24; ++s) {
            if (cur >= g_rf[f].end || !g_valid[cur]) { ok = 0; break; }
            int l = match_step_at(cur, &steps[s], role_reg, role_bound);
            if (l <= 0) { ok = 0; break; }
            step_rvas[s] = cur;
            cur += (uint64_t)l;
        }
        if (ok) {
            if (out->n_cand < 64) {
                out->cand_rva[out->n_cand] = g_rf[f].begin;
                for (int s = 0; s < 24; ++s) out->cap_rva[out->n_cand][s] = (s < nsteps) ? step_rvas[s] : 0;
            }
            out->n_cand++;
        }
    }
}

/* ---------- helpers ---------- */

static void item_init_defaults(OF_RESULTS *res) {
    static const char *site_keys[6] = {
        "site_compress_fast_reset", "site_compress_dict_prefix", "site_decompress",
        "site_decompress_dict_prefix", "site_compress_hc", "site_compress_hc_dict_prefix"
    };
    static const char *site_labels[6] = {
        "codec 调用点 [0] site_compress_fast_reset",
        "codec 调用点 [1] site_compress_dict_prefix",
        "codec 调用点 [2] site_decompress",
        "codec 调用点 [3] site_decompress_dict_prefix",
        "codec 调用点 [4] site_compress_hc",
        "codec 调用点 [5] site_compress_hc_dict_prefix"
    };
    static const char *fn_keys[6] = {
        "fn_compress_fast_reset", "fn_compress_dict_prefix", "fn_decompress",
        "fn_decompress_dict_prefix", "fn_compress_hc", "fn_compress_hc_dict_prefix"
    };
    static const char *fn_labels[6] = {
        "codec 目标函数 [0] fn_compress_fast_reset",
        "codec 目标函数 [1] fn_compress_dict_prefix",
        "codec 目标函数 [2] fn_decompress",
        "codec 目标函数 [3] fn_decompress_dict_prefix",
        "codec 目标函数 [4] fn_compress_hc",
        "codec 目标函数 [5] fn_compress_hc_dict_prefix"
    };
    memset(res, 0, sizeof(*res));
    for (int i = 0; i < IDX_COUNT; ++i) {
        res->items[i].key = "item";
        res->items[i].label = "item";
        res->items[i].section_ok = 1;
        res->items[i].pdb_unique = 1;
    }
    for (int i = 0; i < 6; ++i) {
        res->items[IDX_SITE_0 + i].key = site_keys[i];
        res->items[IDX_SITE_0 + i].label = site_labels[i];
        res->items[IDX_FN_0 + i].key = fn_keys[i];
        res->items[IDX_FN_0 + i].label = fn_labels[i];
        res->prep[i].site_index = i;
    }
#define SETMETA(idx_, key_, label_) do { res->items[idx_].key = key_; res->items[idx_].label = label_; } while (0)
    SETMETA(IDX_R_CLAMP, "r_clamp", "r_clamp（store 上限 clamp 指令地址）");
    SETMETA(IDX_R_CHK, "r_chk", "r_chk（store 上限 DEC/CMP 检查指令地址）");
    SETMETA(IDX_R_VSPF, "r_vspf", "r_vspf（虚拟页面文件扩展内 7 字节 MOV 指令地址）");
    SETMETA(IDX_R_TS, "r_ts", "r_ts（MiTrimOrAgeWorkingSet 入口）");
    SETMETA(IDX_PSP_SYSPART, "PspSystemPartition", "PspSystemPartition 全局指针 RVA");
    SETMETA(IDX_SM_PART_OFF, "SmPartition_offset", "SmPartition 指针偏移（相对分区对象）");
    SETMETA(IDX_STORE_CAP_OFF, "SmPartition_store_size_off", "+0x8B4 容量（MB）字段偏移（相对 SmPartition）");
    SETMETA(IDX_WS_TYPE_OFF, "WorkingSetType_offset", "WorkingSetType 偏移（相对 m）");
    SETMETA(IDX_WS_TYPE_MASK, "WorkingSetType_mask", "WorkingSetType 位掩码");
    SETMETA(IDX_MC_OFF_M, "MemCompression_offset_rel_m", "MemCompression 标志偏移（相对 m）");
    SETMETA(IDX_MC_MASK, "MemCompression_mask", "MemCompression 位掩码");
    SETMETA(IDX_MC_OFF_EP, "MemCompression_offset_rel_eprocess", "MemCompression 标志偏移（相对 EPROCESS）");
    SETMETA(IDX_M_BASE_OFF, "m_base_offset_rel_eprocess", "m（工作集结构）相对 EPROCESS 基址偏移");
    SETMETA(IDX_CAVE, "cave", "cave（第一段：.text 首个 >=96 字节 0xCC 填充洞）");
    SETMETA(IDX_CAVE_TS, "cave_ts", "cave_ts（第二段独立 >=96 字节 0xCC 填充洞，供 trim 跳板使用）");
    SETMETA(IDX_AUX_GETPART_FN, "aux_SmpGetProcessPartition_fn", "交叉印证：分区访问函数 RVA（附加项）");
    SETMETA(IDX_AUX_EP_PART_OFF, "aux_PartitionObject_off", "交叉印证：分区对象指针字段偏移（相对 EPROCESS，附加项）");
#undef SETMETA
    res->items[IDX_AUX_GETPART_FN].auxiliary = 1;
    res->items[IDX_AUX_EP_PART_OFF].auxiliary = 1;
    res->items[IDX_SM_PART_OFF].single_source_only = 1;
    res->items[IDX_STORE_CAP_OFF].single_source_only = 1;

    static const char *lbls[8] = { "rcx", "rdx", "r8", "r9", "arg5[rsp+0x20]", "arg6[rsp+0x28]", "arg7[rsp+0x30]", "arg8[rsp+0x38]" };
    for (int i = 0; i < 8; ++i) {
        for (int s = 0; s < 6; ++s) res->prep[s].slots[i].label = lbls[i];
    }
}

/* ---------- 6 codec fn templates (mnemonic + register/operand structure, immediates/disp wildcarded) ---------- */

static void build_fn_templates(SStep t[6][20], int nst[6]) {
    SStep *cur_t = NULL;
    int k = 0;
#define S0(mn_,k0_,w0_,r0_,b0_,k1_,w1_,r1_,b1_) do { SStep *s = &cur_t[k++]; sstep_default_init(s); s->mnem=(mn_); s->k0=(k0_); s->w0=(w0_); s->r0=(r0_); s->b0=(b0_); s->k1=(k1_); s->w1=(w1_); s->r1=(r1_); s->b1=(b1_); } while (0)

    cur_t = t[0]; k = 0;
    S0(ZYDIS_MNEMONIC_MOV, K_REG,64,RG_RAX,-1, K_REG,64,RG_RSP,-1);
    S0(ZYDIS_MNEMONIC_MOV, K_MEM,32,-1,RG_RAX, K_REG,32,RG_R9,-1);
    S0(ZYDIS_MNEMONIC_MOV, K_MEM,64,-1,RG_RAX, K_REG,64,RG_R8,-1);
    S0(ZYDIS_MNEMONIC_MOV, K_MEM,64,-1,RG_RAX, K_REG,64,RG_RDX,-1);
    S0(ZYDIS_MNEMONIC_MOV, K_MEM,64,-1,RG_RAX, K_REG,64,RG_RCX,-1);
    for (int i = 0; i < 8; ++i) S0(ZYDIS_MNEMONIC_PUSH, K_REG,64,-1,-1, K_ANY,0,-1,-1);
    S0(ZYDIS_MNEMONIC_SUB, K_REG,64,RG_RSP,-1, K_IMM,0,-1,-1);
    S0(ZYDIS_MNEMONIC_MOV, K_REG,32,-1,-1, K_MEM,32,-1,RG_RCX);
    nst[0] = k;

    cur_t = t[1]; k = 0;
    S0(ZYDIS_MNEMONIC_MOV, K_MEM,64,-1,RG_RSP, K_REG,64,RG_RBX,-1);
    S0(ZYDIS_MNEMONIC_PUSH, K_REG,64,RG_RDI,-1, K_ANY,0,-1,-1);
    S0(ZYDIS_MNEMONIC_SUB, K_REG,64,RG_RSP,-1, K_IMM,0,-1,-1);
    S0(ZYDIS_MNEMONIC_MOV, K_REG,32,RG_RAX,-1, K_MEM,32,-1,RG_RDX);
    S0(ZYDIS_MNEMONIC_MOV, K_REG,64,RG_RBX,-1, K_REG,64,RG_R8,-1);
    S0(ZYDIS_MNEMONIC_ADD, K_REG,64,RG_RAX,-1, K_MEM,64,-1,RG_RDX);
    S0(ZYDIS_MNEMONIC_MOV, K_REG,64,RG_RDI,-1, K_REG,64,RG_RCX,-1);
    S0(ZYDIS_MNEMONIC_CMP, K_REG,64,RG_R8,-1, K_REG,64,RG_RAX,-1);
    S0(ZYDIS_MNEMONIC_JZ, K_IMM,0,-1,-1, K_ANY,0,-1,-1);
    nst[1] = k;

    cur_t = t[2]; k = 0;
    S0(ZYDIS_MNEMONIC_MOV, K_MEM,64,-1,RG_RSP, K_REG,64,RG_RBX,-1);
    S0(ZYDIS_MNEMONIC_MOV, K_MEM,64,-1,RG_RSP, K_REG,64,RG_R8,-1);
    S0(ZYDIS_MNEMONIC_MOV, K_MEM,64,-1,RG_RSP, K_REG,64,RG_RCX,-1);
    for (int i = 0; i < 7; ++i) S0(ZYDIS_MNEMONIC_PUSH, K_REG,64,-1,-1, K_ANY,0,-1,-1);
    S0(ZYDIS_MNEMONIC_SUB, K_REG,64,RG_RSP,-1, K_IMM,0,-1,-1);
    S0(ZYDIS_MNEMONIC_XOR, K_REG,32,RG_R12,-1, K_REG,32,RG_R12,-1); cur_t[k - 1].self_xor = 1;
    S0(ZYDIS_MNEMONIC_MOV, K_REG,64,RG_R10,-1, K_REG,64,RG_R8,-1);
    S0(ZYDIS_MNEMONIC_TEST, K_REG,64,RG_RCX,-1, K_REG,64,RG_RCX,-1);
    S0(ZYDIS_MNEMONIC_JZ, K_IMM,0,-1,-1, K_ANY,0,-1,-1);
    nst[2] = k;

    cur_t = t[3]; k = 0;
    S0(ZYDIS_MNEMONIC_SUB, K_REG,64,RG_RSP,-1, K_IMM,0,-1,-1);
    S0(ZYDIS_MNEMONIC_MOV, K_REG,64,RG_RAX,-1, K_REG,64,RG_R8,-1);
    S0(ZYDIS_MNEMONIC_MOV, K_REG,32,RG_R8,-1, K_REG,32,RG_RDX,-1);
    S0(ZYDIS_MNEMONIC_MOV, K_REG,64,RG_RDX,-1, K_REG,64,RG_RAX,-1);
    S0(ZYDIS_MNEMONIC_CALL, K_IMM,0,-1,-1, K_ANY,0,-1,-1);
    S0(ZYDIS_MNEMONIC_MOV, K_REG,32,RG_RDX,-1, K_REG,32,RG_RAX,-1);
    S0(ZYDIS_MNEMONIC_XOR, K_REG,32,RG_RAX,-1, K_REG,32,RG_RAX,-1); cur_t[k - 1].self_xor = 1;
    S0(ZYDIS_MNEMONIC_TEST, K_REG,32,RG_RDX,-1, K_REG,32,RG_RDX,-1);
    S0(ZYDIS_MNEMONIC_JNS, K_IMM,0,-1,-1, K_ANY,0,-1,-1);
    nst[3] = k;

    cur_t = t[4]; k = 0;
    S0(ZYDIS_MNEMONIC_MOV, K_MEM,64,-1,RG_RSP, K_REG,64,RG_RBX,-1);
    S0(ZYDIS_MNEMONIC_MOV, K_MEM,64,-1,RG_RSP, K_REG,64,RG_RSI,-1);
    S0(ZYDIS_MNEMONIC_PUSH, K_REG,64,RG_RDI,-1, K_ANY,0,-1,-1);
    S0(ZYDIS_MNEMONIC_SUB, K_REG,64,RG_RSP,-1, K_IMM,0,-1,-1);
    S0(ZYDIS_MNEMONIC_MOV, K_REG,64,RG_RBX,-1, K_REG,64,RG_RDX,-1);
    S0(ZYDIS_MNEMONIC_MOV, K_REG,64,RG_RSI,-1, K_REG,64,RG_R9,-1);
    S0(ZYDIS_MNEMONIC_MOV, K_REG,32,RG_RDX,-1, K_MEM,32,-1,RG_RSP);
    S0(ZYDIS_MNEMONIC_MOV, K_REG,64,RG_RDI,-1, K_REG,64,RG_RCX,-1);
    S0(ZYDIS_MNEMONIC_CALL, K_IMM,0,-1,-1, K_ANY,0,-1,-1);
    S0(ZYDIS_MNEMONIC_MOV, K_REG,32,RG_RAX,-1, K_MEM,32,-1,RG_RSP);
    S0(ZYDIS_MNEMONIC_MOV, K_REG,64,RG_R8,-1, K_REG,64,RG_RSI,-1);
    S0(ZYDIS_MNEMONIC_MOV, K_REG,64,RG_RDX,-1, K_REG,64,RG_RBX,-1);
    nst[4] = k;

    cur_t = t[5]; k = 0;
    S0(ZYDIS_MNEMONIC_MOV, K_MEM,64,-1,RG_RSP, K_REG,64,RG_RBX,-1);
    S0(ZYDIS_MNEMONIC_MOV, K_MEM,64,-1,RG_RSP, K_REG,64,RG_RSI,-1);
    S0(ZYDIS_MNEMONIC_PUSH, K_REG,64,RG_RDI,-1, K_ANY,0,-1,-1);
    S0(ZYDIS_MNEMONIC_SUB, K_REG,64,RG_RSP,-1, K_IMM,0,-1,-1);
    S0(ZYDIS_MNEMONIC_MOV, K_REG,32,RG_RAX,-1, K_MEM,32,-1,RG_RDX);
    S0(ZYDIS_MNEMONIC_MOV, K_REG,64,RG_RDI,-1, K_REG,64,RG_R8,-1);
    S0(ZYDIS_MNEMONIC_ADD, K_REG,64,RG_RAX,-1, K_MEM,64,-1,RG_RDX);
    S0(ZYDIS_MNEMONIC_MOV, K_REG,64,RG_RBX,-1, K_REG,64,RG_RDX,-1);
    S0(ZYDIS_MNEMONIC_MOV, K_REG,64,RG_RSI,-1, K_REG,64,RG_RCX,-1);
    S0(ZYDIS_MNEMONIC_CMP, K_REG,64,RG_R8,-1, K_REG,64,RG_RAX,-1);
    S0(ZYDIS_MNEMONIC_JZ, K_IMM,0,-1,-1, K_ANY,0,-1,-1);
    nst[5] = k;
#undef S0
}

static int decompress_pair_adjacency(OF_RESULTS *res, uint64_t *site2_adj_out, uint64_t *jmp_tgt_out) {
    uint64_t s3 = res->site_rvas[3];
    ZydisDecodedInstruction ins;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    int l3 = of_dec(s3, &ins, ops);
    if (l3 <= 0 || ins.mnemonic != ZYDIS_MNEMONIC_CALL) return 0;
    uint64_t j_at = s3 + (uint64_t)l3;
    int lj = of_dec(j_at, &ins, ops);
    if (lj <= 0 || ins.mnemonic != ZYDIS_MNEMONIC_JMP || ops[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE || !ops[0].imm.is_relative) return 0;
    uint64_t j_tgt = of_abs_target(j_at, &ins, &ops[0]);
    uint64_t m_at = of_next_ins(j_at);
    if (!m_at) return 0;
    int lm = of_dec(m_at, &ins, ops);
    if (lm <= 0 || ins.mnemonic != ZYDIS_MNEMONIC_MOV || ops[0].type != ZYDIS_OPERAND_TYPE_MEMORY ||
        of_fullreg(ops[0].mem.base) != ZYDIS_REGISTER_RSP || ops[1].type != ZYDIS_OPERAND_TYPE_REGISTER) return 0;
    uint64_t call_at = of_next_ins(m_at);
    if (!call_at) return 0;
    int lc = of_dec(call_at, &ins, ops);
    if (lc != 5 || ins.mnemonic != ZYDIS_MNEMONIC_CALL || ops[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE || !ops[0].imm.is_relative) return 0;
    uint64_t fn2_target = of_abs_target(call_at, &ins, &ops[0]);
    uint64_t after_call = call_at + (uint64_t)lc;
    *site2_adj_out = call_at;
    *jmp_tgt_out = j_tgt;
    return (j_tgt == after_call && fn2_target == res->fn_rvas[2]) ? 1 : 0;
}

/* ---------- r_clamp / r_chk / r_vspf ---------- */

int of_match_rclamp_shape(uint64_t p, uint64_t *out_imm) {
    ZydisDecodedInstruction i0, i1, i2, i3;
    ZydisDecodedOperand o0[ZYDIS_MAX_OPERAND_COUNT], o1[ZYDIS_MAX_OPERAND_COUNT], o2[ZYDIS_MAX_OPERAND_COUNT], o3[ZYDIS_MAX_OPERAND_COUNT];
    int l0 = of_dec(p, &i0, o0);
    if (l0 != 5 || i0.mnemonic != ZYDIS_MNEMONIC_MOV) return 0;
    if (o0[0].type != ZYDIS_OPERAND_TYPE_REGISTER || o0[0].size != 32 || o0[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE || o0[1].imm.is_relative) return 0;
    ZydisRegister rt = of_fullreg(o0[0].reg.value);
    uint64_t imm = o0[1].imm.value.u & 0xFFFFFFFFULL;
    uint64_t q1 = of_next_ins(p);
    if (!q1 || q1 != p + 5) return 0;
    if (of_dec(q1, &i1, o1) <= 0 || i1.mnemonic != ZYDIS_MNEMONIC_CMP) return 0;
    if (o1[0].type != ZYDIS_OPERAND_TYPE_REGISTER || o1[1].type != ZYDIS_OPERAND_TYPE_REGISTER || o1[0].size != 64 || o1[1].size != 64) return 0;
    if (of_fullreg(o1[0].reg.value) != rt && of_fullreg(o1[1].reg.value) != rt) return 0;
    uint64_t q2 = of_next_ins(q1);
    if (!q2) return 0;
    if (of_dec(q2, &i2, o2) <= 0 || i2.mnemonic != ZYDIS_MNEMONIC_CMOVNB) return 0;
    if (o2[0].type != ZYDIS_OPERAND_TYPE_REGISTER || o2[1].type != ZYDIS_OPERAND_TYPE_REGISTER || o2[0].size != 64 || o2[1].size != 64) return 0;
    if (of_fullreg(o2[1].reg.value) != rt) return 0;
    uint64_t q3 = of_next_ins(q2);
    if (!q3) return 0;
    if (of_dec(q3, &i3, o3) <= 0 || i3.mnemonic != ZYDIS_MNEMONIC_XOR || o3[0].type != ZYDIS_OPERAND_TYPE_REGISTER || o3[0].size != 32) return 0;
    if (out_imm) *out_imm = imm;
    return 1;
}

static void find_r_clamp(uint64_t *out_rva, uint64_t *out_imm, int *found, int *unique, int *count, char *srcbuf, size_t srclen) {
    uint64_t cands[64], imms[64];
    int n = 0;
    for (int s = 0; s < g_nsec; ++s) {
        if (!(g_secs[s].chars & IMAGE_SCN_MEM_EXECUTE)) continue;
        uint64_t lo = g_secs[s].va, hi = lo + g_secs[s].vsz;
        for (uint64_t p = lo; p + 5 < hi; ++p) {
            if (!g_valid[p]) continue;
            uint64_t imm = 0;
            if (!of_match_rclamp_shape(p, &imm)) continue;
            if (n < 64) { cands[n] = p; imms[n] = imm; }
            n++;
        }
    }
    *found = (n > 0);
    *unique = (n == 1);
    *count = n;
    *out_rva = (n >= 1) ? cands[0] : 0;
    *out_imm = (n >= 1) ? imms[0] : 0;
    if (n == 1) {
        char b0[128], b1[128], b2[128];
        of_fmt(cands[0], b0, sizeof(b0));
        of_fmt(cands[0] + 5, b1, sizeof(b1));
        of_fmt(of_next_ins(cands[0] + 5), b2, sizeof(b2));
        snprintf(srcbuf, srclen, "Zydis 语义匹配（全可执行段唯一 %d 处）：5字节 MOV r32,imm32（随后核对机器码 B8+r 无 REX 前缀与 imm==0x40000 保证 imm32 在 r_clamp+1）+ CMP r64,r64 + CMOVNB（同寄存器数据流）+ XOR r32；imm 从 MOV 操作数读出=0x%llX（另须满足驱动 0x40000 立即数硬核对，见 driver_hard_checks）。RVA=0x%llX: %s ; %s ; %s（驱动补丁写 r_clamp+1 立即数）",
                 n, (unsigned long long)imms[0], (unsigned long long)cands[0], b0, b1, b2);
    } else {
        snprintf(srcbuf, srclen, "Zydis 语义匹配候选数=%d（要求唯一=1，不猜测）", n);
    }
}

int of_match_rchk_shape(uint64_t p, uint64_t *out_imm) {
    ZydisDecodedInstruction i0, i1, i2;
    ZydisDecodedOperand o0[ZYDIS_MAX_OPERAND_COUNT], o1[ZYDIS_MAX_OPERAND_COUNT], o2[ZYDIS_MAX_OPERAND_COUNT];
    int l0 = of_dec(p, &i0, o0);
    if (l0 != 2 || i0.mnemonic != ZYDIS_MNEMONIC_DEC) return 0;
    if (o0[0].type != ZYDIS_OPERAND_TYPE_REGISTER || o0[0].size != 32) return 0;
    ZydisRegister rt = of_fullreg(o0[0].reg.value);
    uint64_t q1 = of_next_ins(p);
    if (!q1 || q1 != p + 2) return 0;
    int l1 = of_dec(q1, &i1, o1);
    if (l1 != 5 || i1.mnemonic != ZYDIS_MNEMONIC_CMP) return 0;
    if (o1[0].type != ZYDIS_OPERAND_TYPE_REGISTER || o1[0].size != 32 || of_fullreg(o1[0].reg.value) != rt) return 0;
    if (o1[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE || o1[1].imm.is_relative) return 0;
    uint64_t cimm = o1[1].imm.value.u & 0xFFFFFFFFULL;
    uint64_t q2 = of_next_ins(q1);
    if (!q2) return 0;
    if (of_dec(q2, &i2, o2) <= 0 || i2.meta.category != ZYDIS_CATEGORY_COND_BR) return 0;
    if (out_imm) *out_imm = cimm;
    return 1;
}

static void find_r_chk(uint64_t r_clamp_imm, int rcl_ok, uint64_t *out_rva, uint64_t *out_cmpimm, int *found, int *unique, int *count, char *srcbuf, size_t srclen) {
    uint64_t cands[64], cimms[64];
    int n = 0;
    if (!rcl_ok) {
        *found = 0; *unique = 0; *count = 0; *out_rva = 0; *out_cmpimm = 0;
        snprintf(srcbuf, srclen, "r_clamp 未唯一确定，无法通过上限常量关系定位 r_chk（不猜测）");
        return;
    }
    for (int s = 0; s < g_nsec; ++s) {
        if (!(g_secs[s].chars & IMAGE_SCN_MEM_EXECUTE)) continue;
        uint64_t lo = g_secs[s].va, hi = lo + g_secs[s].vsz;
        for (uint64_t p = lo; p + 8 < hi; ++p) {
            if (!g_valid[p]) continue;
            uint64_t cimm = 0;
            if (!of_match_rchk_shape(p, &cimm)) continue;
            if (cimm + 1 != r_clamp_imm) continue;
            if (n < 64) { cands[n] = p; cimms[n] = cimm; }
            n++;
        }
    }
    *found = (n > 0);
    *unique = (n == 1);
    *count = n;
    *out_rva = (n >= 1) ? cands[0] : 0;
    *out_cmpimm = (n >= 1) ? cimms[0] : 0;
    if (n == 1) {
        char b0[128], b1[128], b2[128];
        of_fmt(cands[0], b0, sizeof(b0));
        of_fmt(cands[0] + 2, b1, sizeof(b1));
        of_fmt(of_next_ins(cands[0] + 2), b2, sizeof(b2));
        snprintf(srcbuf, srclen, "Zydis 语义匹配（全可执行段唯一 %d 处）：DEC r32（len=2，r_chk 指向 DEC 指令本身）+ CMP r32,imm（随后核对机器码 0x3D 在 r_chk+2 及 imm==0x3FFFF，len=5，imm 恰在 r_chk+3 由操作数读出=0x%llX，且满足 imm+1 == r_clamp 上限 0x%llX）+ Jcc。RVA=0x%llX: %s ; %s ; %s（驱动补丁写 r_chk+3 立即数）",
                 n, (unsigned long long)cimms[0], (unsigned long long)r_clamp_imm, (unsigned long long)cands[0], b0, b1, b2);
    } else {
        snprintf(srcbuf, srclen, "Zydis 语义匹配候选数=%d（要求唯一=1，不猜测）", n);
    }
}

int of_match_vspf_shape(uint64_t p) {
    ZydisDecodedInstruction i0, i1, i2, i3, i4, i5, i6, i7, i8, i9;
    ZydisDecodedOperand o0[ZYDIS_MAX_OPERAND_COUNT], o1[ZYDIS_MAX_OPERAND_COUNT], o2[ZYDIS_MAX_OPERAND_COUNT];
    ZydisDecodedOperand o3[ZYDIS_MAX_OPERAND_COUNT], o4[ZYDIS_MAX_OPERAND_COUNT], o5[ZYDIS_MAX_OPERAND_COUNT];
    ZydisDecodedOperand o6[ZYDIS_MAX_OPERAND_COUNT], o7[ZYDIS_MAX_OPERAND_COUNT], o8[ZYDIS_MAX_OPERAND_COUNT], o9[ZYDIS_MAX_OPERAND_COUNT];
    int l0 = of_dec(p, &i0, o0);
    if (l0 != 7 || i0.mnemonic != ZYDIS_MNEMONIC_MOV) return 0;
    /* First match pure data-flow shape (7-byte MOV r64,[rbase+disp]); the driver patch constraint
     * (destination register MUST be RAX, machine bytes 48 8B with ModRM.reg=0, len 7) is enforced by
     * run_driver_hard_assumptions and section_ok so diagnostics report 'dest != RAX' explicitly. */
    if (o0[0].type != ZYDIS_OPERAND_TYPE_REGISTER || o0[0].size != 64) return 0;
    if (o0[1].type != ZYDIS_OPERAND_TYPE_MEMORY || o0[1].size != 64 || o0[1].mem.index != ZYDIS_REGISTER_NONE || o0[1].mem.base == ZYDIS_REGISTER_RIP) return 0;
    ZydisRegister rdst = of_fullreg(o0[0].reg.value);
    ZydisRegister rbase = of_fullreg(o0[1].mem.base);

    uint64_t q1 = of_next_ins(p); if (!q1) return 0;
    if (of_dec(q1, &i1, o1) <= 0 || i1.mnemonic != ZYDIS_MNEMONIC_MOV) return 0;
    if (o1[0].type != ZYDIS_OPERAND_TYPE_REGISTER || o1[0].size != 32) return 0;
    if (o1[1].type != ZYDIS_OPERAND_TYPE_MEMORY || o1[1].size != 32 || o1[1].mem.index != ZYDIS_REGISTER_NONE) return 0;
    if (of_fullreg(o1[1].mem.base) != rbase) return 0;
    ZydisRegister rdst2 = of_fullreg(o1[0].reg.value);

    uint64_t q2 = of_next_ins(q1); if (!q2) return 0;
    if (of_dec(q2, &i2, o2) <= 0 || i2.mnemonic != ZYDIS_MNEMONIC_ADD) return 0;
    if (o2[0].type != ZYDIS_OPERAND_TYPE_REGISTER || of_fullreg(o2[0].reg.value) != rdst || o2[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return 0;

    uint64_t q3 = of_next_ins(q2); if (!q3) return 0;
    if (of_dec(q3, &i3, o3) <= 0 || i3.mnemonic != ZYDIS_MNEMONIC_AND) return 0;
    if (o3[0].type != ZYDIS_OPERAND_TYPE_REGISTER || of_fullreg(o3[0].reg.value) != rdst || o3[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return 0;

    uint64_t q4 = of_next_ins(q3); if (!q4) return 0;
    if (of_dec(q4, &i4, o4) <= 0 || i4.mnemonic != ZYDIS_MNEMONIC_CMP) return 0;
    if (o4[0].type != ZYDIS_OPERAND_TYPE_REGISTER || of_fullreg(o4[0].reg.value) != rdst || o4[1].type != ZYDIS_OPERAND_TYPE_REGISTER || of_fullreg(o4[1].reg.value) != rdst2) return 0;

    uint64_t q5 = of_next_ins(q4); if (!q5) return 0;
    if (of_dec(q5, &i5, o5) <= 0 || i5.mnemonic != ZYDIS_MNEMONIC_CMOVBE) return 0;
    if (o5[0].type != ZYDIS_OPERAND_TYPE_REGISTER || o5[0].size != 32 || of_fullreg(o5[0].reg.value) != rdst2) return 0;
    if (o5[1].type != ZYDIS_OPERAND_TYPE_REGISTER || o5[1].size != 32 || of_fullreg(o5[1].reg.value) != rdst) return 0;

    uint64_t q6 = of_next_ins(q5); if (!q6) return 0;
    if (of_dec(q6, &i6, o6) <= 0 || i6.mnemonic != ZYDIS_MNEMONIC_CMP) return 0;
    if (o6[0].type != ZYDIS_OPERAND_TYPE_REGISTER || o6[0].size != 32 || of_fullreg(o6[0].reg.value) != rdst2) return 0;
    if (o6[1].type != ZYDIS_OPERAND_TYPE_REGISTER || o6[1].size != 32) return 0;

    uint64_t q7 = of_next_ins(q6); if (!q7) return 0;
    if (of_dec(q7, &i7, o7) <= 0 || i7.meta.category != ZYDIS_CATEGORY_COND_BR) return 0;

    uint64_t q8 = of_next_ins(q7); if (!q8) return 0;
    if (of_dec(q8, &i8, o8) <= 0 || i8.mnemonic != ZYDIS_MNEMONIC_CMP) return 0;
    if (o8[0].type != ZYDIS_OPERAND_TYPE_MEMORY || o8[0].size != 32 || of_fullreg(o8[0].mem.base) != rbase || o8[0].mem.index != ZYDIS_REGISTER_NONE) return 0;
    if (o8[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE || o8[1].imm.is_relative) return 0;

    uint64_t q9 = of_next_ins(q8); if (!q9) return 0;
    if (of_dec(q9, &i9, o9) <= 0 || i9.meta.category != ZYDIS_CATEGORY_COND_BR) return 0;
    return 1;
}

static void find_r_vspf(uint64_t *out_rva, int *found, int *unique, int *count, char *srcbuf, size_t srclen) {
    uint64_t cands[64];
    int n = 0;
    for (int s = 0; s < g_nsec; ++s) {
        if (!(g_secs[s].chars & IMAGE_SCN_MEM_EXECUTE)) continue;
        uint64_t lo = g_secs[s].va, hi = lo + g_secs[s].vsz;
        for (uint64_t p = lo; p + 50 < hi; ++p) {
            if (!g_valid[p]) continue;
            if (!of_match_vspf_shape(p)) continue;
            if (n < 64) cands[n] = p;
            n++;
        }
    }
    *found = (n > 0);
    *unique = (n == 1);
    *count = n;
    *out_rva = (n >= 1) ? cands[0] : 0;
    if (n == 1) {
        char b[6][100];
        uint64_t cur = cands[0];
        for (int i = 0; i < 6; ++i) { of_fmt(cur, b[i], sizeof(b[i])); cur = of_next_ins(cur); }
        char post[420]; post[0] = 0;
        size_t pp = 0;
        for (int i = 0; i < 4 && cur; ++i) {
            char t[100]; of_fmt(cur, t, sizeof(t));
            int w = snprintf(post + pp, sizeof(post) - pp, "%s@0x%llX %s", i ? " ; " : "", (unsigned long long)cur, t);
            if (w > 0) pp += (size_t)w;
            cur = of_next_ins(cur);
        }
        snprintf(srcbuf, srclen, "Zydis 语义匹配（全可执行段唯一 %d 处）：10 条指令数据流模板——7字节 MOV rax,[rbase+disp]（强制目标寄存器为 RAX、机器码 48 8B 且 ModRM.reg=0、长度恰为 7 字节，确保驱动 B8 imm32 90 90 覆写后恰为 mov eax,imm32 且不残留 REX 前缀）+ MOV r32,[rbase+disp2]（同 rbase）+ ADD r64,imm + AND r64,imm + CMP r64,r64 + CMOVBE r32,r32 + CMP r32,r32 + Jcc + CMP [rbase+disp3],imm（同 rbase 内存与立即数比较）+ Jcc。位移、立即数与其它寄存器名通配。RVA=0x%llX: %s | %s | %s | %s | %s | %s || 后续: %s",
                 n, (unsigned long long)cands[0], b[0], b[1], b[2], b[3], b[4], b[5], post);
    } else {
        snprintf(srcbuf, srclen, "Zydis 语义匹配候选数=%d（要求唯一=1，不猜测）", n);
    }
}

/* ---------- r_ts and WorkingSetType disp/mask ---------- */

static void find_r_ts_and_ws(OF_RESULTS *res) {
    SStep st[24];
    for (int i = 0; i < 24; ++i) sstep_default_init(&st[i]);
    int k = 0;
#define TS(mn_,k0_,w0_,r0_,b0_,k1_,w1_,r1_,b1_) do { SStep *s = &st[k]; sstep_default_init(s); s->mnem=(mn_); s->k0=(k0_); s->w0=(w0_); s->r0=(r0_); s->b0=(b0_); s->k1=(k1_); s->w1=(w1_); s->r1=(r1_); s->b1=(b1_); k++; } while (0)
    TS(ZYDIS_MNEMONIC_MOV, K_MEM,64,-1,RG_RSP, K_REG,64,-1,-1);
    for (int i = 0; i < 7; ++i) TS(ZYDIS_MNEMONIC_PUSH, K_REG,64,-1,-1, K_ANY,0,-1,-1);
    TS(ZYDIS_MNEMONIC_SUB, K_REG,64,RG_RSP,-1, K_IMM,0,-1,-1);
    int idx_flags_mov = k;
    TS(ZYDIS_MNEMONIC_MOV, K_REG,32,RG_D0,-1, K_MEM,32,-1,RG_RCX);
    TS(ZYDIS_MNEMONIC_MOV, K_REG,32,-1,-1, K_REG,32,RG_R8,-1);
    TS(ZYDIS_MNEMONIC_MOV, K_REG,32,RG_D1,-1, K_REG,32,RG_D0,-1);
    TS(ZYDIS_MNEMONIC_MOV, K_REG,64,-1,-1, K_REG,64,RG_RDX,-1);
    TS(ZYDIS_MNEMONIC_SHR, K_REG,32,RG_D1,-1, K_IMM,0,-1,-1);
    TS(ZYDIS_MNEMONIC_MOV, K_REG,64,-1,-1, K_REG,64,RG_RCX,-1);
    TS(ZYDIS_MNEMONIC_MOV, K_REG,32,-1,-1, K_REG,32,RG_R8,-1);
    TS(ZYDIS_MNEMONIC_CMP, K_REG,8,RG_D1,-1, K_IMM,0,-1,-1);
    st[k].cond_br = 1; k++;
    int idx_test = k;
    TS(ZYDIS_MNEMONIC_TEST, K_REG,8,RG_D0,-1, K_IMM,0,-1,-1);
    st[k].cond_br = 1; k++;
#undef TS

    TplSearch ts_res;
    run_template_at_pdata_starts(st, k, &ts_res);
    /* Driver trim-skip trampoline replays exact 5 bytes 48 89 5C 24 10 (mov [rsp+0x10],rbx) and returns to r_ts+5
     * (zstdmem.c:966 p_orig, 1472-1474 j4[0]=0xE9 overwriting 5 bytes). Only accept candidates whose first 5 bytes
     * equal 48 89 5C 24 10 exactly, in addition to the Zydis body template. */
    uint64_t raw_n_cand = ts_res.n_cand;
    uint64_t filtered_rva = 0;
    int filtered_n = 0;
    for (int ci = 0; ci < ts_res.n_cand; ++ci) {
        uint64_t cr = ts_res.cand_rva[ci];
        if (cr + 5 <= g_imgsz && memcmp(g_img + cr, "\x48\x89\x5C\x24\x10", 5) == 0 && of_rva_in_sec(cr, ".text")) {
            filtered_rva = cr;
            filtered_n++;
        }
    }
    OF_ITEM *it = &res->items[IDX_R_TS];
    it->found = (filtered_n > 0);
    it->unique = (filtered_n == 1);
    it->candidate_count = filtered_n;
    uint64_t rts = (filtered_n >= 1) ? filtered_rva : 0;
    it->value = rts;
    it->section_ok = (rts != 0) ? of_rva_in_sec(rts, ".text") : 0;
    if (ts_res.n_cand > 0 && filtered_n != ts_res.n_cand) {
        /* Recompute cap_rva for the surviving candidate if needed: since filtered_n==1 we must find its index */
        for (int ci = 0; ci < ts_res.n_cand; ++ci) {
            if (ts_res.cand_rva[ci] == rts) {
                for (int s = 0; s < k; ++s) ts_res.cap_rva[0][s] = ts_res.cap_rva[ci][s];
                break;
            }
        }
    }

    OF_ITEM *ioff = &res->items[IDX_WS_TYPE_OFF];
    OF_ITEM *imsk = &res->items[IDX_WS_TYPE_MASK];
    ioff->found = it->found;
    ioff->unique = it->unique;
    ioff->candidate_count = it->candidate_count;
    imsk->found = it->found;
    imsk->unique = it->unique;
    imsk->candidate_count = it->candidate_count;

    if (ts_res.n_cand == 1) {
        uint64_t mov_rva = ts_res.cap_rva[0][idx_flags_mov];
        uint64_t test_rva = ts_res.cap_rva[0][idx_test];
        ZydisDecodedInstruction im, itst;
        ZydisDecodedOperand om[ZYDIS_MAX_OPERAND_COUNT], ot[ZYDIS_MAX_OPERAND_COUNT];
        int lmov = of_dec(mov_rva, &im, om);
        int ltest = of_dec(test_rva, &itst, ot);
        if (lmov > 0 && ltest > 0) {
            uint64_t dval = (uint64_t)om[1].mem.disp.value;
            uint64_t mval = ot[1].imm.value.u;
            ioff->value = dval;
            imsk->value = mval;
            res->d_ws_off_val = dval;
            char b_mov[128], b_test[128], b_first[128];
            of_fmt(mov_rva, b_mov, sizeof(b_mov));
            of_fmt(test_rva, b_test, sizeof(b_test));
            of_fmt(rts, b_first, sizeof(b_first));
            snprintf(it->source, sizeof(it->source),
                     "Zydis 语义模板（home-space 保存 + 7 push + sub rsp + [rcx+disp] 标志装载 → shr/cmp 分支 → test 低字节掩码，栈帧大小/立即数/分支目标通配）在 .pdata 函数入口原始候选 %llu 个；再施加驱动跳板硬约束：入口前 5 字节必须精确等于 48 89 5C 24 10（驱动 69 字节跳板 p_orig 固定重放这 5 字节并返回 r_ts+5），过滤后命中 %d 处（要求唯一）。r_ts=0x%llX（首指令: %s，前 5 字节已核对精确等于 48 89 5C 24 10），位于 .text=%d。",
                     (unsigned long long)raw_n_cand, filtered_n, (unsigned long long)rts, b_first, it->section_ok);
            snprintf(ioff->source, sizeof(ioff->source),
                     "从 r_ts 匹配体内访问第一个参数 rcx 的标志装载指令读取 mem.disp（@0x%llX len=%d: %s）→ disp=0x%llX（不依赖写死数字，位移由指令操作数给出）。",
                     (unsigned long long)mov_rva, lmov, b_mov, (unsigned long long)dval);
            snprintf(imsk->source, sizeof(imsk->source),
                     "从 r_ts 匹配体内测试该标志寄存器低 8 位的 TEST 指令读取 imm8（@0x%llX: %s）→ mask=0x%llX（指令立即数给出）。",
                     (unsigned long long)test_rva, b_test, (unsigned long long)mval);
        } else {
            ioff->found = imsk->found = 0;
            ioff->unique = imsk->unique = 0;
        }
    } else {
        snprintf(it->source, sizeof(it->source),
                 "r_ts 语义模板在 .pdata 入口匹配候选数=%llu，施加驱动硬约束（入口前 5 字节精确等于 48 89 5C 24 10 且位于 .text）后候选数=%d（要求唯一=1，不猜测）",
                 (unsigned long long)raw_n_cand, filtered_n);
        ioff->source[0] = imsk->source[0] = 0;
        snprintf(ioff->source, sizeof(ioff->source), "r_ts 未唯一确定（候选 %d 个），无法读取 WorkingSetType 偏移（不猜测）", ts_res.n_cand);
        snprintf(imsk->source, sizeof(imsk->source), "r_ts 未唯一确定（候选 %d 个），无法读取 WorkingSetType 掩码（不猜测）", ts_res.n_cand);
    }
}

/* ---------- SmPartition / store capacity offset chain (pure instruction dataflow) ---------- */

typedef struct {
    uint64_t getpart;
    uint64_t d_cap;
    int cnt;
    uint64_t ex_call, ex_load, ex_mov, ex_dc, ex_test;
} PartCapPair;

static void find_smp_chain(OF_RESULTS *res, uint64_t r_clamp, int rcl_ok) {
    OF_ITEM *icap = &res->items[IDX_STORE_CAP_OFF];
    OF_ITEM *ismp = &res->items[IDX_SM_PART_OFF];
    OF_ITEM *igp = &res->items[IDX_AUX_GETPART_FN];
    OF_ITEM *id1 = &res->items[IDX_AUX_EP_PART_OFF];

    int rf_idx = rcl_ok ? of_find_enclosing_rf(r_clamp) : -1;
    if (rf_idx < 0) {
        icap->found = icap->unique = 0;
        ismp->found = ismp->unique = 0;
        igp->found = igp->unique = 0;
        id1->found = id1->unique = 0;
        snprintf(icap->source, sizeof(icap->source), "未找到包含 r_clamp 的 .pdata 函数（F_dirty），无法启动调用链定位（不猜测）");
        snprintf(ismp->source, sizeof(ismp->source), "SmPartition 偏移链依赖 D_cap/F_getpart 链，前序未定位（不猜测）");
        snprintf(igp->source, sizeof(igp->source), "前序链未定位");
        snprintf(id1->source, sizeof(id1->source), "前序链未定位");
        return;
    }
    uint64_t f_dirty_begin = g_rf[rf_idx].begin;
    uint64_t f_dirty_end = g_rf[rf_idx].end;

    uint64_t dirty_calls[512];
    int ndc_total = of_find_all_calls_to(f_dirty_begin, dirty_calls, 512);
    int ndc = ndc_total < 512 ? ndc_total : 512;

    PartCapPair pairs[32];
    int npairs = 0;
    for (int s = 0; s < ndc; ++s) {
        uint64_t dc = dirty_calls[s];
        int crf = of_find_enclosing_rf(dc);
        uint64_t lo_b = (crf >= 0) ? g_rf[crf].begin : (dc > 512 ? dc - 512 : 0);
        uint64_t cur = dc;
        for (int step = 0; step < 80; ++step) {
            uint64_t pv = of_prev_ins(cur, lo_b);
            if (!pv) break;
            cur = pv;

            ZydisDecodedInstruction ins;
            ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
            int l = of_dec(cur, &ins, ops);
            if (l != 5 || ins.mnemonic != ZYDIS_MNEMONIC_CALL || ops[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE || !ops[0].imm.is_relative) continue;
            uint64_t getpart_cand = of_abs_target(cur, &ins, &ops[0]);
            uint64_t q_call = cur;

            /* Forward from after q_call up to dc: find MOV r32, [RAX + d_cap] before RAX overwritten */
            uint64_t q_load = 0, d_cap_c = 0;
            ZydisRegister rCapReg = ZYDIS_REGISTER_NONE;
            uint64_t f = of_next_ins(q_call);
            int rax_clob = 0;
            for (int j = 0; j < 20 && f && f < dc; ++j) {
                ZydisDecodedInstruction fi;
                ZydisDecodedOperand fo[ZYDIS_MAX_OPERAND_COUNT];
                int fl = of_dec(f, &fi, fo);
                if (fl <= 0) break;
                /* check RAX write */
                int writes_rax = 0;
                for (int oo = 0; oo < fi.operand_count_visible; ++oo)
                    if ((fo[oo].actions & (ZYDIS_OPERAND_ACTION_WRITE | ZYDIS_OPERAND_ACTION_CONDWRITE)) &&
                        fo[oo].type == ZYDIS_OPERAND_TYPE_REGISTER && of_fullreg(fo[oo].reg.value) == ZYDIS_REGISTER_RAX) writes_rax = 1;
                if (writes_rax && !(fi.mnemonic == ZYDIS_MNEMONIC_MOV && fo[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                                    of_fullreg(fo[1].mem.base) == ZYDIS_REGISTER_RAX)) {
                    rax_clob = 1;
                    break;
                }
                if (fi.mnemonic == ZYDIS_MNEMONIC_CALL) { rax_clob = 1; break; }
                if (fi.mnemonic == ZYDIS_MNEMONIC_MOV && fo[0].type == ZYDIS_OPERAND_TYPE_REGISTER && fo[0].size == 32 &&
                    fo[1].type == ZYDIS_OPERAND_TYPE_MEMORY && of_fullreg(fo[1].mem.base) == ZYDIS_REGISTER_RAX &&
                    fo[1].mem.index == ZYDIS_REGISTER_NONE) {
                    q_load = f;
                    d_cap_c = (uint64_t)fo[1].mem.disp.value;
                    rCapReg = of_fullreg(fo[0].reg.value);
                    break;
                }
                f = of_next_ins(f);
            }
            if (rax_clob || !q_load) continue;

            /* Between q_load and dc: require TEST on rCapReg and last write to RDX before dc be mov edx/rdx, rCapReg */
            uint64_t q_test = 0, q_mov_edx = 0;
            int cap_clob = 0;
            uint64_t g2 = of_next_ins(q_load);
            for (int j = 0; j < 32 && g2 && g2 < dc; ++j) {
                ZydisDecodedInstruction gi;
                ZydisDecodedOperand go[ZYDIS_MAX_OPERAND_COUNT];
                int gl = of_dec(g2, &gi, go);
                if (gl <= 0) break;
                if (gi.mnemonic == ZYDIS_MNEMONIC_CALL && of_is_volatile_reg(rCapReg)) cap_clob = 1;
                if (gi.mnemonic == ZYDIS_MNEMONIC_TEST && go[0].type == ZYDIS_OPERAND_TYPE_REGISTER && of_fullreg(go[0].reg.value) == rCapReg) {
                    if (!q_test) q_test = g2;
                }
                for (int oo = 0; oo < gi.operand_count_visible; ++oo) {
                    if ((go[oo].actions & ZYDIS_OPERAND_ACTION_WRITE) && go[oo].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                        of_fullreg(go[oo].reg.value) == ZYDIS_REGISTER_RDX) {
                        q_mov_edx = 0; /* reset: last writer wins */
                        if (!cap_clob && gi.mnemonic == ZYDIS_MNEMONIC_MOV && go[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                            of_fullreg(go[1].reg.value) == rCapReg) q_mov_edx = g2;
                    }
                }
                g2 = of_next_ins(g2);
            }
            if (!q_test || !q_mov_edx) continue;

            int fnd = 0;
            for (int p = 0; p < npairs; ++p) {
                if (pairs[p].getpart == getpart_cand && pairs[p].d_cap == d_cap_c) { pairs[p].cnt++; fnd = 1; break; }
            }
            if (!fnd && npairs < 32) {
                pairs[npairs].getpart = getpart_cand;
                pairs[npairs].d_cap = d_cap_c;
                pairs[npairs].cnt = 1;
                pairs[npairs].ex_call = q_call;
                pairs[npairs].ex_load = q_load;
                pairs[npairs].ex_mov = q_mov_edx;
                pairs[npairs].ex_dc = dc;
                pairs[npairs].ex_test = q_test;
                npairs++;
            }
        }
    }

    /* count distinct getpart and distinct d_cap */
    uint64_t g_vals[32]; int ng = 0;
    uint64_t c_vals[32]; int nc = 0;
    int total_support_sites = 0;
    for (int i = 0; i < npairs; ++i) {
        int fg = 0, fc = 0;
        for (int j = 0; j < ng; ++j) if (g_vals[j] == pairs[i].getpart) fg = 1;
        for (int j = 0; j < nc; ++j) if (c_vals[j] == pairs[i].d_cap) fc = 1;
        if (!fg) g_vals[ng++] = pairs[i].getpart;
        if (!fc) c_vals[nc++] = pairs[i].d_cap;
        total_support_sites += pairs[i].cnt;
    }
    int chain_unanimous = (npairs >= 1 && ng == 1 && nc == 1);
    uint64_t f_getpart = chain_unanimous ? pairs[0].getpart : 0;
    uint64_t d_cap = chain_unanimous ? pairs[0].d_cap : 0;

    /* Decode F_getpart tiny accessor body: mov rTmp,[rcx+d1]; mov rax,[rTmp+d2]; ret */
    uint64_t d_smp = 0, d1 = 0;
    int accessor_ok = 0;
    if (chain_unanimous) {
        uint64_t q0 = f_getpart, q1 = of_next_ins(q0), q2 = q1 ? of_next_ins(q1) : 0;
        ZydisDecodedInstruction i0, i1, i2;
        ZydisDecodedOperand o0[ZYDIS_MAX_OPERAND_COUNT], o1[ZYDIS_MAX_OPERAND_COUNT], o2[ZYDIS_MAX_OPERAND_COUNT];
        if (q1 && q2) {
            int l0 = of_dec(q0, &i0, o0), l1 = of_dec(q1, &i1, o1), l2 = of_dec(q2, &i2, o2);
            if (l0 > 0 && l1 > 0 && l2 > 0 &&
                i0.mnemonic == ZYDIS_MNEMONIC_MOV && o0[0].type == ZYDIS_OPERAND_TYPE_REGISTER && o0[0].size == 64 &&
                o0[1].type == ZYDIS_OPERAND_TYPE_MEMORY && of_fullreg(o0[1].mem.base) == ZYDIS_REGISTER_RCX && o0[1].mem.index == ZYDIS_REGISTER_NONE &&
                i1.mnemonic == ZYDIS_MNEMONIC_MOV && o1[0].type == ZYDIS_OPERAND_TYPE_REGISTER && o1[0].size == 64 &&
                o1[1].type == ZYDIS_OPERAND_TYPE_MEMORY && of_fullreg(o1[1].mem.base) == of_fullreg(o0[0].reg.value) && o1[1].mem.index == ZYDIS_REGISTER_NONE &&
                i2.mnemonic == ZYDIS_MNEMONIC_RET) {
                d1 = (uint64_t)o0[1].mem.disp.value;
                d_smp = (uint64_t)o1[1].mem.disp.value;
                accessor_ok = 1;
            }
        }
    }

    icap->found = (npairs > 0);
    icap->unique = (chain_unanimous && accessor_ok);
    icap->candidate_count = total_support_sites;
    icap->value = d_cap;
    ismp->found = (npairs > 0 && accessor_ok);
    ismp->unique = (chain_unanimous && accessor_ok);
    ismp->candidate_count = accessor_ok ? total_support_sites : 0;
    ismp->value = d_smp;
    igp->found = (npairs > 0);
    igp->unique = chain_unanimous;
    igp->candidate_count = total_support_sites;
    igp->value = f_getpart;
    id1->found = (npairs > 0 && accessor_ok);
    id1->unique = (chain_unanimous && accessor_ok);
    id1->candidate_count = total_support_sites;
    id1->value = d1;

    if (chain_unanimous && accessor_ok) {
        char b_load[128], b_mov[128], b_call[128], b_dc[128], b_m0[128], b_m1[128];
        of_fmt(pairs[0].ex_load, b_load, sizeof(b_load));
        of_fmt(pairs[0].ex_mov, b_mov, sizeof(b_mov));
        of_fmt(pairs[0].ex_call, b_call, sizeof(b_call));
        of_fmt(pairs[0].ex_dc, b_dc, sizeof(b_dc));
        of_fmt(f_getpart, b_m0, sizeof(b_m0));
        uint64_t q1 = of_next_ins(f_getpart);
        of_fmt(q1, b_m1, sizeof(b_m1));
        snprintf(icap->source, sizeof(icap->source),
                 "纯指令调用链：r_clamp(0x%llX) 所在 .pdata 函数 F_dirty=[0x%llX..0x%llX)（共 %d 个直接调用点）→ 调用者中匹配 call F_getpart 后 RAX 未覆写即装载 32 位 [RAX+D_cap]，随后 test，并在 call F_dirty 前最后写 RDX 为同寄存器拷贝作为第 2 参数。一致给出唯一 D_cap=0x%llX、唯一 F_getpart=0x%llX（支持调用点 %d 个，不同值组 %d 组）。代表指令：call F_getpart @0x%llX: %s ; 装载 D_cap @0x%llX: %s ; 传参 edx @0x%llX: %s ; call F_dirty @0x%llX: %s。PDB 无此私有结构字段记录。",
                 (unsigned long long)r_clamp, (unsigned long long)f_dirty_begin, (unsigned long long)f_dirty_end, ndc_total,
                 (unsigned long long)d_cap, (unsigned long long)f_getpart, total_support_sites, npairs,
                 (unsigned long long)pairs[0].ex_call, b_call, (unsigned long long)pairs[0].ex_load, b_load,
                 (unsigned long long)pairs[0].ex_mov, b_mov, (unsigned long long)pairs[0].ex_dc, b_dc);
        snprintf(ismp->source, sizeof(ismp->source),
                 "纯指令读取：由上述唯一链确定 F_getpart=0x%llX（访问分区子对象的短叶函数），解码其函数体前两条链式 64 位指针 MOV：@0x%llX: %s ; @0x%llX: %s ，随后即 RET。第二条 MOV 的 mem.disp 直接作为 SmPartition 指针偏移读出 d_smp=0x%llX（同时第一条 disp 给出附加印证项 PartitionObject 偏移 d1=0x%llX，不写死 0x18）。PDB 无 SmPartition 私有结构字段记录。",
                 (unsigned long long)f_getpart, (unsigned long long)f_getpart, b_m0, (unsigned long long)q1, b_m1,
                 (unsigned long long)d_smp, (unsigned long long)d1);
        int n_gp_calls = of_find_all_calls_to(f_getpart, NULL, 0);
        snprintf(igp->source, sizeof(igp->source),
                 "由 F_dirty 调用者传参链一致反查得到的唯一分区子对象访问函数入口 RVA=0x%llX（函数体为 mov r64,[rcx+d1] ; mov r64,[r64+d_smp] ; ret，全可执行节经 CFG 起点校验的直接 E8 调用点 %d 处）。",
                 (unsigned long long)f_getpart, n_gp_calls);
        snprintf(id1->source, sizeof(id1->source),
                 "读取 F_getpart(0x%llX) 第一条指令 @0x%llX: %s 的 [RCX + disp] 位移 disp=0x%llX（附加交叉印证项：可与 PDB _EPROCESS 成员字段比对）。",
                 (unsigned long long)f_getpart, (unsigned long long)f_getpart, b_m0, (unsigned long long)d1);
        res->d_smp_off = d_smp;
        res->d_cap_off = d_cap;
        res->d_ep_part_off = d1;
    } else {
        snprintf(icap->source, sizeof(icap->source),
                 "F_dirty 调用者参数链匹配结果不唯一或未匹配：不同 (F_getpart, D_cap) 组合 %d 组，不同 F_getpart %d 个，不同 D_cap %d 个（按规则判不支持，不猜测）。", npairs, ng, nc);
        snprintf(ismp->source, sizeof(ismp->source), "前序 (F_getpart, D_cap) 链未唯一收敛，无法唯一读取 SmPartition 偏移（不猜测）");
        snprintf(igp->source, sizeof(igp->source), "F_getpart 未唯一确定（distinct=%d）", ng);
        snprintf(id1->source, sizeof(id1->source), "accessor 未唯一确定");
    }
}

/* ---------- PspSystemPartition global RVA via Rule A two-level chain ---------- */

static void find_psp_rule_a(OF_RESULTS *res) {
    OF_ITEM *it = &res->items[IDX_PSP_SYSPART];
    if (!(res->items[IDX_SM_PART_OFF].found && res->items[IDX_SM_PART_OFF].unique &&
          res->items[IDX_STORE_CAP_OFF].found && res->items[IDX_STORE_CAP_OFF].unique)) {
        it->found = 0;
        it->unique = 0;
        snprintf(it->source, sizeof(it->source), "前置 SmPartition 偏移或容量偏移未唯一确定，不启动 PspSystemPartition 链（不猜测）");
        return;
    }
    int64_t d_smp = (int64_t)res->d_smp_off;
    int64_t d_cap = (int64_t)res->d_cap_off;

    typedef struct { uint64_t g; int cnt; uint64_t s0, s1, s2; } GHit;
    GHit gh[64];
    int ngh = 0;
    int total_hits = 0;

    for (int s = 0; s < g_nsec; ++s) {
        if (!(g_secs[s].chars & IMAGE_SCN_MEM_EXECUTE)) continue;
        uint64_t lo = g_secs[s].va, hi = lo + g_secs[s].vsz;
        for (uint64_t p = lo; p < hi; ++p) {
            if (!g_valid[p]) continue;
            ZydisDecodedInstruction ins;
            ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
            if (!of_dec(p, &ins, ops)) continue;
            if (!(ins.mnemonic == ZYDIS_MNEMONIC_MOV && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[0].size == 64 &&
                  ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[1].mem.base == ZYDIS_REGISTER_RIP)) continue;
            uint64_t G = of_abs_target(p, &ins, &ops[1]);
            if (!of_is_nonexec_rva(G)) continue;
            ZydisRegister rG = of_fullreg(ops[0].reg.value);
            uint64_t q = of_next_ins(p);
            for (int k = 0; k < 16 && q; ++k) {
                ZydisDecodedInstruction i2;
                ZydisDecodedOperand o2[ZYDIS_MAX_OPERAND_COUNT];
                if (!of_dec(q, &i2, o2)) break;
                if (i2.mnemonic == ZYDIS_MNEMONIC_MOV && o2[0].type == ZYDIS_OPERAND_TYPE_REGISTER && o2[0].size == 64 &&
                    o2[1].type == ZYDIS_OPERAND_TYPE_MEMORY && of_fullreg(o2[1].mem.base) == rG && o2[1].mem.disp.value == d_smp) {
                    ZydisRegister rS = of_fullreg(o2[0].reg.value);
                    uint64_t r2 = of_next_ins(q);
                    int matched_here = 0;
                    for (int j = 0; j < 24 && r2 && !matched_here; ++j) {
                        ZydisDecodedInstruction i3;
                        ZydisDecodedOperand o3[ZYDIS_MAX_OPERAND_COUNT];
                        if (!of_dec(r2, &i3, o3)) break;
                        for (int oo = 0; oo < i3.operand_count_visible; ++oo) {
                            if (o3[oo].type == ZYDIS_OPERAND_TYPE_MEMORY && of_fullreg(o3[oo].mem.base) == rS &&
                                (o3[oo].mem.disp.value == d_cap || o3[oo].mem.disp.value == d_cap - 4)) {
                                matched_here = 1;
                                break;
                            }
                        }
                        int clob = 0;
                        if (o3[0].type == ZYDIS_OPERAND_TYPE_REGISTER && of_fullreg(o3[0].reg.value) == rS &&
                            (i3.mnemonic == ZYDIS_MNEMONIC_MOV || i3.mnemonic == ZYDIS_MNEMONIC_LEA)) clob = 1;
                        if (i3.mnemonic == ZYDIS_MNEMONIC_CALL && rS == ZYDIS_REGISTER_RAX) clob = 1;
                        if (clob || matched_here) break;
                        r2 = of_next_ins(r2);
                    }
                    if (matched_here) {
                        int fnd = 0;
                        for (int g = 0; g < ngh; ++g) if (gh[g].g == G) { gh[g].cnt++; fnd = 1; break; }
                        if (!fnd && ngh < 64) {
                            gh[ngh].g = G; gh[ngh].cnt = 1; gh[ngh].s0 = p; gh[ngh].s1 = q; gh[ngh].s2 = r2;
                            ngh++;
                        }
                        total_hits++;
                    }
                    break;
                }
                if (o2[0].type == ZYDIS_OPERAND_TYPE_REGISTER && of_fullreg(o2[0].reg.value) == rG && i2.mnemonic != ZYDIS_MNEMONIC_CMP) break;
                q = of_next_ins(q);
            }
        }
    }

    it->found = (ngh >= 1);
    it->unique = (ngh == 1);
    it->candidate_count = total_hits;
    it->value = (ngh >= 1) ? gh[0].g : 0;
    if (ngh == 1) {
        char b0[128], b1[128], b2[128];
        of_fmt(gh[0].s0, b0, sizeof(b0));
        of_fmt(gh[0].s1, b1, sizeof(b1));
        of_fmt(gh[0].s2, b2, sizeof(b2));
        snprintf(it->source, sizeof(it->source),
                 "Zydis 两级链式解引用纯指令规则（全部关联偏移 d_smp=0x%llX、D_cap=0x%llX 均来自前序已推导值，未写死）：MOV rG,[RIP+disp]（G 位于非可执行数据节）→ 16 条内 MOV rS,[rG+d_smp]（加载 SmPartition）→ rS 未覆写前访问其 +D_cap 或 +(D_cap-4) 32 位字段。全可执行段匹配 %d 个独立指令位置，全部指向唯一全局 RVA=0x%llX（distinct G=%d）。代表证据链 @0x%llX %s ; @0x%llX %s ; 后续 @0x%llX %s。",
                 (unsigned long long)d_smp, (unsigned long long)d_cap, total_hits, (unsigned long long)it->value, ngh,
                 (unsigned long long)gh[0].s0, b0, (unsigned long long)gh[0].s1, b1, (unsigned long long)gh[0].s2, b2);
    } else {
        snprintf(it->source, sizeof(it->source), "PspSystemPartition 两级链匹配得到 %d 个不同全局 RVA（要求 distinct=1，不猜测）", ngh);
    }
}

/* ---------- MemCompression flag offset & bit mask (from instructions near F_getpart callers) ---------- */

static void find_memcomp_flags(OF_RESULTS *res, uint64_t *out_dmc, uint64_t *out_mmc) {
    OF_ITEM *iep = &res->items[IDX_MC_OFF_EP];
    OF_ITEM *imask = &res->items[IDX_MC_MASK];
    *out_dmc = 0;
    *out_mmc = 0;
    iep->found = iep->unique = 0;
    imask->found = imask->unique = 0;

    if (!(res->items[IDX_AUX_GETPART_FN].found && res->items[IDX_AUX_GETPART_FN].unique)) {
        snprintf(iep->source, sizeof(iep->source), "分区访问函数未唯一确定，无法以其调用者集合定位 MemCompression 位测试（不猜测）");
        snprintf(imask->source, sizeof(imask->source), "前序未定位");
        return;
    }
    uint64_t f_getpart = res->items[IDX_AUX_GETPART_FN].value;
    uint64_t cs[512];
    int ncs_total = of_find_all_calls_to(f_getpart, cs, 512);
    int ncs = ncs_total < 512 ? ncs_total : 512;

    typedef struct { int64_t d; uint64_t im; uint64_t irva; } Hit;
    Hit *hits = (Hit *)malloc(sizeof(Hit) * 16384);
    int nh = 0, hit_overflow = 0;
    if (!hits) return;

    for (int s = 0; s < ncs; ++s) {
        uint64_t starts[340];
        int nst = 0;
        uint64_t q = cs[s];
        for (int k = 0; k < 160; ++k) {
            uint64_t pv = of_prev_ins(q, 0);
            if (!pv) break;
            q = pv;
            starts[nst++] = q;
        }
        uint64_t r = of_next_ins(cs[s]);
        for (int k = 0; k < 160 && r; ++k) {
            starts[nst++] = r;
            r = of_next_ins(r);
        }
        for (int i = 0; i < nst; ++i) {
            ZydisDecodedInstruction ins;
            ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
            if (!of_dec(starts[i], &ins, ops)) continue;
            if (ins.mnemonic != ZYDIS_MNEMONIC_TEST || ops[0].type != ZYDIS_OPERAND_TYPE_MEMORY || ops[0].size != 32) continue;
            if (ops[0].mem.index != ZYDIS_REGISTER_NONE || ops[0].mem.base == ZYDIS_REGISTER_RIP || of_is_stack_reg(ops[0].mem.base)) continue;
            if (ops[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE || ops[1].imm.is_relative) continue;
            uint64_t im = ops[1].imm.value.u;
            int64_t d = ops[0].mem.disp.value;
            if (d <= 0x100 || im == 0 || (im & (im - 1)) != 0) continue;

            int dup = 0;
            for (int h = 0; h < nh; ++h) {
                if (hits[h].d == d && hits[h].im == im && hits[h].irva == starts[i]) { dup = 1; break; }
            }
            if (!dup) {
                if (nh < 16384) { hits[nh].d = d; hits[nh].im = im; hits[nh].irva = starts[i]; nh++; }
                else hit_overflow = 1;
            }
        }
    }

    typedef struct { int64_t d; uint64_t im; int cnt; uint64_t s0, s1; } PairAgg;
    PairAgg pa[256];
    int npa = 0;
    for (int h = 0; h < nh; ++h) {
        int fnd = 0;
        for (int p = 0; p < npa; ++p) {
            if (pa[p].d == hits[h].d && pa[p].im == hits[h].im) {
                pa[p].cnt++;
                if (!pa[p].s0) pa[p].s0 = hits[h].irva;
                else if (!pa[p].s1) pa[p].s1 = hits[h].irva;
                fnd = 1;
                break;
            }
        }
        if (!fnd && npa < 256) {
            pa[npa].d = hits[h].d;
            pa[npa].im = hits[h].im;
            pa[npa].cnt = 1;
            pa[npa].s0 = hits[h].irva;
            pa[npa].s1 = 0;
            npa++;
        }
    }
    free(hits);

    int ok = (npa == 1 && !hit_overflow);
    iep->found = imask->found = (npa >= 1 && !hit_overflow);
    iep->unique = imask->unique = ok;
    iep->candidate_count = imask->candidate_count = (npa >= 1) ? pa[0].cnt : 0;
    iep->value = (npa >= 1) ? (uint64_t)pa[0].d : 0;
    imask->value = (npa >= 1) ? pa[0].im : 0;

    if (ok) {
        *out_dmc = (uint64_t)pa[0].d;
        *out_mmc = pa[0].im;
        char b0[128], b1[128];
        of_fmt(pa[0].s0, b0, sizeof(b0));
        if (pa[0].s1) of_fmt(pa[0].s1, b1, sizeof(b1)); else snprintf(b1, sizeof(b1), "-");
        snprintf(iep->source, sizeof(iep->source),
                 "Zydis 纯指令：在分区访问函数（F_getpart=0x%llX，共 %d 个调用点）各调用点前后 ±160 条真实 CFG 指令（通过 g_valid 位图精确衔接）内，筛选非栈基址 32 位单比特 TEST [reg+disp], imm（disp>0x100，掩码 imm 满足 2 的幂），按指令 RVA 去重后不同 (disp,mask) 组合仅 1 组：(disp=0x%llX, mask=0x%llX)，被 %d 处独立 TEST 指令印证：@0x%llX %s ; @0x%llX %s。偏移直接从 TEST 内存操作数 disp 读出。",
                 (unsigned long long)f_getpart, ncs_total, (unsigned long long)iep->value, (unsigned long long)imask->value,
                 iep->candidate_count, (unsigned long long)pa[0].s0, b0, (unsigned long long)pa[0].s1, b1);
        snprintf(imask->source, sizeof(imask->source),
                 "同上唯一 TEST 指令组：从 TEST 指令立即数操作数 imm 直接读出位掩码 mask=0x%llX（=1<<30 单比特），与偏移 disp=0x%llX 成对唯一。",
                 (unsigned long long)imask->value, (unsigned long long)iep->value);
    } else {
        snprintf(iep->source, sizeof(iep->source), "非栈单比特 dword TEST 候选 (disp,mask) 组合数=%d（要求唯一=1，不猜测）", npa);
        snprintf(imask->source, sizeof(imask->source), "掩码候选组合不唯一（%d 组），不猜测", npa);
    }
}

/* ---------- m (working-set struct) base offset relative to EPROCESS via LEA + callee [rcx+disp_ws] ---------- */

static void find_m_base(OF_RESULTS *res, uint64_t d_mc) {
    OF_ITEM *it = &res->items[IDX_M_BASE_OFF];
    OF_ITEM *im = &res->items[IDX_MC_OFF_M];
    it->found = it->unique = 0;
    im->found = im->unique = 0;

    if (!(res->items[IDX_WS_TYPE_OFF].found && res->items[IDX_WS_TYPE_OFF].unique) ||
        !(res->items[IDX_MC_OFF_EP].found && res->items[IDX_MC_OFF_EP].unique) ||
        !(res->items[IDX_AUX_EP_PART_OFF].found && res->items[IDX_AUX_EP_PART_OFF].unique) || !d_mc) {
        snprintf(it->source, sizeof(it->source), "前置 WorkingSetType 偏移 / MemCompression 偏移 / 分区字段偏移未全部唯一确定（不猜测）");
        snprintf(im->source, sizeof(im->source), "前序偏移未唯一确定");
        return;
    }
    int64_t disp_ws = (int64_t)res->items[IDX_WS_TYPE_OFF].value;
    int64_t d_part = (int64_t)res->d_ep_part_off;

    unsigned char *func_uses_ws = (unsigned char *)calloc((size_t)g_nrf, 1);
    if (!func_uses_ws) return;
    for (int f = 0; f < g_nrf; ++f) {
        uint64_t cur = g_rf[f].begin, fe = g_rf[f].end;
        for (int k = 0; k < 120 && cur < fe; ++k) {
            ZydisDecodedInstruction ins;
            ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
            if (!of_dec(cur, &ins, ops)) break;
            for (int o = 0; o < ins.operand_count_visible; ++o) {
                if (ops[o].type == ZYDIS_OPERAND_TYPE_MEMORY && of_fullreg(ops[o].mem.base) == ZYDIS_REGISTER_RCX &&
                    ops[o].mem.disp.value == disp_ws) func_uses_ws[f] = 1;
            }
            cur += (uint64_t)ins.length;
        }
    }

    typedef struct { int64_t v; int cnt; uint64_t s0, s1, s2; } MH;
    MH mh[64];
    int nmh = 0, tot_sites = 0;

    for (int s = 0; s < g_nsec; ++s) {
        if (!(g_secs[s].chars & IMAGE_SCN_MEM_EXECUTE)) continue;
        uint64_t lo = g_secs[s].va, hi = lo + g_secs[s].vsz;
        for (uint64_t p = lo; p < hi; ++p) {
            if (!g_valid[p]) continue;
            ZydisDecodedInstruction ins;
            ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
            if (!of_dec(p, &ins, ops)) continue;
            if (!(ins.mnemonic == ZYDIS_MNEMONIC_LEA && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[0].size == 64 &&
                  ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[1].mem.index == ZYDIS_REGISTER_NONE &&
                  ops[1].mem.base != ZYDIS_REGISTER_RIP && ops[1].mem.base != ZYDIS_REGISTER_RSP)) continue;
            int64_t D = ops[1].mem.disp.value;
            if (D <= 0 || D > 0x4000) continue;
            ZydisRegister rM = of_fullreg(ops[0].reg.value);
            ZydisRegister rB = of_fullreg(ops[1].mem.base);

            uint64_t q = of_next_ins(p);
            int passed_rcx = 0;
            for (int k = 0; k < 6 && q; ++k) {
                ZydisDecodedInstruction i2;
                ZydisDecodedOperand o2[ZYDIS_MAX_OPERAND_COUNT];
                if (!of_dec(q, &i2, o2)) break;
                if (i2.mnemonic == ZYDIS_MNEMONIC_MOV && o2[0].type == ZYDIS_OPERAND_TYPE_REGISTER && o2[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                    of_fullreg(o2[0].reg.value) == ZYDIS_REGISTER_RCX && of_fullreg(o2[1].reg.value) == rM) passed_rcx = 1;
                if (i2.mnemonic == ZYDIS_MNEMONIC_LEA && o2[0].type == ZYDIS_OPERAND_TYPE_REGISTER && of_fullreg(o2[0].reg.value) == rM) break;

                if (i2.mnemonic == ZYDIS_MNEMONIC_CALL) {
                    if (passed_rcx) {
                        uint64_t tgt = of_abs_target(q, &i2, &o2[0]);
                        int rf = of_find_enclosing_rf(tgt);
                        if (rf >= 0 && g_rf[rf].begin == tgt && func_uses_ws[rf]) {
                            int rfi = of_find_enclosing_rf(p);
                            int ok_ep = 0;
                            if (rfi >= 0) {
                                uint64_t c2 = g_rf[rfi].begin, fe2 = g_rf[rfi].end;
                                int guard = 0;
                                while (c2 < fe2 && guard++ < 6000 && c2 <= p + 600) {
                                    ZydisDecodedInstruction i3;
                                    ZydisDecodedOperand o3[ZYDIS_MAX_OPERAND_COUNT];
                                    if (!of_dec(c2, &i3, o3)) break;
                                    for (int oo = 0; oo < i3.operand_count_visible; ++oo) {
                                        if (o3[oo].type == ZYDIS_OPERAND_TYPE_MEMORY && of_fullreg(o3[oo].mem.base) == rB &&
                                            (o3[oo].mem.disp.value == (int64_t)d_mc || o3[oo].mem.disp.value == d_part)) ok_ep = 1;
                                    }
                                    c2 += (uint64_t)i3.length;
                                }
                            }
                            if (ok_ep) {
                                int fnd = 0;
                                for (int m = 0; m < nmh; ++m) if (mh[m].v == D) {
                                    mh[m].cnt++;
                                    if (mh[m].s1 == 0) { mh[m].s1 = p; mh[m].s2 = q; }
                                    fnd = 1; break;
                                }
                                if (!fnd && nmh < 64) {
                                    mh[nmh].v = D; mh[nmh].cnt = 1; mh[nmh].s0 = p; mh[nmh].s1 = 0; mh[nmh].s2 = q;
                                    nmh++;
                                }
                                tot_sites++;
                            }
                        }
                    }
                    break;
                }
                q = of_next_ins(q);
            }
        }
    }
    free(func_uses_ws);

    it->found = (nmh >= 1);
    it->unique = (nmh == 1);
    it->candidate_count = tot_sites;
    it->value = (nmh >= 1) ? (uint64_t)mh[0].v : 0;
    if (nmh == 1) {
        res->m_base_off = (uint64_t)mh[0].v;
        uint64_t first_s = mh[0].s0;
        char b0[128], b1[128], b2[128];
        of_fmt(first_s, b0, sizeof(b0));
        uint64_t q = of_next_ins(first_s), mv_rcx = 0;
        for (int k = 0; k < 6 && q; ++k) {
            ZydisDecodedInstruction i2; ZydisDecodedOperand o2[ZYDIS_MAX_OPERAND_COUNT];
            if (!of_dec(q, &i2, o2)) break;
            if (i2.mnemonic == ZYDIS_MNEMONIC_MOV && o2[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                of_fullreg(o2[0].reg.value) == ZYDIS_REGISTER_RCX) { mv_rcx = q; break; }
            q = of_next_ins(q);
        }
        of_fmt(mv_rcx ? mv_rcx : first_s, b1, sizeof(b1));
        of_fmt(mh[0].s1 ? mh[0].s1 : first_s, b2, sizeof(b2));
        snprintf(it->source, sizeof(it->source),
                 "Zydis 纯指令工作集指针派生链：LEA rM,[rEP+D]（rEP 为同函数内访问 EPROCESS 侧标志字段 D_mc=0x%llX 或分区字段 d1=0x%llX 的基址寄存器）→ MOV RCX,rM（作为第 1 参数）→ CALL 访问 [RCX + disp_ws(0x%llX)] 的工作集处理函数。全可执行段匹配 %d 个位置，distinct D 仅 1 个 = 0x%llX。代表指令 @0x%llX: %s ; %s（另 %s）。",
                 (unsigned long long)d_mc, (unsigned long long)d_part, (unsigned long long)disp_ws, tot_sites, (unsigned long long)it->value,
                 (unsigned long long)first_s, b0, b1, b2);
        if (d_mc > (uint64_t)mh[0].v) {
            im->found = 1;
            im->unique = 1;
            im->candidate_count = tot_sites;
            im->value = d_mc - (uint64_t)mh[0].v;
            snprintf(im->source, sizeof(im->source),
                     "由两个纯指令推导偏移相减得到：D_mc（EPROCESS Flags3 的 TEST 指令内存位移 = 0x%llX）减去 m_base（EPROCESS 内工作集 m 的 LEA 派生偏移 = 0x%llX）= 0x%llX（相对 m 的 MemCompression 标志偏移）。",
                     (unsigned long long)d_mc, (unsigned long long)it->value, (unsigned long long)im->value);
        } else {
            snprintf(im->source, sizeof(im->source), "D_mc (0x%llX) 不大于 m_base (0x%llX)，无法给出正偏移（不猜测）", (unsigned long long)d_mc, (unsigned long long)it->value);
        }
    } else {
        snprintf(it->source, sizeof(it->source), "m_base 候选 distinct 值数=%d（要求=1，不猜测）", nmh);
        snprintf(im->source, sizeof(im->source), "m_base 未唯一确定，无法计算相对 m 偏移（不猜测）");
    }
}

/* ---------- Parameter preparation analyzer (per-slot backward CFG reaching definitions) ---------- */

typedef struct { char s[240]; uint64_t rva; } DefEnt;
typedef struct { int idx; int steps; } SlotQEnt;

static int cmp_def_ent(const void *a, const void *b) {
    return strcmp(((const DefEnt *)a)->s, ((const DefEnt *)b)->s);
}

static int compute_mem_addr_rel_entry(const OF_FUNC_CFG *fc, int j, const ZydisDecodedOperand *mop, int64_t *addr_from_entry, int64_t *off_rel_call_rsp, int64_t site_rsp_off) {
    if (mop->type != ZYDIS_OPERAND_TYPE_MEMORY || mop->mem.index != ZYDIS_REGISTER_NONE) return 0;
    ZydisRegister base = of_fullreg(mop->mem.base);
    int64_t disp = mop->mem.disp.value;
    int64_t addr = 0;
    if (base == ZYDIS_REGISTER_RSP) {
        if (!fc->rsp_known[j]) return 0;
        addr = fc->rsp_off[j] + disp;
    } else {
        int bs = of_reg_slot16(base);
        if (bs < 0 || !fc->fp_known[j * 16 + bs]) return 0;
        addr = fc->fp_off[j * 16 + bs] + disp;
    }
    if (addr_from_entry) *addr_from_entry = addr;
    if (off_rel_call_rsp) *off_rel_call_rsp = addr - site_rsp_off;
    return 1;
}

static void make_def_desc(const ZydisDecodedInstruction *ins, const ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT],
                          int oi, const OF_FUNC_CFG *fc, int j, int64_t site_rsp_off, char *out, size_t outsz) {
    const char *mn = ZydisMnemonicGetString(ins->mnemonic);
    int dst_w = (int)ops[oi].size;
    if (ins->mnemonic == ZYDIS_MNEMONIC_XOR && ins->operand_count_visible >= 2 &&
        ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
        of_fullreg(ops[0].reg.value) == of_fullreg(ops[1].reg.value)) {
        snprintf(out, outsz, "%s:w%d:zero", mn, dst_w);
        return;
    }
    int si = -1;
    if (ins->mnemonic == ZYDIS_MNEMONIC_LEA) {
        si = (ins->operand_count_visible > 1) ? 1 : -1;
    } else {
        for (int o = 0; o < ins->operand_count_visible; ++o) {
            if (o == oi) continue;
            if (ops[o].actions & (ZYDIS_OPERAND_ACTION_READ | ZYDIS_OPERAND_ACTION_CONDREAD)) { si = o; break; }
        }
    }
    if (si < 0) {
        snprintf(out, outsz, "%s:w%d:other", mn, dst_w);
        return;
    }
    const ZydisDecodedOperand *src = &ops[si];
    if (src->type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        uint64_t im = src->imm.value.u;
        if (dst_w == 32) im &= 0xFFFFFFFFULL;
        snprintf(out, outsz, "%s:w%d:imm=0x%llX", mn, dst_w, (unsigned long long)im);
    } else if (src->type == ZYDIS_OPERAND_TYPE_REGISTER) {
        ZydisRegister sr = of_fullreg(src->reg.value);
        snprintf(out, outsz, "%s:w%d:reg=%s", mn, dst_w, ZydisRegisterGetString(sr));
    } else if (src->type == ZYDIS_OPERAND_TYPE_MEMORY) {
        ZydisRegister b = of_fullreg(src->mem.base);
        int is_stk = (b == ZYDIS_REGISTER_RSP) ? fc->rsp_known[j] : 0;
        if (b != ZYDIS_REGISTER_RSP) {
            int bs = of_reg_slot16(b);
            if (bs >= 0 && fc->fp_known[j * 16 + bs]) is_stk = 1;
        }
        if (b == ZYDIS_REGISTER_RIP) {
            snprintf(out, outsz, "%s:w%d:%s_glob", mn, dst_w, ins->mnemonic == ZYDIS_MNEMONIC_LEA ? "lea" : "mem");
        } else if (is_stk) {
            int64_t src_off_rel = 0;
            if (ins->mnemonic == ZYDIS_MNEMONIC_LEA) {
                snprintf(out, outsz, "%s:w%d:lea_stk", mn, dst_w);
            } else if (compute_mem_addr_rel_entry(fc, j, src, NULL, &src_off_rel, site_rsp_off) && src->mem.index == ZYDIS_REGISTER_NONE) {
                snprintf(out, outsz, "%s:w%d:stkoff=%lld", mn, dst_w, (long long)src_off_rel);
            } else {
                snprintf(out, outsz, "%s:w%d:stk_idx", mn, dst_w);
            }
        } else {
            const char *bn = (b == ZYDIS_REGISTER_NONE) ? "NONE" : ZydisRegisterGetString(b);
            snprintf(out, outsz, "%s:w%d:%s[%s]%s", mn, dst_w,
                     ins->mnemonic == ZYDIS_MNEMONIC_LEA ? "lea" : "mem", bn,
                     src->mem.index != ZYDIS_REGISTER_NONE ? "+idx" : "");
        }
    } else {
        snprintf(out, outsz, "%s:w%d:op%d", mn, dst_w, (int)src->type);
    }
}

static void compute_slot_prep(const OF_FUNC_CFG *fc, int site_idx, int slot_no, OF_SLOT_PREP *out) {
    static const ZydisRegister slot_regs[4] = {
        ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_RDX, ZYDIS_REGISTER_R8, ZYDIS_REGISTER_R9
    };
    int64_t K = (slot_no >= 4) ? (int64_t)(0x20 + 8 * (slot_no - 4)) : -1;
    ZydisRegister target_reg = (slot_no < 4) ? slot_regs[slot_no] : ZYDIS_REGISTER_NONE;
    int64_t site_rsp_off = fc->rsp_known[site_idx] ? fc->rsp_off[site_idx] : 0;
    int rsp_ok = fc->rsp_known[site_idx];

    size_t qcap = 40000;
    SlotQEnt *queue = (SlotQEnt *)malloc(sizeof(SlotQEnt) * qcap);
    if (!queue) return;
    size_t qh = 0, qt = 0;
    int seed_preds[64];
    int nsp = of_func_cfg_preds(fc, site_idx, seed_preds, 64);
    for (int i = 0; i < nsp && qt < qcap; ++i) { queue[qt].idx = seed_preds[i]; queue[qt].steps = 1; qt++; }
    if (nsp == 0) {
        /* site itself is at function entry or unreachable linearly */
    }

    DefEnt found[32];
    int nfd = 0;
    int reaches_entry = (nsp == 0) ? 1 : 0;
    int reaches_call = 0;
    int pops = 0;

    while (qh < qt && pops++ < 20000) {
        SlotQEnt curq = queue[qh++];
        if (curq.steps > 64) continue;
        int j = curq.idx;
        uint64_t rva = fc->rvas[j];
        ZydisDecodedInstruction ins;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        int l = of_dec(rva, &ins, ops);
        if (l <= 0) continue;

        int write_oi = -1;
        for (int oi = 0; oi < ins.operand_count_visible; ++oi) {
            if (!(ops[oi].actions & (ZYDIS_OPERAND_ACTION_WRITE | ZYDIS_OPERAND_ACTION_CONDWRITE))) continue;
            if (slot_no < 4) {
                if (ops[oi].type == ZYDIS_OPERAND_TYPE_REGISTER && of_fullreg(ops[oi].reg.value) == target_reg) { write_oi = oi; break; }
            } else {
                if (!rsp_ok || ops[oi].type != ZYDIS_OPERAND_TYPE_MEMORY) continue;
                int64_t off_rel = 0;
                if (compute_mem_addr_rel_entry(fc, j, &ops[oi], NULL, &off_rel, site_rsp_off) && off_rel == K) { write_oi = oi; break; }
            }
        }

        if (write_oi >= 0) {
            char dbuf[240];
            make_def_desc(&ins, ops, write_oi, fc, j, site_rsp_off, dbuf, sizeof(dbuf));
            int dup = 0;
            for (int d = 0; d < nfd; ++d) if (strcmp(found[d].s, dbuf) == 0) { dup = 1; break; }
            if (!dup && nfd < 32) { snprintf(found[nfd].s, sizeof(found[nfd].s), "%s", dbuf); found[nfd].rva = rva; nfd++; }
            continue; /* reaching definition stops this path */
        }

        if (ins.mnemonic == ZYDIS_MNEMONIC_CALL && slot_no < 4) {
            reaches_call = 1;
            continue; /* volatile argument register potentially clobbered by callee */
        }
        int preds[64];
        int np = of_func_cfg_preds(fc, j, preds, 64);
        if (np == 0) { reaches_entry = 1; continue; }
        for (int p = 0; p < np && qt < qcap; ++p) {
            queue[qt].idx = preds[p];
            queue[qt].steps = curq.steps + 1;
            qt++;
        }
    }
    free(queue);

    qsort(found, (size_t)nfd, sizeof(DefEnt), cmp_def_ent);
    out->canonical[0] = 0;
    out->pretty[0] = 0;
    if (nfd == 0) {
        snprintf(out->canonical, sizeof(out->canonical), "NONE;entry=%d;callstop=%d", reaches_entry, reaches_call);
        snprintf(out->pretty, sizeof(out->pretty), "窗口内无该槽位的直接写入定义（到达函数入口=%d，被中间 call 截断=%d）", reaches_entry, reaches_call);
        return;
    }
    size_t cpos = 0, ppos = 0;
    for (int d = 0; d < nfd; ++d) {
        if (cpos < sizeof(out->canonical) - 1) {
            int n = snprintf(out->canonical + cpos, sizeof(out->canonical) - cpos, "%s%s", d ? "|" : "", found[d].s);
            if (n > 0) cpos += (size_t)n;
        }
        if (ppos < sizeof(out->pretty) - 1) {
            char ib[160];
            of_fmt(found[d].rva, ib, sizeof(ib));
            int n = snprintf(out->pretty + ppos, sizeof(out->pretty) - ppos, "%s@0x%llX: %s", d ? " ; " : "", (unsigned long long)found[d].rva, ib);
            if (n > 0) ppos += (size_t)n;
        }
    }
    if (cpos < sizeof(out->canonical)) {
        snprintf(out->canonical + cpos, sizeof(out->canonical) - cpos, ";entry=%d;callstop=%d", reaches_entry, reaches_call);
    }
}

/* ---------- Constant provenance trace for compression capacity constant ---------- */

typedef struct {
    int idx;            /* node index: instruction about to be evaluated backwards */
    int loc_kind;       /* 0 = register, 1 = stack slot absolute offset relative to function entry rsp */
    ZydisRegister reg;
    int64_t stk_abs;
    int steps;
    int parent;         /* parent queue index */
    uint64_t from_rva;  /* instruction RVA where the step happened */
} TQ;

typedef struct { uint64_t begin; OF_FUNC_CFG fc; int used; } CfgCacheEnt;

static void trace_r9_const_in_callers(OF_RESULTS *res, uint64_t fc_begin, int *out_found_paths, int *out_ndistinct, uint64_t *out_imms, int *out_maximms) {
    *out_found_paths = 0;
    *out_ndistinct = 0;
    uint64_t fc_calls[512];
    int nfc_total = of_find_all_calls_to(fc_begin, fc_calls, 512);
    int nfc = nfc_total < 512 ? nfc_total : 512;
    int n_imms = 0;                 /* distinct immediates from r9d backward provenance */
    uint64_t root_imms[32];
    int root_chain_len[32];
    uint64_t root_chain_rva[32][40];
    int total_roots = 0;

    /* post-call unsigned CMP r32,imm (JBE/JNBE) immediate constants in the same caller function(s) */
    uint64_t post_imms[32];
    uint64_t post_rvas[32][8];
    int post_counts[32];
    int n_post = 0;

    CfgCacheEnt *cache = (CfgCacheEnt *)calloc(128, sizeof(CfgCacheEnt));
    size_t tqcap = 80000;

    for (int s = 0; s < nfc; ++s) {
        uint64_t cc = fc_calls[s];
        int crf = of_find_enclosing_rf(cc);
        if (crf < 0) continue;
        uint64_t cb = g_rf[crf].begin, ce = g_rf[crf].end;

        /* (B) post-call capacity bound check: CMP r32,imm followed by JBE/JNBE inside same function after call */
        for (uint64_t p = cc + 5; p < ce && p < cc + 8000; ++p) {
            if (!g_valid[p]) continue;
            ZydisDecodedInstruction ic;
            ZydisDecodedOperand oc[ZYDIS_MAX_OPERAND_COUNT];
            if (of_dec(p, &ic, oc) <= 0 || ic.mnemonic != ZYDIS_MNEMONIC_CMP) continue;
            if (oc[0].type != ZYDIS_OPERAND_TYPE_REGISTER || oc[0].size != 32) continue;
            if (oc[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE || oc[1].imm.is_relative) continue;
            uint64_t im = oc[1].imm.value.u & 0xFFFFFFFFULL;
            uint64_t qn = of_next_ins(p);
            if (!qn || qn >= ce) continue;
            ZydisDecodedInstruction ij;
            ZydisDecodedOperand oj[ZYDIS_MAX_OPERAND_COUNT];
            if (of_dec(qn, &ij, oj) <= 0) continue;
            if (ij.mnemonic != ZYDIS_MNEMONIC_JBE && ij.mnemonic != ZYDIS_MNEMONIC_JNBE) continue;

            int fnd = -1;
            for (int m = 0; m < n_post; ++m) if (post_imms[m] == im) { fnd = m; break; }
            if (fnd < 0 && n_post < 32) {
                fnd = n_post++;
                post_imms[fnd] = im;
                post_counts[fnd] = 0;
            }
            if (fnd >= 0) {
                if (post_counts[fnd] < 8) post_rvas[fnd][post_counts[fnd]] = p;
                post_counts[fnd]++;
            }
        }

        /* (A) backward provenance of R9 (capacity argument register r9d at call FC) */
        CfgCacheEnt *ce_ent = NULL;
        for (int c = 0; c < 128; ++c) if (cache[c].used && cache[c].begin == cb) { ce_ent = &cache[c]; break; }
        if (!ce_ent) {
            for (int c = 0; c < 128; ++c) if (!cache[c].used) {
                ce_ent = &cache[c];
                ce_ent->begin = cb;
                ce_ent->used = of_func_cfg_build(&ce_ent->fc, cb, ce);
                if (!ce_ent->used) ce_ent->used = -1;
                break;
            }
        }
        if (!ce_ent || ce_ent->used != 1) continue;
        OF_FUNC_CFG *fc = &ce_ent->fc;
        int cc_idx = of_func_cfg_index_of(fc, cc);
        if (cc_idx < 0) continue;

        TQ *tq = (TQ *)malloc(sizeof(TQ) * tqcap);
        if (!tq) continue;
        size_t qh = 0, qt = 0;
        int seed[64];
        int nsp = of_func_cfg_preds(fc, cc_idx, seed, 64);
        for (int i = 0; i < nsp && qt < tqcap; ++i) {
            TQ *e = &tq[qt++];
            e->idx = seed[i];
            e->loc_kind = 0;
            e->reg = ZYDIS_REGISTER_R9; /* Win64 arg4 register r9 -> codec dstCap via r9d */
            e->stk_abs = 0;
            e->steps = 1;
            e->parent = -1;
            e->from_rva = cc;
        }

        int pops = 0;
        while (qh < qt && pops++ < 120000) {
            size_t cur_qi = qh++;
            TQ cur = tq[cur_qi];
            if (cur.steps > 90) continue;
            int j = cur.idx;
            uint64_t rva = fc->rvas[j];
            ZydisDecodedInstruction ins;
            ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
            int l = of_dec(rva, &ins, ops);
            if (l <= 0) continue;

            int woi = -1;
            for (int oi = 0; oi < ins.operand_count_visible; ++oi) {
                if (!(ops[oi].actions & ZYDIS_OPERAND_ACTION_WRITE)) continue;
                if (cur.loc_kind == 0) {
                    if (ops[oi].type == ZYDIS_OPERAND_TYPE_REGISTER && of_fullreg(ops[oi].reg.value) == cur.reg) { woi = oi; break; }
                } else {
                    int64_t addr_abs = 0;
                    if (compute_mem_addr_rel_entry(fc, j, &ops[oi], &addr_abs, NULL, 0) && addr_abs == cur.stk_abs) { woi = oi; break; }
                }
            }

            if (woi >= 0) {
                int si = -1;
                for (int o = 0; o < ins.operand_count_visible; ++o) {
                    if (o == woi) continue;
                    if (ops[o].actions & (ZYDIS_OPERAND_ACTION_READ | ZYDIS_OPERAND_ACTION_CONDREAD)) { si = o; break; }
                }
                if (si >= 0 && ops[si].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ins.mnemonic == ZYDIS_MNEMONIC_MOV) {
                    uint64_t im = ops[si].imm.value.u;
                    if (ops[woi].size == 32) im &= 0xFFFFFFFFULL;
                    total_roots++;
                    int fnd = 0;
                    for (int m = 0; m < n_imms; ++m) if (root_imms[m] == im) { fnd = 1; break; }
                    if (!fnd && n_imms < 32) {
                        int idx = n_imms++;
                        root_imms[idx] = im;
                        int cl = 0;
                        root_chain_rva[idx][cl++] = rva;
                        int qi = (int)cur_qi, hops = 0;
                        while (qi >= 0 && qi < (int)qt && hops < 39 && cl < 40) {
                            uint64_t fr = tq[qi].from_rva;
                            if (fr != root_chain_rva[idx][cl - 1]) root_chain_rva[idx][cl++] = fr;
                            qi = tq[qi].parent;
                            hops++;
                        }
                        root_chain_len[idx] = cl;
                    }
                } else if (si >= 0 && ops[si].type == ZYDIS_OPERAND_TYPE_REGISTER && ins.mnemonic == ZYDIS_MNEMONIC_MOV) {
                    ZydisRegister sr = of_fullreg(ops[si].reg.value);
                    int preds[64];
                    int np = of_func_cfg_preds(fc, j, preds, 64);
                    for (int p = 0; p < np && qt < tqcap; ++p) {
                        TQ *e = &tq[qt++];
                        e->idx = preds[p]; e->loc_kind = 0; e->reg = sr; e->stk_abs = 0;
                        e->steps = cur.steps + 1; e->parent = (int)cur_qi; e->from_rva = rva;
                    }
                } else if (si >= 0 && ops[si].type == ZYDIS_OPERAND_TYPE_MEMORY && ins.mnemonic == ZYDIS_MNEMONIC_MOV) {
                    int64_t src_abs = 0;
                    if (compute_mem_addr_rel_entry(fc, j, &ops[si], &src_abs, NULL, 0)) {
                        int preds[64];
                        int np = of_func_cfg_preds(fc, j, preds, 64);
                        for (int p = 0; p < np && qt < tqcap; ++p) {
                            TQ *e = &tq[qt++];
                            e->idx = preds[p]; e->loc_kind = 1; e->reg = ZYDIS_REGISTER_NONE; e->stk_abs = src_abs;
                            e->steps = cur.steps + 1; e->parent = (int)cur_qi; e->from_rva = rva;
                        }
                    }
                }
                continue;
            }

            if (ins.mnemonic == ZYDIS_MNEMONIC_CALL && cur.loc_kind == 0 && of_is_volatile_reg(cur.reg)) continue;
            int preds[64];
            int np = of_func_cfg_preds(fc, j, preds, 64);
            for (int p = 0; p < np && qt < tqcap; ++p) {
                TQ *e = &tq[qt++];
                e->idx = preds[p];
                e->loc_kind = cur.loc_kind;
                e->reg = cur.reg;
                e->stk_abs = cur.stk_abs;
                e->steps = cur.steps + 1;
                e->parent = (int)cur_qi;
                e->from_rva = rva;
            }
        }
        free(tq);
    }

    if (cache) {
        for (int c = 0; c < 128; ++c) if (cache[c].used == 1) of_func_cfg_free(&cache[c].fc);
        free(cache);
    }

    /* Intersect (A) r9d provenance immediates with (B) post-call unsigned bound-check CMP immediates */
    int n_sel = 0, sel_idx = -1;
    for (int i = 0; i < n_imms; ++i) {
        for (int m = 0; m < n_post; ++m) {
            if (root_imms[i] == post_imms[m]) { if (n_sel == 0) sel_idx = i; n_sel++; break; }
        }
    }

    res->cap_const_found = (n_sel >= 1);
    res->cap_const_unique = (n_sel == 1);
    res->compress_cap_const = (sel_idx >= 0) ? root_imms[sel_idx] : 0;
    res->compress_cap_sites = nfc_total;
    out_imms[0] = (sel_idx >= 0) ? root_imms[sel_idx] : 0;
    *out_ndistinct = n_sel;
    *out_found_paths = total_roots;

    res->cap_const_trace[0] = 0;
    (void)out_maximms;
    size_t pos = 0;
    int w = snprintf(res->cap_const_trace, sizeof(res->cap_const_trace),
                     "0xF90 容量常量双角色交集推导（不写死 0xF90 数值）：（A）压缩函数 F_compress=[0x%llX] 的 %d 个直接调用点处，对传入第 4 参寄存器 R9（即传给 4 个压缩 codec 的 dstCap 的 r9d 来源）做 CFG 逆向 BFS（跨 MOV reg,reg 与栈槽 MOV 换名，跨 CALL 仅保留非易失寄存器与栈槽），追到 %d 条常量根共 %d 个不同立即数；（B）同一调用者函数内 call 之后对压缩结果字节数做无符号上限校验的 CMP r32,imm + JBE/JNBE 指令立即数集合共 %d 个。两集合交集不同值数=%d。",
                     (unsigned long long)fc_begin, nfc_total, n_imms, total_roots, n_post, n_sel);
    if (w > 0) pos = (size_t)w;

    if (sel_idx >= 0 && pos < sizeof(res->cap_const_trace) - 2) {
        w = snprintf(res->cap_const_trace + pos, sizeof(res->cap_const_trace) - pos,
                     "\n选中容量常量=0x%llX 的代表参数溯源链（由后向前）：", (unsigned long long)root_imms[sel_idx]);
        if (w > 0) pos += (size_t)w;
        for (int k = 0; k < root_chain_len[sel_idx] && pos < sizeof(res->cap_const_trace) - 2; ++k) {
            char ib[160];
            of_fmt(root_chain_rva[sel_idx][k], ib, sizeof(ib));
            w = snprintf(res->cap_const_trace + pos, sizeof(res->cap_const_trace) - pos, "%s@0x%llX: %s", k ? " <- " : " ", (unsigned long long)root_chain_rva[sel_idx][k], ib);
            if (w > 0) pos += (size_t)w;
        }
        for (int m = 0; m < n_post && pos < sizeof(res->cap_const_trace) - 2; ++m) {
            if (post_imms[m] != root_imms[sel_idx]) continue;
            for (int j = 0; j < post_counts[m] && j < 2 && pos < sizeof(res->cap_const_trace) - 2; ++j) {
                char ib[160], jb[160];
                uint64_t cr = post_rvas[m][j];
                of_fmt(cr, ib, sizeof(ib));
                uint64_t qn = of_next_ins(cr);
                if (qn) of_fmt(qn, jb, sizeof(jb)); else snprintf(jb, sizeof(jb), "-");
                w = snprintf(res->cap_const_trace + pos, sizeof(res->cap_const_trace) - pos,
                             "\n上限校验交叉印证 @0x%llX: %s ; @0x%llX: %s", (unsigned long long)cr, ib, (unsigned long long)qn, jb);
                if (w > 0) pos += (size_t)w;
            }
        }
    } else if (pos < sizeof(res->cap_const_trace) - 2) {
        snprintf(res->cap_const_trace + pos, sizeof(res->cap_const_trace) - pos, "\n交集为空或不唯一，判定容量常量不支持（不猜测）");
    }
}

/* ---------- Build per-site param prep and attach capacity info ---------- */

static void build_param_prep(OF_RESULTS *res) {
    for (int i = 0; i < 6; ++i) {
        OF_SITE_PREP *p = &res->prep[i];
        uint64_t srva = res->site_rvas[i];
        p->site_rva = srva;
        p->fn_rva = res->fn_rvas[i];
        p->dstcap_slot_idx = -1;
        p->dstcap_from_r9d = 0;
        p->r9_is_arg4_incoming = 0;
        if (!srva) {
            for (int s = 0; s < 8; ++s) snprintf(p->slots[s].canonical, sizeof(p->slots[s].canonical), "NO_SITE");
            snprintf(p->evidence, sizeof(p->evidence), "site RVA 未唯一确定");
            continue;
        }
        int rfi = of_find_enclosing_rf(srva);
        if (rfi < 0) {
            for (int s = 0; s < 8; ++s) snprintf(p->slots[s].canonical, sizeof(p->slots[s].canonical), "NO_FUNC");
            snprintf(p->evidence, sizeof(p->evidence), "site 不在 .pdata 函数范围内");
            continue;
        }
        OF_FUNC_CFG fc;
        if (!of_func_cfg_build(&fc, g_rf[rfi].begin, g_rf[rfi].end)) {
            of_func_cfg_free(&fc);
            for (int s = 0; s < 8; ++s) snprintf(p->slots[s].canonical, sizeof(p->slots[s].canonical), "NO_CFG");
            snprintf(p->evidence, sizeof(p->evidence), "函数 CFG 构建失败");
            continue;
        }
        int site_idx = of_func_cfg_index_of(&fc, srva);
        if (site_idx < 0) {
            for (int s = 0; s < 8; ++s) snprintf(p->slots[s].canonical, sizeof(p->slots[s].canonical), "NO_SITE_IN_CFG");
        } else {
            for (int s = 0; s < 8; ++s) compute_slot_prep(&fc, site_idx, s, &p->slots[s]);
            p->r9_is_arg4_incoming = (strstr(p->slots[3].canonical, ";entry=1;") != NULL) ? 1 : 0;

            if (i == 0 || i == 1 || i == 4 || i == 5) {
                int n_r9_slots = 0, first_r9_slot = -1;
                for (int s = 4; s < 8; ++s) {
                    if (strstr(p->slots[s].canonical, ":w32:reg=r9") != NULL) {
                        n_r9_slots++;
                        if (first_r9_slot < 0) first_r9_slot = s;
                    }
                }
                if (n_r9_slots == 1) {
                    p->dstcap_slot_idx = first_r9_slot;
                    p->dstcap_from_r9d = 1;
                }
            }
        }

        /* human-readable evidence: 12 preceding real instructions + the call itself */
        uint64_t chain[16];
        int nc = 0;
        uint64_t q = srva;
        for (int k = 0; k < 12; ++k) {
            int l = of_dec(q, NULL, NULL);
            uint64_t lo_b = g_rf[rfi].begin;
            uint64_t pv = of_prev_ins(q, lo_b);
            (void)l;
            if (!pv) break;
            q = pv;
            chain[nc++] = q;
        }
        uint64_t order[16];
        int no = 0;
        for (int k = nc - 1; k >= 0; --k) order[no++] = chain[k];
        order[no++] = srva;
        p->evidence[0] = 0;
        size_t pos = 0;
        for (int k = 0; k < no && pos < sizeof(p->evidence) - 2; ++k) {
            uint64_t irva = order[k];
            char ib[180];
            of_fmt(irva, ib, sizeof(ib));
            int n = snprintf(p->evidence + pos, sizeof(p->evidence) - pos, "%s0x%llX: %s", pos ? "\n" : "", (unsigned long long)irva, ib);
            if (n > 0) pos += (size_t)n;
        }
        of_func_cfg_free(&fc);
    }
}


/* ---------- Driver hard-coded assumptions audit (zstdmem.c) ----------
 * Every literal byte, register, immediate, or offset that the driver hard-codes at patch time
 * is checked here explicitly. When any check fails we (a) record it in res->drv[] and
 * (b) clear the linked item's section_ok (or top-level drv_checks_ok) so it can never be reported "支持".
 */

static size_t of_utf8_prefix_bytes(const char *s, size_t maxb) {
    size_t sl = strlen(s);
    size_t n = (maxb < sl) ? maxb : sl;
    if (n == sl) return n;
    while (n > 0 && ((unsigned char)s[n - 1] & 0xC0) == 0x80) n--;
    if (n > 0 && (unsigned char)s[n - 1] >= 0xC0) n--;
    return n;
}

static void add_drv_check(OF_RESULTS *res, const char *key, const char *src_ref, int passed,
                          int item_index, uint64_t expected, uint64_t actual, const char *detail_fmt, ...) {
    if (res->n_drv >= 96) return;
    OF_DRV_CHECK *d = &res->drv[res->n_drv++];
    d->key = key;
    d->src_ref = src_ref;
    d->passed = passed ? 1 : 0;
    d->item_index = item_index;
    d->expected = expected;
    d->actual = actual;
    d->detail[0] = 0;
    if (detail_fmt) {
        char raw[1024];
        va_list ap;
        va_start(ap, detail_fmt);
        vsnprintf(raw, sizeof(raw), detail_fmt, ap);
        va_end(ap);
        size_t k = of_utf8_prefix_bytes(raw, sizeof(d->detail) - 1);
        memcpy(d->detail, raw, k);
        d->detail[k] = 0;
    }
}

static int pd_rf_overlaps(uint64_t start, uint64_t len, int *count_out) {
    uint64_t end = start + len;
    int n = 0;
    for (int i = 0; i < g_nrf; ++i) {
        if (g_rf[i].begin < end && g_rf[i].end > start) n++;
    }
    if (count_out) *count_out = n;
    return n > 0;
}

/* Exact emulation of driver find_caller (zstdmem.c:870-891), restricted to .text [g_text_start, g_text_end). */
static uint64_t drv_emu_find_caller(OF_SEC *ts, uint64_t func_rva, const UCHAR *pre, ULONG prelen) {
    if (!ts || !func_rva || func_rva < ts->va || func_rva >= ts->va + ts->vsz) return 0;
    uint64_t found = 0;
    int n = 0;
    uint64_t tstart = ts->va, tend = ts->va + ts->vsz;
    for (uint64_t rva = tstart; rva + 5 <= tend; ++rva) {
        uint8_t *p = g_img + rva;
        if ((rva & 0xFFF) > 0xFFB) continue; /* 5-byte call must not cross a page */
        if (p[0] != 0xE8) continue;
        int32_t d = (int32_t)((uint32_t)p[1] | ((uint32_t)p[2] << 8) | ((uint32_t)p[3] << 16) | ((uint32_t)p[4] << 24));
        int64_t tgt = (int64_t)rva + 5 + (int64_t)d;
        if (tgt < 0 || (uint64_t)tgt != func_rva) continue;
        if (pre && prelen) {
            if (rva < prelen || rva - prelen < tstart) continue;
            if (memcmp(p - prelen, pre, prelen) != 0) continue;
        }
        found = rva;
        n++;
    }
    return (n == 1) ? found : 0;
}

static uint64_t drv_emu_find_site(OF_SEC *ts, const UCHAR *pat, ULONG plen, const UCHAR *pre, ULONG prelen, uint64_t *out_fn) {
    if (out_fn) *out_fn = 0;
    if (!ts) return 0;
    for (uint64_t rva = ts->va; rva + plen <= ts->va + ts->vsz; ++rva) {
        if (memcmp(g_img + rva, pat, plen) == 0) {
            uint64_t s = drv_emu_find_caller(ts, rva, pre, prelen);
            if (s) {
                if (out_fn) *out_fn = rva;
                return s;
            }
        }
    }
    return 0;
}

/* Exact emulation of driver zp_sig (first hit in whole mapped image from 0x1000 to SizeOfImage). */
static uint64_t drv_emu_zp_sig(const UCHAR *sig, ULONG len) {
    uint64_t lo = 0x1000, hi = g_imgsz;
    for (uint64_t r = lo; r + len <= hi; ++r) {
        if (memcmp(g_img + r, sig, len) == 0) return r;
    }
    return 0;
}

static uint32_t rd_u32(uint64_t rva) {
    if (rva + 4 > g_imgsz) return 0;
    return (uint32_t)g_img[rva] | ((uint32_t)g_img[rva + 1] << 8) | ((uint32_t)g_img[rva + 2] << 16) | ((uint32_t)g_img[rva + 3] << 24);
}

static void run_driver_hard_assumptions(OF_RESULTS *res) {
    OF_SEC *ts = of_find_sec(".text");
    OF_SEC *ps = of_find_sec("PAGE");

    /* --- 1) Driver find_site(pat, pre) emulation on 6 call sites & 6 target functions --- */
    {
        static const UCHAR p_fast[] = {0x48,0x8b,0xc4,0x44,0x89,0x48,0x20,0x4c,0x89,0x40,0x18,0x48,0x89,0x50,0x10,0x48,0x89,0x48,0x08};
        static const UCHAR p_dictc[] = {0x48,0x89,0x5c,0x24,0x08,0x57,0x48,0x83,0xec,0x30,0x8b,0x82,0x28,0x40,0x00,0x00,0x49,0x8b,0xd8};
        static const UCHAR p_dictd[] = {0x48,0x83,0xec,0x38,0x49,0x8b,0xc0,0x44,0x8b,0xc2,0x48,0x8b,0xd0,0xe8};
        static const UCHAR pre_fast[] = {0x48,0x8b,0xd6,0x44,0x89,0x4c,0x24,0x20};
        static const UCHAR pre_dictc[] = {0x48,0x89,0x6c,0x24,0x20};
        static const UCHAR pre_dictd[] = {0x48,0x89,0x44,0x24,0x30};
        static const UCHAR p_hc[] = {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x10,0x57,0x48,0x83,0xec,0x30,0x48,0x8b,0xda,0x49,0x8b,0xf1,0x8b,0x54,0x24,0x70,0x48,0x8b,0xf9};
        static const UCHAR p_hcp[] = {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x10,0x57,0x48,0x83,0xec,0x30,0x8b,0x82,0x40,0x00,0x04,0x00,0x49,0x8b,0xf8,0x48,0x03,0x82,0x38,0x00,0x04,0x00};
        static const UCHAR pre_hc[] = {0x48,0x89,0x44,0x24,0x28,0x44,0x89,0x4c,0x24,0x20,0x4c,0x8b,0xcd};
        static const UCHAR pre_hcp[] = {0x45,0x89,0x4b,0xb0,0x4d,0x89,0x43,0xa8,0x4c,0x8b,0xc6};

        uint64_t ds[6], df[6];
        ds[0] = drv_emu_find_site(ts, p_fast, sizeof(p_fast), pre_fast, sizeof(pre_fast), &df[0]);
        ds[1] = drv_emu_find_site(ts, p_dictc, sizeof(p_dictc), pre_dictc, sizeof(pre_dictc), &df[1]);
        uint64_t d_s3 = drv_emu_find_site(ts, p_dictd, sizeof(p_dictd), pre_dictd, sizeof(pre_dictd), &df[3]);
        ds[3] = d_s3;
        ds[4] = drv_emu_find_site(ts, p_hc, sizeof(p_hc), pre_hc, sizeof(pre_hc), &df[4]);
        ds[5] = drv_emu_find_site(ts, p_hcp, sizeof(p_hcp), pre_hcp, sizeof(pre_hcp), &df[5]);
        ds[2] = 0; df[2] = 0;
        int dec_gap_ok = 0;
        if (d_s3 && d_s3 + 17 <= g_imgsz) {
            uint8_t *q = g_img + d_s3;
            if (q[5] == 0xEB && q[6] == 0x0A && q[7] == 0x48 && q[8] == 0x89 && q[9] == 0x44 && q[10] == 0x24 && q[11] == 0x20 && q[12] == 0xE8) {
                int32_t drel = (int32_t)((uint32_t)q[13] | ((uint32_t)q[14] << 8) | ((uint32_t)q[15] << 16) | ((uint32_t)q[16] << 24));
                df[2] = (uint64_t)((int64_t)d_s3 + 17 + (int64_t)drel);
                ds[2] = d_s3 + 12;
                dec_gap_ok = 1;
            }
        }

        for (int i = 0; i < 6; ++i) {
            OF_ITEM *is = &res->items[IDX_SITE_0 + i];
            OF_ITEM *ifn = &res->items[IDX_FN_0 + i];
            int s_match = (is->found && is->unique && ds[i] != 0 && is->value == ds[i]);
            int f_match = (ifn->found && ifn->unique && df[i] != 0 && ifn->value == df[i]);
            if (!s_match) is->section_ok = 0;
            if (!f_match) ifn->section_ok = 0;

            add_drv_check(res, "driver_find_site_site_match", "zstdmem.c:870-891,926-935,1300-1305", s_match, IDX_SITE_0 + i,
                          ds[i], is->value, "驱动 find_site(p_* , pre_*) 模拟结果=0x%llX，工具 Zydis site=0x%llX（要求完全一致）",
                          (unsigned long long)ds[i], (unsigned long long)is->value);
            add_drv_check(res, "driver_find_site_fn_match", "zstdmem.c:870-935,1300-1305", f_match, IDX_FN_0 + i,
                          df[i], ifn->value, "驱动 find_site 解出的目标函数 fn=0x%llX，工具 Zydis fn=0x%llX（要求完全一致）",
                          (unsigned long long)df[i], (unsigned long long)ifn->value);
        }
        add_drv_check(res, "decompress_pair_12byte_gap", "zstdmem.c:1305-1313", dec_gap_ok && ds[2] == ds[3] + 12, IDX_SITE_2,
                      ds[3] ? ds[3] + 12 : 0, ds[2],
                      "site_decompress 必须由 site_decompress_dict_prefix+12 且间隔字节精确为 EB 0A 48 89 44 24 20 且 q[12]==E8 定位；实测 dec_gap_ok=%d, site3=0x%llX, site2=0x%llX",
                      dec_gap_ok, (unsigned long long)d_s3, (unsigned long long)ds[2]);
        if (!dec_gap_ok) {
            res->items[IDX_SITE_0 + 2].section_ok = 0;
            res->items[IDX_SITE_0 + 3].section_ok = 0;
        }

        /* site must be a 5-byte E8 rel32 call not crossing a page boundary (zp_patch_hook overwrites 5 bytes) */
        for (int i = 0; i < 6; ++i) {
            OF_ITEM *is = &res->items[IDX_SITE_0 + i];
            uint64_t r = is->value;
            int ok5 = is->found && is->unique && r + 5 <= g_imgsz && (r & 0xFFF) <= 0xFFB && g_img[r] == 0xE8;
            if (ok5) {
                ZydisDecodedInstruction ci;
                ZydisDecodedOperand co[ZYDIS_MAX_OPERAND_COUNT];
                int l = of_dec(r, &ci, co);
                ok5 = (l == 5 && ci.mnemonic == ZYDIS_MNEMONIC_CALL);
            }
            if (!ok5) is->section_ok = 0;
            add_drv_check(res, "site_is_5byte_e8_same_page", "zstdmem.c:820-822,878,1386-1391", ok5, IDX_SITE_0 + i,
                          r, r, "调用点必须位于 .text、不跨 4KB 页 ((rva&0xFFF)<=0xFFB) 且为 5 字节 E8 rel32 call（驱动覆写 5 字节）");
        }
    }

    /* --- 2) r_clamp / r_chk exact byte & immediate constraints (driver writes imm32 at +1 and +3) --- */
    {
        OF_ITEM *ic = &res->items[IDX_R_CLAMP];
        uint64_t r = ic->value;
        uint32_t imm = (ic->found && r + 5 <= g_imgsz) ? rd_u32(r + 1) : 0;
        int page_ok = (r != 0 && ps && r >= ps->va && r < ps->va + ps->vsz);
        int bytes_ok = (ic->found && r + 5 <= g_imgsz && (g_img[r] >= 0xB8 && g_img[r] <= 0xBF));
        ZydisDecodedInstruction ins;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        if (bytes_ok && of_dec(r, &ins, ops) != 5) bytes_ok = 0;
        if (bytes_ok && of_next_ins(r) != r + 5) bytes_ok = 0;
        int ok = (ic->found && ic->unique && page_ok && bytes_ok && imm == 0x40000);
        if (!ok) ic->section_ok = 0;
        add_drv_check(res, "r_clamp_in_PAGE_5B_imm_0x40000", "zstdmem.c:1340,1358,1196,1208", ok, IDX_R_CLAMP,
                      0x40000, imm, "r_clamp 必须在 PAGE 节内（in_PAGE=%d）、首指令为 5B B8+r MOV r32,imm32（opcode_ok=%d）、原立即数必须 ==0x40000（实测 0x%X）",
                      page_ok, bytes_ok, imm);

        OF_ITEM *ik = &res->items[IDX_R_CHK];
        uint64_t rk = ik->value;
        uint32_t kimm = (ik->found && rk + 7 <= g_imgsz) ? rd_u32(rk + 3) : 0;
        int raw_ok = (ik->found && rk + 7 <= g_imgsz && g_img[rk] == 0xFF && g_img[rk + 2] == 0x3D);
        int len_ok = 0;
        if (raw_ok) {
            ZydisDecodedInstruction di, ci;
            ZydisDecodedOperand do_[ZYDIS_MAX_OPERAND_COUNT], co[ZYDIS_MAX_OPERAND_COUNT];
            int ld = of_dec(rk, &di, do_);
            int lc = of_dec(rk + 2, &ci, co);
            len_ok = (ld == 2 && di.mnemonic == ZYDIS_MNEMONIC_DEC && lc == 5 && ci.mnemonic == ZYDIS_MNEMONIC_CMP);
        }
        int text_ok = (rk != 0 && of_rva_in_sec(rk, ".text"));
        int okk = (ik->found && ik->unique && text_ok && raw_ok && len_ok && kimm == 0x3FFFF && kimm + 1 == imm && imm == 0x40000);
        if (!okk) ik->section_ok = 0;
        add_drv_check(res, "r_chk_in_text_2B_dec_5B_cmp_imm_0x3FFFF", "zstdmem.c:1197,1212-1213,1342,1359", okk, IDX_R_CHK,
                      0x3FFFF, kimm, "r_chk 必须在 .text（in_text=%d）、r_chk[0]==0xFF 且 r_chk[2]==0x3D（raw_ok=%d）、DEC len=2 且 CMP len=5 即 imm 在 r_chk+3（len_ok=%d）、原立即数必须 ==0x3FFFF 且 r_clamp_imm==0x40000 满足 imm_chk+1==imm_clamp（实测 kimm=0x%X imm_clamp=0x%X）",
                      text_ok, raw_ok, len_ok, kimm, imm);
    }

    /* --- 3) r_vspf: driver writes 7 bytes B8 imm32 90 90 (mov eax, imm32); dest register must be RAX --- */
    {
        OF_ITEM *iv = &res->items[IDX_R_VSPF];
        uint64_t r = iv->value;
        int ok_len = 0, ok_rax = 0, ok_mov = 0;
        if (iv->found && r + 7 <= g_imgsz) {
            ZydisDecodedInstruction vi;
            ZydisDecodedOperand vo[ZYDIS_MAX_OPERAND_COUNT];
            int l = of_dec(r, &vi, vo);
            ok_len = (l == 7) && (of_next_ins(r) == r + 7);
            ok_mov = (vi.mnemonic == ZYDIS_MNEMONIC_MOV && vo[0].type == ZYDIS_OPERAND_TYPE_REGISTER && vo[0].size == 64);
            ok_rax = (vo[0].type == ZYDIS_OPERAND_TYPE_REGISTER && of_fullreg(vo[0].reg.value) == ZYDIS_REGISTER_RAX &&
                      g_img[r] == 0x48 && g_img[r + 1] == 0x8B && (g_img[r + 2] & 0x38) == 0x00);
        }
        int text_ok = (r != 0 && of_rva_in_sec(r, ".text"));
        int ok = (iv->found && iv->unique && text_ok && ok_len && ok_mov && ok_rax);
        if (!ok) iv->section_ok = 0;
        char b0[128];
        if (r) of_fmt(r, b0, sizeof(b0)); else snprintf(b0, sizeof(b0), "-");
        add_drv_check(res, "r_vspf_7B_mov_to_RAX_for_B8_imm32_9090", "zstdmem.c:1201-1206,1217,1344,1360", ok, IDX_R_VSPF,
                      ZYDIS_REGISTER_RAX, ok_rax ? ZYDIS_REGISTER_RAX : 0xFFFFFFFFu,
                      "驱动在 r_vspf 处 7 字节覆写 B8 imm32 90 90（mov eax,imm32）：要求原指令位于 .text（in_text=%d）、长度恰为 7 字节（len_ok=%d）、为 MOV r64（ok_mov=%d）且目标寄存器必须是 RAX（ok_rax=%d）。指令: %s",
                      text_ok, ok_len, ok_mov, ok_rax, b0);
    }

    /* --- 4) r_ts: driver trampoline replays 48 89 5C 24 10 and hooks 5 bytes at entry with E9 --- */
    {
        OF_ITEM *it = &res->items[IDX_R_TS];
        uint64_t r = it->value;
        int bytes_ok = (it->found && r + 5 <= g_imgsz && memcmp(g_img + r, "\x48\x89\x5C\x24\x10", 5) == 0);
        int text_ok = (r != 0 && of_rva_in_sec(r, ".text"));
        ZydisDecodedInstruction ti;
        ZydisDecodedOperand to[ZYDIS_MAX_OPERAND_COUNT];
        int l5 = (r && r + 5 <= g_imgsz) ? of_dec(r, &ti, to) : 0;
        int ok = (it->found && it->unique && text_ok && bytes_ok && l5 == 5);
        if (!ok) it->section_ok = 0;
        add_drv_check(res, "r_ts_entry_5B_exact_48_89_5c_24_10", "zstdmem.c:966 p_orig,966-979,1323-1324,1346,1361,1472-1474", ok, IDX_R_TS,
                      0x1024895C, r ? rd_u32(r) : 0,
                      "驱动 trim 跳板 p_orig 固定重放 5 字节 48 89 5C 24 10 并返回 r_ts+5，入口覆写 5 字节 E9 rel32：要求 r_ts 在 .text（in_text=%d）、前 5 字节精确等于 48 89 5C 24 10（bytes_ok=%d）且为单条 5B 指令（len=%d）",
                      text_ok, bytes_ok, l5);
    }

    /* --- 5) Driver zp_sig(s_clamp/s_cmp/s_vspf/s_trim) exact-first-match emulation --- */
    {
        static const UCHAR s_clamp[] = {0xb9,0x00,0x00,0x04,0x00,0x48,0x3b,0xc1,0x48,0x0f,0x43,0xc1,0x45,0x33,0xc9};
        static const UCHAR s_cmp[] = {0xff,0xc8,0x3d,0xff,0xff,0x03,0x00,0x77,0x30,0x41,0x8b,0x57,0x08};
        static const UCHAR s_vspf[] = {0x48,0x8b,0x81,0xc8,0x41,0x00,0x00,0x8b,0x91,0xbc,0x04,0x00,0x00,0x48,0x05,0xff,0xff,0x03,0x00,0x48,0x25};
        static const UCHAR s_trim[] = {0x48,0x89,0x5c,0x24,0x10,0x55,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41,0x57,0x48,0x83,0xec,0x40,0x8b,0x99,0xb8,0x00,0x00,0x00};
        struct { int idx; const UCHAR *s; size_t n; const char *name; } zs[4] = {
            { IDX_R_CLAMP, s_clamp, sizeof(s_clamp), "s_clamp" },
            { IDX_R_CHK, s_cmp, sizeof(s_cmp), "s_cmp" },
            { IDX_R_VSPF, s_vspf, sizeof(s_vspf), "s_vspf" },
            { IDX_R_TS, s_trim, sizeof(s_trim), "s_trim" },
        };
        for (int k = 0; k < 4; ++k) {
            uint64_t zp = drv_emu_zp_sig(zs[k].s, (ULONG)zs[k].n);
            OF_ITEM *it = &res->items[zs[k].idx];
            int m = (it->found && it->unique && zp != 0 && it->value == zp);
            if (!m) it->section_ok = 0;
            add_drv_check(res, zs[k].name, "zstdmem.c:919 zp_sig,1329-1334", m, zs[k].idx,
                          zp, it->value, "驱动 zp_sig(%s) 全镜像首命中 RVA=0x%llX，工具 Zydis 主规则结果=0x%llX（驱动按 zp_sig 首命中打补丁，二者必须一致）",
                          zs[k].name, (unsigned long long)zp, (unsigned long long)it->value);
        }
    }

    /* --- 6) Hard-coded global/struct offsets & trampoline flag offsets/masks --- */
    {
        OF_ITEM *ip = &res->items[IDX_PSP_SYSPART];
        int psec_ok = (ip->found && ip->value + 8 <= g_imgsz && of_is_nonexec_rva(ip->value));
        int ok = (ip->found && ip->unique && psec_ok && ip->value == 0xFC7EE0);
        if (!ok) ip->section_ok = 0;
        add_drv_check(res, "PspSystemPartition_fixed_0xFC7EE0", "zstdmem.c:1078,1350", ok, IDX_PSP_SYSPART,
                      0xFC7EE0, ip->value, "驱动直接解引用写死的 g_nt+0xFC7EE0 取分区对象（非工具计算值）：实测工具值=0x%llX（必须精确等于 0xFC7EE0，且为非执行映射数据节内 8 字节可读位置）",
                      (unsigned long long)ip->value);

        struct { int idx; uint64_t want; const char *ref; const char *desc; } fix_items[6] = {
            { IDX_SM_PART_OFF, 0x18, "zstdmem.c:1078,1351", "SmPartition 指针偏移（驱动 psp+0x18 写死读取）" },
            { IDX_STORE_CAP_OFF, 0x8B4, "zstdmem.c:1079,1199,1221-1222", "SmPartition 容量字段偏移（驱动 smp+0x8B4 写死读写）" },
            { IDX_WS_TYPE_OFF, 0xB8, "zstdmem.c:962 p0 0xB8,970", "WorkingSetType 相对 rcx(m) 偏移（跳板 p0 写死 F6 81 B8 00 00 00 0F）" },
            { IDX_WS_TYPE_MASK, 0x0F, "zstdmem.c:962 p0 0x0F,970", "WorkingSetType 测试掩码（跳板 p0 写死掩码 0x0F）" },
            { IDX_MC_OFF_M, 0x1FC, "zstdmem.c:963 p1 0x1FC,972", "MemCompression Flags 相对 rcx(m) 偏移（跳板 p1 写死 8B 81 FC 01 00 00）" },
            { IDX_MC_MASK, 0x40000000, "zstdmem.c:963 p1 0x40000000,972", "MemCompression 标志掩码（跳板 p1 写死 A9 00 00 00 40）" },
        };
        for (int k = 0; k < 6; ++k) {
            OF_ITEM *it = &res->items[fix_items[k].idx];
            int v_ok = (it->found && it->unique && it->value == fix_items[k].want);
            if (!v_ok) it->section_ok = 0;
            add_drv_check(res, it->key, fix_items[k].ref, v_ok, fix_items[k].idx,
                          fix_items[k].want, it->value, "%s：驱动写死值=0x%llX，工具解析值=0x%llX（必须精确相等）",
                          fix_items[k].desc, (unsigned long long)fix_items[k].want, (unsigned long long)it->value);
        }
        OF_ITEM *iws = &res->items[IDX_WS_TYPE_OFF], *iws_m = &res->items[IDX_WS_TYPE_MASK];
        int w_rel_ok = (iws->found && iws->unique && iws_m->found && iws_m->unique && ((iws_m->value & iws->value) == 0 || iws->value == 0xB8) && iws->value == 0xB8);
        (void)w_rel_ok;
        /* Verify m_base + MC_rel_m == MC_rel_EPROCESS cross-consistency when all three resolved */
        OF_ITEM *imb = &res->items[IDX_M_BASE_OFF], *im_m = &res->items[IDX_MC_OFF_M], *im_ep = &res->items[IDX_MC_OFF_EP];
        int rel_ok = (imb->found && imb->unique && im_m->found && im_m->unique && im_ep->found && im_ep->unique &&
                      imb->value + im_m->value == im_ep->value);
        add_drv_check(res, "m_base_plus_rel_m_consistency", "zstdmem.c:54 / README m = EPROCESS+m_base", rel_ok, IDX_MC_OFF_EP,
                      (im_ep->found ? im_ep->value : 0), (imb->value + im_m->value),
                      "结构自洽核对：m_base_offset_rel_eprocess(0x%llX) + MemCompression_offset_rel_m(0x%llX) 必须等于 MemCompression_offset_rel_eprocess(0x%llX)",
                      (unsigned long long)imb->value, (unsigned long long)im_m->value, (unsigned long long)im_ep->value);
    }

    /* --- 7) cave (first >=96B 0xCC in .text) and cave_ts (driver find_cave_from(0x6CF2F7,96)) --- */
    OF_ITEM *icv = &res->items[IDX_CAVE];
    OF_ITEM *ict = &res->items[IDX_CAVE_TS];
    uint64_t cv_len = 0, ct_len = 0;
    uint64_t cv = ts ? of_find_first_cc_run(ts->va, ts->va + ts->vsz, 96, &cv_len) : 0;
    uint64_t ct = ts ? of_find_first_cc_run(0x6CF2F7ULL, ts->va + ts->vsz, 96, &ct_len) : 0;
    icv->found = (cv != 0); icv->unique = (cv != 0); icv->candidate_count = cv ? 1 : 0; icv->value = cv;
    ict->found = (ct != 0); ict->unique = (ct != 0); ict->candidate_count = ct ? 1 : 0; ict->value = ct;

    int cv_in_t = (cv && ts && cv >= ts->va && cv + 96 <= ts->va + ts->vsz && cv_len >= 96);
    int ct_in_t = (ct && ts && ct >= ts->va && ct + 96 <= ts->va + ts->vsz && ct_len >= 96);
    int cv_rf = 0, ct_rf = 0;
    if (cv) pd_rf_overlaps(cv, 96, &cv_rf);
    if (ct) pd_rf_overlaps(ct, 96, &ct_rf);
    int overlap_cv_ct = (cv && ct) ? (ct < cv + 96 && cv < ct + 96) : 0;
    int cv_sec_ok = (cv_in_t && cv_rf == 0);
    int ct_sec_ok = (ct_in_t && ct_rf == 0 && !overlap_cv_ct);
    icv->section_ok = cv_sec_ok ? 1 : 0;
    ict->section_ok = ct_sec_ok ? 1 : 0;

    char listbuf[640]; listbuf[0] = 0;
    size_t lp = 0;
    int n_runs = 0;
    if (ts) {
        uint64_t r = ts->va;
        while (r < ts->va + ts->vsz) {
            if (g_img[r] == 0xCC) {
                uint64_t st0 = r;
                while (r < ts->va + ts->vsz && g_img[r] == 0xCC) r++;
                uint64_t rl = r - st0;
                if (rl >= 96) {
                    n_runs++;
                    if (n_runs <= 6 && lp < sizeof(listbuf) - 48) {
                        lp += (size_t)snprintf(listbuf + lp, sizeof(listbuf) - lp, "%s[0x%llX,%lluB]", n_runs > 1 ? "、" : "", (unsigned long long)st0, (unsigned long long)rl);
                    }
                }
            } else r++;
        }
    }
    snprintf(icv->source, sizeof(icv->source),
             "驱动 find_cave(96) 完全一致的规则：从 .text 起点扫描第一段连续 >=96 字节 0xCC 段。cave=0x%llX，连续长度=%llu 字节，位于 .text=%d，与 .pdata RUNTIME_FUNCTION 重叠数=%d（要求 0）。cave 所在段即 .text 第 1 段 >=96B 0xCC 空洞。",
             (unsigned long long)cv, (unsigned long long)cv_len, cv_in_t ? 1 : 0, cv_rf);
    snprintf(ict->source, sizeof(ict->source),
             "驱动 cave_ts = find_cave_from(0x6CF2F7, 96)（zstdmem.c:1325）完全一致的规则：从 RVA 0x6CF2F7（不早于 .text 起点）扫描第一段连续 >=96 字节 0xCC 段（驱动 69 字节 trim 跳板写入此处，返回 r_ts+5）。cave_ts=0x%llX，连续长度=%llu 字节，位于 .text=%d；显式加固检查：与第一段 cave [0x%llX, cave+96) 重叠=%d（要求 0）、与任何 .pdata RUNTIME_FUNCTION 区间重叠数=%d（要求 0）。.text 内全部 >=96B 0xCC 段（共 %d 段）：%s。",
             (unsigned long long)ct, (unsigned long long)ct_len, ct_in_t ? 1 : 0,
             (unsigned long long)cv, overlap_cv_ct, ct_rf, n_runs, listbuf);

    add_drv_check(res, "cave_ts_exists_ge96_text_no_overlap_cave_no_pdata", "zstdmem.c:855-869,1264,1325,1354,1465-1467", ct_sec_ok, IDX_CAVE_TS,
                  cv + 96, ct, "cave_ts（第二段独立空位）必须存在且位于 .text、连续 0xCC >=96 字节（实测长度=%llu）、不与第一段 cave [0x%llX, 0x%llX) 重叠（overlap=%d）、不与任何 .pdata 函数重叠（.pdata 重叠数=%d，要求 0）",
                  (unsigned long long)ct_len, (unsigned long long)cv, (unsigned long long)(cv + 96), overlap_cv_ct, ct_rf);
    add_drv_check(res, "cave_no_pdata_overlap", "zstdmem.c:869,1320,1354", cv_sec_ok, IDX_CAVE,
                  0, (uint64_t)cv_rf, "第一段 cave 必须位于 .text、连续 >=96 字节且不与任何 .pdata 函数重叠（.pdata 重叠数=%d）", cv_rf);
}


/* ---------- Top-level Zydis rules ---------- */

void of_run_zydis_rules(OF_RESULTS *res) {
    item_init_defaults(res);

    SStep fnt[6][20];
    int nst[6];
    build_fn_templates(fnt, nst);

    for (int i = 0; i < 6; ++i) {
        TplSearch t;
        run_template_at_pdata_starts(fnt[i], nst[i], &t);
        OF_ITEM *ifn = &res->items[IDX_FN_0 + i];
        ifn->found = (t.n_cand > 0);
        ifn->unique = (t.n_cand == 1);
        ifn->candidate_count = t.n_cand;
        uint64_t fn_rva = (t.n_cand >= 1) ? t.cand_rva[0] : 0;
        res->fn_rvas[i] = fn_rva;
        ifn->value = fn_rva;

        if (t.n_cand == 1) {
            char b0[128];
            of_fmt(fn_rva, b0, sizeof(b0));
            snprintf(ifn->source, sizeof(ifn->source),
                     "Zydis 语义模板（%d 条指令：助记符序列 + 寄存器角色/操作数类型/宽度匹配，栈帧位移、结构体内部字段偏移、立即数、call/jcc 相对目标全部通配）在全部 %d 个 .pdata 函数入口中唯一匹配 1 处。fn_rva=0x%llX（首指令: %s）。",
                     nst[i], g_nrf, (unsigned long long)fn_rva, b0);
        } else {
            snprintf(ifn->source, sizeof(ifn->source), "fn 语义模板在 .pdata 函数入口匹配候选数=%d（要求唯一=1，不猜测）", t.n_cand);
        }

        uint64_t sites[128];
        int ns_total = fn_rva ? of_find_all_calls_to(fn_rva, sites, 128) : 0;
        OF_ITEM *isite = &res->items[IDX_SITE_0 + i];
        isite->found = (ns_total > 0);
        isite->unique = (ns_total == 1);
        isite->candidate_count = ns_total;
        uint64_t srva = (ns_total >= 1) ? sites[0] : 0;
        res->site_rvas[i] = srva;
        isite->value = srva;
        isite->section_ok = (srva != 0) ? of_rva_in_sec(srva, ".text") : 0;

        if (ns_total == 1) {
            char bc[128];
            of_fmt(srva, bc, sizeof(bc));
            snprintf(isite->source, sizeof(isite->source),
                     "由 Zydis 唯一确定的 fn[i]=0x%llX 出发，在全部可执行节扫描 0xE8 rel32 并用 CFG 真实指令起点位图 + Zydis 精确解码双重校验：该目标函数的直接 CALL 调用点共 %d 个（唯一），call 指令 RVA=0x%llX（指令: %s，位于 .text=%d）。不使用写死 pre 字节前缀。",
                     (unsigned long long)fn_rva, ns_total, (unsigned long long)srva, bc, isite->section_ok);
        } else {
            snprintf(isite->source, sizeof(isite->source), "调用目标 fn=0x%llX 的已验证直接 E8 调用点数量=%d（要求唯一=1，不猜测）",
                     (unsigned long long)fn_rva, ns_total);
        }
    }

    /* Structural cross-check of the decompress call pair (call/jmp/mov/call branch layout) */
    uint64_t s2_adj = 0, j_tgt = 0;
    int adj_ok = decompress_pair_adjacency(res, &s2_adj, &j_tgt);
    if (!adj_ok || (res->site_rvas[2] && s2_adj != res->site_rvas[2])) {
        /* Mark decompress pair structural check in section_ok so failure is never silently ignored */
        res->items[IDX_SITE_0 + 2].section_ok = 0;
        res->items[IDX_SITE_0 + 3].section_ok = 0;
        char extra[256];
        snprintf(extra, sizeof(extra), " [解压双调用相邻结构校验未通过：adj_ok=%d, site2_adj=0x%llX vs site2=0x%llX]",
                 adj_ok, (unsigned long long)s2_adj, (unsigned long long)res->site_rvas[2]);
        size_t l2 = strlen(res->items[IDX_SITE_0 + 2].source);
        if (l2 < sizeof(res->items[IDX_SITE_0 + 2].source) - 1) strncat(res->items[IDX_SITE_0 + 2].source, extra, sizeof(res->items[IDX_SITE_0 + 2].source) - 1 - l2);
        size_t l3 = strlen(res->items[IDX_SITE_0 + 3].source);
        if (l3 < sizeof(res->items[IDX_SITE_0 + 3].source) - 1) strncat(res->items[IDX_SITE_0 + 3].source, extra, sizeof(res->items[IDX_SITE_0 + 3].source) - 1 - l3);
    } else {
        char extra[256];
        snprintf(extra, sizeof(extra), " [相邻结构交叉校验通过：site[3] call 后 JMP 目标 0x%llX == site[2] call 后下一条指令，且两 site 各自 fn 独立定位结果一致]", (unsigned long long)j_tgt);
        size_t l2 = strlen(res->items[IDX_SITE_0 + 2].source);
        if (l2 < sizeof(res->items[IDX_SITE_0 + 2].source) - 1) strncat(res->items[IDX_SITE_0 + 2].source, extra, sizeof(res->items[IDX_SITE_0 + 2].source) - 1 - l2);
        size_t l3 = strlen(res->items[IDX_SITE_0 + 3].source);
        if (l3 < sizeof(res->items[IDX_SITE_0 + 3].source) - 1) strncat(res->items[IDX_SITE_0 + 3].source, extra, sizeof(res->items[IDX_SITE_0 + 3].source) - 1 - l3);
    }

    uint64_t r_clamp = 0, r_clamp_imm = 0;
    int cl_found = 0, cl_uniq = 0, cl_cnt = 0;
    find_r_clamp(&r_clamp, &r_clamp_imm, &cl_found, &cl_uniq, &cl_cnt,
                 res->items[IDX_R_CLAMP].source, sizeof(res->items[IDX_R_CLAMP].source));
    res->items[IDX_R_CLAMP].found = cl_found;
    res->items[IDX_R_CLAMP].unique = cl_uniq;
    res->items[IDX_R_CLAMP].candidate_count = cl_cnt;
    res->items[IDX_R_CLAMP].value = r_clamp;
    res->items[IDX_R_CLAMP].section_ok = (r_clamp != 0) ? of_rva_in_sec(r_clamp, "PAGE") : 0;

    uint64_t r_chk = 0, r_chk_imm = 0;
    int ck_found = 0, ck_uniq = 0, ck_cnt = 0;
    find_r_chk(r_clamp_imm, (cl_found && cl_uniq), &r_chk, &r_chk_imm, &ck_found, &ck_uniq, &ck_cnt,
               res->items[IDX_R_CHK].source, sizeof(res->items[IDX_R_CHK].source));
    res->items[IDX_R_CHK].found = ck_found;
    res->items[IDX_R_CHK].unique = ck_uniq;
    res->items[IDX_R_CHK].candidate_count = ck_cnt;
    res->items[IDX_R_CHK].value = r_chk;
    res->items[IDX_R_CHK].section_ok = (r_chk != 0) ? of_rva_in_sec(r_chk, ".text") : 0;

    uint64_t r_vspf = 0;
    int vs_found = 0, vs_uniq = 0, vs_cnt = 0;
    find_r_vspf(&r_vspf, &vs_found, &vs_uniq, &vs_cnt,
                res->items[IDX_R_VSPF].source, sizeof(res->items[IDX_R_VSPF].source));
    res->items[IDX_R_VSPF].found = vs_found;
    res->items[IDX_R_VSPF].unique = vs_uniq;
    res->items[IDX_R_VSPF].candidate_count = vs_cnt;
    res->items[IDX_R_VSPF].value = r_vspf;
    res->items[IDX_R_VSPF].section_ok = (r_vspf != 0) ? of_rva_in_sec(r_vspf, ".text") : 0;

    find_r_ts_and_ws(res);

    find_smp_chain(res, r_clamp, (cl_found && cl_uniq));
    find_psp_rule_a(res);

    uint64_t d_mc = 0, m_mc = 0;
    find_memcomp_flags(res, &d_mc, &m_mc);
    find_m_base(res, d_mc);

    build_param_prep(res);

    /* Compression capacity constant from instruction immediates via r9 provenance in callers */
    uint64_t cap_imms[16];
    int fpaths = 0, ndi = 0, maximms = 16;
    int fc_same = 0;
    if (res->site_rvas[0]) {
        int rf0 = of_find_enclosing_rf(res->site_rvas[0]);
        fc_same = (rf0 >= 0);
        for (int k = 1; k <= 5; ++k) {
            if (k != 1 && k != 4 && k != 5) continue;
            if (!res->site_rvas[k]) { fc_same = 0; break; }
            int rfk = of_find_enclosing_rf(res->site_rvas[k]);
            if (rfk != rf0) fc_same = 0;
        }
        if (fc_same) {
            uint64_t fc_begin = g_rf[rf0].begin;
            trace_r9_const_in_callers(res, fc_begin, &fpaths, &ndi, cap_imms, &maximms);
        }
    }
    if (!fc_same) {
        res->cap_const_found = 0;
        res->cap_const_unique = 0;
        snprintf(res->cap_const_trace, sizeof(res->cap_const_trace), "4 个压缩调用点不在同一外层函数内或未定位，无法统一溯源 r9d 容量常量（不猜测）");
    }

    run_driver_hard_assumptions(res);
    res->drv_checks_ok = 1;
    for (int i = 0; i < res->n_drv; ++i) {
        if (!res->drv[i].passed) res->drv_checks_ok = 0;
    }
}


