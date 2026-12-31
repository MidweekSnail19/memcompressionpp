#ifndef OF_RULES_H
#define OF_RULES_H

#include "of_common.h"

enum {
    IDX_SITE_0 = 0, IDX_SITE_1, IDX_SITE_2, IDX_SITE_3, IDX_SITE_4, IDX_SITE_5,
    IDX_FN_0, IDX_FN_1, IDX_FN_2, IDX_FN_3, IDX_FN_4, IDX_FN_5,
    IDX_R_CLAMP, IDX_R_CHK, IDX_R_VSPF, IDX_R_TS,
    IDX_PSP_SYSPART,
    IDX_SM_PART_OFF, IDX_STORE_CAP_OFF,
    IDX_WS_TYPE_OFF, IDX_WS_TYPE_MASK,
    IDX_MC_OFF_M, IDX_MC_MASK, IDX_MC_OFF_EP, IDX_M_BASE_OFF,
    IDX_CAVE, IDX_CAVE_TS,
    IDX_AUX_GETPART_FN, IDX_AUX_EP_PART_OFF,
    IDX_COUNT
};

typedef struct {
    const char *key;
    const char *label;
    uint64_t value;
    int found;              /* main Zydis matcher found a value */
    int unique;             /* value is unique / unanimous */
    int candidate_count;    /* number of supporting instruction sites or matching candidates */
    int single_source_only; /* PDB has no corresponding private structure field */
    int auxiliary;          /* informational item, not part of overall verdict gate */
    int section_ok;         /* section residency AND driver byte/register/immediate hard constraints satisfied */
    char source[1200];      /* Zydis main source description & evidence */
    int pdb_found;
    int pdb_unique;
    uint64_t pdb_value;
    char pdb_source[1200];  /* PDB independent source description; states single-source when applicable */
    int consistent;         /* item-level consistency output */
    char status[40];        /* Chinese status label */
    int ok;                 /* item passes gate for overall verdict */
} OF_ITEM;

typedef struct {
    const char *label;
    char canonical[1200];     /* deterministic comparison string of reaching definitions + flags */
    char pretty[1600];        /* human-readable disassembly of reaching definitions */
} OF_SLOT_PREP;

typedef struct {
    int site_index;
    uint64_t site_rva;
    uint64_t fn_rva;
    OF_SLOT_PREP slots[8];         /* rcx, rdx, r8, r9, [rsp+0x20], [rsp+0x28], [rsp+0x30], [rsp+0x38] */
    int dstcap_slot_idx;           /* index 4..7 of stack slot receiving r9d (32-bit) for compress sites, -1 otherwise */
    int dstcap_from_r9d;
    int r9_is_arg4_incoming;       /* R9 not overwritten on reaching paths from function entry */
    char evidence[2400];           /* up to 12 nearest preceding real instructions formatted */
    int param_prep_consistent;     /* compared against baseline profile */
    char param_diff[1200];         /* explanation when inconsistent */
} OF_SITE_PREP;

typedef struct {
    const char *key;          /* stable check identifier */
    const char *src_ref;      /* zstdmem.c line reference */
    int passed;               /* 1 pass, 0 fail */
    int item_index;           /* linked OF_ITEM index, or -1 for cross-cutting check */
    uint64_t expected;        /* driver fixed/required value (0 when N/A, see detail) */
    uint64_t actual;          /* observed value */
    char detail[768];         /* human-readable explanation and observed bytes */
} OF_DRV_CHECK;

typedef struct {
    OF_ITEM items[IDX_COUNT];
    OF_SITE_PREP prep[6];
    uint64_t fn_rvas[6];
    uint64_t site_rvas[6];
    uint64_t compress_cap_const;     /* compression capacity constant derived from MOV immediate (baseline 0xF90) */
    int cap_const_found;
    int cap_const_unique;
    uint64_t d_smp_off, d_cap_off, d_ep_part_off, m_base_off, d_ws_off_val;
    char cap_const_trace[2400];      /* instruction provenance chain evidence for compression capacity constant */
    int compress_cap_sites;          /* number of compress call sites traced */
    OF_DRV_CHECK drv[96];            /* hard-coded driver assumptions cross-checked item by item */
    int n_drv;
    int drv_checks_ok;               /* 1 iff every driver hard-dependency check passed */
    int overall_supported;           /* verdict: 1 => "支持", 0 => "不支持" (only set in compute_verdict) */
    char verdict_reasons[4096];      /* accumulated reasons when not supported */
} OF_RESULTS;

void of_run_zydis_rules(OF_RESULTS *res);

/* Pure Zydis instruction-shape matchers (no PDB usage); reused by of_pdb.c inside PDB symbol .pdata ranges. */
int of_match_rclamp_shape(uint64_t p, uint64_t *out_imm);
int of_match_rchk_shape(uint64_t p, uint64_t *out_imm);
int of_match_vspf_shape(uint64_t p);

#endif
