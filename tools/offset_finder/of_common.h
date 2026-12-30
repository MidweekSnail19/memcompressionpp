#ifndef OF_COMMON_H
#define OF_COMMON_H

#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <Zydis/Zydis.h>
#include <dbghelp.h>

typedef struct {
    uint64_t va;
    uint64_t vsz;
    uint32_t raw_size;
    uint32_t raw_ptr;
    uint32_t chars;
    char name[9];
} OF_SEC;

typedef struct {
    uint32_t begin;
    uint32_t end;
    uint32_t unwind;
} OF_RF;

extern unsigned char *g_img;       /* mapped image (RVA-indexed), data only, never executed */
extern unsigned char *g_valid;     /* valid instruction-start bitmap built via CFG traversal */
extern uint64_t g_imgsz;
extern uint64_t g_imgbase;
extern uint32_t g_timestamp;
extern OF_SEC g_secs[64];
extern int g_nsec;
extern OF_RF *g_rf;
extern int g_nrf;
extern ZydisDecoder g_dec;
extern ZydisFormatter g_fmt;

extern int g_rsds_present;
extern unsigned char g_rsds_guid[16];
extern uint32_t g_rsds_age;
extern char g_rsds_guid_compact[33];
extern char g_rsds_20_hex[41];
extern char g_rsds_pdb_name[64];

int of_load_pe(const char *pe_path);
int of_dec(uint64_t rva, ZydisDecodedInstruction *ins, ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]);
uint64_t of_abs_target(uint64_t rva, const ZydisDecodedInstruction *ins, const ZydisDecodedOperand *op);
void of_fmt(uint64_t rva, char *buf, size_t n);

int of_is_exec_rva(uint64_t r);
int of_is_nonexec_rva(uint64_t r);
OF_SEC *of_find_sec(const char *name);
int of_rva_in_sec(uint64_t rva, const char *sec_name);
int of_find_enclosing_rf(uint64_t rva);
uint64_t of_next_ins(uint64_t cur);
uint64_t of_prev_ins(uint64_t cur, uint64_t lo_bound);
int of_is_direct_call_at(uint64_t p, uint64_t tgt_rva);
int of_find_all_calls_to(uint64_t tgt_rva, uint64_t *out, int max_out);
uint64_t of_find_first_cc_run(uint64_t from_rva, uint64_t end_rva, uint64_t need, uint64_t *out_run_len);

ZydisRegister of_fullreg(ZydisRegister r);
int of_is_stack_reg(ZydisRegister r);
int of_is_volatile_reg(ZydisRegister r);

/* Per-function CFG helper (built over valid instructions inside [BeginAddress, EndAddress)). */
typedef struct {
    uint64_t lo, hi;
    uint64_t *rvas;      /* sorted instruction RVAs */
    int *lens;
    int n;
    int *pred_head;      /* index into pred arrays or -1 */
    int *pred_next;
    int *pred_to;
    int pred_cnt;
    int pred_cap;
    int64_t *rsp_off;    /* rsp offset relative to entry rsp at each instruction start */
    uint8_t *rsp_known;
    int64_t *fp_off;     /* per-node 16 GP-register offsets relative to entry rsp (when fp_known) */
    uint8_t *fp_known;   /* per-node 16 flags: register currently holds a frame/stack pointer */
} OF_FUNC_CFG;

int of_reg_slot16(ZydisRegister full_reg); /* 0..15 for GP64 registers, -1 otherwise */

int of_func_cfg_build(OF_FUNC_CFG *fc, uint64_t lo, uint64_t hi);
void of_func_cfg_free(OF_FUNC_CFG *fc);
int of_func_cfg_index_of(const OF_FUNC_CFG *fc, uint64_t rva); /* -1 if not found */
int of_func_cfg_preds(const OF_FUNC_CFG *fc, int idx, int *out_preds, int max_out);

#endif
