#include "of_rules.h"
#include "of_pdb.h"

static const char *base_name_of(const char *p) {
    const char *a = strrchr(p, '\\');
    const char *b = strrchr(p, '/');
    const char *bn = a > b ? a : b;
    return bn ? bn + 1 : p;
}

static const char *jbool(int v) { return v ? "true" : "false"; }

/* Return the largest length <= maxb (and <= strlen(s)) that ends on a complete UTF-8 codepoint. */
static size_t utf8_prefix_bytes(const char *s, size_t maxb) {
    size_t sl = strlen(s);
    size_t n = (maxb < sl) ? maxb : sl;
    if (n == sl) return n;
    while (n > 0 && ((unsigned char)s[n - 1] & 0xC0) == 0x80) n--;
    if (n > 0 && (unsigned char)s[n - 1] >= 0xC0) n--;
    return n;
}

static void json_str(FILE *f, const char *s) {
    if (!s) s = "";
    fputc('"', f);
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        unsigned char c = *p;
        if (c < 0x80) {
            switch (c) {
                case '"':  fputs("\\\"", f); break;
                case '\\': fputs("\\\\", f); break;
                case '\b': fputs("\\b", f); break;
                case '\f': fputs("\\f", f); break;
                case '\n': fputs("\\n", f); break;
                case '\r': fputs("\\r", f); break;
                case '\t': fputs("\\t", f); break;
                default:
                    if (c < 0x20) fprintf(f, "\\u%04X", (unsigned)c);
                    else fputc((int)c, f);
            }
            p++;
        } else {
            /* Multi-byte UTF-8: validate expected continuation bytes; emit as-is if valid, else '?' */
            int need = (c >= 0xF0 && c <= 0xF4) ? 4 : (c >= 0xE0 && c <= 0xEF) ? 3 : (c >= 0xC2 && c <= 0xDF) ? 2 : 0;
            int okseq = (need > 0);
            for (int k = 1; okseq && k < need; ++k) {
                if ((p[k] & 0xC0) != 0x80) okseq = 0;
            }
            if (okseq) {
                for (int k = 0; k < need; ++k) fputc(p[k], f);
                p += need;
            } else {
                fputc('?', f);
                p++;
            }
        }
    }
    fputc('"', f);
}

/* ---------------- Profile export / import (line-based, tab-separated) ---------------- */

/* Expected non-empty lines:
 *   1 header: OF_PROFILE_V2
 *   1 cap:    cap\t<hex>\t1\t1
 *  54 site:   6 * (1 dstcap + 8 slot) = 54
 *   1 footer: end\tOF_PROFILE_V2\t55
 *   total = 57 non-empty lines, with 55 payload rows recorded in the footer count field.
 */
#define OF_PROFILE_EXPECT_PAYLOAD_ROWS 55
#define OF_PROFILE_EXPECT_NONEMPTY_LINES 57

static int write_profile(const char *path, const OF_RESULTS *res) {
    FILE *f = fopen(path, "wb");
    if (!f) return 0;
    fprintf(f, "OF_PROFILE_V2\n");
    fprintf(f, "cap\t%llX\t%d\t%d\n", (unsigned long long)res->compress_cap_const,
            res->cap_const_found, res->cap_const_unique);
    int rows = 1;
    for (int i = 0; i < 6; ++i) {
        const OF_SITE_PREP *p = &res->prep[i];
        fprintf(f, "s\t%d\tdstcap\t%d\t%d\n", i, p->dstcap_from_r9d, p->dstcap_slot_idx);
        rows++;
        for (int s = 0; s < 8; ++s) {
            fprintf(f, "s\t%d\tslot\t%d\t%s\n", i, s, p->slots[s].canonical);
            rows++;
        }
    }
    fprintf(f, "end\tOF_PROFILE_V2\t%d\n", rows);
    int bad = ferror(f);
    fclose(f);
    return bad ? 0 : 1;
}

typedef struct {
    int header_ok;
    int footer_ok;
    uint64_t cap;
    int cap_found, cap_unique;
    int cap_rows;
    int dstcap_flag[6], dstcap_slot[6], has_dstcap[6];
    int dstcap_rows[6];
    char canon[6][8][1200];
    int has_slot[6][8];
    int slot_rows[6][8];
    int unexpected_rows;
    int malformed_known_rows;
    int total_nonempty;
    int strict_int_error;
} BASE_PROFILE;

static char *trim_eol(char *s) {
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r')) s[--n] = 0;
    return s;
}

static int parse_strict_dec(const char *s, int minv, int maxv, int *ok) {
    if (!s || !*s) { *ok = 0; return 0; }
    const char *p = s;
    if (*p == '-') p++;
    if (!*p) { *ok = 0; return 0; }
    for (const char *q = p; *q; ++q) if (*q < '0' || *q > '9') { *ok = 0; return 0; }
    long v = strtol(s, NULL, 10);
    if (v < minv || v > maxv) { *ok = 0; return 0; }
    *ok = 1;
    return (int)v;
}

static int load_profile(const char *path, BASE_PROFILE *bp, char *err, size_t errcap) {
    memset(bp, 0, sizeof(*bp));
    if (err && errcap) err[0] = 0;
    FILE *f = fopen(path, "rb");
    if (!f) {
        if (err && errcap) snprintf(err, errcap, "文件不存在或无法打开（读取失败）");
        return 0;
    }
    char line[4096];
    if (!fgets(line, sizeof(line), f)) { fclose(f); if (err && errcap) snprintf(err, errcap, "文件为空"); return 0; }
    trim_eol(line);
    if (strcmp(line, "OF_PROFILE_V2") != 0) {
        fclose(f);
        if (err && errcap) snprintf(err, errcap, "文件头不是 OF_PROFILE_V2（版本不符或损坏）");
        return 0;
    }
    bp->header_ok = 1;
    bp->total_nonempty = 1;

    char last_line[4096];
    snprintf(last_line, sizeof(last_line), "OF_PROFILE_V2");
    int first_line = 1;

    while (fgets(line, sizeof(line), f)) {
        size_t slen = strlen(line);
        if (slen == 0 || (line[slen - 1] != '\n' && slen == sizeof(line) - 1)) {
            fclose(f);
            if (err && errcap) snprintf(err, errcap, "存在超长行或内嵌 NUL/二进制损坏字节（读取异常）");
            return 0;
        }
        trim_eol(line);
        if (!line[0]) continue;
        bp->total_nonempty++;
        snprintf(last_line, sizeof(last_line), "%s", line);
        (void)first_line;

        char *fields[8];
        int nf = 0;
        char *p = line;
        fields[nf++] = p;
        while (*p && nf < 8) {
            if (*p == '\t') { *p = 0; fields[nf++] = p + 1; }
            p++;
        }
        if (nf >= 4 && strcmp(fields[0], "cap") == 0) {
            if (nf != 4) { bp->malformed_known_rows++; continue; }
            /* strict hex digits check */
            const char *hx = fields[1];
            int hx_ok = (*hx != 0);
            for (const char *q = hx; *q; ++q) if (!((*q >= '0' && *q <= '9') || (*q >= 'A' && *q <= 'F'))) hx_ok = 0;
            if (!hx_ok || strcmp(fields[2], "1") != 0 || strcmp(fields[3], "1") != 0) { bp->malformed_known_rows++; continue; }
            bp->cap = strtoull(fields[1], NULL, 16);
            bp->cap_found = 1;
            bp->cap_unique = 1;
            bp->cap_rows++;
        } else if (nf >= 5 && strcmp(fields[0], "s") == 0) {
            int oki = 0;
            int si = parse_strict_dec(fields[1], 0, 5, &oki);
            if (!oki) { bp->malformed_known_rows++; continue; }
            if (strcmp(fields[2], "dstcap") == 0) {
                if (nf != 5) { bp->malformed_known_rows++; continue; }
                int okf = 0, oks = 0;
                int fl = parse_strict_dec(fields[3], 0, 1, &okf);
                int sl = parse_strict_dec(fields[4], -1, 7, &oks);
                if (!okf || !oks) { bp->malformed_known_rows++; continue; }
                bp->dstcap_flag[si] = fl;
                bp->dstcap_slot[si] = sl;
                bp->has_dstcap[si] = 1;
                bp->dstcap_rows[si]++;
            } else if (strcmp(fields[2], "slot") == 0) {
                if (nf != 5) { bp->malformed_known_rows++; continue; }
                int oksl = 0;
                int sl = parse_strict_dec(fields[3], 0, 7, &oksl);
                if (!oksl) { bp->malformed_known_rows++; continue; }
                const char *c = fields[4];
                if (strlen(c) < 8 || !strstr(c, ";entry=") || !strstr(c, ";callstop=") ||
                    strncmp(c, "NO_SITE", 7) == 0 || strncmp(c, "NO_CFG", 6) == 0 || strncmp(c, "NO_FUNC", 7) == 0) {
                    bp->malformed_known_rows++;
                    continue;
                }
                snprintf(bp->canon[si][sl], sizeof(bp->canon[si][sl]), "%s", c);
                bp->has_slot[si][sl] = 1;
                bp->slot_rows[si][sl]++;
            } else {
                bp->unexpected_rows++;
            }
        } else if (strcmp(fields[0], "end") == 0) {
            /* footer is handled via last_line check; reject extra unknown end rows unless it is the exact footer */
            if (nf != 3 || strcmp(fields[1], "OF_PROFILE_V2") != 0) bp->unexpected_rows++;
            else {
                /* Verify this is literally the final non-empty row by peeking after whitespace */
                char peek[64];
                int only_ws = 1;
                while (fgets(peek, sizeof(peek), f)) {
                    for (const char *q = peek; *q; ++q) if (*q != ' ' && *q != '\t' && *q != '\r' && *q != '\n') only_ws = 0;
                }
                if (only_ws) {
                    /* count this footer into total_nonempty: already counted above */
                } else {
                    bp->unexpected_rows++;
                }
            }
        } else {
            bp->unexpected_rows++;
        }
    }
    fclose(f);

    if (bp->total_nonempty == 0 || strcmp(last_line, "end\tOF_PROFILE_V2\t55") != 0) {
        bp->footer_ok = 0;
    } else {
        bp->footer_ok = 1;
    }
    return 1;
}

static int validate_profile_completeness(const BASE_PROFILE *bp, char *why, size_t whycap) {
    why[0] = 0;
    if (!bp->header_ok) { snprintf(why, whycap, "缺少有效文件头 OF_PROFILE_V2"); return 0; }
    if (!bp->footer_ok) { snprintf(why, whycap, "缺少正确结尾标记 end\tOF_PROFILE_V2\t55（文件被截断、拼接或不完整）"); return 0; }
    if (bp->total_nonempty != OF_PROFILE_EXPECT_NONEMPTY_LINES) {
        snprintf(why, whycap, "非空行数=%d，期望恰好 %d 行（内容不完整或含多余记录）", bp->total_nonempty, OF_PROFILE_EXPECT_NONEMPTY_LINES);
        return 0;
    }
    if (bp->cap_rows != 1 || !bp->cap_found || !bp->cap_unique || bp->cap == 0) {
        snprintf(why, whycap, "cap 记录异常（cap_rows=%d, cap=0x%llX，要求恰好 1 条且 found=1 unique=1 非零）",
                 bp->cap_rows, (unsigned long long)bp->cap);
        return 0;
    }
    for (int i = 0; i < 6; ++i) {
        if (bp->dstcap_rows[i] != 1 || !bp->has_dstcap[i]) {
            snprintf(why, whycap, "调用点 %d 的 dstcap 记录数=%d（要求恰好 1 条）", i, bp->dstcap_rows[i]);
            return 0;
        }
        int cs = (i == 0 || i == 1 || i == 4 || i == 5);
        if (cs && (bp->dstcap_flag[i] != 1 || bp->dstcap_slot[i] < 4 || bp->dstcap_slot[i] > 7)) {
            snprintf(why, whycap, "压缩调用点 %d 的 dstcap 记录不自洽（flag=%d slot=%d，要求 flag=1 且槽位在 4..7）",
                     i, bp->dstcap_flag[i], bp->dstcap_slot[i]);
            return 0;
        }
        if (!cs && (bp->dstcap_flag[i] != 0 || bp->dstcap_slot[i] != -1)) {
            snprintf(why, whycap, "解压调用点 %d 的 dstcap 记录不自洽（flag=%d slot=%d，要求 flag=0 且 slot=-1）",
                     i, bp->dstcap_flag[i], bp->dstcap_slot[i]);
            return 0;
        }
        for (int s = 0; s < 8; ++s) {
            if (bp->slot_rows[i][s] != 1 || !bp->has_slot[i][s]) {
                snprintf(why, whycap, "调用点 %d 槽位 %d 的记录数=%d（要求恰好 1 条，缺失或重复）", i, s, bp->slot_rows[i][s]);
                return 0;
            }
        }
    }
    if (bp->unexpected_rows != 0 || bp->malformed_known_rows != 0) {
        snprintf(why, whycap, "含非法或无法识别的记录（unexpected=%d, malformed=%d）", bp->unexpected_rows, bp->malformed_known_rows);
        return 0;
    }
    return 1;
}

/* ---------------- Verdict & consistency evaluation ---------------- */

static void append_reason(char *buf, size_t cap, const char *fmt, ...) {
    size_t cur = strlen(buf);
    if (cur >= cap - 1) return;
    char tmp[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    size_t rem = cap - 1 - cur;
    size_t k = utf8_prefix_bytes(tmp, rem);
    memcpy(buf + cur, tmp, k);
    buf[cur + k] = 0;
}

static void compute_verdict(OF_RESULTS *res, const BASE_PROFILE *bp, int bp_valid, int pdb_ok, const char *bp_err_reason) {
    /* In baseline-generation mode (--profile-out without --baseline-profile) we never judge "支持". */
    res->overall_supported = 0;
    res->verdict_reasons[0] = 0;

    int cap_ok = (res->cap_const_found && res->cap_const_unique);
    if (bp_valid) {
        cap_ok = cap_ok && (bp->cap_rows == 1) && bp->cap_found && bp->cap_unique &&
                 (res->compress_cap_const == bp->cap);
    }

    for (int i = 0; i < 6; ++i) {
        OF_SITE_PREP *p = &res->prep[i];
        p->param_diff[0] = 0;
        int slot_ok = 1;

        if (!p->site_rva || !res->items[IDX_SITE_0 + i].found || !res->items[IDX_SITE_0 + i].unique) {
            slot_ok = 0;
            append_reason(p->param_diff, sizeof(p->param_diff), "site 未唯一确定；");
        }
        for (int s = 0; s < 8; ++s) {
            if (strncmp(p->slots[s].canonical, "NO_", 3) == 0 || !p->slots[s].canonical[0]) slot_ok = 0;
        }

        if (bp_valid) {
            if (!bp->has_dstcap[i]) {
                slot_ok = 0;
                append_reason(p->param_diff, sizeof(p->param_diff), "基线 profile 缺少 dstcap 记录；");
            } else if (p->dstcap_from_r9d != bp->dstcap_flag[i] || p->dstcap_slot_idx != bp->dstcap_slot[i]) {
                slot_ok = 0;
                append_reason(p->param_diff, sizeof(p->param_diff),
                              "dstcap 槽位/r9d 来源不一致（当前 flag=%d slot=%d，基线 flag=%d slot=%d）；",
                              p->dstcap_from_r9d, p->dstcap_slot_idx, bp->dstcap_flag[i], bp->dstcap_slot[i]);
            }
            for (int s = 0; s < 8; ++s) {
                if (!bp->has_slot[i][s]) {
                    slot_ok = 0;
                    append_reason(p->param_diff, sizeof(p->param_diff), "基线缺槽位 %s；", p->slots[s].label);
                } else if (strcmp(p->slots[s].canonical, bp->canon[i][s]) != 0) {
                    slot_ok = 0;
                    append_reason(p->param_diff, sizeof(p->param_diff), "槽位 %s 参数来源不同（基线=[%s] 当前=[%s]）；",
                                  p->slots[s].label, bp->canon[i][s], p->slots[s].canonical);
                }
            }
        } else {
            /* No valid baseline profile: never report param_prep_consistent as an affirmative baseline match */
            slot_ok = 0;
            append_reason(p->param_diff, sizeof(p->param_diff), "未提供有效基线 profile，无法做基线参数指纹比对（按规则判不一致）；");
        }

        int compress_site = (i == 0 || i == 1 || i == 4 || i == 5);
        if (compress_site && !cap_ok) {
            append_reason(p->param_diff, sizeof(p->param_diff), "压缩容量常量（当前值 0x%llX）未唯一确定或未与基线一致；",
                          (unsigned long long)res->compress_cap_const);
        }
        p->param_prep_consistent = (slot_ok && (!compress_site || cap_ok) && bp_valid) ? 1 : 0;
    }

    for (int i = 0; i < IDX_COUNT; ++i) {
        OF_ITEM *it = &res->items[i];
        it->consistent = 0;
        it->ok = 0;
        it->status[0] = 0;

        if (!it->found) {
            snprintf(it->status, sizeof(it->status), "找不到");
        } else if (!it->unique) {
            snprintf(it->status, sizeof(it->status), "不唯一");
        } else if (!it->section_ok) {
            snprintf(it->status, sizeof(it->status), "驱动硬约束或节驻留不符");
        } else if (it->single_source_only) {
            it->consistent = 1;
            snprintf(it->status, sizeof(it->status), "仅单一来源");
        } else if (!it->pdb_found) {
            snprintf(it->status, sizeof(it->status), "PDB侧未找到");
        } else if (!it->pdb_unique) {
            snprintf(it->status, sizeof(it->status), "PDB侧不唯一");
        } else if (it->value != it->pdb_value) {
            snprintf(it->status, sizeof(it->status), "不一致");
        } else {
            it->consistent = 1;
            snprintf(it->status, sizeof(it->status), "一致");
        }

        it->ok = it->found && it->unique && it->section_ok && it->consistent;
        if (i >= IDX_SITE_0 && i <= IDX_SITE_5 && !res->prep[i - IDX_SITE_0].param_prep_consistent) it->ok = 0;
        if (it->auxiliary) it->ok = it->found && it->unique && it->consistent && it->section_ok;
    }

    int all_ok = (pdb_ok && bp_valid && res->drv_checks_ok) ? 1 : 0;
    if (!pdb_ok) {
        append_reason(res->verdict_reasons, sizeof(res->verdict_reasons), "- PDB 未成功加载或与 PE RSDS 身份核验不一致\n");
    }
    if (!bp_valid) {
        append_reason(res->verdict_reasons, sizeof(res->verdict_reasons), "- 未提供有效完整的 --baseline-profile 基线（%s），按规则一律判『不支持』，不猜测\n",
                      (bp_err_reason && bp_err_reason[0]) ? bp_err_reason : "未指定 --baseline-profile 参数");
    }
    for (int i = 0; i < IDX_COUNT; ++i) {
        OF_ITEM *it = &res->items[i];
        if (it->auxiliary) continue;
        int item_pass = it->ok;
        if (i >= IDX_SITE_0 && i <= IDX_SITE_5 && !res->prep[i - IDX_SITE_0].param_prep_consistent) item_pass = 0;
        if (!item_pass) {
            all_ok = 0;
            append_reason(res->verdict_reasons, sizeof(res->verdict_reasons),
                          "- %s: status=%s found=%d unique=%d section_ok=%d zydis=0x%llX pdb_found=%d pdb_unique=%d pdb=0x%llX\n",
                          it->key, it->status, it->found, it->unique, it->section_ok,
                          (unsigned long long)it->value, it->pdb_found, it->pdb_unique, (unsigned long long)it->pdb_value);
        }
    }
    if (!res->drv_checks_ok) {
        all_ok = 0;
        int shown = 0;
        for (int d = 0; d < res->n_drv; ++d) {
            if (!res->drv[d].passed && shown < 16) {
                shown++;
                append_reason(res->verdict_reasons, sizeof(res->verdict_reasons),
                              "- 驱动硬约束核对失败 [%s] (%s): %s\n", res->drv[d].key, res->drv[d].src_ref, res->drv[d].detail);
            }
        }
    }
    if (!cap_ok) {
        all_ok = 0;
        append_reason(res->verdict_reasons, sizeof(res->verdict_reasons),
                      "- 压缩容量常量未唯一确定或未与基线一致 (value=0x%llX found=%d unique=%d)\n",
                      (unsigned long long)res->compress_cap_const, res->cap_const_found, res->cap_const_unique);
    }
    res->overall_supported = (all_ok && bp_valid) ? 1 : 0;
}

static int write_json(const char *path, const OF_RESULTS *res, const char *label, const char *pe_path,
                      const OF_PDB_STATUS *pst, const char *pdb_err,
                      const char *verdict_text, const char *eval_mode,
                      int baseline_provided, int baseline_valid, const char *baseline_err,
                      int profile_out_written) {
    FILE *f = fopen(path, "wb");
    if (!f) return 0;

    fputs("{\n  \"tool\": \"offset_finder\",\n  \"format_version\": 1,\n  \"label\": ", f);
    json_str(f, label);
    fputs(",\n  \"pe_basename\": ", f);
    json_str(f, base_name_of(pe_path));
    fputs(",\n  \"verdict\": ", f);
    json_str(f, verdict_text);
    fprintf(f, ",\n  \"supported\": %s,\n", (res->overall_supported && strcmp(verdict_text, "支持") == 0) ? "true" : "false");
    fputs("  \"evaluation_mode\": ", f);
    json_str(f, eval_mode);
    fprintf(f, ",\n  \"baseline_profile\": {\n    \"provided\": %s,\n    \"valid\": %s,\n    \"error\": ",
            jbool(baseline_provided), jbool(baseline_valid));
    json_str(f, baseline_err ? baseline_err : "");
    fprintf(f, "\n  },\n  \"profile_out_written\": %s,\n  \"driver_rsds_whitelist_match\": %s,\n  \"verdict_reasons\": ",
            jbool(profile_out_written), jbool(g_rsds_present && strcmp(g_rsds_20_hex, "7028A7213DB4BDE2731DCBDAA3A5643F01000000") == 0));
    json_str(f, res->verdict_reasons);

    fprintf(f, ",\n  \"pe\": {\n    \"timestamp\": %u,\n    \"timestamp_hex\": \"0x%X\",\n    \"size_of_image\": %llu,\n"
               "    \"image_base_hex\": \"0x%llX\",\n    \"rsds_present\": %s,\n    \"rsds_guid\": \"%s\",\n"
               "    \"rsds_20_bytes_hex\": \"%s\",\n    \"rsds_age\": %u,\n    \"rsds_pdb_name\": ",
            g_timestamp, g_timestamp, (unsigned long long)g_imgsz, (unsigned long long)g_imgbase,
            jbool(g_rsds_present), g_rsds_guid_compact, g_rsds_20_hex, (unsigned)g_rsds_age);
    json_str(f, g_rsds_pdb_name);
    fprintf(f, ",\n    \"pdata_function_count\": %d\n  },\n", g_nrf);

    fputs("  \"pdb\": {\n    \"loaded\": ", f);
    fprintf(f, "%s,\n    \"verified\": %s,\n    \"sym_type\": %d,\n    \"pdb_sig70\": \"%s\",\n    \"pdb_age\": %lu,\n"
               "    \"pdb_unmatched\": %d,\n    \"pdb_name_base\": ",
            jbool(pst->loaded), jbool(pst->verified), pst->sym_type, pst->pdb_sig70_compact, pst->pdb_age, pst->pdb_unmatched);
    json_str(f, pst->pdb_name_base);
    fprintf(f, ",\n    \"total_symbols\": %llu,\n    \"error\": ", (unsigned long long)pst->total_symbols);
    json_str(f, pdb_err ? pdb_err : "");
    fputs("\n  },\n", f);

    fputs("  \"compress_capacity\": {\n    \"value\": ", f);
    fprintf(f, "%llu,\n    \"value_hex\": \"0x%llX\",\n    \"found\": %s,\n    \"unique\": %s,\n    \"compress_call_sites_count\": %d,\n    \"provenance_trace\": ",
            (unsigned long long)res->compress_cap_const, (unsigned long long)res->compress_cap_const,
            jbool(res->cap_const_found), jbool(res->cap_const_unique), res->compress_cap_sites);
    json_str(f, res->cap_const_trace);
    fputs("\n  },\n", f);

    fputs("  \"verdict_rules\": \"判定模式：未传 --baseline-profile 但传了 --profile-out 时为『baseline_generation』（verdict 恒为『仅生成基线，未判定』、supported=false）；其它模式下必须提供并通过 OF_PROFILE_V2 完整性校验的 --baseline-profile，否则一律判『不支持』。严格支持条件：全部非辅助必检项（含新增 cave_ts）Zydis found && unique && section_ok（含驱动所有写死字节/寄存器/立即数/偏移/节驻留硬核对），非私有项还须 PDB 独立复核 pdb_found && pdb_unique && value==pdb_value（私有项标『仅单一来源』）；driver_hard_checks 全过；6 个调用点参数准备指纹与基线 profile 精确一致且压缩容量常量与基线一致；PDB 身份核验通过。auxiliary=true 的 2 个附加项只报告不进门槛。注意：driver_rsds_whitelist_match=false 表示驱动自身 RSDS 白名单在该内核上会拒绝加载（工具判支持不等于驱动已支持）。\",\n", f);

    fputs("  \"items\": [\n", f);
    for (int i = 0; i < IDX_COUNT; ++i) {
        const OF_ITEM *it = &res->items[i];
        fprintf(f, "    {\n      \"index\": %d,\n      \"key\": \"%s\",\n      \"label\": ", i, it->key);
        json_str(f, it->label);
        fprintf(f, ",\n      \"value\": %llu,\n      \"value_hex\": \"0x%llX\",\n      \"found\": %s,\n      \"unique\": %s,\n"
                   "      \"candidate_count\": %d,\n      \"section_ok\": %s,\n      \"single_source_only\": %s,\n      \"auxiliary\": %s,\n"
                   "      \"consistent\": %s,\n      \"status\": ",
                (unsigned long long)it->value, (unsigned long long)it->value, jbool(it->found), jbool(it->unique),
                it->candidate_count, jbool(it->section_ok), jbool(it->single_source_only), jbool(it->auxiliary),
                jbool(it->consistent));
        json_str(f, it->status);
        fputs(",\n      \"source\": ", f);
        json_str(f, it->source);
        fprintf(f, ",\n      \"pdb_value\": %llu,\n      \"pdb_value_hex\": \"0x%llX\",\n      \"pdb_found\": %s,\n      \"pdb_unique\": %s,\n      \"pdb_source\": ",
                (unsigned long long)it->pdb_value, (unsigned long long)it->pdb_value, jbool(it->pdb_found), jbool(it->pdb_unique));
        json_str(f, it->pdb_source);
        fprintf(f, ",\n      \"ok\": %s\n    }%s\n", jbool(it->ok), (i + 1 < IDX_COUNT) ? "," : "");
    }
    fputs("  ],\n", f);

    fputs("  \"param_prep_checks\": [\n", f);
    for (int i = 0; i < 6; ++i) {
        const OF_SITE_PREP *p = &res->prep[i];
        fprintf(f, "    {\n      \"site_index\": %d,\n      \"site_key\": \"%s\",\n      \"site_rva\": %llu,\n      \"site_rva_hex\": \"0x%llX\",\n"
                   "      \"fn_rva\": %llu,\n      \"fn_rva_hex\": \"0x%llX\",\n      \"dstcap_slot_idx\": %d,\n      \"dstcap_from_r9d\": %s,\n"
                   "      \"r9_is_arg4_incoming\": %s,\n      \"param_prep_consistent\": %s,\n      \"param_diff\": ",
                i, res->items[IDX_SITE_0 + i].key, (unsigned long long)p->site_rva, (unsigned long long)p->site_rva,
                (unsigned long long)p->fn_rva, (unsigned long long)p->fn_rva,
                p->dstcap_slot_idx, jbool(p->dstcap_from_r9d), jbool(p->r9_is_arg4_incoming),
                jbool(p->param_prep_consistent));
        json_str(f, p->param_diff);
        fputs(",\n      \"slots\": [\n", f);
        for (int s = 0; s < 8; ++s) {
            fprintf(f, "        {\"slot_index\": %d, \"label\": ", s);
            json_str(f, p->slots[s].label);
            fputs(", \"canonical\": ", f);
            json_str(f, p->slots[s].canonical);
            fputs(", \"pretty\": ", f);
            json_str(f, p->slots[s].pretty);
            fprintf(f, "}%s\n", (s < 7) ? "," : "");
        }
        fputs("      ],\n      \"evidence\": ", f);
        json_str(f, p->evidence);
        fprintf(f, "\n    }%s\n", (i < 5) ? "," : "");
    }
    fputs("  ],\n", f);
    fprintf(f, "  \"driver_hard_checks_ok\": %s,\n", jbool(res->drv_checks_ok));
    fputs("  \"driver_hard_checks\": [\n", f);
    for (int d = 0; d < res->n_drv; ++d) {
        const OF_DRV_CHECK *dc = &res->drv[d];
        fprintf(f, "    {\"key\": \"%s\", \"src_ref\": \"%s\", \"passed\": %s, \"item_index\": %d, "
                   "\"expected\": \"0x%llX\", \"actual\": \"0x%llX\", \"detail\": ",
                dc->key, dc->src_ref, jbool(dc->passed), dc->item_index,
                (unsigned long long)dc->expected, (unsigned long long)dc->actual);
        json_str(f, dc->detail);
        fprintf(f, "}%s\n", (d + 1 < res->n_drv) ? "," : "");
    }
    fputs("  ]\n}\n", f);

    int err = ferror(f);
    fclose(f);
    return err ? 0 : 1;
}

int main(int argc, char **argv) {
    SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS);

    const char *pe_path = NULL, *pdb_dir = NULL, *json_out = NULL, *label = "unnamed";
    const char *profile_out = NULL, *baseline_profile = NULL;

    for (int i = 1; i < argc; ++i) {
        const char *a = argv[i];
        if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) {
            printf("Usage: offset_finder --pe <ntoskrnl.exe> --pdb-dir <local_pdb_dir> --json-out <result.json> "
                   "[--label <ver>] [--profile-out <out.profile>] [--baseline-profile <base.profile>]\n"
                   "  不传 --baseline-profile 且传 --profile-out 时：仅生成基线 profile，verdict 标为『仅生成基线，未判定』（supported=false）。\n"
                   "  传 --baseline-profile 时：对基线 OF_PROFILE_V2 做严格完整性校验并逐项比对，未提供/读取失败/内容不完整一律判『不支持』。\n");
            return 0;
        }
        if (i + 1 >= argc) { fprintf(stderr, "缺少参数值: %s\n", a); return 2; }
        if (strcmp(a, "--pe") == 0) pe_path = argv[++i];
        else if (strcmp(a, "--pdb-dir") == 0) pdb_dir = argv[++i];
        else if (strcmp(a, "--json-out") == 0) json_out = argv[++i];
        else if (strcmp(a, "--label") == 0) label = argv[++i];
        else if (strcmp(a, "--profile-out") == 0) profile_out = argv[++i];
        else if (strcmp(a, "--baseline-profile") == 0) baseline_profile = argv[++i];
        else { fprintf(stderr, "未知参数: %s\n", a); return 2; }
    }
    if (!pe_path || !pdb_dir || !json_out) {
        fprintf(stderr, "必须指定 --pe、--pdb-dir 和 --json-out（可用 --help 查看帮助）\n");
        return 2;
    }

    if (!of_load_pe(pe_path)) {
        fprintf(stderr, "of_load_pe 失败：输入文件不是有效的 x86-64 PE ntoskrnl 映像\n");
        return 2;
    }

    OF_RESULTS *res = (OF_RESULTS *)calloc(1, sizeof(OF_RESULTS));
    if (!res) return 2;
    of_run_zydis_rules(res);

    OF_PDB_STATUS pst;
    char pdb_err[512];
    memset(&pst, 0, sizeof(pst));
    pdb_err[0] = 0;
    int pdb_api_ok = of_run_pdb_checks(res, pe_path, pdb_dir, &pst, pdb_err, sizeof(pdb_err));
    int pdb_ok = (pdb_api_ok && pst.loaded && pst.verified);
    if (!pdb_api_ok) {
        for (int i = 0; i < IDX_COUNT; ++i) {
            res->items[i].pdb_found = 0;
            res->items[i].pdb_unique = 0;
            snprintf(res->items[i].pdb_source, sizeof(res->items[i].pdb_source),
                     "PDB 加载失败：%s（按规则判 PDB 侧不可用，整体不支持，不猜测）", pdb_err);
        }
    }

    int baseline_provided = (baseline_profile != NULL);
    int bp_valid = 0;
    int has_bp = 0;
    BASE_PROFILE bp;
    memset(&bp, 0, sizeof(bp));
    char bp_err[512];
    bp_err[0] = 0;

    if (baseline_profile) {
        if (!load_profile(baseline_profile, &bp, bp_err, sizeof(bp_err))) {
            bp_valid = 0;
        } else {
            char why[512];
            why[0] = 0;
            if (!validate_profile_completeness(&bp, why, sizeof(why))) {
                bp_valid = 0;
                snprintf(bp_err, sizeof(bp_err), "基线 profile 内容不完整或损坏：%s", why);
            } else {
                bp_valid = 1;
                has_bp = 1;
            }
        }
        if (!bp_valid) {
            fprintf(stderr, "基线 profile 无效，拒绝判支持: %s\n", bp_err);
        }
    } else {
        snprintf(bp_err, sizeof(bp_err), "未提供 --baseline-profile 参数");
    }

    /* Mode determination:
     * - baseline_profile == NULL && profile_out != NULL => baseline_generation: "仅生成基线，未判定" (supported=false)
     * - baseline_profile != NULL                        => evaluation (must be valid to get "支持")
     * - baseline_profile == NULL && profile_out == NULL => evaluation without baseline -> "不支持"
     */
    int is_baseline_gen = (baseline_profile == NULL && profile_out != NULL);
    compute_verdict(res, &bp, has_bp, pdb_ok, bp_err);

    int profile_out_written = 0;
    if (profile_out) {
        profile_out_written = write_profile(profile_out, res) ? 1 : 0;
        if (!profile_out_written) {
            fprintf(stderr, "写 profile 失败\n");
            free(res);
            return 2;
        }
    }

    char verdict_text[64];
    const char *eval_mode = is_baseline_gen ? "baseline_generation" : "evaluation";
    if (is_baseline_gen) {
        snprintf(verdict_text, sizeof(verdict_text), "仅生成基线，未判定");
        res->overall_supported = 0;
    } else if (res->overall_supported && bp_valid) {
        snprintf(verdict_text, sizeof(verdict_text), "支持");
        res->overall_supported = 1;
    } else {
        snprintf(verdict_text, sizeof(verdict_text), "不支持");
        res->overall_supported = 0;
    }

    if (!write_json(json_out, res, label, pe_path, &pst, pdb_err, verdict_text, eval_mode,
                    baseline_provided, bp_valid, bp_err, profile_out_written)) {
        fprintf(stderr, "写 JSON 失败\n");
        free(res);
        return 2;
    }

    int non_aux_ok = 0, non_aux_tot = 0, prep_ok = 0;
    for (int i = 0; i < IDX_COUNT; ++i) {
        if (!res->items[i].auxiliary) {
            non_aux_tot++;
            if (res->items[i].ok) non_aux_ok++;
        }
    }
    for (int i = 0; i < 6; ++i) if (res->prep[i].param_prep_consistent) prep_ok++;
    printf("offset_finder [%s]: mode=%s verdict=%s non_aux_ok=%d/%d param_prep_ok=%d/6 cap_const=0x%llX drv_checks_ok=%d -> %s\n",
           label, eval_mode, verdict_text, non_aux_ok, non_aux_tot, prep_ok,
           (unsigned long long)res->compress_cap_const, res->drv_checks_ok, base_name_of(json_out));

    free(res);
    /* Analysis completed and JSON written: exit 0 even when verdict is "不支持" */
    return 0;
}
