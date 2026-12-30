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

static int write_profile(const char *path, const OF_RESULTS *res) {
    FILE *f = fopen(path, "wb");
    if (!f) return 0;
    fprintf(f, "OF_PROFILE_V1\n");
    fprintf(f, "cap\t%llX\t%d\t%d\n", (unsigned long long)res->compress_cap_const,
            res->cap_const_found, res->cap_const_unique);
    for (int i = 0; i < 6; ++i) {
        const OF_SITE_PREP *p = &res->prep[i];
        fprintf(f, "s\t%d\tdstcap\t%d\t%d\n", i, p->dstcap_from_r9d, p->dstcap_slot_idx);
        for (int s = 0; s < 8; ++s) {
            fprintf(f, "s\t%d\tslot\t%d\t%s\n", i, s, p->slots[s].canonical);
        }
    }
    fclose(f);
    return 1;
}

typedef struct {
    int header_ok;
    uint64_t cap;
    int cap_found, cap_unique;
    int has_cap;
    int dstcap_flag[6], dstcap_slot[6], has_dstcap[6];
    char canon[6][8][1200];
    int has_slot[6][8];
} BASE_PROFILE;

static char *trim_eol(char *s) {
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r')) s[--n] = 0;
    return s;
}

static int load_profile(const char *path, BASE_PROFILE *bp) {
    memset(bp, 0, sizeof(*bp));
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    char line[4096];
    if (!fgets(line, sizeof(line), f)) { fclose(f); return 0; }
    trim_eol(line);
    if (strcmp(line, "OF_PROFILE_V1") != 0) { fclose(f); return 0; }
    bp->header_ok = 1;

    while (fgets(line, sizeof(line), f)) {
        trim_eol(line);
        if (!line[0]) continue;
        char *fields[8];
        int nf = 0;
        char *p = line;
        fields[nf++] = p;
        while (*p && nf < 8) {
            if (*p == '\t') { *p = 0; fields[nf++] = p + 1; }
            p++;
        }
        if (nf >= 4 && strcmp(fields[0], "cap") == 0) {
            bp->cap = strtoull(fields[1], NULL, 16);
            bp->cap_found = atoi(fields[2]);
            bp->cap_unique = atoi(fields[3]);
            bp->has_cap = 1;
        } else if (nf >= 5 && strcmp(fields[0], "s") == 0) {
            int si = atoi(fields[1]);
            if (si < 0 || si > 5) continue;
            if (strcmp(fields[2], "dstcap") == 0) {
                bp->dstcap_flag[si] = atoi(fields[3]);
                bp->dstcap_slot[si] = atoi(fields[4]);
                bp->has_dstcap[si] = 1;
            } else if (strcmp(fields[2], "slot") == 0 && nf >= 5) {
                int sl = atoi(fields[3]);
                if (sl < 0 || sl > 7) continue;
                snprintf(bp->canon[si][sl], sizeof(bp->canon[si][sl]), "%s", fields[4]);
                bp->has_slot[si][sl] = 1;
            }
        }
    }
    fclose(f);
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

static void compute_verdict(OF_RESULTS *res, const BASE_PROFILE *bp, int has_bp, int pdb_ok) {
    /* Capacity constant consistency (used by param prep on compress sites and overall gate) */
    int cap_ok = (res->cap_const_found && res->cap_const_unique);
    if (has_bp) {
        cap_ok = cap_ok && bp->has_cap && bp->cap_found && bp->cap_unique &&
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

        if (has_bp) {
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
            /* Pass-1 structural self-check before a baseline profile exists */
            for (int s = 0; s < 8; ++s) {
                if (strcmp(p->slots[s].canonical, "NO_SITE") == 0 || strcmp(p->slots[s].canonical, "NO_CFG") == 0 ||
                    strcmp(p->slots[s].canonical, "NO_FUNC") == 0) slot_ok = 0;
            }
        }

        int compress_site = (i == 0 || i == 1 || i == 4 || i == 5);
        if (compress_site && !cap_ok) {
            append_reason(p->param_diff, sizeof(p->param_diff), "容量常量 0xF90（当前值 0x%llX）不唯一或未与基线一致；",
                          (unsigned long long)res->compress_cap_const);
        }
        p->param_prep_consistent = (slot_ok && (!compress_site || cap_ok)) ? 1 : 0;
    }

    for (int i = 0; i < IDX_COUNT; ++i) {
        OF_ITEM *it = &res->items[i];
        it->consistent = 0;
        it->ok = 0;
        it->status[0] = 0;

        if (!it->found) {
            snprintf(it->status, sizeof(it->status), "找不到");
            it->consistent = 0;
        } else if (!it->unique) {
            snprintf(it->status, sizeof(it->status), "不唯一");
            it->consistent = 0;
        } else if (!it->section_ok) {
            snprintf(it->status, sizeof(it->status), "节驻留或结构校验不符");
            it->consistent = 0;
        } else if (it->single_source_only) {
            /* Explicit private-structure exception required by task point 3 */
            it->consistent = 1;
            snprintf(it->status, sizeof(it->status), "仅单一来源");
        } else if (!it->pdb_found) {
            snprintf(it->status, sizeof(it->status), "PDB侧未找到");
            it->consistent = 0;
        } else if (!it->pdb_unique) {
            snprintf(it->status, sizeof(it->status), "PDB侧不唯一");
            it->consistent = 0;
        } else if (it->value != it->pdb_value) {
            snprintf(it->status, sizeof(it->status), "不一致");
            it->consistent = 0;
        } else {
            it->consistent = 1;
            snprintf(it->status, sizeof(it->status), "一致");
        }

        it->ok = it->found && it->unique && it->section_ok && it->consistent;
        if (i >= IDX_SITE_0 && i <= IDX_SITE_5) {
            int si = i - IDX_SITE_0;
            if (!res->prep[si].param_prep_consistent) it->ok = 0;
        }
        if (it->auxiliary) it->ok = it->found && it->unique && it->consistent;
    }

    res->verdict_reasons[0] = 0;
    int all_ok = pdb_ok ? 1 : 0;
    if (!pdb_ok) {
        append_reason(res->verdict_reasons, sizeof(res->verdict_reasons), "- PDB 未成功加载或与 PE RSDS 身份核验不一致\n");
    }
    for (int i = 0; i < IDX_COUNT; ++i) {
        OF_ITEM *it = &res->items[i];
        if (it->auxiliary) continue;
        int item_pass = it->ok;
        if (i >= IDX_SITE_0 && i <= IDX_SITE_5) {
            int si = i - IDX_SITE_0;
            if (!res->prep[si].param_prep_consistent) item_pass = 0;
        }
        if (!item_pass) {
            all_ok = 0;
            append_reason(res->verdict_reasons, sizeof(res->verdict_reasons),
                          "- %s: status=%s found=%d unique=%d section_ok=%d zydis=0x%llX pdb_found=%d pdb_unique=%d pdb=0x%llX%s\n",
                          it->key, it->status, it->found, it->unique, it->section_ok,
                          (unsigned long long)it->value, it->pdb_found, it->pdb_unique, (unsigned long long)it->pdb_value,
                          (i >= IDX_SITE_0 && i <= IDX_SITE_5 && !res->prep[i - IDX_SITE_0].param_prep_consistent)
                              ? " 且参数准备/容量与基线不一致" : "");
        }
    }
    if (!cap_ok) {
        all_ok = 0;
        append_reason(res->verdict_reasons, sizeof(res->verdict_reasons),
                      "- 0xF90 压缩容量常量未唯一确定或未与基线一致 (value=0x%llX found=%d unique=%d)\n",
                      (unsigned long long)res->compress_cap_const, res->cap_const_found, res->cap_const_unique);
    }
    for (int si = 0; si < 6; ++si) {
        if (!res->prep[si].param_prep_consistent) {
            append_reason(res->verdict_reasons, sizeof(res->verdict_reasons),
                          "- 调用点[%d] %s 参数准备方式与基线不一致：%s\n",
                          si, res->items[IDX_SITE_0 + si].key, res->prep[si].param_diff);
        }
    }
    res->overall_supported = all_ok ? 1 : 0;
}

static int write_json(const char *path, const OF_RESULTS *res, const char *label, const char *pe_path,
                      const OF_PDB_STATUS *pst, const char *pdb_err) {
    FILE *f = fopen(path, "wb");
    if (!f) return 0;

    fputs("{\n  \"tool\": \"offset_finder\",\n  \"format_version\": 1,\n  \"label\": ", f);
    json_str(f, label);
    fputs(",\n  \"pe_basename\": ", f);
    json_str(f, base_name_of(pe_path));
    fputs(",\n  \"verdict\": ", f);
    json_str(f, res->overall_supported ? "支持" : "不支持");
    fprintf(f, ",\n  \"supported\": %s,\n", res->overall_supported ? "true" : "false");
    fputs("  \"verdict_reasons\": ", f);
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

    fputs("  \"verdict_rules\": \"非附加项需同时满足：Zydis 主来源 found && unique && section_ok；非私有项还需 PDB 独立来源 pdb_found && pdb_unique && value==pdb_value，status 标『一致』；私有结构字段（SmPartition_offset、SmPartition_store_size_off）因公开 PDB 无对应私有类型字段，按任务第 3 点规则标『仅单一来源』并要求 Zydis 主来源唯一；任何非私有项找不到/不唯一/两边不一致均判整体『不支持』，不猜测。6 个调用点的 param_prep_consistent（8 个参数槽到达定义指纹与基线 profile 精确比对 + 压缩点 0xF90 容量常量一致）任一不通过则对应 site 项 ok=0 且整体判『不支持』。auxiliary=true 的 2 个交叉印证附加项只报告不参与整体门槛。\",\n", f);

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
                   "[--label <ver>] [--profile-out <out.profile>] [--baseline-profile <base.profile>]\n");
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

    int has_bp = 0;
    BASE_PROFILE bp;
    memset(&bp, 0, sizeof(bp));
    if (baseline_profile) {
        has_bp = load_profile(baseline_profile, &bp) && bp.header_ok;
        if (!has_bp) fprintf(stderr, "警告：无法读取基线 profile %s，按无基线结构自检处理\n", base_name_of(baseline_profile));
    }

    compute_verdict(res, &bp, has_bp, pdb_ok);

    if (profile_out && !write_profile(profile_out, res)) {
        fprintf(stderr, "写 profile 失败\n");
        free(res);
        return 2;
    }
    if (!write_json(json_out, res, label, pe_path, &pst, pdb_err)) {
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
    printf("offset_finder [%s]: verdict=%s non_aux_ok=%d/%d param_prep_ok=%d/6 cap_const=0x%llX -> %s\n",
           label, res->overall_supported ? "支持" : "不支持", non_aux_ok, non_aux_tot, prep_ok,
           (unsigned long long)res->compress_cap_const, base_name_of(json_out));

    free(res);
    /* Analysis completed and JSON written: exit 0 even when verdict is "不支持" */
    return 0;
}
