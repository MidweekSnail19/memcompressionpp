#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""End-to-end negative tests for offset_finder (user-mode, offline, no driver / no VM).

Covers the required negative cases plus extra guards:
  1. register swap at r_vspf (RAX -> RDX, and RAX -> R8 with REX) => verdict must be "不支持"
  2. entry-byte edit at r_ts (mov [rsp+0x10],rbx -> mov [rsp+0x18],rbx) => "不支持"
  3. missing second cave (cave_ts 0xCC region after 0x6CF2F7 removed) => "不支持"
     (and cave_ts overlapping a .pdata function => "不支持")
  4. missing baseline profile (no --baseline-profile without --profile-out; nonexistent file) => "不支持";
     baseline-generation pass (--profile-out only) => "仅生成基线，未判定" with supported=false
  5. corrupted / tampered baseline profile (slot tamper, truncated footer, missing row with forged footer,
     wrong header, corrupted cap immediate, embedded NUL) => "不支持"

All mutated PE/PDB artifacts are written ONLY into a fresh temporary directory (never into the
repository) and are deleted automatically on exit unless --keep-work is passed.

Usage:
  python test_negative.py --exe /path/to/offset_finder.exe \
      --baseline-pe /path/to/ntoskrnl.exe --baseline-pdb-dir /path/to/local/pdb/dir \
      [--work-dir /path/to/temp] [--keep-work]
"""
import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time

CREATE_NO_WINDOW = 0x08000000

R_VSPF_FIXED_RVA_IN_TEXT = "must_locate_dynamically"


def parse_pe_sections(raw):
    peoff = struct.unpack_from("<I", raw, 0x3C)[0]
    nsec = struct.unpack_from("<H", raw, peoff + 6)[0]
    optsz = struct.unpack_from("<H", raw, peoff + 20)[0]
    secs = []
    for i in range(nsec):
        off = peoff + 24 + optsz + i * 40
        name = raw[off:off + 8].split(b"\0")[0].decode("ascii", errors="replace")
        vsz, va, rsz, rptr = struct.unpack_from("<IIII", raw, off + 8)
        secs.append((name, va, vsz, rsz, rptr))
    return secs


def rva_to_offset(secs, rva):
    for name, va, vsz, rsz, rptr in secs:
        if va <= rva < va + max(vsz, rsz):
            return rptr + (rva - va)
    raise ValueError("RVA 0x%X not mapped in any section" % rva)


def run_tool(exe, pe, pdb_dir, out_json, baseline_profile=None, profile_out=None, label="neg"):
    cmd = [exe, "--pe", pe, "--pdb-dir", pdb_dir, "--label", label, "--json-out", out_json]
    if baseline_profile is not None:
        cmd += ["--baseline-profile", baseline_profile]
    if profile_out is not None:
        cmd += ["--profile-out", profile_out]
    p = subprocess.run(cmd, capture_output=True, timeout=180, creationflags=CREATE_NO_WINDOW)
    if p.returncode != 0:
        raise RuntimeError("offset_finder exited rc=%d for %s: %s" % (
            p.returncode, label, (p.stderr or b"").decode("utf-8", errors="replace")[-400:]))
    with open(out_json, "r", encoding="utf-8") as f:
        return json.load(f)


def item_by_key(doc, key):
    for it in doc["items"]:
        if it["key"] == key:
            return it
    return None


def write_pe_mut(base_bytes, secs, changes_rva_to_bytes, out_path):
    buf = bytearray(base_bytes)
    for rva, b in changes_rva_to_bytes:
        off = rva_to_offset(secs, rva)
        if off + len(b) > len(buf):
            raise ValueError("patch out of range at 0x%X" % rva)
        buf[off:off + len(b)] = b
    with open(out_path, "wb") as f:
        f.write(buf)


def find_cc_runs_in_text(raw, secs):
    ts = next(s for s in secs if s[0] == ".text")
    _, va, vsz, _, rptr = ts
    tb = raw[rptr:rptr + vsz]
    runs = []
    i = 0
    while i < len(tb):
        if tb[i] == 0xCC:
            j = i
            while j < len(tb) and tb[j] == 0xCC:
                j += 1
            if j - i >= 96:
                runs.append((va + i, j - i))
            i = j
        else:
            i += 1
    return runs


def find_cave_ts_rva(raw, secs):
    ts = next(s for s in secs if s[0] == ".text")
    _, va, vsz, _, rptr = ts
    tb = raw[rptr:rptr + vsz]
    run = 0
    start = 0
    r = max(0x6CF2F7, va)
    end = va + vsz
    while r < end:
        if tb[r - va] == 0xCC:
            if run == 0:
                start = r
            run += 1
            if run >= 96:
                return start
        else:
            run = 0
        r += 1
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", required=True)
    ap.add_argument("--baseline-pe", required=True)
    ap.add_argument("--baseline-pdb-dir", required=True)
    ap.add_argument("--work-dir", default=None)
    ap.add_argument("--keep-work", action="store_true")
    ap.add_argument("--summary-json", default=None, help="Optional path (outside repo) to write summary JSON")
    args = ap.parse_args()

    exe = os.path.abspath(args.exe)
    base_pe = os.path.abspath(args.baseline_pe)
    base_pdb = os.path.abspath(args.baseline_pdb_dir)

    work = args.work_dir or tempfile.mkdtemp(prefix="offset_finder_neg_")
    os.makedirs(work, exist_ok=True)
    if args.work_dir:
        work = os.path.abspath(work)

    results = []
    failures = []

    def record(name, passed, detail):
        results.append({"name": name, "passed": bool(passed), "detail": detail})
        print("%s %-56s %s" % ("PASS" if passed else "FAIL", name, detail), flush=True)
        if not passed:
            failures.append(name)

    t0 = time.time()
    try:
        raw = open(base_pe, "rb").read()
        secs = parse_pe_sections(raw)

        # Step 0: generate a clean baseline profile via baseline-generation mode
        prof_good = os.path.join(work, "baseline_good.profile")
        d_gen = run_tool(exe, base_pe, base_pdb, os.path.join(work, "gen.json"),
                         profile_out=prof_good, label="baseline_gen")
        record("baseline_generation_labelled_unjudged",
               d_gen["verdict"] == "仅生成基线，未判定" and d_gen["supported"] is False and
               d_gen["evaluation_mode"] == "baseline_generation",
               "verdict=%r supported=%r" % (d_gen["verdict"], d_gen["supported"]))

        # Positive sanity: with baseline profile the unmodified baseline MUST be "支持"
        d_pos = run_tool(exe, base_pe, base_pdb, os.path.join(work, "pos.json"),
                         baseline_profile=prof_good, label="pos_baseline")
        record("positive_unmodified_baseline_is_supported",
               d_pos["verdict"] == "支持" and d_pos["supported"] is True,
               "verdict=%r non_aux_ok=%d/27" % (
                   d_pos["verdict"], sum(1 for it in d_pos["items"] if not it["auxiliary"] and it["ok"])))

        # Locate actual r_vspf and r_ts RVAs from the positive run (not hard-coded RVAs)
        r_vspf_rva = item_by_key(d_pos, "r_vspf")["value"]
        r_ts_rva = item_by_key(d_pos, "r_ts")["value"]

        # --- Negative 1a: r_vspf target register RAX -> RDX (48 8B 82 ...) ---
        p_n1a = os.path.join(work, "mut_r_vspf_rdx.exe")
        assert raw[rva_to_offset(secs, r_vspf_rva):rva_to_offset(secs, r_vspf_rva) + 2] == b"\x48\x8b"
        write_pe_mut(raw, secs, [(r_vspf_rva + 2, b"\x82")], p_n1a)
        d_n1a = run_tool(exe, p_n1a, base_pdb, os.path.join(work, "n1a.json"),
                         baseline_profile=prof_good, label="n1a_r_vspf_rax_to_rdx")
        it_v1 = item_by_key(d_n1a, "r_vspf")
        record("neg_reg_swap_r_vspf_RAX_to_RDX",
               d_n1a["verdict"] == "不支持" and d_n1a["supported"] is False and it_v1["ok"] is False and it_v1["section_ok"] is False,
               "verdict=%r r_vspf.status=%s value=%s" % (d_n1a["verdict"], it_v1["status"], it_v1["value_hex"]))

        # --- Negative 1b: r_vspf target register RAX -> R8 (REX.W 0x48 -> 0x4C, still 7 bytes) ---
        p_n1b = os.path.join(work, "mut_r_vspf_r8.exe")
        write_pe_mut(raw, secs, [(r_vspf_rva, b"\x4c")], p_n1b)
        d_n1b = run_tool(exe, p_n1b, base_pdb, os.path.join(work, "n1b.json"),
                         baseline_profile=prof_good, label="n1b_r_vspf_rax_to_r8")
        it_v2 = item_by_key(d_n1b, "r_vspf")
        record("neg_reg_swap_r_vspf_RAX_to_R8",
               d_n1b["verdict"] == "不支持" and d_n1b["supported"] is False and it_v2["ok"] is False and it_v2["section_ok"] is False,
               "verdict=%r r_vspf.status=%s value=%s" % (d_n1b["verdict"], it_v2["status"], it_v2["value_hex"]))

        # --- Negative 2: r_ts entry bytes 48 89 5C 24 10 -> 48 89 5C 24 18 ---
        p_n2 = os.path.join(work, "mut_r_ts_entry.exe")
        orig5 = raw[rva_to_offset(secs, r_ts_rva):rva_to_offset(secs, r_ts_rva) + 5]
        assert orig5 == b"\x48\x89\x5c\x24\x10", "expected baseline r_ts first 5 bytes 48 89 5C 24 10, got %s" % orig5.hex()
        write_pe_mut(raw, secs, [(r_ts_rva + 4, b"\x18")], p_n2)
        d_n2 = run_tool(exe, p_n2, base_pdb, os.path.join(work, "n2.json"),
                         baseline_profile=prof_good, label="n2_r_ts_entry_bytes")
        it_ts = item_by_key(d_n2, "r_ts")
        record("neg_r_ts_entry_5B_changed_10_to_18",
               d_n2["verdict"] == "不支持" and d_n2["supported"] is False and it_ts["ok"] is False,
               "verdict=%r r_ts.status=%s value=%s (body template would otherwise match)" % (
                   d_n2["verdict"], it_ts["status"], it_ts["value_hex"]))

        # --- Negative 3a: missing cave_ts (erase 0xCC padding >= 0x6CF2F7 in .text, cave kept) ---
        p_n3a = os.path.join(work, "mut_missing_cave_ts.exe")
        ts_sec = next(s for s in secs if s[0] == ".text")
        _, tva, tvsz, _, _ = ts_sec
        mut_cc = []
        for r in range(max(0x6CF2F7, tva), tva + tvsz):
            if raw[rva_to_offset(secs, r)] == 0xCC:
                mut_cc.append((r, b"\x90"))
        write_pe_mut(raw, secs, mut_cc, p_n3a)
        d_n3a = run_tool(exe, p_n3a, base_pdb, os.path.join(work, "n3a.json"),
                         baseline_profile=prof_good, label="n3a_missing_cave_ts")
        it_ct = item_by_key(d_n3a, "cave_ts")
        it_cv = item_by_key(d_n3a, "cave")
        record("neg_missing_second_cave_ts",
               d_n3a["verdict"] == "不支持" and d_n3a["supported"] is False and
               it_ct["found"] is False and it_ct["ok"] is False and it_cv["found"] is True,
               "verdict=%r cave_ts.found=%r cave.found=%r" % (d_n3a["verdict"], it_ct["found"], it_cv["found"]))

        # --- Negative 3b: cave_ts overlaps a .pdata RUNTIME_FUNCTION (paint 96x 0xCC at code) ---
        # Find a 96-byte window inside an existing .pdata function near/after 0x6CF2F7 (or inside PAGE if needed)
        # so that the resulting 0xCC run overlaps a RUNTIME_FUNCTION range.
        pd_sec = next(s for s in secs if s[0] == ".pdata")
        _, pd_va, pd_vs, _, pd_rptr = pd_sec
        rf_entries = []
        for k in range(0, pd_vs, 12):
            if pd_rptr + k + 12 > len(raw):
                break
            b, e, _u = struct.unpack_from("<III", raw, pd_rptr + k)
            if b >= 0x6CF2F7 and e - b >= 140:
                # ensure [b+8, b+8+96) is inside the function and outside cave
                rf_entries.append(b)
                if len(rf_entries) >= 1:
                    break
        if rf_entries:
            target_rf_start = rf_entries[0]
            paint_start = target_rf_start + 8
            # Erase other 0xCC runs between 0x6CF2F7 and paint_start so this is the first >=96 run
            mut_ct_rf = []
            for r in range(max(0x6CF2F7, tva), paint_start):
                if raw[rva_to_offset(secs, r)] == 0xCC:
                    mut_ct_rf.append((r, b"\x90"))
            for r in range(paint_start, paint_start + 96):
                mut_ct_rf.append((r, b"\xCC"))
            p_n3b = os.path.join(work, "mut_cave_ts_overlaps_pdata.exe")
            write_pe_mut(raw, secs, mut_ct_rf, p_n3b)
            d_n3b = run_tool(exe, p_n3b, base_pdb, os.path.join(work, "n3b.json"),
                             baseline_profile=prof_good, label="n3b_cave_ts_in_pdata")
            it_ct2 = item_by_key(d_n3b, "cave_ts")
            record("neg_cave_ts_overlaps_pdata",
                   d_n3b["verdict"] == "不支持" and d_n3b["supported"] is False and
                   it_ct2["section_ok"] is False and it_ct2["ok"] is False,
                   "verdict=%r cave_ts.value=%s section_ok=%r status=%s" % (
                       d_n3b["verdict"], it_ct2["value_hex"], it_ct2["section_ok"], it_ct2["status"]))
        else:
            record("neg_cave_ts_overlaps_pdata", False, "could not find suitable RUNTIME_FUNCTION >=0x6CF2F7 to construct test")

        # --- Negative 4: missing baseline profile ---
        d_n4a = run_tool(exe, base_pe, base_pdb, os.path.join(work, "n4a.json"),
                         baseline_profile=None, profile_out=None, label="n4a_no_baseline_no_profileout")
        record("neg_missing_baseline_no_args",
               d_n4a["verdict"] == "不支持" and d_n4a["supported"] is False and d_n4a["baseline_profile"]["valid"] is False,
               "verdict=%r" % d_n4a["verdict"])

        missing_prof = os.path.join(work, "does_not_exist.profile")
        d_n4b = run_tool(exe, base_pe, base_pdb, os.path.join(work, "n4b.json"),
                         baseline_profile=missing_prof, label="n4b_nonexistent_profile")
        record("neg_missing_baseline_file_unreadable",
               d_n4b["verdict"] == "不支持" and d_n4b["supported"] is False and d_n4b["baseline_profile"]["valid"] is False,
               "verdict=%r err=%s" % (d_n4b["verdict"], d_n4b["baseline_profile"]["error"][:60]))

        # --- Negative 5: corrupted baseline profiles ---
        prof_txt = open(prof_good, encoding="utf-8").read()

        # 5a: tamper a valid slot value while keeping structure/row counts intact
        p_n5a = os.path.join(work, "corrupt_slot_tamper.profile")
        assert "s\t0\tslot\t0\t" in prof_txt
        open(p_n5a, "w", encoding="utf-8", newline="\n").write(
            prof_txt.replace("s\t0\tslot\t0\t", "s\t0\tslot\t0\tTAMPERED_", 1))
        d_n5a = run_tool(exe, base_pe, base_pdb, os.path.join(work, "n5a.json"),
                         baseline_profile=p_n5a, label="n5a_tampered_slot")
        record("neg_corrupt_baseline_tampered_slot",
               d_n5a["verdict"] == "不支持" and d_n5a["supported"] is False and
               d_n5a["baseline_profile"]["valid"] is True and d_n5a["param_prep_checks"][0]["param_prep_consistent"] is False,
               "verdict=%r profile_valid=%r prep0=%r" % (
                   d_n5a["verdict"], d_n5a["baseline_profile"]["valid"], d_n5a["param_prep_checks"][0]["param_prep_consistent"]))

        # 5b: truncated file (drop last 2 lines incl. footer)
        lines = prof_txt.splitlines()
        p_n5b = os.path.join(work, "corrupt_truncated.profile")
        open(p_n5b, "w", encoding="utf-8", newline="\n").write("\n".join(lines[:-2]) + "\n")
        d_n5b = run_tool(exe, base_pe, base_pdb, os.path.join(work, "n5b.json"),
                         baseline_profile=p_n5b, label="n5b_truncated_profile")
        record("neg_corrupt_baseline_truncated",
               d_n5b["verdict"] == "不支持" and d_n5b["supported"] is False and d_n5b["baseline_profile"]["valid"] is False,
               "verdict=%r err=%s" % (d_n5b["verdict"], d_n5b["baseline_profile"]["error"][:70]))

        # 5c: remove one slot row but keep original footer claiming 55 rows (incomplete content)
        drop_row = next(ln for ln in lines if ln.startswith("s\t2\tslot\t3\t"))
        p_n5c = os.path.join(work, "corrupt_missing_slot_row.profile")
        open(p_n5c, "w", encoding="utf-8", newline="\n").write(
            "\n".join(ln for ln in lines if ln != drop_row) + "\n")
        d_n5c = run_tool(exe, base_pe, base_pdb, os.path.join(work, "n5c.json"),
                         baseline_profile=p_n5c, label="n5c_incomplete_slot")
        record("neg_corrupt_baseline_missing_slot_row",
               d_n5c["verdict"] == "不支持" and d_n5c["supported"] is False and d_n5c["baseline_profile"]["valid"] is False,
               "verdict=%r err=%s" % (d_n5c["verdict"], d_n5c["baseline_profile"]["error"][:70]))

        # 5d: wrong / legacy header version
        p_n5d = os.path.join(work, "corrupt_wrong_header.profile")
        open(p_n5d, "w", encoding="utf-8", newline="\n").write(
            prof_txt.replace("OF_PROFILE_V2", "OF_PROFILE_V1", 1))
        d_n5d = run_tool(exe, base_pe, base_pdb, os.path.join(work, "n5d.json"),
                         baseline_profile=p_n5d, label="n5d_wrong_header")
        record("neg_corrupt_baseline_wrong_header",
               d_n5d["verdict"] == "不支持" and d_n5d["supported"] is False and d_n5d["baseline_profile"]["valid"] is False,
               "verdict=%r" % d_n5d["verdict"])

        # 5e: tamper baseline cap immediate value
        p_n5e = os.path.join(work, "corrupt_cap_value.profile")
        open(p_n5e, "w", encoding="utf-8", newline="\n").write(
            prof_txt.replace("cap\tF90\t1\t1", "cap\t1000\t1\t1", 1))
        d_n5e = run_tool(exe, base_pe, base_pdb, os.path.join(work, "n5e.json"),
                         baseline_profile=p_n5e, label="n5e_wrong_cap")
        record("neg_corrupt_baseline_wrong_cap",
               d_n5e["verdict"] == "不支持" and d_n5e["supported"] is False and
               d_n5e["baseline_profile"]["valid"] is True,
               "verdict=%r profile_valid=%r" % (d_n5e["verdict"], d_n5e["baseline_profile"]["valid"]))

        # 5f: binary garbage / embedded NUL corruption
        p_n5f = os.path.join(work, "corrupt_binary.profile")
        open(p_n5f, "wb").write(b"\x00\xff\xfe\x7fELF\x00\x00garbage")
        d_n5f = run_tool(exe, base_pe, base_pdb, os.path.join(work, "n5f.json"),
                         baseline_profile=p_n5f, label="n5f_binary_profile")
        record("neg_corrupt_baseline_binary_garbage",
               d_n5f["verdict"] == "不支持" and d_n5f["supported"] is False and d_n5f["baseline_profile"]["valid"] is False,
               "verdict=%r" % d_n5f["verdict"])

        # Also: r_clamp immediate byte tamper (0x40000 -> 0x80000) must not be reported "支持"
        r_clamp_rva = item_by_key(d_pos, "r_clamp")["value"]
        p_rcl = os.path.join(work, "mut_r_clamp_imm.exe")
        write_pe_mut(raw, secs, [(r_clamp_rva + 1, struct.pack("<I", 0x80000))], p_rcl)
        d_rcl = run_tool(exe, p_rcl, base_pdb, os.path.join(work, "rcl.json"),
                         baseline_profile=prof_good, label="neg_r_clamp_imm_tamper")
        it_rc = item_by_key(d_rcl, "r_clamp")
        record("extra_r_clamp_fixed_0x40000_immediate_tamper",
               d_rcl["verdict"] == "不支持" and d_rcl["supported"] is False and it_rc["ok"] is False,
               "verdict=%r r_clamp.status=%s" % (d_rcl["verdict"], it_rc["status"]))

    finally:
        if not args.keep_work:
            shutil.rmtree(work, ignore_errors=True)
        else:
            print("Kept work dir:", work, flush=True)

    summary = {
        "all_passed": len(failures) == 0,
        "tests_run": len(results),
        "failures": failures,
        "elapsed_s": round(time.time() - t0, 2),
        "results": results,
    }
    if args.summary_json:
        with open(args.summary_json, "w", encoding="utf-8") as f:
            json.dump(summary, f, ensure_ascii=False, indent=2)
    print("SUMMARY: all_passed=%s tests=%d elapsed=%.1fs" % (
        summary["all_passed"], summary["tests_run"], summary["elapsed_s"]), flush=True)
    return 0 if summary["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
