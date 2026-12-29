#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

typedef struct { unsigned long long c_calls, c_bytes, c_err, d_calls, d_bytes, d_err, level, ntbase, pc_calls, fb_calls, fb_err, last_zerr, last_srcsize, last_src8, last_flags, ks_old, ks_now, ks_imm, trim_calls, trim_q, wt_on, ks_clamp, ks_chk, ws_pid, ws_old_min, ws_old_max, ws_flags_old, ks4, ext_nudge, ext_work, ext_avail, ext_call, ext_ret, iea0, iea1, iea2, iea3, iea_n, pfpart, p99c, p998, ep_n, ep_size, ep_idx, ep_e0, ep_e4; } ZP_STATS;

int main(int argc, char **argv) {
    const char *out = argc > 1 ? argv[1] : "C:\\zstdctl.txt";
    FILE *f = fopen(out, "wb");
    HANDLE h = CreateFileA("\\\\.\\ZstdPoc", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        if (f) { fprintf(f, "open failed %lu\n", GetLastError()); fclose(f); }
        return 1;
    }
    if (argc > 1 && strcmp(argv[1], "ws") == 0) {
        typedef LONG (NTAPI *pNtQSI)(ULONG, PVOID, ULONG, PULONG);
        pNtQSI q = (pNtQSI)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
        ULONG sz = 4 << 20; unsigned char *buf = (unsigned char *)VirtualAlloc(NULL, sz, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE);
        ULONG ret = 0; unsigned long pid = 0;
        if (q && buf && q(5, buf, sz, &ret) == 0) {
            unsigned char *p = buf;
            while (1) {
                ULONG next = *(ULONG *)p; USHORT len = *(USHORT *)(p + 0x38); WCHAR *name = *(WCHAR **)(p + 0x40);
                if (name && len > 0) { WCHAR tmp[128]; size_t n = len/2; if (n > 127) n = 127; wmemcpy(tmp, name, n); tmp[n] = 0;
                    if (_wcsicmp(tmp, L"Memory Compression") == 0 || _wcsicmp(tmp, L"MemCompression") == 0) { pid = (unsigned long)*(ULONG_PTR *)(p + 0x50); break; } }
                if (!next) break; p += next;
            }
        }
        ULONG p32 = (ULONG)pid; DWORD r2 = 0;
        BOOL ok = (pid != 0) && DeviceIoControl(h, 0x22200C, &p32, sizeof(p32), NULL, 0, &r2, NULL);
        if (f) { fprintf(f, "set_minws pid=%lu -> %s\n", pid, ok ? "ok" : "fail"); fclose(f); }
        CloseHandle(h); return ok ? 0 : 1;
    }
    if (argc > 1 && strcmp(argv[1], "wd") == 0) {
        ULONG secs = (argc > 2) ? (ULONG)atoi(argv[2]) : 0; DWORD ret = 0;
        BOOL ok = DeviceIoControl(h, 0x222008, &secs, sizeof(secs), NULL, 0, &ret, NULL);
        if (f) { fprintf(f, "watchdog %lu s -> %s\n", secs, ok ? "ok" : "fail"); fclose(f); }
        CloseHandle(h); return ok ? 0 : 1;
    }
    if (argc > 1 && (strcmp(argv[1], "oc0") == 0 || strcmp(argv[1], "oc1") == 0)) {
        ULONG en = (argv[1][2] == '1') ? 1 : 0; DWORD ret = 0;
        BOOL ok = DeviceIoControl(h, 0x222014, &en, sizeof(en), NULL, 0, &ret, NULL);
        if (f) { fprintf(f, "set_overcommit %lu -> %s\n", en, ok ? "ok" : "fail"); fclose(f); }
        CloseHandle(h); return ok ? 0 : 1;
    }
    if (argc > 1 && (strcmp(argv[1], "ts0") == 0 || strcmp(argv[1], "ts1") == 0)) {
        ULONG en = (argv[1][2] == '1') ? 1 : 0; DWORD ret = 0;
        BOOL ok = DeviceIoControl(h, 0x222010, &en, sizeof(en), NULL, 0, &ret, NULL);
        if (f) { fprintf(f, "set_trimskip %lu -> %s\n", en, ok ? "ok" : "fail"); fclose(f); }
        CloseHandle(h); return ok ? 0 : 1;
    }
    if (argc > 1 && (strcmp(argv[1], "wt0") == 0 || strcmp(argv[1], "wt1") == 0)) {
        ULONG en = (argv[1][2] == '1') ? 1 : 0; DWORD ret = 0;
        BOOL ok = DeviceIoControl(h, 0x222004, &en, sizeof(en), NULL, 0, &ret, NULL);
        if (f) { fprintf(f, "set_wt %lu -> %s\n", en, ok ? "ok" : "fail"); fclose(f); }
        CloseHandle(h); return ok ? 0 : 1;
    }
    ZP_STATS s; DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, 0x222000, NULL, 0, &s, sizeof(s), &ret, NULL);
    if (f) {
        if (ok) fprintf(f, "comp_calls=%llu comp_bytes=%llu comp_err=%llu dec_calls=%llu dec_bytes=%llu dec_err=%llu level=%llu ntbase=%llx\n",
                        s.c_calls, s.c_bytes, s.c_err, s.d_calls, s.d_bytes, s.d_err, s.level, s.ntbase);
        if (ok) fprintf(f, "pc_calls=%llu fb_calls=%llu fb_err=%llu last_zerr=%llu last_srcsize=%llu last_src8=%llx last_flags=%llu\n",
                        s.pc_calls, s.fb_calls, s.fb_err, s.last_zerr, s.last_srcsize, s.last_src8, s.last_flags);
        if (ok) fprintf(f, "ks_old=%llu ks_now=%llu ks_imm=%llx\n", s.ks_old, s.ks_now, s.ks_imm);
        if (ok) fprintf(f, "trim_calls=%llu trim_q=%llu wt_on=%llu\n", s.trim_calls, s.trim_q, s.wt_on);
        if (ok) fprintf(f, "ks_clamp=%llx ks_chk=%llx\n", s.ks_clamp, s.ks_chk);
        if (ok) fprintf(f, "ws_pid=%llu ws_old_min=%llu ws_old_max=%llu ws_flags_old=%llx ks4=%llx\n", s.ws_pid, s.ws_old_min, s.ws_old_max, s.ws_flags_old, s.ks4);
        if (ok) fprintf(f, "ext_nudge=%llu ext_work=%llu ext_avail=%llu\n", s.ext_nudge, s.ext_work, s.ext_avail);
        if (ok) fprintf(f, "ext_call=%llu ext_ret=%llx\n", s.ext_call, s.ext_ret);
        if (ok) fprintf(f, "iea_n=%llu iea0=%llx iea1=%llx iea2=%llx iea3=%llx pfpart=%llx\n", s.iea_n, s.iea0, s.iea1, s.iea2, s.iea3, s.pfpart);
        if (ok) fprintf(f, "p99c=%lld p998=%lld ep_n=%llu ep_size=%llx ep_idx=%llu ep_e0=%llu ep_e4=%llu\n", s.p99c, s.p998, s.ep_n, s.ep_size, s.ep_idx, s.ep_e0, s.ep_e4);
        else fprintf(f, "ioctl failed %lu\n", GetLastError());
        fclose(f);
    }
    CloseHandle(h);
    return 0;
}
