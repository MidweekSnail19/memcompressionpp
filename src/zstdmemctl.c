/* zstdmemctl.exe - stats / runtime toggles for the zstdmem driver.
 *
 *   zstdmemctl [outfile]                          dump driver counters (default outfile C:\zstdmemctl.txt)
 *   zstdmemctl mode                               dump driver counters (includes current trim_mode)
 *   zstdmemctl mode normal|keep-in-ram [outfile]   trim mode for Memory Compression (.text not touched):
 *                                              normal = native trim and aging (default at boot),
 *                                              keep-in-ram = skip trim and WSM-path aging for MC
 *   zstdmemctl ws [outfile]                       set the Memory Compression WS floor   (debug builds only)
 *   zstdmemctl wd <secs> [outfile]                arm the bugcheck watchdog             (debug builds only)
 * Removed (no longer supported): ts0/ts1 (use 'mode normal' / 'mode keep-in-ram'), ts2,
 * wt0/wt1 (WT hook), oc0/oc1 (overcommit).
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

typedef struct {
    unsigned long long c_calls, c_bytes, c_err, d_calls, d_bytes, d_err, level, ntbase;
    unsigned long long dict_prefix_compress_calls, fb_calls, fb_err, last_zerr, last_srcsize, last_src8, last_flags;
    unsigned long long prev_store_mb, current_store_mb, store_clamp_immediate, store_check_immediate, trim_entry_first_byte, trim_mode_value;
    unsigned long long ws_pid, ws_old_min, ws_old_max, ws_flags_old, d_slot_miss;
    unsigned long long hc_calls, hc_dict_calls, hc_err;
} ZP_STATS;

#define IOCTL_GET_STATS 0x222000
#define IOCTL_WATCHDOG  0x222008
#define IOCTL_SET_MINWS 0x22200C
#define IOCTL_SET_MODE  0x222010

static int is_cmd(const char *s)
{
    static const char *cmds[] = { "mode", "ts0", "ts1", "ts2", "ws", "wd", "wt0", "wt1", "oc0", "oc1", NULL };
    int i;
    for (i = 0; cmds[i]; i++) if (strcmp(s, cmds[i]) == 0) return 1;
    return 0;
}
static int is_digits(const char *s) { if (!s || !*s) return 0; while (*s) { if (*s < '0' || *s > '9') return 0; s++; } return 1; }

static void write_msg(const char *out, const char *msg)
{
    FILE *f = fopen(out, "wb");
    if (f) { fprintf(f, "%s", msg); fclose(f); }
}

int main(int argc, char **argv)
{
    const char *out = "C:\\zstdmemctl.txt";
    const char *cmd = NULL;
    int argi = 1;
    int set_mode = 0, mode_val = 0;
    HANDLE h;
    DWORD ret = 0;

    if (argc > 1 && is_cmd(argv[1])) { cmd = argv[1]; argi = 2; }
    if (!cmd && argi < argc && argv[argi]) out = argv[argi];

    /* ws takes an optional outfile as the next argument */
    if (cmd && strcmp(cmd, "ws") == 0) {
        if (argi < argc && argv[argi]) out = argv[argi];
    }

    /* commands removed from the driver: fail loudly before opening device or creating any file */
    if (cmd && (strcmp(cmd, "ts0") == 0 || strcmp(cmd, "ts1") == 0)) {
        fprintf(stderr, "zstdmemctl: %s is no longer supported (use 'zstdmemctl mode normal' or 'zstdmemctl mode keep-in-ram')\n", cmd);
        return 2;
    }
    if (cmd && strcmp(cmd, "ts2") == 0) {
        fprintf(stderr, "zstdmemctl: ts2 is no longer supported (trim mode 2 was removed)\n");
        return 2;
    }
    if (cmd && (strcmp(cmd, "wt0") == 0 || strcmp(cmd, "wt1") == 0)) {
        fprintf(stderr, "zstdmemctl: %s is no longer supported (WT hook was removed)\n", cmd);
        return 2;
    }
    if (cmd && (strcmp(cmd, "oc0") == 0 || strcmp(cmd, "oc1") == 0)) {
        fprintf(stderr, "zstdmemctl: %s is no longer supported (overcommit was removed)\n", cmd);
        return 2;
    }
    if (cmd && strcmp(cmd, "mode") == 0 && argi < argc) {
        if (strcmp(argv[argi], "normal") == 0) { set_mode = 1; mode_val = 0; argi++; }
        else if (strcmp(argv[argi], "keep-in-ram") == 0) { set_mode = 1; mode_val = 1; argi++; }
        else {
            fprintf(stderr, "zstdmemctl: unknown mode '%s' (expected 'normal' or 'keep-in-ram')\n", argv[argi]);
            return 2;
        }
        if (argi < argc && argv[argi]) { out = argv[argi]; argi++; }
    }

    h = CreateFileA("\\\\.\\ZstdMem", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        char m[64];
        sprintf(m, "open failed %lu\n", GetLastError());
        write_msg(out, m);
        return 1;
    }

    if (cmd && strcmp(cmd, "mode") == 0 && set_mode) {
        ULONG en = (ULONG)mode_val;
        BOOL ok = DeviceIoControl(h, IOCTL_SET_MODE, &en, sizeof(en), NULL, 0, &ret, NULL);
        char m[96];
        sprintf(m, "mode=%s -> %s\n", mode_val ? "keep-in-ram" : "normal", ok ? "ok" : "fail");
        write_msg(out, m);
        fputs(m, stdout);
        fflush(stdout);
        CloseHandle(h); return ok ? 0 : 1;
    }
    if (cmd && strcmp(cmd, "ws") == 0) {
        typedef LONG (NTAPI *pNtQSI)(ULONG, PVOID, ULONG, PULONG);
        FARPROC fp = GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
        pNtQSI q = NULL;
        if (fp && sizeof(q) == sizeof(fp)) memcpy(&q, &fp, sizeof(q));
        ULONG sz = 4 << 20, i;
        unsigned char *buf = (unsigned char *)VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        ULONG nret = 0, pid = 0;
        if (q && buf) {
            if (q(5, buf, sz, &nret) == 0) {
                unsigned char *p = buf;
                for (i = 0; i + 0x58 <= nret && i + 0x58 <= sz; ) {
                    ULONG next = *(ULONG *)(p + i);
                    USHORT len = *(USHORT *)(p + i + 0x38);
                    WCHAR *name = *(WCHAR **)(p + i + 0x40);
                    if (name && len > 0) {
                        WCHAR tmp[128]; size_t n = len / 2; if (n > 127) n = 127;
                        wmemcpy(tmp, name, n); tmp[n] = 0;
                        if (_wcsicmp(tmp, L"Memory Compression") == 0 || _wcsicmp(tmp, L"MemCompression") == 0) { pid = (ULONG)*(ULONG_PTR *)(p + i + 0x50); break; }
                    }
                    if (next == 0 || next < 0x58 || next > nret - i) break;
                    i += next;
                }
            }
            VirtualFree(buf, 0, MEM_RELEASE);
        } else if (buf) {
            VirtualFree(buf, 0, MEM_RELEASE);
        }
        { ULONG p32 = pid; BOOL ok = (pid != 0) && DeviceIoControl(h, IOCTL_SET_MINWS, &p32, sizeof(p32), NULL, 0, &ret, NULL);
          char m[80]; sprintf(m, "set_minws pid=%lu -> %s\n", (unsigned long)pid, ok ? "ok" : "fail"); write_msg(out, m);
          CloseHandle(h); return ok ? 0 : 1; }
    }
    if (cmd && strcmp(cmd, "wd") == 0) {
        ULONG secs = 0; BOOL ok;
        if (argi < argc && is_digits(argv[argi])) { secs = (ULONG)atoi(argv[argi]); argi++; }
        if (argi < argc && argv[argi]) out = argv[argi];
        ok = DeviceIoControl(h, IOCTL_WATCHDOG, &secs, sizeof(secs), NULL, 0, &ret, NULL);
        { char m[64]; sprintf(m, "watchdog %lu s -> %s\n", secs, ok ? "ok" : "fail"); write_msg(out, m); }
        CloseHandle(h); return ok ? 0 : 1;
    }
    if (cmd && strcmp(cmd, "mode") != 0) { CloseHandle(h); return 2; }

    {
        ZP_STATS s; BOOL ok = DeviceIoControl(h, IOCTL_GET_STATS, NULL, 0, &s, sizeof(s), &ret, NULL);
        if (ok) {
            FILE *f = fopen(out, "wb");
            if (f) {
                fprintf(f, "comp_calls=%llu comp_bytes=%llu comp_err=%llu dec_calls=%llu dec_bytes=%llu dec_err=%llu level=%llu ntbase=%llx\n",
                        s.c_calls, s.c_bytes, s.c_err, s.d_calls, s.d_bytes, s.d_err, s.level, s.ntbase);
                fprintf(f, "dict_prefix_compress_calls=%llu lz4_fallback_calls=%llu lz4_fallback_errors=%llu context_wait_failures=%llu hc_calls=%llu hc_dict_calls=%llu hc_err=%llu last_zerr=%llu last_srcsize=%llu last_src8=%llx last_flags=%llu\n",
                        s.dict_prefix_compress_calls, s.fb_calls, s.fb_err, s.d_slot_miss, s.hc_calls, s.hc_dict_calls, s.hc_err, s.last_zerr, s.last_srcsize, s.last_src8, s.last_flags);
                fprintf(f, "prev_store_mb=%llu current_store_mb=%llu store_clamp_immediate=%llx store_check_immediate=%llx trim_entry_first_byte=%llx trim_mode=%s\n",
                        s.prev_store_mb, s.current_store_mb, s.store_clamp_immediate, s.store_check_immediate, s.trim_entry_first_byte, s.trim_mode_value ? "keep-in-ram" : "normal");
                fprintf(f, "ws_pid=%llu ws_old_min=%llu ws_old_max=%llu ws_flags_old=%llx\n",
                        s.ws_pid, s.ws_old_min, s.ws_old_max, s.ws_flags_old);
                fclose(f);
            }
        } else {
            char m[64]; sprintf(m, "ioctl failed %lu\n", GetLastError()); write_msg(out, m);
        }
    }
    CloseHandle(h);
    return 0;
}
