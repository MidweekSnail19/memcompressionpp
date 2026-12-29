/* zstdpoc.sys - zstd for the Windows Memory Compression store (PoC).
 *
 * Patches applied at DriverEntry (ntoskrnl 10.0.26100.10248; every site is located by a
 * byte-signature scan, no hard-coded RVAs):
 *
 *   1. Store Manager format-0 (LZ4) codec call sites -> zstd 1.6.0 level 1 wrappers:
 *        LZ4_compress_fast_extState_fastReset  -> ZcCompress0    (format-0 compress)
 *        RtlLz4CompressDictPrefix              -> ZcCompressP    (format-0 compress, dict prefix)
 *        RtlLz4Decompress                      -> ZcDecompress0  (format-0 decompress)
 *        RtlLz4DecompressDictPrefix            -> ZcDecompressP  (format-0 decompress, dict prefix)
 *      Pages compressed before the driver was loaded are read back through the original LZ4
 *      function (fb_calls).
 *   2. Compressed-store size limits (HKLM\SYSTEM\CurrentControlSet\Services\zstdpoc\Parameters):
 *        StoreCapMB    -> SmPartition +0x8B4, SmpDirtyStoreCreate clamp (StoreCapMB*8),
 *                         SmStStart validation immediate (StoreCapMB*8 - 1)
 *        VspfCapPages  -> MiStoreExtendVirtualPagefile (Virtual Store Paging File cap)
 *   3. trim-skip: MiTrimOrAgeWorkingSet returns 0 for the Memory Compression process
 *      (EPROCESS Flags3 & 0x40000000).  Applied at load; zstdctl ts0/ts1 toggles it.
 *
 * A commit-limit overcommit PoC (partition field +0x4C98 -> 0x7FFFFFFFFFFF and the
 * pagefile-extension helpers built on it) is present in this source but DISABLED in this
 * build (g_oc_on = 0).
 */
#include <ntddk.h>
#include <Zydis/Zydis.h>
#define ZSTD_STATIC_LINKING_ONLY
#include "zstd.h"
#include "zstd_errors.h"

NTSTATUS MmCopyVirtualMemory(PEPROCESS SourceProcess, PVOID SourceAddress, PEPROCESS TargetProcess, PVOID TargetAddress, SIZE_T BufferSize, KPROCESSOR_MODE PreviousMode, PSIZE_T ReturnSize);
NTSTATUS PsLookupProcessByProcessId(HANDLE ProcessId, PEPROCESS *Process);
NTKERNELAPI PVOID RtlPcToFileHeader(PVOID PcValue, PVOID *BaseOfImage);
NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(ULONG SystemInformationClass, PVOID SystemInformation, ULONG SystemInformationLength, PULONG ReturnLength);

#define ZP_LEVEL 1
#define ZP_SLOTS 16
#define ZP_TAG 'ZSTD'

static ZSTD_CCtx *g_cctx[ZP_SLOTS];
static ZSTD_DCtx *g_dctx[ZP_SLOTS];
static LONG g_cbusy[ZP_SLOTS];
static LONG g_dbusy[ZP_SLOTS];
static KSPIN_LOCK g_lock;
static PUCHAR g_nt;
static ULONG g_ts_rva = 0;        /* MiTrimOrAgeWorkingSet entry RVA (trim-skip site) */
static UCHAR *g_ts_cave = NULL;   /* trim-skip trampoline */
static PVOID g_pf_part = NULL;
static volatile LONG64 g_ext_nudge = 0, g_ext_work = 0, g_ext_avail = 0;
static ULONG64 g_oc_old = 0;
static volatile LONG g_oc_on = 0;   /* 1 = overcommit mode (limit 0x7FFF...), 0 = oc0 (normal limit) */
static LONG ok_to_shrink(VOID) {
    /* overcommit: the pagefile is not real memory here, so committed is dropped from the decision.
       Shrink only when physical memory is plentiful (>= 256 MB available); while tight, never shrink. */
    if (!g_nt || !g_pf_part) return 0;
    return (g_ext_avail >= 0x10000) ? 1 : 0;
}
static ULONG64 my_commit_limit(USHORT idx) {
    UNREFERENCED_PARAMETER(idx);
    if (!g_nt || !g_pf_part) return 0;
    if (g_oc_on) {
        ULONG64 base = g_oc_old;
        UCHAR *e0 = *(UCHAR **)((UCHAR *)g_pf_part + 0x4860);
        ULONG64 committed = *(volatile ULONG64 *)((UCHAR *)g_pf_part + 0x4b40);
        if (e0) base += *(ULONG *)e0;   /* physical + current pagefile size (pages): the normal limit */
        UNREFERENCED_PARAMETER(committed);
        return base;   /* oc0-faithful: report the real-shaped limit (phys + pagefile) always; no tight override */
    }
    return *(volatile ULONG64 *)((UCHAR *)g_pf_part + 0x4c98);
}
static volatile LONG64 g_ext_call = 0, g_ext_ret = 0;
static volatile ULONG64 g_pre228 = 0, g_post228 = 0;
static volatile LONG64 g_attempt_ret = 0;
static volatile LONG64 g_ent_before = 0, g_ent_after = 0;
static volatile ULONG64 g_lim_before = 0, g_lim_after = 0;
static volatile ULONG64 g_lim_low_since = 0;
static volatile LONG64 g_iea0 = 0, g_iea1 = 0, g_iea2 = 0, g_iea3 = 0, g_iea_n = 0;
static UCHAR *g_ext_cave = NULL;
static UCHAR *g_rec_cave = NULL;
static volatile LONG64 g_ep_n = 0, g_ep_size = 0, g_ep_idx = 0, g_ep_e0 = 0, g_ep_e4 = 0;
static VOID extp_rec(PVOID req) {
    if (req && g_pf_part) {
        UCHAR *r = (UCHAR *)req;
        ULONG64 cnt = *(ULONG *)((UCHAR *)g_pf_part + 0x4858);
        ULONG64 idx = r[0x4c];
        g_ep_size = *(ULONG64 *)(r + 0x20);
        g_ep_idx = idx;
        if (idx < cnt) {
            UCHAR *e = *(UCHAR **)((UCHAR *)g_pf_part + 0x4860 + idx * 8);
            if (e) { g_ep_e0 = *(ULONG *)e; g_ep_e4 = *(ULONG *)(e + 4); }
        }
        InterlockedIncrement64(&g_ep_n);
    }
}
static VOID ext_rec(PVOID a, ULONG64 b, ULONG64 c, ULONG64 d) {
    if (b != 0x2e4c0ULL) { g_iea0 = (LONG64)a; g_iea1 = (LONG64)b; g_iea2 = (LONG64)c; g_iea3 = (LONG64)d; InterlockedIncrement64(&g_iea_n); }
}
ULONG64 g_ft_cont = 0;
static volatile LONG64 g_c_calls, g_c_bytes, g_c_err, g_d_calls, g_d_bytes, g_d_err;
static PDEVICE_OBJECT g_dev = NULL;
static ULONG g_ks_old = 0;
static volatile LONG64 g_trim_calls = 0, g_trim_q = 0;   /* kept for stats/watchdog (wt hook removed) */
static WCHAR g_ssi_buf[2048];
static int g_ssi_len = 0;
static WCHAR g_s15_buf[1024];
static int g_s15_len = 0;
static void ssi_log(ULONG64 a_rcx, ULONG64 a_rdx, ULONG64 a_r8) {
    UCHAR *b = (UCHAR *)a_rdx;
    static const WCHAR hx[] = L"0123456789abcdef";
    int i, k, p = g_ssi_len; ULONG v0, cmd; ULONG64 ptr, len, pid, tid;
    UNREFERENCED_PARAMETER(a_rcx);
    if ((ULONG)a_r8 != 0x18 || !a_rdx) return;
    v0 = *(ULONG *)b; cmd = *(ULONG *)(b + 4); ptr = *(ULONG64 *)(b + 8); len = *(ULONG64 *)(b + 16);
    if (v0 != 1) return;
    pid = (ULONG64)PsGetCurrentProcessId(); tid = (ULONG64)PsGetCurrentThreadId();
    if (cmd == 0x15 && g_s15_len < 900) {
        int q = g_s15_len; ULONG64 v = pid; int k;
        g_s15_buf[q++] = 'p'; g_s15_buf[q++] = '=';
        for (k = 7; k >= 0; k--) g_s15_buf[q++] = hx[(v >> (4 * k)) & 15];
        g_s15_buf[q++] = ' '; g_s15_buf[q++] = 't'; g_s15_buf[q++] = '=';
        for (k = 7; k >= 0; k--) g_s15_buf[q++] = hx[(tid >> (4 * k)) & 15];
        g_s15_buf[q++] = ' '; g_s15_buf[q++] = 'l'; g_s15_buf[q++] = '=';
        for (k = 7; k >= 0; k--) g_s15_buf[q++] = hx[(len >> (4 * k)) & 15];
        g_s15_buf[q++] = ';'; g_s15_buf[q++] = ' '; g_s15_buf[q] = 0;
        g_s15_len = q;
        RtlWriteRegistryValue(RTL_REGISTRY_ABSOLUTE, L"\\Registry\\Machine\\SOFTWARE\\ZstdPoc", L"SsiLog15", REG_SZ, g_s15_buf, (ULONG)((q + 1) * sizeof(WCHAR)));
    }
    if (p > 1800) return;
    g_ssi_buf[p++] = 'p'; g_ssi_buf[p++] = 'i'; g_ssi_buf[p++] = 'd'; g_ssi_buf[p++] = '=';
    for (i = 7; i >= 0; i--) g_ssi_buf[p++] = hx[(pid >> (4 * i)) & 15];
    g_ssi_buf[p++] = ' '; g_ssi_buf[p++] = 't'; g_ssi_buf[p++] = 'i'; g_ssi_buf[p++] = 'd'; g_ssi_buf[p++] = '=';
    for (i = 7; i >= 0; i--) g_ssi_buf[p++] = hx[(tid >> (4 * i)) & 15];
    g_ssi_buf[p++] = ' '; g_ssi_buf[p++] = 'c'; g_ssi_buf[p++] = 'm'; g_ssi_buf[p++] = 'd'; g_ssi_buf[p++] = '=';
    for (i = 7; i >= 0; i--) g_ssi_buf[p++] = hx[(cmd >> (4 * i)) & 15];
    g_ssi_buf[p++] = ' '; g_ssi_buf[p++] = 'l'; g_ssi_buf[p++] = 'e'; g_ssi_buf[p++] = 'n'; g_ssi_buf[p++] = '=';
    for (i = 7; i >= 0; i--) g_ssi_buf[p++] = hx[(len >> (4 * i)) & 15];
    if (ptr && len >= 4 && len <= 0x40) {
        UCHAR pb[0x40]; SIZE_T got = 0;
        if (MmCopyVirtualMemory(PsGetCurrentProcess(), (PVOID)ptr, PsGetCurrentProcess(), pb, (SIZE_T)len, KernelMode, &got) == 0 && got >= 4) {
            g_ssi_buf[p++] = ' '; g_ssi_buf[p++] = 'd'; g_ssi_buf[p++] = '=';
            for (k = 0; k < (int)(got / 4) && k < 8; k++) {
                ULONG dw = ((ULONG *)pb)[k];
                for (i = 7; i >= 0; i--) g_ssi_buf[p++] = hx[(dw >> (4 * i)) & 15];
                g_ssi_buf[p++] = ',';
            }
        }
    }
    g_ssi_buf[p++] = ';'; g_ssi_buf[p++] = ' ';
    g_ssi_buf[p] = 0;
    g_ssi_len = p;
    RtlWriteRegistryValue(RTL_REGISTRY_ABSOLUTE, L"\\Registry\\Machine\\SOFTWARE\\ZstdPoc", L"SsiLog", REG_SZ, g_ssi_buf, (ULONG)((p + 1) * sizeof(WCHAR)));
}


static void *zc_alloc(void *opaque, size_t size) { UNREFERENCED_PARAMETER(opaque); return ExAllocatePoolWithTag(NonPagedPool, size, ZP_TAG); }
static void zc_free(void *opaque, void *p) { UNREFERENCED_PARAMETER(opaque); if (p) ExFreePoolWithTag(p, ZP_TAG); }
static ZSTD_customMem g_cmem = { zc_alloc, zc_free, NULL };

/* ---------- freestanding memory helpers (8-byte blocks / rep movsb, no libc) ---------- */
void *memcpy(void *dst, const void *src, size_t n)
{
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    if (n >= 64) {
        void *ret = dst;
        __asm__ volatile ("rep movsb" : "+D"(d), "+S"(s), "+c"(n) : : "memory");
        return ret;
    }
    while (n >= 8) { *(unsigned long long *)d = *(const unsigned long long *)s; d += 8; s += 8; n -= 8; }
    if (n >= 4) { *(unsigned int *)d = *(const unsigned int *)s; d += 4; s += 4; n -= 4; }
    if (n >= 2) { *(unsigned short *)d = *(const unsigned short *)s; d += 2; s += 2; n -= 2; }
    if (n) *d = *s;
    return dst;
}
void *memset(void *dst, int c, size_t n)
{
    unsigned char *d = (unsigned char *)dst;
    unsigned char v = (unsigned char)c;
    unsigned long long q;
    if (n >= 64) {
        void *ret = dst;
        __asm__ volatile ("rep stosb" : "+D"(d), "+c"(n) : "a"(v) : "memory");
        return ret;
    }
    q = 0x0101010101010101ULL * (unsigned long long)v;
    while (n >= 8) { *(unsigned long long *)d = q; d += 8; n -= 8; }
    if (n >= 4) { *(unsigned int *)d = (unsigned int)q; d += 4; n -= 4; }
    if (n >= 2) { *(unsigned short *)d = (unsigned short)q; d += 2; n -= 2; }
    if (n) *d = v;
    return dst;
}
void *memmove(void *dst, const void *src, size_t n)
{
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    if (d == s || n == 0) return dst;
    if (d < s || d >= s + n) return memcpy(dst, src, n);   /* no overlap (or src after dst) */
    /* overlapping with d > s: copy backwards */
    d += n; s += n;
    while (n >= 8) { d -= 8; s -= 8; *(unsigned long long *)d = *(const unsigned long long *)s; n -= 8; }
    while (n--) *--d = *--s;
    return dst;
}
int memcmp(const void *a, const void *b, size_t n)
{
    const unsigned char *x = (const unsigned char *)a, *y = (const unsigned char *)b;
    while (n >= 8) {
        unsigned long long u = *(const unsigned long long *)x, v = *(const unsigned long long *)y;
        if (u != v) break;
        x += 8; y += 8; n -= 8;
    }
    while (n--) { if (*x != *y) return (int)*x - (int)*y; x++; y++; }
    return 0;
}
void *malloc(size_t n) { return ExAllocatePoolWithTag(NonPagedPool, n, ZP_TAG); }
void free(void *p) { if (p) ExFreePoolWithTag(p, ZP_TAG); }
void *calloc(size_t a, size_t b) { size_t n = a * b; void *p = ExAllocatePoolWithTag(NonPagedPool, n, ZP_TAG); if (p) memset(p, 0, n); return p; }

static ZSTD_CCtx *get_cctx(int *idx) {
    KIRQL irql; ZSTD_CCtx *c = NULL; int i;
    *idx = -1;
    KeAcquireSpinLock(&g_lock, &irql);
    for (i = 0; i < ZP_SLOTS; i++) {
        if (g_cctx[i] && !g_cbusy[i]) { g_cbusy[i] = 1; c = g_cctx[i]; *idx = i; break; }
    }
    KeReleaseSpinLock(&g_lock, irql);
    if (!c) c = ZSTD_createCCtx_advanced(g_cmem);
    return c;
}
static void put_cctx(ZSTD_CCtx *c, int idx) {
    if (idx >= 0) { KIRQL irql; KeAcquireSpinLock(&g_lock, &irql); g_cbusy[idx] = 0; KeReleaseSpinLock(&g_lock, irql); }
    else if (c) ZSTD_freeCCtx(c);
}
static ZSTD_DCtx *get_dctx(int *idx) {
    KIRQL irql; ZSTD_DCtx *d = NULL; int i;
    *idx = -1;
    KeAcquireSpinLock(&g_lock, &irql);
    for (i = 0; i < ZP_SLOTS; i++) {
        if (g_dctx[i] && !g_dbusy[i]) { g_dbusy[i] = 1; d = g_dctx[i]; *idx = i; break; }
    }
    KeReleaseSpinLock(&g_lock, irql);
    if (!d) d = ZSTD_createDCtx_advanced(g_cmem);
    return d;
}
static void put_dctx(ZSTD_DCtx *d, int idx) {
    if (idx >= 0) { KIRQL irql; KeAcquireSpinLock(&g_lock, &irql); g_dbusy[idx] = 0; KeReleaseSpinLock(&g_lock, irql); }
    else if (d) ZSTD_freeDCtx(d);
}

/* ---------- format-0 (LZ4) hooks: zstd for new pages, original LZ4 for old pages ---------- */
static volatile LONG64 g_pc_calls, g_fb_calls, g_fb_err, g_d_last_zerr, g_d_last_srcsize, g_d_last_src8, g_d_last_flags;

static void derr_str(const char *tag, ULONG a, ULONG b, ULONG64 c, ULONG d) {
    static WCHAR buf[160]; static const WCHAR hx[] = L"0123456789abcdef"; int p = 0, i;
    while (*tag && p < 60) buf[p++] = (WCHAR)*tag++;
    buf[p++] = ' '; buf[p++] = 'a'; buf[p++] = '=';
    for (i = 7; i >= 0; i--) buf[p++] = hx[(a >> (4 * i)) & 15];
    buf[p++] = ' '; buf[p++] = 'b'; buf[p++] = '=';
    for (i = 7; i >= 0; i--) buf[p++] = hx[(b >> (4 * i)) & 15];
    buf[p++] = ' '; buf[p++] = 'c'; buf[p++] = '=';
    for (i = 15; i >= 0; i--) buf[p++] = hx[(c >> (4 * i)) & 15];
    buf[p++] = ' '; buf[p++] = 'd'; buf[p++] = '=';
    for (i = 7; i >= 0; i--) buf[p++] = hx[(d >> (4 * i)) & 15];
    buf[p] = 0;
    RtlWriteRegistryValue(RTL_REGISTRY_ABSOLUTE, L"\\Registry\\Machine\\SOFTWARE\\ZstdPoc", L"Derr", REG_SZ, buf, (ULONG)((p + 1) * sizeof(WCHAR)));
}
static void derr_hex(const UCHAR *p, ULONG n) {
    static WCHAR hb[200]; static const WCHAR hx[] = L"0123456789abcdef"; int i, q = 0;
    if (n > 64) n = 64;
    for (i = 0; i < (int)n; i++) { hb[q++] = hx[p[i] >> 4]; hb[q++] = hx[p[i] & 15]; }
    hb[q] = 0;
    RtlWriteRegistryValue(RTL_REGISTRY_ABSOLUTE, L"\\Registry\\Machine\\SOFTWARE\\ZstdPoc", L"Dhex", REG_SZ, hb, (ULONG)((q + 1) * sizeof(WCHAR)));
    if (KeGetCurrentIrql() == PASSIVE_LEVEL) { LARGE_INTEGER iv; iv.QuadPart = -80000000LL; KeDelayExecutionThread(KernelMode, FALSE, &iv); }
}
static ULONG64 src8(const UCHAR *p, ULONG n) { ULONG64 v = 0; int i; for (i = 0; i < 8 && i < (int)n; i++) v |= ((ULONG64)p[i]) << (8 * i); return v; }
static int zstd_magic(const UCHAR *p, ULONG n) { return n >= 4 && p[0] == 0x28 && p[1] == 0xB5 && p[2] == 0x2F && p[3] == 0xFD; }
/* the store hands us the frame possibly shifted by +1 byte (frame starts at src-1); try both layouts */
static size_t zstd_try_decomp(ZSTD_DCtx *d, UCHAR *dst, ULONG dstSize, const UCHAR *src, ULONG srcSize, int *ok) {
    size_t r; int variant = 0;
    *ok = 0;
    if (zstd_magic(src, srcSize)) {
        r = ZSTD_decompressDCtx(d, dst, dstSize, src, srcSize);
        if (!ZSTD_isError(r)) { *ok = 1; return r; }
    }
    if (srcSize >= 3 && src[0] == 0xB5 && src[1] == 0x2F && src[2] == 0xFD) {
        UCHAR *tmp = (UCHAR *)ExAllocatePoolWithTag(NonPagedPool, srcSize + 1, ZP_TAG);
        if (tmp) {
            tmp[0] = 0x28; memcpy(tmp + 1, src, srcSize);
            r = ZSTD_decompressDCtx(d, dst, dstSize, tmp, srcSize + 1);
            if (ZSTD_isError(r)) r = ZSTD_decompressDCtx(d, dst, dstSize, tmp, srcSize);
            ExFreePoolWithTag(tmp, ZP_TAG);
            if (!ZSTD_isError(r)) { *ok = 1; variant = 1; return r; }
        }
    }
    (void)variant;
    return 0;
}
static int zstd_is_candidate(const UCHAR *src, ULONG srcSize) {
    if (zstd_magic(src, srcSize)) return 1;
    if (srcSize >= 3 && src[0] == 0xB5 && src[1] == 0x2F && src[2] == 0xFD) return 1;
    return 0;
}

/* LZ4_compress_fast_extState_fastReset(state, src, dst, dstCap, ...) -> compressed size (>0) or 0 */
static LONG ZcCompress0(void *state, const UCHAR *src, UCHAR *dst, ULONG dstCap, ULONG a5, ULONG a6) {
    int idx; ZSTD_CCtx *c; size_t r; ULONG cap = dstCap;
    UNREFERENCED_PARAMETER(state); UNREFERENCED_PARAMETER(a5); UNREFERENCED_PARAMETER(a6);
    if (cap > 0xF90) cap = 0xF90;
    InterlockedIncrement64(&g_c_calls);
    c = get_cctx(&idx);
    if (!c) { InterlockedIncrement64(&g_c_err); return 0; }
    r = ZSTD_compressCCtx(c, dst, cap, src, 4096, ZP_LEVEL);
    put_cctx(c, idx);
    if (ZSTD_isError(r)) { InterlockedIncrement64(&g_c_err); return 0; }
    InterlockedAdd64(&g_c_bytes, (LONG64)r);
    return (LONG)r;
}

/* RtlLz4CompressDictPrefix(state, prefix, src, r9d, dst, dstCap, pFinal) -> NTSTATUS */
static NTSTATUS ZcCompressP(void *state, const UCHAR *prefix, const UCHAR *src, ULONG r9d, UCHAR *dst, ULONG dstCap, ULONG *pFinal) {
    int idx; ZSTD_CCtx *c; size_t r; ULONG cap = dstCap;
    UNREFERENCED_PARAMETER(state); UNREFERENCED_PARAMETER(prefix); UNREFERENCED_PARAMETER(r9d);
    if (cap > 0xF90) cap = 0xF90;
    InterlockedIncrement64(&g_c_calls);
    InterlockedIncrement64(&g_pc_calls);
    c = get_cctx(&idx);
    if (!c) { InterlockedIncrement64(&g_c_err); return 0xC000009A; }
    r = ZSTD_compressCCtx(c, dst, cap, src, 4096, ZP_LEVEL);
    put_cctx(c, idx);
    if (ZSTD_isError(r)) { InterlockedIncrement64(&g_c_err); return 0xC0000023; }
    InterlockedAdd64(&g_c_bytes, (LONG64)r);
    if (pFinal) *pFinal = (ULONG)r;
    return 0;
}

/* RtlLz4Decompress(rcx=src, edx=srcSize, r8=dst, r9d=dstSize, [rsp+28h]=pFinal) -> 0 / negative */
static LONG ZcDecompress0(const UCHAR *src, ULONG srcSize, UCHAR *dst, ULONG dstSize, ULONG *pFinal) {
    int idx; ZSTD_DCtx *d; size_t r; LONG ret;
    if (zstd_magic(src, srcSize)) {
        InterlockedIncrement64(&g_d_calls);
        d = get_dctx(&idx);
        if (!d) { InterlockedIncrement64(&g_d_err); return 0xC000009A; }
        r = ZSTD_decompressDCtx(d, dst, dstSize, src, srcSize);
        put_dctx(d, idx);
        if (ZSTD_isError(r)) {
            InterlockedIncrement64(&g_d_err);
            KeBugCheckEx(0xDEAD0001, (ULONG64)ZSTD_getErrorCode(r), (ULONG64)srcSize, src8(src, srcSize), 0);
            return 0xC0000242;
        }
        InterlockedAdd64(&g_d_bytes, (LONG64)r);
        if (pFinal) *pFinal = (ULONG)r;
        return 0;
    }
    InterlockedIncrement64(&g_fb_calls);
    { typedef LONG (*fn_t)(const UCHAR *, ULONG, UCHAR *, ULONG, ULONG *); fn_t orig = (fn_t)(g_nt + 0x6B049C); ret = orig(src, srcSize, dst, dstSize, pFinal); }
    if (ret < 0) { InterlockedIncrement64(&g_fb_err); KeBugCheckEx(0xDEAD0002, (ULONG64)(ULONG)ret, (ULONG64)srcSize, src8(src, srcSize), 0); }
    return ret;
}

/* RtlLz4DecompressDictPrefix(rcx=src, edx=srcSize, r8=dst, r9d=dstSize, a5, a6, [rsp+38h]=pFinal) -> 0 / negative */
static LONG ZcDecompressP(const UCHAR *src, ULONG srcSize, UCHAR *dst, ULONG dstSize, ULONG64 a5, ULONG64 a6, ULONG *pFinal) {
    int idx; ZSTD_DCtx *d; size_t r; LONG ret;
    if (zstd_magic(src, srcSize)) {
        InterlockedIncrement64(&g_d_calls);
        d = get_dctx(&idx);
        if (!d) { InterlockedIncrement64(&g_d_err); return 0xC000009A; }
        r = ZSTD_decompressDCtx(d, dst, dstSize, src, srcSize);
        put_dctx(d, idx);
        if (ZSTD_isError(r)) {
            InterlockedIncrement64(&g_d_err);
            KeBugCheckEx(0xDEAD0003, (ULONG64)ZSTD_getErrorCode(r), (ULONG64)srcSize, src8(src, srcSize), 1);
            return 0xC0000242;
        }
        InterlockedAdd64(&g_d_bytes, (LONG64)r);
        if (pFinal) *pFinal = (ULONG)r;
        return 0;
    }
    InterlockedIncrement64(&g_fb_calls);
    { typedef LONG (*fn_t)(const UCHAR *, ULONG, UCHAR *, ULONG, ULONG64, ULONG64, ULONG *); fn_t orig = (fn_t)(g_nt + 0x6B0C18); ret = orig(src, srcSize, dst, dstSize, a5, a6, pFinal); }
    if (ret < 0) { InterlockedIncrement64(&g_fb_err); KeBugCheckEx(0xDEAD0004, (ULONG64)(ULONG)ret, (ULONG64)srcSize, src8(src, srcSize), 1); }
    return ret;
}

static void wp_write(void *addr, const void *data, size_t n) {
    ULONG64 cr0;
    __asm__ volatile("mov %%cr0, %0" : "=r"(cr0));
    __asm__ volatile("mov %0, %%cr0" :: "r"(cr0 & ~0x10000ULL) : "memory");
    memcpy(addr, data, n);
    __asm__ volatile("mov %0, %%cr0" :: "r"(cr0) : "memory");
}

static PUCHAR find_nt(void) {
    PUCHAR p = (PUCHAR)(ULONG64)&ExAllocatePoolWithTag;
    PVOID base = NULL;
    ULONG64 a;
    int i;
    /* Preferred: ask the kernel for the image base of a known ntoskrnl export.
       (At 1 GB RAM the kernel image is only 64 KB aligned and mapped with 4 KB pages,
       so the blind downward scan below can hit an unbacked gap page -> 0x50.) */
    RtlPcToFileHeader((PVOID)p, &base);
    if (base) return (PUCHAR)base;
    /* Fallback: page-by-page scan guarded by MmIsAddressValid. */
    a = (ULONG64)p & ~0xFFFULL;
    for (i = 0; i < 0x1500; i++) {
        if (MmIsAddressValid((PVOID)a) && *(USHORT *)a == 0x5A4D) {
            ULONG pe = *(ULONG *)(a + 0x3C);
            if (pe < 0x1000 && MmIsAddressValid((PVOID)(a + pe)) && *(ULONG *)(a + pe) == 0x00004550 && *(ULONG *)(a + pe + 0x50) == 0x1450000)
                return (PUCHAR)a;
        }
        a -= 0x1000;
    }
    return NULL;
}

static int patch_call(ULONG rva, ULONG expect_rva, void *target) {
    UCHAR *site = g_nt + rva;
    LONG old, nw;
    if (site[0] != 0xE8) return 0;
    old = *(LONG *)(site + 1);
    if ((ULONG64)(site + 5 + old) != (ULONG64)(g_nt + expect_rva)) return -1;
    nw = (LONG)((ULONG64)target - (ULONG64)(site + 5));
    wp_write(site + 1, &nw, 4);
    return 1;
}

/* find a run of 0xCC padding bytes in ntoskrnl .text for trampolines (call rel32 range) */
static UCHAR *find_cave_from(ULONG from, ULONG need) {
    ULONG rva;
    ULONG run = 0, start = 0;
    for (rva = from; rva < 0x703000; rva++) {
        if (g_nt[rva] == 0xCC) {
            if (run == 0) start = rva;
            run++;
            if (run >= need) return g_nt + start;
        } else run = 0;
    }
    return NULL;
}
static UCHAR *find_cave(ULONG need) { return find_cave_from(0x201000, need); }
static ULONG find_func(const UCHAR *pat, ULONG plen) {
    ULONG rva;
    for (rva = 0x201000; rva + plen < 0x703000; rva++) if (memcmp(g_nt + rva, pat, plen) == 0) return rva;
    return 0;
}
static ULONG find_caller(ULONG func_rva, const UCHAR *pre, ULONG prelen) {
    ULONG found = 0, rva; int n = 0;
    if (!func_rva) return 0;
    for (rva = 0x201000; rva + 5 < 0x703000; rva++) {
        UCHAR *p = g_nt + rva;
        LONG d;
        if (p[0] != 0xE8) continue;
        d = *(LONG *)(p + 1);
        if ((ULONG64)(p + 5 + d) != (ULONG64)(g_nt + func_rva)) continue;
        if (pre && prelen && (rva < prelen || memcmp(p - prelen, pre, prelen) != 0)) continue;
        found = rva; n++;
    }
    return (n == 1) ? found : 0;
}
static ULONG find_site(const UCHAR *pat, ULONG plen, const UCHAR *pre, ULONG prelen, ULONG *out_func) {
    ULONG rva;
    for (rva = 0x201000; rva + plen < 0x703000; rva++) {
        if (memcmp(g_nt + rva, pat, plen) != 0) continue;
        {
            ULONG s = find_caller(rva, pre, prelen);
            if (s) { *out_func = rva; return s; }
        }
    }
    return 0;
}

/* ---- Zydis-based dynamic site location (build-independent patching) ---- */
static ZydisDecoder g_zdec;
static int g_zdec_ok = 0;
static void zp_zinit(void) {
    if (!g_zdec_ok && ZydisDecoderInit(&g_zdec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64) == ZYAN_STATUS_SUCCESS) g_zdec_ok = 1;
}
/* scan the ntoskrnl .text section for an exact byte signature; returns RVA or 0.
   (Only .text is scanned: at 1 GB RAM the kernel image is mapped with 4 KB pages and the
   padding gaps between sections are not backed -> a scan across the whole image faults.) */
static ULONG zp_sig(const UCHAR *sig, ULONG len) {
    ULONG start = 0x200000, end = 0x704000, rva;
    {
        ULONG pe = *(ULONG *)(g_nt + 0x3C);
        if (pe < 0x1000) {
            USHORT nsec = *(USHORT *)(g_nt + pe + 6);
            USHORT optsz = *(USHORT *)(g_nt + pe + 20);
            UCHAR *sh = g_nt + pe + 24 + optsz;
            USHORT i;
            for (i = 0; i < nsec && i < 64; i++, sh += 40) {
                if (sh[0] == '.' && sh[1] == 't' && sh[2] == 'e' && sh[3] == 'x' && sh[4] == 't') {
                    ULONG va = *(ULONG *)(sh + 12), vs = *(ULONG *)(sh + 8);
                    if (vs > 0x1000 && va < 0x8000000 && va + vs > va + 0x1000) { start = va; end = va + vs; }
                    break;
                }
            }
        }
    }
    if (len < 4 || len > end - start) return 0;
    for (rva = start; rva + len < end; rva++) {
        if ((rva & 0xFFF) == 0 && !MmIsAddressValid((PVOID)(g_nt + rva))) { rva += 0xFFE; continue; }
        if (g_nt[rva] == sig[0] && memcmp(g_nt + rva, sig, len) == 0) return rva;
    }
    return 0;
}
/* decode the instruction at g_nt+rva with Zydis; returns instruction length or 0 */
static int zp_dec(ULONG rva, ZydisDecodedInstruction *insn, ZydisDecodedOperand *ops) {
    zp_zinit();
    if (!g_zdec_ok || !g_nt) return 0;
    if (ZydisDecoderDecodeFull(&g_zdec, g_nt + rva, 16, insn, ops) != ZYAN_STATUS_SUCCESS) return 0;
    return (int)insn->length;
}
static void put_abs_jmp(UCHAR *p, ULONG64 target) {
    p[0] = 0x48; p[1] = 0xB8;
    memcpy(p + 2, &target, 8);
    p[10] = 0xFF; p[11] = 0xE0;
}

static WCHAR g_stat[512];
static int g_pos;
static void sa(const char *s) { while (*s && g_pos < 500) g_stat[g_pos++] = (WCHAR)(unsigned char)*s++; }
static void snum(int v) { char b[16]; int i = 0, neg = 0; if (v < 0) { neg = 1; v = -v; } if (!v) b[i++] = '0'; while (v > 0 && i < 15) { b[i++] = (char)('0' + v % 10); v /= 10; } if (neg) b[i++] = '-'; while (i > 0) { WCHAR c = (WCHAR)b[--i]; if (g_pos < 500) g_stat[g_pos++] = c; } }
static void shex(ULONG64 v) { char b[20]; int i = 0; sa("0x"); if (!v) { sa("0"); return; } while (v && i < 16) { int d = (int)(v & 15); b[i++] = (char)(d < 10 ? '0' + d : 'a' + d - 10); v >>= 4; } while (i > 0) { WCHAR c = (WCHAR)b[--i]; if (g_pos < 500) g_stat[g_pos++] = c; } }
static void write_status(void) {
    g_stat[g_pos] = 0;
    RtlWriteRegistryValue(RTL_REGISTRY_ABSOLUTE, L"\\Registry\\Machine\\SOFTWARE\\ZstdPoc", L"Status", REG_SZ, g_stat, (ULONG)((g_pos + 1) * sizeof(WCHAR)));
    RtlWriteRegistryValue(RTL_REGISTRY_ABSOLUTE, L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\zstdpoc", L"BootStatus", REG_SZ, g_stat, (ULONG)((g_pos + 1) * sizeof(WCHAR)));
}

static ULONG64 flush_ipi(ULONG64 arg) { UNREFERENCED_PARAMETER(arg); return 0; }

typedef struct { ULONG64 c_calls, c_bytes, c_err, d_calls, d_bytes, d_err, level, ntbase, pc_calls, fb_calls, fb_err, last_zerr, last_srcsize, last_src8, last_flags, ks_old, ks_now, ks_imm, trim_calls, trim_q, wt_on, ks_clamp, ks_chk, ws_pid, ws_old_min, ws_old_max, ws_flags_old, ks4, ext_nudge, ext_work, ext_avail, ext_call, ext_ret, iea0, iea1, iea2, iea3, iea_n, pfpart, p99c, p998, ep_n, ep_size, ep_idx, ep_e0, ep_e4; } ZP_STATS;
#define ZP_IOCTL_GET_STATS 0x222000
#define ZP_IOCTL_SET_WT 0x222004
#define ZP_IOCTL_WATCHDOG 0x222008
#define ZP_IOCTL_SET_MINWS 0x22200C
#define ZP_IOCTL_SET_TS 0x222010
#define ZP_IOCTL_SET_OC 0x222014
static volatile ULONG g_ws_pid = 0; static volatile ULONG64 g_ws_old_min = 0, g_ws_old_max = 0; static volatile ULONG g_ws_flags_old = 0;
static volatile LONG g_wd_countdown = 0;
static HANDLE g_wd_handle = NULL;
static VOID wd_thread(PVOID ctx) {
    UNREFERENCED_PARAMETER(ctx);
    for (;;) {
        LARGE_INTEGER iv;
        iv.QuadPart = -10000000LL; /* 1 s */
        KeDelayExecutionThread(KernelMode, FALSE, &iv);
        if (g_wd_countdown > 0) {
            if (InterlockedDecrement(&g_wd_countdown) == 0)
                KeBugCheckEx(0xDEAD0006, (ULONG64)g_trim_calls, (ULONG64)g_trim_q, (ULONG64)g_ks_old, 0);
        }
    }
}

static NTSTATUS zp_dispatch(PDEVICE_OBJECT dev, PIRP irp) {
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    NTSTATUS st = STATUS_SUCCESS;
    UNREFERENCED_PARAMETER(dev);
    if (0 && sp->MajorFunction == IRP_MJ_DEVICE_CONTROL && sp->Parameters.DeviceIoControl.IoControlCode == ZP_IOCTL_SET_OC &&
               sp->Parameters.DeviceIoControl.InputBufferLength >= sizeof(ULONG) && irp->AssociatedIrp.SystemBuffer) {
        ULONG en = *(ULONG *)irp->AssociatedIrp.SystemBuffer;
        g_oc_on = en ? 1 : 0;
        if (g_nt) {
            PVOID *parr = *(PVOID **)(g_nt + 0xE301C8);
            if (parr && parr[0]) {
                ULONG64 *lim = (ULONG64 *)((UCHAR *)parr[0] + 0x4C98);
                if (en) {
                    *lim = 0x7FFFFFFFFFFFULL;
                } else {
                    /* restore the stock accounting: RAM pages captured at boot + current pagefile pages */
                    ULONG64 nl = g_oc_old;
                    UCHAR *buf = (UCHAR *)ExAllocatePoolWithTag(NonPagedPool, 0x800, ZP_TAG);
                    if (buf) {
                        ULONG ret = 0;
                        if (NT_SUCCESS(ZwQuerySystemInformation(18, buf, 0x800, &ret))) {
                            ULONG off = 0; int n = 0;
                            while (off + 0x20 <= 0x800 && n < 16) {
                                ULONG next = *(ULONG *)(buf + off);
                                nl += *(ULONG *)(buf + off + 4);   /* TotalSize pages */
                                if (!next) break;
                                off += next; n++;
                            }
                        }
                        ExFreePoolWithTag(buf, ZP_TAG);
                    }
                    *lim = nl;
                }
            }
        }
        irp->IoStatus.Information = 0;
    } else if (sp->MajorFunction == IRP_MJ_DEVICE_CONTROL && sp->Parameters.DeviceIoControl.IoControlCode == ZP_IOCTL_SET_TS &&
               sp->Parameters.DeviceIoControl.InputBufferLength >= sizeof(ULONG) && irp->AssociatedIrp.SystemBuffer) {
        ULONG en = *(ULONG *)irp->AssociatedIrp.SystemBuffer;
        if (g_nt && g_ts_rva && g_ts_cave) {
            if (en) {
                UCHAR j4[5]; LONG rel = (LONG)((ULONG64)g_ts_cave - (ULONG64)(g_nt + g_ts_rva + 5));
                j4[0] = 0xE9; memcpy(j4 + 1, &rel, 4);
                wp_write(g_nt + g_ts_rva, j4, 5);
            } else {
                static const UCHAR orig[5] = {0x48, 0x89, 0x5C, 0x24, 0x10};
                wp_write(g_nt + g_ts_rva, orig, 5);
            }
        }
        irp->IoStatus.Information = 0;
    } else if (sp->MajorFunction == IRP_MJ_DEVICE_CONTROL && sp->Parameters.DeviceIoControl.IoControlCode == ZP_IOCTL_GET_STATS &&
        sp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(ZP_STATS) && irp->AssociatedIrp.SystemBuffer) {
        ZP_STATS *s = (ZP_STATS *)irp->AssociatedIrp.SystemBuffer;
        s->c_calls = (ULONG64)g_c_calls; s->c_bytes = (ULONG64)g_c_bytes; s->c_err = (ULONG64)g_c_err;
        s->d_calls = (ULONG64)g_d_calls; s->d_bytes = (ULONG64)g_d_bytes; s->d_err = (ULONG64)g_d_err;
        s->level = ZP_LEVEL; s->ntbase = (ULONG64)g_nt;
        s->pc_calls = (ULONG64)g_pc_calls; s->fb_calls = (ULONG64)g_fb_calls; s->fb_err = (ULONG64)g_fb_err;
        s->last_zerr = (ULONG64)g_d_last_zerr; s->last_srcsize = (ULONG64)g_d_last_srcsize; s->last_src8 = (ULONG64)g_d_last_src8; s->last_flags = (ULONG64)g_d_last_flags;
        s->ks_old = (ULONG64)g_ks_old;
        { UCHAR *psp = *(UCHAR **)(g_nt + 0xFC7EE0); UCHAR *smp = psp ? *(UCHAR **)(psp + 0x18) : NULL;
          s->ks_now = smp ? (ULONG64)*(ULONG *)(smp + 0x8B4) : 0; }
        s->ks_imm = (ULONG64)*(ULONG *)(g_nt + 0xA4549E);
        s->trim_calls = (ULONG64)g_trim_calls; s->trim_q = (ULONG64)g_trim_q; s->wt_on = 0;
        s->ks_clamp = (ULONG64)*(ULONG *)(g_nt + 0xA4565D); s->ks_chk = (ULONG64)*(ULONG *)(g_nt + 0x3E7E1F);
        s->ws_pid = (ULONG64)g_ws_pid; s->ws_old_min = g_ws_old_min; s->ws_old_max = g_ws_old_max;
        s->ws_flags_old = (ULONG64)g_ws_flags_old;
        s->ks4 = (ULONG64)g_nt[0x2BA760];
        s->ext_nudge = (ULONG64)g_ext_nudge; s->ext_work = (ULONG64)g_ext_work; s->ext_avail = (ULONG64)g_ext_avail; s->ext_call = (ULONG64)g_ext_call; s->ext_ret = (ULONG64)g_ext_ret; s->iea0=(ULONG64)g_iea0; s->iea1=(ULONG64)g_iea1; s->iea2=(ULONG64)g_iea2; s->iea3=(ULONG64)g_iea3; s->iea_n=(ULONG64)g_iea_n; s->pfpart=(ULONG64)g_pf_part;
        if (g_pf_part) { s->p99c = (ULONG64)*(LONG *)((UCHAR *)g_pf_part + 0x99c); s->p998 = (ULONG64)*(LONG *)((UCHAR *)g_pf_part + 0x998); }
        if (g_pf_part) {
            UCHAR *e0 = *(UCHAR **)((UCHAR *)g_pf_part + 0x4860);
            s->ep_size = (ULONG64)g_attempt_ret;   /* direct MiAttemptPageFileExtension return */
            s->ep_idx  = (ULONG64)e0;                                  /* entry ptr */
            if (e0) { s->ep_size = *(ULONG *)e0; s->ep_e0 = *(ULONG *)(e0 + 0xc); s->ep_e4 = *(ULONG *)(e0 + 0x14); }   /* [entry], [entry+0xc], [entry+0x14] */
        }
        s->ep_n=(ULONG64)g_ep_n;
        irp->IoStatus.Information = sizeof(ZP_STATS);
    } else if (sp->MajorFunction == IRP_MJ_DEVICE_CONTROL && sp->Parameters.DeviceIoControl.IoControlCode == ZP_IOCTL_WATCHDOG &&
               sp->Parameters.DeviceIoControl.InputBufferLength >= sizeof(ULONG) && irp->AssociatedIrp.SystemBuffer) {
        ULONG secs = *(ULONG *)irp->AssociatedIrp.SystemBuffer;
        if (secs) {
            g_wd_countdown = (LONG)secs;
            if (!g_wd_handle) PsCreateSystemThread(&g_wd_handle, THREAD_ALL_ACCESS, NULL, NULL, NULL, wd_thread, NULL);
        } else g_wd_countdown = 0;
        irp->IoStatus.Information = 0;
    } else if (sp->MajorFunction == IRP_MJ_DEVICE_CONTROL && sp->Parameters.DeviceIoControl.IoControlCode == ZP_IOCTL_SET_MINWS &&
               sp->Parameters.DeviceIoControl.InputBufferLength >= sizeof(ULONG) && irp->AssociatedIrp.SystemBuffer) {
        ULONG pid = *(ULONG *)irp->AssociatedIrp.SystemBuffer;
        PEPROCESS proc = NULL;
        if (NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &proc)) && proc) {
            ULONG64 *pmin = (ULONG64 *)((UCHAR *)proc + 0x470);
            ULONG64 *pmax = (ULONG64 *)((UCHAR *)proc + 0x478);
            g_ws_old_min = *pmin; g_ws_old_max = *pmax;
            *pmin = 0x40000;              /* 1 GB in pages: hard floor for WS trimming */
            if (*pmax < 0x100000) *pmax = 0x100000;
            g_ws_pid = pid;
            ObDereferenceObject(proc);
        }
        irp->IoStatus.Information = 0;
    } else {
        irp->IoStatus.Information = 0;
        if (sp->MajorFunction == IRP_MJ_DEVICE_CONTROL) st = STATUS_INVALID_DEVICE_REQUEST;
    }
    irp->IoStatus.Status = st;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return st;
}


/* ---- Method B: pagefile auto-extension under overcommit ----
   With the commit limit raised to 0x7FFFFFFFFFFF (overcommit), MiChargeCommit never gets near
   MiExtendPageFilesIfNecessary, so a system-managed pagefile would never grow on its own.
   This thread watches the pagefile free space (ZwQuerySystemInformation SystemPagefileInformation)
   and asks the kernel to extend it (MiIssuePageExtendRequest, signature-located) when it runs low. */
static ULONG g_ext_rva = 0;
static int g_ext_hook = 0;
static volatile LONG g_pf_ext_count = 0;
static volatile LONG g_pf_cool = 0;
static VOID pfmon_thread(PVOID ctx) {
    UNREFERENCED_PARAMETER(ctx);
    for (;;) {
        LARGE_INTEGER iv;
        iv.QuadPart = -20000000LL;   /* 2 s */
        KeDelayExecutionThread(KernelMode, FALSE, &iv);
        if (g_pf_cool > 0) { InterlockedDecrement(&g_pf_cool); continue; }
        if (!g_nt || !g_ext_rva || !g_pf_part) continue;
        {
            UCHAR *buf = (UCHAR *)ExAllocatePoolWithTag(NonPagedPool, 0x800, ZP_TAG);
            ULONG ret = 0;
            if (!buf) continue;
            if (NT_SUCCESS(ZwQuerySystemInformation(18 /*SystemPagefileInformation*/, buf, 0x800, &ret))) {
                ULONG off = 0; int n = 0, need = 0;
                while (off + 0x20 <= 0x800 && n < 16) {
                    ULONG next = *(ULONG *)(buf + off);
                    ULONG total = *(ULONG *)(buf + off + 4);
                    ULONG inuse = *(ULONG *)(buf + off + 8);
                    if (total > inuse && (total - inuse) < 0x8000) need = 1;   /* < 128 MB free in this pagefile */
                    if (!next) break;
                    off += next; n++;
                }
                if (need && g_pf_ext_count < 32) {
                    typedef NTSTATUS (*ext_t)(PVOID, ULONG64, ULONG, ULONG);
                    ((ext_t)(g_nt + g_ext_rva))(g_pf_part, 0x40000ULL, 2, 0);   /* +1 GB (0x40000 pages) */
                    InterlockedIncrement(&g_pf_ext_count);
                    g_pf_cool = 5;   /* at most one extension per ~10 s */
                }
            }
            ExFreePoolWithTag(buf, ZP_TAG);
        }
    }
}

/* ---- event-driven pagefile extension (same shape as the old wt hook) ----
   Hook the call MiChargeCommit makes to MiExtendPageFilesIfNecessary: with overcommit the commit
   limit is 0x7FFFFFFFFFFF so that call never extends anything. Our stub runs ext_nudge() first
   (queues a work item), then the original MiExtendPageFilesIfNecessary. The worker checks
   available physical pages (SystemPerformanceInformation.AvailablePages) and, when low,
   calls MiIssuePageExtendRequest(part, +1 GB, 2, 0) - rate limited to one per ~10 s. */
static WORK_QUEUE_ITEM g_ext_wqi;
static volatile LONG g_ext_pending = 0;
static volatile LONG64 g_ext_count = 0;
static volatile ULONG64 g_ext_last = 0;
static VOID ext_worker(PVOID ctx) {
    UNREFERENCED_PARAMETER(ctx);
    InterlockedExchange(&g_ext_pending, 0);
    InterlockedIncrement64(&g_ext_work);
    if (!g_nt || !g_ext_rva || !g_pf_part) return;
    {
        UCHAR buf[0x400];
        ULONG ret = 0;
        memset(buf, 0, sizeof(buf));
        if (NT_SUCCESS(ZwQuerySystemInformation(2 /*SystemPerformanceInformation*/, buf, sizeof(buf), &ret))) {
            ULONG avail = *(ULONG *)(buf + 0x2C);   /* AvailablePages */
            g_ext_avail = (LONG64)avail;
            {
                int need_ext = 0;
                if (g_oc_on && g_pf_part) {   /* stock trigger (MiExtendPageFilesIfNecessary): new_commit >= limit - min(limit/10, 0x10000) */
                    ULONG64 cb = g_oc_old;
                    UCHAR *e0c = *(UCHAR **)((UCHAR *)g_pf_part + 0x4860);
                    ULONG64 committed = *(volatile ULONG64 *)((UCHAR *)g_pf_part + 0x4b40);
                    ULONG64 th;
                    if (e0c) cb += *(ULONG *)e0c;
                    th = cb / 10ULL; if (th > 0x10000ULL) th = 0x10000ULL;
                    if (committed + th >= cb) need_ext = 1;
                }
            if (need_ext) {
                ULONG64 now = KeQueryUnbiasedInterruptTime();
                if (g_ext_count < 64 && (now - g_ext_last) >= 100000000ULL) {   /* >= 10 s apart */
                    if (g_pf_part) g_pre228 = *(ULONG64 *)((UCHAR *)g_pf_part + 0x228);
                    if (g_pf_part) {
                        UCHAR *e0 = *(UCHAR **)((UCHAR *)g_pf_part + 0x4860);
                        if (e0) {
                            static UCHAR reqbuf[0x58];
                            typedef BOOLEAN (*acq_t)(PVOID);
                            typedef VOID (*rel_t)(PVOID);
                            PVOID rdp = (UCHAR *)g_pf_part + 0x3e8;
                            memset(reqbuf, 0, sizeof(reqbuf));
                            reqbuf[0x4f] = 0x20;
                            g_ent_before = (LONG64)*(ULONG *)e0;
                            g_lim_before = *(volatile ULONG64 *)((UCHAR *)g_pf_part + 0x4c98);
                            if (((acq_t)(g_nt + 0x282980))(rdp)) {   /* ExAcquireRundownProtection(part+0x3e8) */
                                {   /* stock formula: size = limit + min(limit/10, 0x40000) - committed */
                                    ULONG64 b2 = g_oc_old + (ULONG64)*(ULONG *)e0;
                                    ULONG64 cm2 = *(volatile ULONG64 *)((UCHAR *)g_pf_part + 0x4b40);
                                    ULONG64 cap = b2 / 10; if (cap > 0x40000ULL) cap = 0x40000ULL;
                                    ULONG64 sz = (b2 + cap > cm2) ? (b2 + cap - cm2) : 0x2f000ULL;   /* stock: base + min(base/10,0x40000) - committed */
                                    if (sz < 0x4000ULL) sz = 0x4000ULL;
                                    g_attempt_ret = (LONG64)((LONG (*)(PVOID, PVOID, ULONG64))(g_nt + 0x806b1c))(reqbuf, e0, sz);
                                }
                                ((rel_t)(g_nt + 0x24fb50))(rdp);       /* ExReleaseRundownProtection */
                            }
                            g_ent_after = (LONG64)*(ULONG *)e0;
                            g_lim_after = *(volatile ULONG64 *)((UCHAR *)g_pf_part + 0x4c98);
                        }
                    }
                    if (g_pf_part) g_post228 = *(ULONG64 *)((UCHAR *)g_pf_part + 0x228);
                    if (g_pf_part) g_ep_e0 = *(ULONG64 *)((UCHAR *)g_pf_part + 0x1f8);
                    if (g_pf_part) g_ep_e4 = *(ULONG64 *)((UCHAR *)g_pf_part + 0x200);
                    if (g_oc_on && g_pf_part) *(volatile ULONG64 *)((UCHAR *)g_pf_part + 0x4c98) = 0x7FFFFFFFFFFFULL;   /* re-apply overcommit right after the extension (overcommit mode only) */
                    InterlockedIncrement64(&g_ext_call);
                    g_ext_last = now;
                    InterlockedIncrement64(&g_ext_count);
                }
            }
            }
        }
    }
}
static VOID ext_nudge(PVOID part, ULONG64 nc, ULONG64 lim) {
    UNREFERENCED_PARAMETER(nc); UNREFERENCED_PARAMETER(lim);
    InterlockedIncrement64(&g_ext_nudge);
    if (part && !g_pf_part) g_pf_part = part;
    if (InterlockedCompareExchange(&g_ext_pending, 1, 0) == 0) ExQueueWorkItem(&g_ext_wqi, DelayedWorkQueue);
}

/* ---- dynamic size parameters (install script writes them under the service's Parameters key) ---- */
static ULONG g_store_cap_mb = 0x20000;     /* per-process keyed store size, MB (default 128 GB) */
static ULONG g_vspf_cap_pages = 0x400000;  /* Virtual Store Paging File cap, pages (default 16 GB) */
static VOID zp_read_params(VOID) {
    RTL_QUERY_REGISTRY_TABLE tab[3];
    memset(tab, 0, sizeof(tab));
    tab[0].Flags = RTL_QUERY_REGISTRY_DIRECT; tab[0].Name = L"StoreCapMB";
    tab[0].EntryContext = &g_store_cap_mb; tab[0].DefaultType = REG_DWORD; tab[0].DefaultData = &g_store_cap_mb; tab[0].DefaultLength = sizeof(ULONG);
    tab[1].Flags = RTL_QUERY_REGISTRY_DIRECT; tab[1].Name = L"VspfCapPages";
    tab[1].EntryContext = &g_vspf_cap_pages; tab[1].DefaultType = REG_DWORD; tab[1].DefaultData = &g_vspf_cap_pages; tab[1].DefaultLength = sizeof(ULONG);
    RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\zstdpoc\\Parameters", tab, NULL, NULL);
    if (g_store_cap_mb < 0x100 || g_store_cap_mb > 0x100000) g_store_cap_mb = 0x20000;   /* clamp 256 MB .. 1 TB */
    if (g_vspf_cap_pages < 0x40000 || g_vspf_cap_pages > 0xFFFFFFFE) g_vspf_cap_pages = 0x400000;  /* clamp 1 GB .. 16 TB */
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    int i, r1, r2, r3, r4, r5, r6, r7, r8;
    UNREFERENCED_PARAMETER(RegistryPath);
    g_pos = 0;
    RtlWriteRegistryValue(RTL_REGISTRY_ABSOLUTE, L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\zstdpoc", L"BootStatus", REG_SZ, L"enter", 12);
    KeInitializeSpinLock(&g_lock);
    ExInitializeWorkItem(&g_ext_wqi, ext_worker, NULL);
    g_nt = find_nt();
    if (!g_nt) { sa("ntbase=NOTFOUND"); write_status(); return STATUS_UNSUCCESSFUL; }
    sa("ntbase="); shex((ULONG64)g_nt);
    zp_read_params();
    for (i = 0; i < ZP_SLOTS; i++) {
        g_cctx[i] = ZSTD_createCCtx_advanced(g_cmem);
        g_dctx[i] = ZSTD_createDCtx_advanced(g_cmem);
        g_cbusy[i] = 0; g_dbusy[i] = 0;
    }
    sa(" cctx="); shex((ULONG64)g_cctx[0]);

    /* format-0 (LZ4) call sites -> cave trampolines -> zstd wrappers */
    {
        UCHAR *cave = find_cave(64);
        sa(" cave="); shex((ULONG64)cave);
        if (cave) {
            UCHAR tbuf[64];
            memset(tbuf, 0xCC, sizeof(tbuf));
            put_abs_jmp(tbuf + 0, (ULONG64)&ZcCompress0);    /* LZ4_compress_fast_extState_fastReset */
            put_abs_jmp(tbuf + 16, (ULONG64)&ZcCompressP);   /* RtlLz4CompressDictPrefix */
            put_abs_jmp(tbuf + 32, (ULONG64)&ZcDecompress0); /* RtlLz4Decompress */
            put_abs_jmp(tbuf + 48, (ULONG64)&ZcDecompressP); /* RtlLz4DecompressDictPrefix */
            wp_write(cave, tbuf, sizeof(tbuf));
            static const UCHAR p_fast[] = {0x48,0x8b,0xc4,0x44,0x89,0x48,0x20,0x4c,0x89,0x40,0x18,0x48,0x89,0x50,0x10,0x48,0x89,0x48,0x08};
            static const UCHAR p_dictc[] = {0x48,0x89,0x5c,0x24,0x08,0x57,0x48,0x83,0xec,0x30,0x8b,0x82,0x28,0x40,0x00,0x00,0x49,0x8b,0xd8};
            static const UCHAR p_dec[] = {0x48,0x89,0x5c,0x24,0x10,0x4c,0x89,0x44,0x24,0x18,0x48,0x89,0x4c,0x24,0x08,0x55,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56};
            static const UCHAR p_dictd[] = {0x48,0x83,0xec,0x38,0x49,0x8b,0xc0,0x44,0x8b,0xc2,0x48,0x8b,0xd0,0xe8};
            static const UCHAR pre_fast[] = {0x48,0x8b,0xd6,0x44,0x89,0x4c,0x24,0x20};
            static const UCHAR pre_dec[] = {0x48,0x89,0x44,0x24,0x20};
            static const UCHAR pre_dictc[] = {0x48,0x89,0x6c,0x24,0x20};
            static const UCHAR pre_dictd[] = {0x48,0x89,0x44,0x24,0x30};
            ULONG ff = 0, fc = 0, fd = 0, fq = 0;
            ULONG sf = find_site(p_fast, sizeof(p_fast), pre_fast, sizeof(pre_fast), &ff);
            ULONG sc = find_site(p_dictc, sizeof(p_dictc), pre_dictc, sizeof(pre_dictc), &fc);
            ULONG sd = 0;
            ULONG sq = find_site(p_dictd, sizeof(p_dictd), pre_dictd, sizeof(pre_dictd), &fq);
            /* the non-prefix LZ4 decompress call sits 12 bytes after the dict-prefix call: jmp +0x0a; mov [rsp+20h],rax; call */
            if (sq) {
                UCHAR *q = g_nt + sq;
                if (q[5] == 0xEB && q[6] == 0x0A && q[7] == 0x48 && q[8] == 0x89 && q[9] == 0x44 && q[10] == 0x24 && q[11] == 0x20 && q[12] == 0xE8) {
                    LONG d = *(LONG *)(q + 13);
                    fd = (ULONG)((ULONG64)(q + 17 + d) - (ULONG64)g_nt);
                    sd = sq + 12;
                }
            }
            sa(" f="); shex(sf); sa("/"); shex(sc); sa("/"); shex(sd); sa("/"); shex(sq);
#ifdef ZP_OC_ONLY
            r1 = r2 = r3 = r4 = 0; /* overcommit-only build: leave LZ4 codec untouched */
#else
            r1 = (ff && sf) ? patch_call(sf, ff, cave + 0) : -3;
            r2 = (fc && sc) ? patch_call(sc, fc, cave + 16) : -3;
            r3 = (fd && sd) ? patch_call(sd, fd, cave + 32) : -3;
            r4 = (fq && sq) ? patch_call(sq, fq, cave + 48) : -3;
#endif
            r6 = 0;   /* wt hook removed: user-mode side handles reclaim nudges */
            r7 = 0;   /* SSI logging hook removed (debug only) */
            sa(" ssi="); snum(r7);
            sa(" p="); snum(r1); snum(r2); snum(r3); snum(r4); sa(" wt="); snum(r6);
        } else {
            sa(" NO_CAVE"); r1 = r2 = r3 = r4 = -2;
        }
    }
    /* overcommit PoC: raise the system partition's commit limit to a huge value (field +0x4C98 of the partition) */
    r5 = 0;
    {
        PVOID *parr = *(PVOID **)(g_nt + 0xE301C8);
        if (parr) {
            PVOID part = parr[0];
            if (part) {
                ULONG64 *lim = (ULONG64 *)((UCHAR *)part + 0x4C98);
                g_oc_old = *lim;             /* oc0: keep the real commit limit (no overcommit) */
                g_pf_part = part;
                r5 = 0;
            }
        }
    }
    sa(" oc="); snum(r5); sa(" old="); shex(g_oc_old);
    /* lift the per-process keyed-store cap: SmPartition field +0x8B4 = size in MB
       (SmpKeyedStoreCreate -> SmpDirtyStoreCreate: count = min(MB*8, 0x40000) regions x 0x20000)
       => 0x8000 MB = 0x40000 regions = 32 GB, the maximum the formula allows.
       Also patch SmpKeyedStoreCreate's fallback default 0x400 MB -> 0x8000 MB (used when +0x8B4 == 0). */
    r8 = 0;
    {
        UCHAR *psp = *(UCHAR **)(g_nt + 0xFC7EE0);      /* PspSystemPartition */
        if (psp) {
            UCHAR *smp = *(UCHAR **)(psp + 0x18);        /* SM_PARTITION */
            if (smp) {
                g_ks_old = *(ULONG *)(smp + 0x8B4);
                *(ULONG *)(smp + 0x8B4) = g_store_cap_mb;   /* dynamic: StoreCapMB (default 131072 MB = 128 GB) */
                r8 = 1;
            }
        }
        /* (ks fallback-default patch 0xA4549E removed: unused because +0x8B4 is always set) */
        /* SmpDirtyStoreCreate clamp: mov ecx,0x40000 -> 0x100000 (signature + Zydis; fallback RVA 0xA4565C) */
        {
            static const UCHAR s_clamp[] = {0xb9,0x00,0x00,0x04,0x00,0x48,0x3b,0xc1,0x48,0x0f,0x43,0xc1,0x45,0x33,0xc9};
            ULONG r = zp_sig(s_clamp, sizeof(s_clamp)); if (!r) r = 0xA4565C;
            ZydisDecodedInstruction ins; ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
            if (zp_dec(r, &ins, ops) == 5 && ins.mnemonic == ZYDIS_MNEMONIC_MOV && *(ULONG *)(g_nt + r + 1) == 0x40000) {
                ULONG nv = g_store_cap_mb * 8; if (nv > 0x0FFFFFFF) nv = 0x0FFFFFFF;   /* count clamp = StoreCapMB * 8 regions */
                wp_write(g_nt + r + 1, &nv, 4);
                r8 += 4;
            }
        }
        /* SmStStart count validation: cmp eax,0x3ffff -> 0x0FFFFFFE (signature + Zydis; fallback RVA 0x3E7E1C) */
        {
            static const UCHAR s_cmp[] = {0xff,0xc8,0x3d,0xff,0xff,0x03,0x00,0x77,0x30,0x41,0x8b,0x57,0x08};
            ULONG r = zp_sig(s_cmp, sizeof(s_cmp)); if (!r) r = 0x3E7E1C;
            ZydisDecodedInstruction ins; ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
            if (zp_dec(r + 2, &ins, ops) == 5 && ins.mnemonic == ZYDIS_MNEMONIC_CMP && *(ULONG *)(g_nt + r + 3) == 0x3FFFF) {
                ULONG nv = g_store_cap_mb * 8; if (nv > 0x0FFFFFFF) nv = 0x0FFFFFFF; nv -= 1;   /* count-1 <= clamp-1 */
                wp_write(g_nt + r + 3, &nv, 4);
                r8 += 8;
            }
        }
        /* raise the Virtual Store Paging File (store pagefile) cap:
           MiStoreExtendVirtualPagefile @0x4F6B88: mov 0x41c8(%rcx),%rax (physical pages -> round up to 3 GB)
           -> mov eax,0x400000 (4M pages = 16 GB) ; nop ; nop  => cap = min(16 GB, [part+0x4bc]=0xFFFFFFFE) */
        {
            static const UCHAR s_vspf[] = {0x48,0x8b,0x81,0xc8,0x41,0x00,0x00,0x8b,0x91,0xbc,0x04,0x00,0x00,0x48,0x05,0xff,0xff,0x03,0x00,0x48,0x25};
            ULONG r = zp_sig(s_vspf, sizeof(s_vspf)); if (!r) r = 0x4F6B88;
            ZydisDecodedInstruction ins; ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
            if (zp_dec(r, &ins, ops) == 7 && ins.mnemonic == ZYDIS_MNEMONIC_MOV) {
                UCHAR nv[7] = { 0xB8, (UCHAR)(g_vspf_cap_pages), (UCHAR)(g_vspf_cap_pages >> 8), (UCHAR)(g_vspf_cap_pages >> 16), (UCHAR)(g_vspf_cap_pages >> 24), 0x90, 0x90 };
                wp_write(g_nt + r, nv, 7);
                r8 += 32;
            }
        }
#ifndef ZP_NO_TRIMSKIP
        /* keep the Memory Compression process WS from being trimmed/emptied:
           MiTrimOrAgeWorkingSet (0x2BA760): if MMSUPPORT[0x1fc] (= EPROCESS+0x5fc Flags3) & 0x40000000 (MemoryCompressionProcess) -> return 0 */
        {
            static const UCHAR s_trim[] = {0x48,0x89,0x5c,0x24,0x10,0x55,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41,0x57,0x48,0x83,0xec,0x40,0x8b,0x99,0xb8,0x00,0x00,0x00};
            ULONG r_ts = zp_sig(s_trim, sizeof(s_trim)); if (!r_ts) r_ts = 0x2BA760;
            UCHAR *cave4 = find_cave_from(0x6CF2F7, 48);
            g_ts_rva = r_ts; g_ts_cave = cave4;
            if (cave4) {
                UCHAR s4[48]; int q = 0;
                ULONG64 back = (ULONG64)(g_nt + r_ts + 5);
                s4[q++] = 0x8B; s4[q++] = 0x81; s4[q++] = 0xFC; s4[q++] = 0x01; s4[q++] = 0x00; s4[q++] = 0x00; /* mov eax,[rcx+0x1fc] */
                s4[q++] = 0xA9; s4[q++] = 0x00; s4[q++] = 0x00; s4[q++] = 0x00; s4[q++] = 0x40;                  /* test eax,0x40000000 */
                s4[q++] = 0x75; s4[q++] = 0x11;                                                                    /* jnz skip */
                s4[q++] = 0x48; s4[q++] = 0x89; s4[q++] = 0x5C; s4[q++] = 0x24; s4[q++] = 0x10;                  /* mov [rsp+0x10],rbx */
                s4[q++] = 0x48; s4[q++] = 0xB8; memcpy(s4 + q, &back, 8); q += 8;                                 /* mov rax, back */
                s4[q++] = 0xFF; s4[q++] = 0xE0;                                                                    /* jmp rax */
                s4[q++] = 0x33; s4[q++] = 0xC0;                                                                    /* xor eax,eax */
                s4[q++] = 0xC3;                                                                                    /* ret */
                wp_write(cave4, s4, (SIZE_T)q);
                {
                    ZydisDecodedInstruction ti; ZydisDecodedOperand tops[ZYDIS_MAX_OPERAND_COUNT];
                    if (zp_dec(r_ts, &ti, tops) == 5 && ti.mnemonic == ZYDIS_MNEMONIC_MOV) {
                        UCHAR j4[5]; LONG rel = (LONG)((ULONG64)cave4 - (ULONG64)(g_nt + r_ts + 5));
                        j4[0] = 0xE9; memcpy(j4 + 1, &rel, 4);
                        wp_write(g_nt + r_ts, j4, 5);
                        r8 += 16;
                    }
                }
            }
        }
#endif
    }
    /* locate MiIssuePageExtendRequest (Method B: direct pagefile extension request) */
    {
        static const UCHAR s_ext[] = {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x10,0x55,0x57,0x41,0x54,0x41,0x56,0x41,0x57,0x48,0x8d,0x6c,0x24,0xc9,0x48,0x81,0xec,0x90,0x00,0x00,0x00,0x48,0x8b};
        ULONG r = zp_sig(s_ext, sizeof(s_ext));
        if (r) {
            ZydisDecodedInstruction ei; ZydisDecodedOperand eops[ZYDIS_MAX_OPERAND_COUNT];
            if (zp_dec(r, &ei, eops) == 5 && ei.mnemonic == ZYDIS_MNEMONIC_MOV) g_ext_rva = r;
        }
    }
    /* event-driven pagefile extension: hook MiChargeCommit's call to MiExtendPageFilesIfNecessary */
    {
        static const UCHAR s_cc[] = {0x48,0x8b,0xbe,0x98,0x4c,0x00,0x00,0x48,0x8b,0xd5,0x4c,0x8b,0xc7,0x48,0x8b,0xce,0xe8};
        ULONG r = zp_sig(s_cc, sizeof(s_cc));
        if (0 && r && g_ext_rva) {   /* oc0: event-driven extension hook disabled */
            ULONG site = r + 16;   /* the 17-byte signature ends with the E8 opcode */
            UCHAR *cave = g_ts_cave ? find_cave_from((ULONG)(g_ts_cave - g_nt) + 48, 64) : NULL;
            if (cave && g_nt[site] == 0xE8) {
                LONG rel0 = *(LONG *)(g_nt + site + 1);
                ULONG tgt = (ULONG)((ULONG64)(g_nt + site + 5) + rel0 - (ULONG64)g_nt);
                if (tgt == 0x4727A4) {
                    UCHAR s5[64]; int q = 0;
                    ULONG64 fn = (ULONG64)&ext_nudge, back = (ULONG64)(g_nt + tgt);
                    s5[q++] = 0x51; s5[q++] = 0x52; s5[q++] = 0x41; s5[q++] = 0x50; s5[q++] = 0x41; s5[q++] = 0x51; s5[q++] = 0x41; s5[q++] = 0x52; s5[q++] = 0x41; s5[q++] = 0x53;
                    s5[q++] = 0x48; s5[q++] = 0x83; s5[q++] = 0xEC; s5[q++] = 0x20;
                    s5[q++] = 0x48; s5[q++] = 0xB8; memcpy(s5 + q, &fn, 8); q += 8;
                    s5[q++] = 0xFF; s5[q++] = 0xD0;
                    s5[q++] = 0x48; s5[q++] = 0x83; s5[q++] = 0xC4; s5[q++] = 0x20;
                    s5[q++] = 0x41; s5[q++] = 0x5B; s5[q++] = 0x41; s5[q++] = 0x5A; s5[q++] = 0x41; s5[q++] = 0x59; s5[q++] = 0x41; s5[q++] = 0x58;
                    s5[q++] = 0x5A; s5[q++] = 0x59;
                    s5[q++] = 0x48; s5[q++] = 0xB8; memcpy(s5 + q, &back, 8); q += 8;
                    s5[q++] = 0xFF; s5[q++] = 0xE0;
                    wp_write(cave, s5, (SIZE_T)q);
                    g_ext_cave = cave;
                    g_ext_hook = patch_call(site, tgt, cave);
                }
            }
        }
    }
    /* record the real arguments of system-initiated MiIssuePageExtendRequest calls */
    if (g_ext_rva && g_ext_cave && g_nt[g_ext_rva] == 0x48 && g_nt[g_ext_rva+1] == 0x89 && g_nt[g_ext_rva+2] == 0x5C && g_nt[g_ext_rva+3] == 0x24 && g_nt[g_ext_rva+4] == 0x08) {
        UCHAR *c2 = find_cave_from((ULONG)(g_ext_cave - g_nt) + 64, 64);
        if (c2) {
            g_rec_cave = c2;
            UCHAR r5[64]; int q = 0;
            ULONG64 fn = (ULONG64)&ext_rec, bk = (ULONG64)(g_nt + g_ext_rva + 5);
            r5[q++] = 0x51; r5[q++] = 0x52; r5[q++] = 0x41; r5[q++] = 0x50; r5[q++] = 0x41; r5[q++] = 0x51;
            r5[q++] = 0x48; r5[q++] = 0x83; r5[q++] = 0xEC; r5[q++] = 0x28;
            r5[q++] = 0x48; r5[q++] = 0xB8; memcpy(r5 + q, &fn, 8); q += 8;
            r5[q++] = 0xFF; r5[q++] = 0xD0;
            r5[q++] = 0x48; r5[q++] = 0x83; r5[q++] = 0xC4; r5[q++] = 0x28;
            r5[q++] = 0x41; r5[q++] = 0x59; r5[q++] = 0x41; r5[q++] = 0x58; r5[q++] = 0x5A; r5[q++] = 0x59;
            r5[q++] = 0x48; r5[q++] = 0x89; r5[q++] = 0x5C; r5[q++] = 0x24; r5[q++] = 0x08;
            r5[q++] = 0x48; r5[q++] = 0xB8; memcpy(r5 + q, &bk, 8); q += 8;
            r5[q++] = 0xFF; r5[q++] = 0xE0;
            wp_write(c2, r5, (SIZE_T)q);
            { UCHAR j[5]; LONG rel = (LONG)((ULONG64)c2 - (ULONG64)(g_nt + g_ext_rva + 5)); j[0] = 0xE9; memcpy(j + 1, &rel, 4); wp_write(g_nt + g_ext_rva, j, 5); }
        }
    }
    /* record MiExtendPagingFiles (0x807ec8) entries: request size/idx + pagefile entry fields */
    if (g_rec_cave && g_nt[0x807EC8] == 0x48 && g_nt[0x807EC9] == 0x89 && g_nt[0x807ECA] == 0x5C && g_nt[0x807ECB] == 0x24 && g_nt[0x807ECC] == 0x08) {
        UCHAR *c3 = find_cave_from((ULONG)(g_rec_cave - g_nt) + 64, 64);
        if (c3) {
            UCHAR r5[64]; int q = 0;
            ULONG64 fn = (ULONG64)&extp_rec, bk = (ULONG64)(g_nt + 0x807EC8 + 5);
            r5[q++] = 0x51; r5[q++] = 0x52; r5[q++] = 0x41; r5[q++] = 0x50; r5[q++] = 0x41; r5[q++] = 0x51; r5[q++] = 0x41; r5[q++] = 0x52; r5[q++] = 0x41; r5[q++] = 0x53;
            r5[q++] = 0x48; r5[q++] = 0x83; r5[q++] = 0xEC; r5[q++] = 0x28;
            r5[q++] = 0x48; r5[q++] = 0xB8; memcpy(r5 + q, &fn, 8); q += 8;
            r5[q++] = 0xFF; r5[q++] = 0xD0;
            r5[q++] = 0x48; r5[q++] = 0x83; r5[q++] = 0xC4; r5[q++] = 0x28;
            r5[q++] = 0x41; r5[q++] = 0x5B; r5[q++] = 0x41; r5[q++] = 0x5A; r5[q++] = 0x41; r5[q++] = 0x59; r5[q++] = 0x41; r5[q++] = 0x58; r5[q++] = 0x5A; r5[q++] = 0x59;
            r5[q++] = 0x48; r5[q++] = 0x89; r5[q++] = 0x5C; r5[q++] = 0x24; r5[q++] = 0x08;
            r5[q++] = 0x48; r5[q++] = 0xB8; memcpy(r5 + q, &bk, 8); q += 8;
            r5[q++] = 0xFF; r5[q++] = 0xE0;
            wp_write(c3, r5, (SIZE_T)q);
            { UCHAR j[5]; LONG rel = (LONG)((ULONG64)c3 - (ULONG64)(g_nt + 0x807EC8 + 5)); j[0] = 0xE9; memcpy(j + 1, &rel, 4); wp_write(g_nt + 0x807EC8, j, 5); }
        }
    }
    /* overcommit made MiOkToShrinkPageFiles always say "ok to shrink" (0.8*limit huge) -> the kernel
       contracts the extended pagefile back. Replace the shrink decision with a physical-memory one:
       shrink only when available physical pages are plentiful (ok_to_shrink). */
    if (g_nt[0x47EE5C] == 0x48 && g_nt[0x47EE5D] == 0xB8) {
        UCHAR *c3 = g_rec_cave;   /* reuse the recorder cave (undo the recorder hook on MiIssuePageExtendRequest) */
        if (c3) {
            UCHAR o5[5] = {0x48, 0x89, 0x5C, 0x24, 0x08};
            wp_write(g_nt + g_ext_rva, o5, 5);   /* restore MiIssuePageExtendRequest entry */
            /* shared cave layout (64 bytes): thunk1 @0 (ok_to_shrink), thunk2 @15 (my_commit_limit), common @30.
               common saves/restores the volatile regs the kernel callers rely on (rcx,rdx,r8,r9,r10,r11). */
            UCHAR *cm = c3 + 30;
            UCHAR r5[64]; int q;
            { ULONG64 fn = (ULONG64)&ok_to_shrink; LONG rel = (LONG)((ULONG64)cm - (ULONG64)(c3 + 15));
              q = 0;
              r5[q++] = 0x48; r5[q++] = 0xB8; memcpy(r5 + q, &fn, 8); q += 8;   /* mov rax, ok_to_shrink */
              r5[q++] = 0xE9; memcpy(r5 + q, &rel, 4); q += 4;                  /* jmp common */
              wp_write(c3, r5, (SIZE_T)q);
            }
            { ULONG64 fn = (ULONG64)&my_commit_limit; LONG rel = (LONG)((ULONG64)cm - (ULONG64)(c3 + 30));
              q = 0;
              r5[q++] = 0x48; r5[q++] = 0xB8; memcpy(r5 + q, &fn, 8); q += 8;   /* mov rax, my_commit_limit */
              r5[q++] = 0xE9; memcpy(r5 + q, &rel, 4); q += 4;                  /* jmp common */
              wp_write(c3 + 15, r5, (SIZE_T)q);
            }
            q = 0;
            r5[q++] = 0x51; r5[q++] = 0x52; r5[q++] = 0x41; r5[q++] = 0x50; r5[q++] = 0x41; r5[q++] = 0x51; r5[q++] = 0x41; r5[q++] = 0x52; r5[q++] = 0x41; r5[q++] = 0x53;
            r5[q++] = 0x48; r5[q++] = 0x83; r5[q++] = 0xEC; r5[q++] = 0x28;     /* sub rsp,0x28 */
            r5[q++] = 0xFF; r5[q++] = 0xD0;                                        /* call rax */
            r5[q++] = 0x48; r5[q++] = 0x83; r5[q++] = 0xC4; r5[q++] = 0x28;     /* add rsp,0x28 */
            r5[q++] = 0x41; r5[q++] = 0x5B; r5[q++] = 0x41; r5[q++] = 0x5A; r5[q++] = 0x41; r5[q++] = 0x59; r5[q++] = 0x41; r5[q++] = 0x58; r5[q++] = 0x5A; r5[q++] = 0x59;
            r5[q++] = 0xC3;                                                        /* ret */
            wp_write(cm, r5, (SIZE_T)q);
            { UCHAR j[5]; LONG rel = (LONG)((ULONG64)c3 - (ULONG64)(g_nt + 0x47EE5C + 5)); j[0] = 0xE9; memcpy(j + 1, &rel, 4); wp_write(g_nt + 0x47EE5C, j, 5); }
        }
    }
    /* report a normal commit limit to user mode under overcommit (apps see commit pressure) */
    if (g_rec_cave && g_nt[0x468C24] == 0x48 && g_nt[0x468C25] == 0x8B && g_nt[0x468C26] == 0x05) {
        UCHAR *c4 = g_rec_cave + 15;
        UCHAR j[5]; LONG rel = (LONG)((ULONG64)c4 - (ULONG64)(g_nt + 0x468C24 + 5)); j[0] = 0xE9; memcpy(j + 1, &rel, 4); wp_write(g_nt + 0x468C24, j, 5);
    }
    sa(" ks="); snum(r8); sa(" ksold="); shex(g_ks_old);
    sa(" mb="); shex(g_store_cap_mb); sa(" vp="); shex(g_vspf_cap_pages);
    sa(" ext="); shex(g_ext_rva);
    sa(" cc="); snum(g_ext_hook);
    sa(" ep="); shex(g_nt[0x807EC8]);
    sa(" DONE");
    write_status();

    {
        UNICODE_STRING dn, sl;
        NTSTATUS ds, ls;
        RtlInitUnicodeString(&dn, L"\\Device\\ZstdPoc");
        RtlInitUnicodeString(&sl, L"\\DosDevices\\ZstdPoc");
        ds = IoCreateDevice(DriverObject, 0, &dn, FILE_DEVICE_UNKNOWN, 0, FALSE, &g_dev);
        ls = STATUS_UNSUCCESSFUL;
        if (NT_SUCCESS(ds)) {
            ls = IoCreateSymbolicLink(&sl, &dn);
            DriverObject->MajorFunction[IRP_MJ_CREATE] = zp_dispatch;
            DriverObject->MajorFunction[IRP_MJ_CLOSE] = zp_dispatch;
            DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = zp_dispatch;
        }
        sa(" dev="); shex((ULONG64)(ULONG)ds); sa(" sym="); shex((ULONG64)(ULONG)ls);
        write_status();
    }
    if (0 && g_ext_rva && g_pf_part) {   /* pfmon (MiIssuePageExtendRequest polling) disabled: the direct MiAttemptPageFileExtension path is used instead */
        HANDLE th = NULL;
        if (NT_SUCCESS(PsCreateSystemThread(&th, THREAD_ALL_ACCESS, NULL, NULL, NULL, pfmon_thread, NULL)) && th) ZwClose(th);
    }
    return STATUS_SUCCESS;
}
