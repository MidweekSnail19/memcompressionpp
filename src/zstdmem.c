/* zstdmem.sys - zstd for the Windows Memory Compression store (experimental).
 *
 * Patches applied at DriverEntry (ntoskrnl 10.0.26100.10248):
 *   The kernel build is validated first: the CodeView RSDS record (GUID + Age) of
 *   ntkrnlmp.pdb must match the baseline this driver was written against
 *   (see ZP_RSDS_* below).  On mismatch nothing at all is patched.  Every code patch site
 *   is then located by a byte-signature scan over the PE .text section; there are NO
 *   hard-coded-RVA fallbacks.  If any required site or trampoline cave is missing the driver
 *   aborts before touching the kernel (BootStatus explains why).
 *
 *   1. Store Manager format-0 (LZ4) codec call sites -> zstd 1.6.0 level 1 wrappers:
 *        LZ4_compress_fast_extState_fastReset  -> zstd_compress    (format-0 compress)
 *        RtlLz4CompressDictPrefix              -> zstd_compress_dict    (format-0 compress, dict prefix)
 *        RtlLz4HCCompress                      -> zstd_compress_hc   (format-0 compress, HC)
 *        RtlLz4HCCompressDictPrefix            -> zstd_compress_hc_dict  (format-0 compress, HC + dict prefix)
 *        RtlLz4Decompress                      -> zstd_page_decompress  (format-0 decompress)
 *        RtlLz4DecompressDictPrefix            -> zstd_page_decompress_dict  (format-0 decompress, dict prefix)
 *      Pages compressed before the driver was loaded (and any LZ4 pages written while only
 *      decompression hooks are active) are read back through the original LZ4 functions
 *      (g_orig_dec0 / g_orig_decP - LZ4 fallback path).  Hooks are installed decompression-first;
 *      compression hooks are installed only if BOTH decompression hooks succeeded, and on
 *      compression failure installed compression hooks are rolled back while decompression
 *      hooks stay installed (Store already holding zstd pages stays readable).
 *      Once a hook write has been attempted (g_any_hook_written is set to 1 immediately before
 *      writing a call site or trim entry and is never cleared), DriverEntry returns STATUS_SUCCESS
 *      and stays resident with PAGE locked (DriverUnload = NULL).
 *      All zstd contexts are static (ZSTD_initStaticCCtx/DCtx, NonPagedPoolNx) and are handed
 *      out through a lock-free slot bitmap: no pool allocation on the compress/decompress path.
 *   2. Compressed-store size limits (HKLM\SYSTEM\CurrentControlSet\Services\zstdmem\Parameters):
 *        MaxStoreSizeMB        -> SmPartition +0x8B4, SmpDirtyStoreCreate clamp (MaxStoreSizeMB*8),
 *                                 SmStStart validation immediate (MaxStoreSizeMB*8 - 1)
 *        MaxStorePagefilePages -> MiStoreExtendVirtualPagefile (Virtual Store Paging File cap)
 *        UseOriginalLz4        -> DWORD (default 0): 1 = apply the size-limit patches only and keep
 *                                 native LZ4 compression/decompression (no codec hooks, no trim-skip
 *                                 hook, g_mc_trim_mode=0); zstd contexts are still preallocated and
 *                                 BootStatus reports use_original_lz4=1 and codec_hooks=0/6.
 *      (the structure offsets +0x8B4 and the PspSystemPartition global 0xFC7EE0 are tied to
 *       the RSDS-validated kernel build)
 *   3. trim-skip: MiTrimOrAgeWorkingSet entry trampoline, active only on process working
 *      sets (WorkingSetType [m+0xB8] & 0xF == 0) of the Memory Compression process
 *      (m = EPROCESS + 0x400 so [m+0x1FC] = EPROCESS Flags3 & 0x40000000).  The two-state
 *      global flag g_mc_trim_mode (default 0) selects:
 *        0 (normal, default): pass through to the original function with original flags
 *        1 (keep-in-ram):  return 0 immediately - skips BOTH trim and WSM aging (plus
 *                          0x8/0x10 access-bit handling and MiAgeAweRegions)
 *      Only 0 and 1 are accepted: IOCTL values >= 2 are rejected with STATUS_INVALID_PARAMETER.
 *      Boot-time trim mode comes from registry DWORD Parameters\KeepInRam (default 0): when 1,
 *      g_mc_trim_mode is set to 1 BEFORE the trim hook is installed (full normal zstd mode only);
 *      UseOriginalLz4 or any degraded mode (trim_hook=0: compression rollback, dec hooks not both
 *      installed, trim hook install failure) forces g_mc_trim_mode = 0.  BootStatus trim_mode
 *      truthfully reports this boot-time g_mc_trim_mode.
 *      zstdmemctl mode normal / zstdmemctl mode keep-in-ram only flips g_mc_trim_mode (boot default is
 *      normal = 0 unless KeepInRam=1) - .text is never rewritten at runtime.
 *   4. All ntoskrnl code/immediate writes go through wp_write(): an MDL writable alias
 *      (MmMapLockedPagesSpecifyCache with BugCheckOnFailure=0 (5th arg, FALSE -> returns NULL
 *      on mapping failure instead of bugchecking) and Priority=NormalPagePriority |
 *      MdlMappingNoExecute (6th arg, 0x40000010), then set to PAGE_READWRITE which keeps NX,
 *      SEH-guarded and MmIsAddressValid pre-checked per page) written by one CPU inside a KeIpiGenericCall
 *      barrier while other CPUs park, with CPUID on every core before IPI return.  CR0.WP
 *      is never touched (safe with CR4.CET=1).
 *   5. r_clamp (the SmpDirtyStoreCreate clamp, RVA 0xA4565C on this build) lives in the
 *      pageable PAGE section (0x704000..0xB5E928), while r_chk (0x3E7E1C), r_vspf
 *      (0x4F6B88) and r_ts (0x2BA760) are in non-pageable .text.  PAGE is locked with
 *      MmLockPagableDataSection() before scanning/patching and stays locked.  Decompression stays at the caller's IRQL (PASSIVE_LEVEL):
 *      the compressed source is a user-mapped store page in the MemCompression address space
 *      whose pages can be in transition (not resident), so raising IRQL to DISPATCH_LEVEL here
 *      turns an ordinary soft page fault into bugcheck 0xD1.  Slot exhaustion is instead bounded
 *      by 64 preallocated DCtx slots plus a bounded pause-retry on acquire (no IRQL change).
 */
#include <ntifs.h>
#include <Zydis/Zydis.h>
#define ZSTD_STATIC_LINKING_ONLY
#include "zstd.h"
#include "zstd_errors.h"

NTKERNELAPI PVOID RtlPcToFileHeader(PVOID PcValue, PVOID *BaseOfImage);
NTKERNELAPI NTSTATUS ObSetSecurityObjectByPointer(PVOID Object, SECURITY_INFORMATION SecurityInformation, PSECURITY_DESCRIPTOR SecurityDescriptor);
NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(ULONG SystemInformationClass, PVOID SystemInformation, ULONG SystemInformationLength, PULONG ReturnLength);

#define ZP_LEVEL 1
#define ZP_HC_LEVEL 1   /* HC wrappers use level 1 for now; separate wrappers allow later tuning */
#define ZP_SLOTS_MAX 64
#define ZP_SLOTS_MIN 16
#define ZP_TAG ((ULONG)0x5A535444)   /* 'ZSTD' */

/* fixed compression parameters: one 4 KB page per frame */
#define ZP_C_WINDOWLOG 12
#define ZP_C_CHAINLOG  12
#define ZP_C_HASHLOG   13

/* baseline kernel identity: ntkrnlmp.pdb RSDS GUID + Age (ntoskrnl 10.0.26100.10248) */
static const UCHAR g_rsds_want[20] = {
    0x70, 0x28, 0xa7, 0x21, 0x3d, 0xb4, 0xbd, 0xe2, 0x73, 0x1d,
    0xcb, 0xda, 0xa3, 0xa5, 0x64, 0x3f, 0x01, 0x00, 0x00, 0x00
};

/* static zstd contexts handed out by lock-free bitmaps (bit i set = slot busy) */
static ZSTD_CCtx *g_cctx[ZP_SLOTS_MAX];
static ZSTD_DCtx *g_dctx[ZP_SLOTS_MAX];
static UCHAR *g_cctx_buf[ZP_SLOTS_MAX];    /* raw pool bases (g_cctx[i] points inside g_cctx_buf[i]) */
static UCHAR *g_dctx_buf[ZP_SLOTS_MAX];    /* freed by zp_free_ctx() on failure exits only */
static volatile LONG64 g_cmask = 0, g_dmask = 0;
static int g_n_cctx = 0, g_n_dctx = 0;
static size_t g_cctx_size = 0, g_dctx_size = 0;

static PUCHAR g_nt;
static ULONG g_text_start = 0x200000, g_text_end = 0x704000;
static ULONG g_img_end = 0x1200000;   /* PE SizeOfImage (RVA); used by whole-image signature scans */
static ULONG g_page_start = 0, g_page_end = 0;   /* ntoskrnl PAGE (pageable) section RVA range */
static PVOID g_page_lock = NULL;      /* MmLockPagableDataSection handle (kept locked on success) */
static ULONG g_ts_rva = 0;        /* MiTrimOrAgeWorkingSet entry RVA (trim-skip site) */
static UCHAR *g_ts_cave = NULL;   /* trim-skip trampoline */
static volatile LONG g_mc_trim_mode = 0; /* 0 = normal native pass-through (default), 1 = keep-in-ram skip trim+aging; read by trampoline */
static ULONG g_rva_store_clamp = 0, g_rva_store_check = 0, g_rva_vspf = 0;

/* original LZ4 decompressors (call targets discovered by the signature scan) */
typedef LONG (*orig_dec0_t)(const UCHAR *src, ULONG srcSize, UCHAR *dst, ULONG dstSize, ULONG *pFinal);
typedef LONG (*orig_decP_t)(const UCHAR *src, ULONG srcSize, UCHAR *dst, ULONG dstSize, ULONG64 a5, ULONG64 a6, ULONG *pFinal);
static orig_dec0_t g_orig_dec0 = NULL;
static orig_decP_t g_orig_decP = NULL;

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
void *malloc(size_t n) { return ExAllocatePoolWithTag(NonPagedPoolNx, n, ZP_TAG); }
void free(void *p) { if (p) ExFreePoolWithTag(p, ZP_TAG); }
void *calloc(size_t a, size_t b) { size_t n = a * b; void *p = ExAllocatePoolWithTag(NonPagedPoolNx, n, ZP_TAG); if (p) memset(p, 0, n); return p; }

/* ---------- lock-free context slots ---------- */
static int slot_acquire(volatile LONG64 *mask, int n)
{
    LONG64 valid = (n >= 64) ? ~0LL : ((1LL << n) - 1);
    for (;;) {
        LONG64 m = *mask, fr, bit;
        int i;
        fr = (~m) & valid;
        if (!fr) return -1;
        i = __builtin_ctzll((unsigned long long)fr);
        bit = 1LL << i;
        if (InterlockedCompareExchange64(mask, m | bit, m) == m) return i;
    }
}
static void slot_release(volatile LONG64 *mask, int idx)
{
    LONG64 bit = 1LL << idx, m;
    do { m = *mask; } while (InterlockedCompareExchange64(mask, m & ~bit, m) != m);
}
static int c_acquire(void) { return slot_acquire(&g_cmask, g_n_cctx); }
static void c_release(int idx) { slot_release(&g_cmask, idx); }
static int d_acquire(void)
{
    int idx = slot_acquire(&g_dmask, g_n_dctx), retry = 0;
    /* Runs at the caller's IRQL (PASSIVE_LEVEL): spinning with pause never blocks the
     * current holder from being scheduled and releasing its slot.  No IRQL change. */
    while (idx < 0 && retry < 2000) {
        __asm__ volatile("pause");
        retry++;
        idx = slot_acquire(&g_dmask, g_n_dctx);
    }
    return idx;
}
static void d_release(int idx) { slot_release(&g_dmask, idx); }

/* Free raw context pool buffers.  Called ONLY on paths that never wrote any hook and fail
 * DriverEntry (driver image unloads, so keeping pool allocations would leak non-paged pool)
 * or on zp_init_ctx failure.  Never called once the driver stays resident. */
static void zp_free_ctx(void)
{
    int i;
    for (i = 0; i < ZP_SLOTS_MAX; i++) {
        if (g_cctx_buf[i]) { ExFreePoolWithTag(g_cctx_buf[i], ZP_TAG); g_cctx_buf[i] = NULL; }
        if (g_dctx_buf[i]) { ExFreePoolWithTag(g_dctx_buf[i], ZP_TAG); g_dctx_buf[i] = NULL; }
        g_cctx[i] = NULL;
        g_dctx[i] = NULL;
    }
    g_cmask = 0;
    g_dmask = 0;
}

/* allocate + ZSTD_initStatic* all contexts up front (NonPagedPoolNx, no hot-path allocation) */
static int zp_init_ctx(void)
{
    ZSTD_CCtx_params *cp = NULL;
    ULONG cpu;
    int want, i;
    UCHAR *mem;
    cpu = KeQueryActiveProcessorCount(NULL);
    if (cpu < 1) cpu = 1;
    if (cpu > 32) cpu = 32;
    want = (int)cpu * 2;
    if (want < ZP_SLOTS_MIN) want = ZP_SLOTS_MIN;
    if (want > ZP_SLOTS_MAX) want = ZP_SLOTS_MAX;

    cp = ZSTD_createCCtxParams();
    if (!cp) return 0;
    ZSTD_CCtxParams_init(cp, ZP_LEVEL);
    ZSTD_CCtxParams_setParameter(cp, ZSTD_c_windowLog, ZP_C_WINDOWLOG);
    ZSTD_CCtxParams_setParameter(cp, ZSTD_c_chainLog, ZP_C_CHAINLOG);
    ZSTD_CCtxParams_setParameter(cp, ZSTD_c_hashLog, ZP_C_HASHLOG);
    ZSTD_CCtxParams_setParameter(cp, ZSTD_c_searchLog, 1);
    ZSTD_CCtxParams_setParameter(cp, ZSTD_c_minMatch, 5);
    ZSTD_CCtxParams_setParameter(cp, ZSTD_c_targetLength, 0);
    ZSTD_CCtxParams_setParameter(cp, ZSTD_c_strategy, ZSTD_fast);
    ZSTD_CCtxParams_setParameter(cp, ZSTD_c_contentSizeFlag, 0);
    ZSTD_CCtxParams_setParameter(cp, ZSTD_c_checksumFlag, 0);
    g_cctx_size = ZSTD_estimateCCtxSize_usingCCtxParams(cp);
    g_dctx_size = ZSTD_estimateDCtxSize();
    if (ZSTD_isError(g_cctx_size) || g_cctx_size == 0 || g_dctx_size == 0) { ZSTD_freeCCtxParams(cp); return 0; }

    for (i = 0; i < want; i++) {
        ZSTD_CCtx *c;
        mem = (UCHAR *)ExAllocatePoolWithTag(NonPagedPoolNx, g_cctx_size, ZP_TAG);
        if (!mem) goto fail;
        g_cctx_buf[i] = mem;
        c = ZSTD_initStaticCCtx(mem, g_cctx_size);
        if (!c) goto fail;
        if (ZSTD_isError(ZSTD_CCtx_setParametersUsingCCtxParams(c, cp))) goto fail;
        g_cctx[g_n_cctx++] = c;
    }
    ZSTD_freeCCtxParams(cp);
    cp = NULL;
    /* DCtx pool is fixed at ZP_SLOTS_MAX (64) preallocated slots to make slot exhaustion
     * practically unreachable without touching IRQL (64 * ~96 KB = ~5.86 MiB NonPagedPoolNx). */
    for (i = 0; i < ZP_SLOTS_MAX; i++) {
        ZSTD_DCtx *d;
        mem = (UCHAR *)ExAllocatePoolWithTag(NonPagedPoolNx, g_dctx_size, ZP_TAG);
        if (!mem) goto fail;
        g_dctx_buf[i] = mem;
        d = ZSTD_initStaticDCtx(mem, g_dctx_size);
        if (!d) goto fail;
        g_dctx[g_n_dctx++] = d;
    }
    return 1;
fail:
    if (cp) ZSTD_freeCCtxParams(cp);
    zp_free_ctx();
    return 0;
}

/* ---------- format-0 (LZ4) hooks: zstd for new pages, original LZ4 for old pages ---------- */
static volatile LONG64 g_c_calls, g_c_bytes, g_c_err, g_dict_prefix_compress_calls, g_fb_calls, g_fb_err;
static volatile LONG64 g_hc_calls = 0, g_hc_dict_calls = 0, g_hc_err = 0;
static volatile LONG64 g_d_calls, g_d_bytes, g_d_err, g_d_slot_miss, g_d_last_zerr, g_d_last_srcsize, g_d_last_src8, g_d_last_flags;

static ULONG64 src8(const UCHAR *p, ULONG n) { ULONG64 v = 0; int i; for (i = 0; i < 8 && i < (int)n; i++) v |= ((ULONG64)p[i]) << (8 * i); return v; }
static int zstd_magic(const UCHAR *p, ULONG n) { return p && n >= 4 && p[0] == 0x28 && p[1] == 0xB5 && p[2] == 0x2F && p[3] == 0xFD; }

/* Pre-touch every page backing [src, src+srcSize) BEFORE d_acquire() while IRQL <= APC_LEVEL
 * (PASSIVE_LEVEL or APC_LEVEL can take ordinary page faults).  src is a store page view in the
 * MemCompression process and pages can sit non-resident on the transition list; faulting them
 * in before acquiring a DCtx slot avoids holding a slot while descheduled on page-in.
 * Read-only volatile accesses (never optimized away, never writes src), no allocation, no IRQL
 * change.  Tail byte covers the last page when src is not page-aligned. */
static void zp_pretouch_src(const UCHAR *src, ULONG srcSize)
{
    if (KeGetCurrentIrql() <= APC_LEVEL && src && srcSize > 0 && srcSize <= 0x10000) {
        volatile UCHAR sink = 0;
        ULONG off;
        for (off = 0; off < srcSize; off += 0x1000) sink ^= *(volatile const UCHAR *)(src + off);
        sink ^= src[srcSize - 1];
        (void)sink;
    }
}

/* LZ4_compress_fast_extState_fastReset(state, src, dst, srcSize, dstCapacity, acceleration) -> compressed size or 0.
 * Disassembly of the caller (SmStoreCompressBuffer, 0x4ea8f0) + the kernel LZ4 fastReset (0x602af0):
 * the source is always one 4 KB page (srcSize 0x1000 is fixed inside the kernel's LZ4 function) and
 * dstCapacity (5th argument, also passed as r9d) is the constant 0xF90 (3984). */
static LONG zstd_compress(void *state, const UCHAR *src, UCHAR *dst, ULONG a4, ULONG a5, ULONG a6)
{
    int idx; size_t r; ULONG cap = a5;
    UNREFERENCED_PARAMETER(state); UNREFERENCED_PARAMETER(a4); UNREFERENCED_PARAMETER(a6);
    if (cap > 0xF90) cap = 0xF90;
    InterlockedIncrement64(&g_c_calls);
    idx = c_acquire();
    if (idx < 0) { InterlockedIncrement64(&g_c_err); return 0; }
    r = ZSTD_compress2(g_cctx[idx], dst, cap, src, 4096);
    c_release(idx);
    if (ZSTD_isError(r)) { InterlockedIncrement64(&g_c_err); return 0; }
    InterlockedAdd64(&g_c_bytes, (LONG64)r);
    return (LONG)r;
}

/* RtlLz4CompressDictPrefix(state, prefix, src, r9d, dst, dstCap, pFinal) -> NTSTATUS */
static NTSTATUS zstd_compress_dict(void *state, const UCHAR *prefix, const UCHAR *src, ULONG r9d, UCHAR *dst, ULONG dstCap, ULONG *pFinal)
{
    int idx; size_t r; ULONG cap = dstCap;
    UNREFERENCED_PARAMETER(state); UNREFERENCED_PARAMETER(prefix); UNREFERENCED_PARAMETER(r9d);
    if (cap > 0xF90) cap = 0xF90;
    InterlockedIncrement64(&g_c_calls);
    InterlockedIncrement64(&g_dict_prefix_compress_calls);
    idx = c_acquire();
    if (idx < 0) { InterlockedIncrement64(&g_c_err); return 0xC0000023; }
    r = ZSTD_compress2(g_cctx[idx], dst, cap, src, 4096);
    c_release(idx);
    if (ZSTD_isError(r)) { InterlockedIncrement64(&g_c_err); return 0xC0000023; }
    InterlockedAdd64(&g_c_bytes, (LONG64)r);
    if (pFinal) *pFinal = (ULONG)r;
    return 0;
}

/* RtlLz4HCCompress(state, src, unused_r8, dst, dstCap, *pFinal, level) -> NTSTATUS.
 * RtlLz4HCCompressDictPrefix(state, dictCtx, src, unused_r9, dst, dstCap, *pFinal, level) -> NTSTATUS.
 * The HC wrappers are independent so their level can be tuned separately later; both use
 * the same preallocated level-1 zstd CCtx pool for now.  The original wrappers return 0 on
 * success and write *pFinal, or 0xC0000023 on failure without touching *pFinal. */
static LONG zstd_compress_hc(void *state, const UCHAR *src, void *unused_r8,
                         UCHAR *dst, ULONG dstCap, ULONG *pFinal, ULONG level)
{
    int idx; size_t r; ULONG cap = dstCap;
    UNREFERENCED_PARAMETER(state); UNREFERENCED_PARAMETER(unused_r8); UNREFERENCED_PARAMETER(level);
    InterlockedIncrement64(&g_hc_calls);
    InterlockedIncrement64(&g_c_calls);
    if (cap > 0xF90) cap = 0xF90;
    idx = c_acquire();
    if (idx < 0) { InterlockedIncrement64(&g_hc_err); InterlockedIncrement64(&g_c_err); return 0xC0000023; }
    r = ZSTD_compress2(g_cctx[idx], dst, cap, src, 4096);
    c_release(idx);
    if (ZSTD_isError(r)) { InterlockedIncrement64(&g_hc_err); InterlockedIncrement64(&g_c_err); return 0xC0000023; }
    InterlockedAdd64(&g_c_bytes, (LONG64)r);
    if (pFinal) *pFinal = (ULONG)r;
    return 0;
}
static LONG zstd_compress_hc_dict(void *state, void *dictCtx, const UCHAR *src, void *unused_r9,
                          UCHAR *dst, ULONG dstCap, ULONG *pFinal, ULONG level)
{
    int idx; size_t r; ULONG cap = dstCap;
    UNREFERENCED_PARAMETER(state); UNREFERENCED_PARAMETER(dictCtx); UNREFERENCED_PARAMETER(unused_r9); UNREFERENCED_PARAMETER(level);
    InterlockedIncrement64(&g_hc_dict_calls);
    InterlockedIncrement64(&g_c_calls);
    if (cap > 0xF90) cap = 0xF90;
    idx = c_acquire();
    if (idx < 0) { InterlockedIncrement64(&g_hc_err); InterlockedIncrement64(&g_c_err); return 0xC0000023; }
    r = ZSTD_compress2(g_cctx[idx], dst, cap, src, 4096);
    c_release(idx);
    if (ZSTD_isError(r)) { InterlockedIncrement64(&g_hc_err); InterlockedIncrement64(&g_c_err); return 0xC0000023; }
    InterlockedAdd64(&g_c_bytes, (LONG64)r);
    if (pFinal) *pFinal = (ULONG)r;
    return 0;
}

/* RtlLz4Decompress(rcx=src, edx=srcSize, r8=dst, r9d=dstSize, pFinal) -> 0 / negative.
 * A zstd magic hit that is not a valid zstd frame may be a raw LZ4 block whose first bytes are
 * 28 B5 2F FD: fall back to the original LZ4 routine before reporting a failure. */
static LONG zstd_page_decompress(const UCHAR *src, ULONG srcSize, UCHAR *dst, ULONG dstSize, ULONG *pFinal)
{
    LONG ret;
    if (zstd_magic(src, srcSize)) {
        size_t r; int idx;
        InterlockedIncrement64(&g_d_calls);
        /* Keep the caller's IRQL: src is a user-mapped store page in MemCompression's address
         * space and may span a non-resident (transition) page.  Fault in src pages first. */
        zp_pretouch_src(src, srcSize);
        idx = d_acquire();
        if (idx < 0) {
            InterlockedIncrement64(&g_d_err);
            InterlockedIncrement64(&g_d_slot_miss);
            return 0xC000009A;
        }
        r = ZSTD_decompressDCtx(g_dctx[idx], dst, dstSize, src, srcSize);
        d_release(idx);
        if (!ZSTD_isError(r)) {
            if (r != dstSize) { InterlockedIncrement64(&g_d_err); return 0xC0000102; }
            InterlockedAdd64(&g_d_bytes, (LONG64)r);
            if (pFinal) *pFinal = (ULONG)r;
            return 0;
        }
        g_d_last_zerr = (LONG64)ZSTD_getErrorCode(r);
        g_d_last_srcsize = (LONG64)srcSize; g_d_last_src8 = (LONG64)src8(src, srcSize); g_d_last_flags = 0;
#ifdef ZP_DEBUG_BUGCHECK
        KeBugCheckEx(0xDEAD0001, (ULONG64)ZSTD_getErrorCode(r), (ULONG64)srcSize, src8(src, srcSize), 0);
#endif
    }
    InterlockedIncrement64(&g_fb_calls);
    if (!g_orig_dec0) { InterlockedIncrement64(&g_fb_err); return 0xC00004E0; }
    ret = g_orig_dec0(src, srcSize, dst, dstSize, pFinal);
    if (ret < 0) { InterlockedIncrement64(&g_fb_err); return 0xC00004E0; }
    return ret;
}

/* RtlLz4DecompressDictPrefix(src, srcSize, dst, dstSize, a5, a6, pFinal) -> 0 / negative */
static LONG zstd_page_decompress_dict(const UCHAR *src, ULONG srcSize, UCHAR *dst, ULONG dstSize, ULONG64 a5, ULONG64 a6, ULONG *pFinal)
{
    LONG ret;
    if (zstd_magic(src, srcSize)) {
        size_t r; int idx;
        InterlockedIncrement64(&g_d_calls);
        zp_pretouch_src(src, srcSize);
        idx = d_acquire();
        if (idx < 0) {
            InterlockedIncrement64(&g_d_err);
            InterlockedIncrement64(&g_d_slot_miss);
            return 0xC000009A;
        }
        r = ZSTD_decompressDCtx(g_dctx[idx], dst, dstSize, src, srcSize);
        d_release(idx);
        if (!ZSTD_isError(r)) {
            if (r != dstSize) { InterlockedIncrement64(&g_d_err); return 0xC0000102; }
            InterlockedAdd64(&g_d_bytes, (LONG64)r);
            if (pFinal) *pFinal = (ULONG)r;
            return 0;
        }
        g_d_last_zerr = (LONG64)ZSTD_getErrorCode(r);
        g_d_last_srcsize = (LONG64)srcSize; g_d_last_src8 = (LONG64)src8(src, srcSize); g_d_last_flags = 1;
#ifdef ZP_DEBUG_BUGCHECK
        KeBugCheckEx(0xDEAD0003, (ULONG64)ZSTD_getErrorCode(r), (ULONG64)srcSize, src8(src, srcSize), 1);
#endif
    }
    InterlockedIncrement64(&g_fb_calls);
    if (!g_orig_decP) { InterlockedIncrement64(&g_fb_err); return 0xC00004E0; }
    ret = g_orig_decP(src, srcSize, dst, dstSize, a5, a6, pFinal);
    if (ret < 0) { InterlockedIncrement64(&g_fb_err); return 0xC00004E0; }
    return ret;
}

/* ---------- SMP-safe kernel text write (MDL writable alias + IPI + CPUID, no CR0 change) ----------
 * Why MDL instead of clearing CR0.WP: with CR4.CET=1 (Control-flow Enforcement Technology
 * enabled), executing MOV to CR0 with CR0.WP=0 raises #GP(0).  Instead we map the target kernel
 * pages through an MDL into a writable, non-executable system alias and write through that
 * alias while other CPUs are parked inside KeIpiGenericCall.  CR0 is never modified, and
 * KeFlushInstructionCache (not an exported ntoskrnl routine on x64) is never used: every core
 * executes CPUID once before exiting the IPI callback to serialize instruction fetch.
 *
 * SEH under mingw-w64 (why not <excpt.h> __try1):
 *   MmProbeAndLockPages (and mapping/protection helpers) report failure by raising an exception
 *   (e.g. STATUS_ACCESS_VIOLATION), not by returning an error status.  mingw's <excpt.h>
 *   __try1(__C_specific_handler) writes RVA(__C_specific_handler) into SCOPE_TABLE's
 *   HandlerAddress slot; ntoskrnl's __C_specific_handler treats HandlerAddress != 1
 *   (EXCEPTION_EXECUTE_HANDLER) as a filter-function RVA to CALL with only two arguments,
 *   causing recursion / bugcheck.  We therefore emit a small assembly wrapper (zp_seh_call6)
 *   with a correct MSVC-layout SCOPE_TABLE (ScopeCount=1, Begin, End, HandlerAddress=1,
 *   JumpTarget=handler).  At least two instructions separate the protected `call *%rax` from
 *   End so its return address (ControlPc) lies strictly inside [Begin, End).  Results are
 *   written to the caller's ZP_SEH_CALL struct in memory, so unwinding register restoration
 *   cannot lose them; zp_seh_call6 returns normally on both success and exception. */
typedef struct {
    void *fn;                    /* +0x00 */
    ULONG64 a[6];                /* +0x08 .. +0x30 (a[0]..a[5]) */
    volatile ULONG64 done;       /* +0x38: 1 only if the call returned normally */
    volatile ULONG64 ret;        /* +0x40: rax return value */
} ZP_SEH_CALL;

void zp_seh_call6(ZP_SEH_CALL *c);
__asm__(
    ".text\n"
    ".globl zp_seh_call6\n"
    ".seh_proc zp_seh_call6\n"
    "zp_seh_call6:\n"
    "pushq %rsi\n"
    ".seh_pushreg %rsi\n"
    "pushq %rdi\n"
    ".seh_pushreg %rdi\n"
    "pushq %rbx\n"
    ".seh_pushreg %rbx\n"
    "subq $48, %rsp\n"
    ".seh_stackalloc 48\n"
    ".seh_endprologue\n"
    "movq %rcx, %rbx\n"
    "xorq %rax, %rax\n"
    "movq %rax, 0x38(%rbx)\n"
    "movq %rax, 0x40(%rbx)\n"
    ".seh_handler __C_specific_handler, @except\n"
    ".seh_handlerdata\n"
    ".long 1\n"
    ".rva .Lzp_seh_b, .Lzp_seh_e\n"
    ".long 1\n"
    ".rva .Lzp_seh_h\n"
    ".text\n"
    ".Lzp_seh_b:\n"
    "movq 0x28(%rbx), %rax\n"
    "movq %rax, 0x20(%rsp)\n"
    "movq 0x30(%rbx), %rax\n"
    "movq %rax, 0x28(%rsp)\n"
    "movq 0x08(%rbx), %rcx\n"
    "movq 0x10(%rbx), %rdx\n"
    "movq 0x18(%rbx), %r8\n"
    "movq 0x20(%rbx), %r9\n"
    "movq 0x00(%rbx), %rax\n"
    "call *%rax\n"
    "movq %rax, 0x40(%rbx)\n"
    "movq $1, 0x38(%rbx)\n"
    "nop\n"
    ".Lzp_seh_e:\n"
    "jmp .Lzp_seh_d\n"
    ".Lzp_seh_h:\n"
    "nop\n"
    ".Lzp_seh_d:\n"
    "addq $48, %rsp\n"
    "popq %rbx\n"
    "popq %rdi\n"
    "popq %rsi\n"
    "ret\n"
    ".seh_endproc\n"
);

/* Call fn(a0..a5) inside the SEH wrapper.  Returns 1 if fn returned normally (result in *out
 * when non-NULL), 0 if an exception was caught.  Must run at PASSIVE_LEVEL. */
static int wp_call_seh(void *fn, ULONG64 a0, ULONG64 a1, ULONG64 a2, ULONG64 a3, ULONG64 a4, ULONG64 a5, ULONG64 *out)
{
    ZP_SEH_CALL c;
    memset(&c, 0, sizeof(c));
    c.fn = fn;
    c.a[0] = a0; c.a[1] = a1; c.a[2] = a2; c.a[3] = a3; c.a[4] = a4; c.a[5] = a5;
    zp_seh_call6(&c);
    if (out) *out = c.ret;
    return c.done == 1;
}

typedef struct {
    volatile LONG claimed;       /* CAS 0->1 elects the single writing CPU */
    volatile LONG done;          /* set to 1 by the writer after bytes are stored */
    void *dst;                   /* writable MDL alias + offset (already mapped & locked) */
    const void *src;
    SIZE_T n;
} ZP_WP_CTX;

static __inline__ void zp_cpuid_serialise(void)
{
    unsigned int a, b, c, d;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(0) : "memory");
}

static ULONG_PTR NTAPI wp_ipi_worker(ULONG_PTR arg)
{
    ZP_WP_CTX *c = (ZP_WP_CTX *)arg;
    if (InterlockedCompareExchange(&c->claimed, 1, 0) == 0) {
        /* Single writer writes through the resident, writable MDL alias at IPI_LEVEL. */
        memcpy(c->dst, c->src, c->n);
        __asm__ volatile("sfence" ::: "memory");
        InterlockedExchange(&c->done, 1);
    } else {
        LONG spin = 0;
        while (c->done == 0 && spin < 100000000) {
            __asm__ volatile("pause");
            spin++;
        }
    }
    /* Every core runs CPUID once before leaving the IPI callback. */
    zp_cpuid_serialise();
    return 0;
}

/* WDK wdm.h flags for the 6th parameter (Priority) of MmMapLockedPagesSpecifyCache:
 *   MdlMappingNoWrite   = 0x80000000 (read-only mapping)
 *   MdlMappingNoExecute = 0x40000000 (non-executable mapping; NOT 0x80000000)
 *   MM_PAGE_PRIORITY: LowPagePriority = 0, NormalPagePriority = 16, HighPagePriority = 32
 * wdm.h prototype (also in MS docs for wdm.h):
 *   MmMapLockedPagesSpecifyCache(PMDL, KPROCESSOR_MODE, MEMORY_CACHING_TYPE,
 *                                PVOID BaseAddress, ULONG BugCheckOnFailure, MM_PAGE_PRIORITY Priority)
 * mingw-w64 wdm.h declares NormalPagePriority (= 16) but omits MdlMapping* macros. */
#ifndef MdlMappingNoWrite
#define MdlMappingNoWrite   0x80000000UL
#endif
#ifndef MdlMappingNoExecute
#define MdlMappingNoExecute 0x40000000UL
#endif
_Static_assert(MdlMappingNoExecute == 0x40000000UL, "WDK MdlMappingNoExecute must be 0x40000000");
_Static_assert(MdlMappingNoWrite == 0x80000000UL, "WDK MdlMappingNoWrite must be 0x80000000");

static int wp_write(void *addr, const void *data, size_t n)
{
    ULONG64 base, off, span, a, mret = 0;
    PMDL mdl;
    PVOID alias = NULL;
    ZP_WP_CTX w;
    int ok;

    if (!n) return 1;
    if (!addr || !data) return 0;
    if (KeGetCurrentIrql() > APC_LEVEL) return 0;
    base = (ULONG64)(ULONG_PTR)addr & ~0xFFFULL;
    off = (ULONG64)(ULONG_PTR)addr - base;
    if (n > 0x100000 || off + n < off) return 0;
    span = (off + (ULONG64)n + 0xFFFULL) & ~0xFFFULL;
    if (!span || span > 0x200000 || span > 0xFFFFFFFFULL) return 0;
    /* Pre-validate every page of [addr, addr+n) so MmProbeAndLockPages never sees bad VAs. */
    for (a = base; a - base < span; a += 0x1000) {
        if (!MmIsAddressValid((PVOID)(ULONG_PTR)a)) return 0;
    }
    if (!MmIsAddressValid((PVOID)((ULONG_PTR)addr + n - 1))) return 0;

    mdl = IoAllocateMdl((PVOID)(ULONG_PTR)base, (ULONG)span, FALSE, FALSE, NULL);
    if (!mdl) return 0;

    /* 1) Probe & lock pages (SEH-guarded: MmProbeAndLockPages raises on failure). */
    if (!wp_call_seh((void *)(ULONG_PTR)&MmProbeAndLockPages, (ULONG64)(ULONG_PTR)mdl,
                     (ULONG64)KernelMode, (ULONG64)IoReadAccess, 0, 0, 0, NULL)) {
        IoFreeMdl(mdl);
        return 0;
    }
    /* 2) Map system alias with BugCheckOnFailure = 0 (5th arg, FALSE -> returns NULL on failure,
     *    never bugchecks) and Priority = NormalPagePriority | MdlMappingNoExecute (6th arg,
     *    NX set from creation).  NULL return is checked before any use of the alias. */
    if (!wp_call_seh((void *)(ULONG_PTR)&MmMapLockedPagesSpecifyCache, (ULONG64)(ULONG_PTR)mdl,
                     (ULONG64)KernelMode, (ULONG64)MmCached, 0,
                     0UL, (ULONG64)((ULONG)NormalPagePriority | (ULONG)MdlMappingNoExecute), &mret) || !mret) {
        MmUnlockPages(mdl);
        IoFreeMdl(mdl);
        return 0;
    }
    alias = (PVOID)(ULONG_PTR)mret;
    /* 3) Make the alias RW (PAGE_READWRITE has no execute permission -> NX stays set). */
    if (!wp_call_seh((void *)(ULONG_PTR)&MmProtectMdlSystemAddress, (ULONG64)(ULONG_PTR)mdl,
                     (ULONG64)PAGE_READWRITE, 0, 0, 0, 0, &mret) || mret != 0) {
        MmUnmapLockedPages(alias, mdl);
        MmUnlockPages(mdl);
        IoFreeMdl(mdl);
        return 0;
    }

    /* 4) Write through the writable alias while other CPUs are parked at IPI level. */
    w.claimed = 0; w.done = 0; w.dst = (UCHAR *)alias + off; w.src = data; w.n = n;
    KeIpiGenericCall(wp_ipi_worker, (ULONG_PTR)&w);
    ok = (memcmp(addr, data, n) == 0);

    /* Teardown in strict order: unmap -> unlock -> free. */
    MmUnmapLockedPages(alias, mdl);
    MmUnlockPages(mdl);
    IoFreeMdl(mdl);
    return ok;
}

/* ---------- kernel image helpers ---------- */
static PUCHAR find_nt(void)
{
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

/* parse the PE .text section of the loaded kernel: all scans are confined to it */
static void zp_text_init(void)
{
    ULONG pe, vs, va, img;
    USHORT nsec, optsz, i;
    UCHAR *sh;
    if (!g_nt) return;
    pe = *(ULONG *)(g_nt + 0x3C);
    if (pe >= 0x1000 || !MmIsAddressValid(g_nt + pe) || *(ULONG *)(g_nt + pe) != 0x00004550) return;
    nsec = *(USHORT *)(g_nt + pe + 6);
    optsz = *(USHORT *)(g_nt + pe + 20);
    img = *(ULONG *)(g_nt + pe + 24 + 56);   /* OptionalHeader.SizeOfImage */
    if (img > g_text_end && img <= 0x20000000) g_img_end = img;
    sh = g_nt + pe + 24 + optsz;
    for (i = 0; i < nsec && i < 64; i++, sh += 40) {
        vs = *(ULONG *)(sh + 8); va = *(ULONG *)(sh + 12);
        if (sh[0] == '.' && sh[1] == 't' && sh[2] == 'e' && sh[3] == 'x' && sh[4] == 't') {
            if (vs > 0x1000 && va < 0x8000000 && va + vs > va + 0x1000) { g_text_start = va; g_text_end = va + vs; }
        } else if (sh[0] == 'P' && sh[1] == 'A' && sh[2] == 'G' && sh[3] == 'E' && sh[4] == 0) {
            /* exact section name "PAGE" (the pageable code section, not PAGELK/PAGEDATA/...) */
            if (vs > 0 && va >= 0x1000 && va < g_img_end && va + vs > va && va + vs <= g_img_end) {
                g_page_start = va; g_page_end = va + vs;
            }
        }
    }
}
/* lock the whole ntoskrnl PAGE section (PASSIVE_LEVEL, called from DriverEntry) */
static PVOID zp_lock_page(void)
{
    PVOID h;
    if (!g_nt || !g_page_start || g_page_end <= g_page_start || g_page_start >= g_img_end) return NULL;
    h = MmLockPagableDataSection(g_nt + g_page_start);
    if (h) g_page_lock = h;
    return h;
}
/* Only called on failure exits where NO hook write was ever attempted (g_any_hook_written == 0).
 * Once resident, PAGE stays locked because r_clamp (RVA 0xA4565C) is inside PAGE. */
static void zp_unlock_page(void)
{
    if (g_page_lock) { MmUnlockPagableImageSection(g_page_lock); g_page_lock = NULL; }
}

/* validate the kernel build by its CodeView RSDS record (GUID + Age) */
static int zp_check_rsds(void)
{
    ULONG pe, dd, dbg_rva, dbg_size, i;
    USHORT magic;
    if (!g_nt) return 0;
    pe = *(ULONG *)(g_nt + 0x3C);
    if (pe >= 0x1000 || !MmIsAddressValid(g_nt + pe) || *(ULONG *)(g_nt + pe) != 0x00004550) return 0;
    magic = *(USHORT *)(g_nt + pe + 24);
    dd = pe + 24 + (magic == 0x20B ? 112 : 96);
    dbg_rva = *(ULONG *)(g_nt + dd + 6 * 8);
    dbg_size = *(ULONG *)(g_nt + dd + 6 * 8 + 4);
    if (!dbg_rva || dbg_size < 28 || !MmIsAddressValid(g_nt + dbg_rva)) return 0;
    for (i = 0; i + 28 <= dbg_size; i += 28) {
        UCHAR *e = g_nt + dbg_rva + i;
        ULONG type = *(ULONG *)(e + 12), sz = *(ULONG *)(e + 16), addr = *(ULONG *)(e + 20);
        if (type != 2 || sz < 24 || !addr) continue;                 /* IMAGE_DEBUG_TYPE_CODEVIEW */
        if (!MmIsAddressValid(g_nt + addr)) return 0;
        {
            UCHAR *d = g_nt + addr;
            if (d[0] == 'R' && d[1] == 'S' && d[2] == 'D' && d[3] == 'S' && memcmp(d + 4, g_rsds_want, 20) == 0) return 1;
        }
    }
    return 0;
}

/* Tracked codec call hooks.  Fixed index order (0..5) is reported as codec_hooks=N/6 in
 * BootStatus and matches user-facing hook numbering #1..#6:
 *   [0] site_compress_fast_reset        (#1 zstd_compress)
 *   [1] site_compress_dict_prefix       (#2 zstd_compress_dict)
 *   [2] site_decompress                 (#3 zstd_page_decompress)
 *   [3] site_decompress_dict_prefix     (#4 zstd_page_decompress_dict)
 *   [4] site_compress_hc                (#5 zstd_compress_hc)
 *   [5] site_compress_hc_dict_prefix    (#6 zstd_compress_hc_dict)
 * BootStatus reports codec_hooks=N/6 (count of entries with active==1). */
typedef struct {
    ULONG rva;
    ULONG expect_rva;
    ULONG cave_off;
    UCHAR orig5[5];
    int orig_saved;
    volatile LONG active;        /* 1 iff our hook is currently installed and verified */
} ZP_CALL_HOOK;

static ZP_CALL_HOOK g_hk[6];
static volatile LONG g_any_hook_written = 0;  /* set before a call-site or trim-entry write attempt; never cleared */
static UCHAR g_ts_orig5[5];
static int g_ts_orig_saved = 0;

/* Restore a single patched call site to its exact original 5 bytes (verified).
 * Only called for hooks whose orig5 was saved (which implies g_any_hook_written == 1 already). */
static int zp_restore_hook(int idx)
{
    ZP_CALL_HOOK *h = &g_hk[idx];
    LONG cur_rel, orig_rel;
    if (!h->orig_saved) { h->active = 0; return 1; }
    if (memcmp(g_nt + h->rva, h->orig5, 5) != 0) wp_write(g_nt + h->rva, h->orig5, 5);
    if (memcmp(g_nt + h->rva, h->orig5, 5) == 0) { h->active = 0; return 1; }
    /* Restore failed: active reflects whether the site still differs from original (our hook
     * may still be live in ntoskrnl).  Driver stays resident so any live trampoline stays valid. */
    memcpy(&cur_rel, g_nt + h->rva + 1, 4);
    memcpy(&orig_rel, h->orig5 + 1, 4);
    h->active = (cur_rel != orig_rel) ? 1 : 0;
    return 0;
}

/* Install one call site (4-byte rel32 rewrite on an E8 call) and verify read-back.
 * Pre-write validation failures return 0 BEFORE g_any_hook_written is touched and before wp_write.
 * g_any_hook_written is set to 1 BEFORE the wp_write attempt and never cleared: on any write or
 * read-back failure, attempts to restore original bytes and returns 0 with h->active reflecting
 * the actual kernel bytes; DriverEntry will stay resident and return STATUS_SUCCESS. */
static int zp_patch_hook(int idx, void *target)
{
    ZP_CALL_HOOK *h = &g_hk[idx];
    UCHAR *site = g_nt + h->rva;
    LONG old, nw;
    h->active = 0;
    if (!MmIsAddressValid(site) || site[0] != 0xE8) return 0;
    old = *(LONG *)(site + 1);
    if ((ULONG64)(site + 5 + old) != (ULONG64)(g_nt + h->expect_rva)) return 0;
    memcpy(h->orig5, site, 5);
    h->orig_saved = 1;
    nw = (LONG)((ULONG64)target - (ULONG64)(site + 5));
    g_any_hook_written = 1;      /* before the write attempt: once attempted, never unload */
    if (!wp_write(site + 1, &nw, 4) || *(volatile LONG *)(site + 1) != nw || site[0] != 0xE8) {
        zp_restore_hook(idx);
        return 0;
    }
    h->active = 1;
    return 1;
}

/* Roll back ONLY compression hooks (indices 0, 1, 4, 5: site_compress_fast_reset,
 * site_compress_dict_prefix, site_compress_hc, site_compress_hc_dict_prefix);
 * decompression hooks (indices 2, 3: site_decompress, site_decompress_dict_prefix)
 * are deliberately kept installed so Store pages that were already compressed with zstd
 * before the rollback remain decodable, while new pages are native LZ4 (decoded through
 * zstd_page_decompress / zstd_page_decompress_dict's LZ4 fallback).  Returns 1 iff all
 * touched compression sites are verified byte-for-byte back to original. */
static int zp_rollback_comp_keep_dec(void)
{
    static const int comp_idx[4] = { 0, 1, 4, 5 };
    int k, ok = 1;
    for (k = 0; k < 4; k++) {
        int i = comp_idx[k];
        if (g_hk[i].orig_saved && !zp_restore_hook(i)) ok = 0;
        if (g_hk[i].orig_saved && memcmp(g_nt + g_hk[i].rva, g_hk[i].orig5, 5) != 0) ok = 0;
    }
    return ok;
}

/* ---------- bounded scanners (PE .text only, page-validity guarded) ---------- */
static UCHAR *find_cave_from(ULONG from, ULONG need)
{
    ULONG rva, run = 0, start = 0;
    if (from < g_text_start) from = g_text_start;
    for (rva = from; rva < g_text_end; rva++) {
        if ((rva & 0xFFF) == 0 && !MmIsAddressValid(g_nt + rva)) { run = 0; rva += 0xFFE; continue; }
        if (g_nt[rva] == 0xCC) {
            if (run == 0) start = rva;
            run++;
            if (run >= need) return g_nt + start;
        } else run = 0;
    }
    return NULL;
}
static UCHAR *find_cave(ULONG need) { return find_cave_from(g_text_start, need); }
static ULONG find_caller(ULONG func_rva, const UCHAR *pre, ULONG prelen)
{
    ULONG found = 0, rva; int n = 0;
    if (!func_rva) return 0;
    for (rva = g_text_start; rva + 5 <= g_text_end; rva++) {
        UCHAR *p;
        LONG d;
        if ((rva & 0xFFF) == 0 && !MmIsAddressValid(g_nt + rva)) { rva += 0xFFE; continue; }
        if ((rva & 0xFFF) > 0xFFB) continue;                   /* 5-byte call must not cross a page */
        p = g_nt + rva;
        if (p[0] != 0xE8) continue;
        d = *(LONG *)(p + 1);
        if ((ULONG64)(p + 5 + d) != (ULONG64)(g_nt + func_rva)) continue;
        if (pre && prelen) {
            if (rva < prelen) continue;
            if ((rva - prelen) & ~0xFFFULL) { if (!MmIsAddressValid(p - prelen)) continue; }
            if (memcmp(p - prelen, pre, prelen) != 0) continue;
        }
        found = rva; n++;
    }
    return (n == 1) ? found : 0;
}

/* ---- Zydis-based decoding helper for validating located sites (only within RSDS-whitelisted builds) ---- */
static ZydisDecoder g_zdec;
static int g_zdec_ok = 0;
static void zp_zinit(void)
{
    if (!g_zdec_ok && ZydisDecoderInit(&g_zdec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64) == ZYAN_STATUS_SUCCESS) g_zdec_ok = 1;
}
/* scan the ntoskrnl PE .text section for an exact byte signature; returns RVA or 0.
   The first byte and the last byte (rva + len - 1) of a candidate must both live on mapped
   pages, so a match can never straddle into an unbacked gap. */
static ULONG zp_sig_range(const UCHAR *sig, ULONG len, ULONG from, ULONG end)
{
    ULONG rva;
    if (!g_nt || len < 1 || len > 0x1000) return 0;
    if (from < 0x1000) from = 0x1000;
    if (end <= from || end - from <= len) return 0;
    for (rva = from; rva + len <= end; rva++) {
        if ((rva & 0xFFF) == 0 && !MmIsAddressValid(g_nt + rva)) { rva += 0xFFE; continue; }
        if (g_nt[rva] != sig[0]) continue;
        if (!MmIsAddressValid(g_nt + rva + len - 1)) continue;
        if (memcmp(g_nt + rva, sig, len) == 0) return rva;
    }
    return 0;
}
/* whole-image scan (code lives in .text, PAGE, PAGELK, ... - e.g. SmpDirtyStoreCreate is in PAGE);
   every page is validated with MmIsAddressValid before it is read */
static ULONG zp_sig(const UCHAR *sig, ULONG len) { return zp_sig_range(sig, len, 0x1000, g_img_end); }
/* .text-only scan for call sites (find_site) */
static ULONG zp_sig_from(const UCHAR *sig, ULONG len, ULONG from)
{
    if (from < g_text_start) from = g_text_start;
    return zp_sig_range(sig, len, from, g_text_end);
}
static ULONG find_site(const UCHAR *pat, ULONG plen, const UCHAR *pre, ULONG prelen, ULONG *out_func)
{
    ULONG rva = zp_sig_from(pat, plen, g_text_start);
    while (rva) {
        ULONG s = find_caller(rva, pre, prelen);
        if (s) { *out_func = rva; return s; }
        rva = zp_sig_from(pat, plen, rva + 1);
    }
    return 0;
}
/* decode the instruction at g_nt+rva with Zydis; returns instruction length or 0 */
static int zp_dec(ULONG rva, ZydisDecodedInstruction *insn, ZydisDecodedOperand *ops)
{
    zp_zinit();
    if (!g_zdec_ok || !g_nt) return 0;
    if (!MmIsAddressValid(g_nt + rva)) return 0;
    if (ZydisDecoderDecodeFull(&g_zdec, g_nt + rva, 16, insn, ops) != ZYAN_STATUS_SUCCESS) return 0;
    return (int)insn->length;
}
static void put_abs_jmp(UCHAR *p, ULONG64 target)
{
    p[0] = 0x48; p[1] = 0xB8;
    memcpy(p + 2, &target, 8);
    p[10] = 0xFF; p[11] = 0xE0;
}

/* Build the 69-byte trim-skip trampoline (all internal branches rel32).  Returns byte count
 * (69) or 0 on internal error.  Layout (verified against objdump of the emitted bytes):
 *   test byte [rcx+0xB8],0xF / jne orig        (WorkingSetType must be 0 = process WS)
 *   mov eax,[rcx+0x1FC] / test eax,0x40000000 / je orig   (MC Flags3 bit)
 *   mov rax,&g_mc_trim_mode
 *   cmp dword [rax],1 / jne orig               (only 1 skips; 0 or any other value runs orig)
 *   xor eax,eax / ret
 * orig:   mov [rsp+0x10],rbx / movabs rax,back / jmp rax */
static int zp_build_ts_tramp(UCHAR *b, ULONG64 flag_addr, ULONG64 back_addr)
{
    static const UCHAR p0[] = {0xF6,0x81,0xB8,0x00,0x00,0x00,0x0F};
    static const UCHAR p1[] = {0x8B,0x81,0xFC,0x01,0x00,0x00, 0xA9,0x00,0x00,0x00,0x40};
    static const UCHAR p_ts1[] = {0x83,0x38,0x01};
    static const UCHAR p_ret0[] = {0x33,0xC0,0xC3};
    static const UCHAR p_orig[] = {0x48,0x89,0x5C,0x24,0x10};
    static const UCHAR p_jmp[] = {0xFF,0xE0};
    int q = 0, f1, f2, f3, porig;

    memcpy(b + q, p0, sizeof(p0)); q += (int)sizeof(p0);
    b[q++] = 0x0F; b[q++] = 0x85; f1 = q; q += 4;          /* jne orig */
    memcpy(b + q, p1, sizeof(p1)); q += (int)sizeof(p1);
    b[q++] = 0x0F; b[q++] = 0x84; f2 = q; q += 4;          /* je orig */
    b[q++] = 0x48; b[q++] = 0xB8; memcpy(b + q, &flag_addr, 8); q += 8;
    memcpy(b + q, p_ts1, sizeof(p_ts1)); q += (int)sizeof(p_ts1);
    b[q++] = 0x0F; b[q++] = 0x85; f3 = q; q += 4;          /* jne orig */
    memcpy(b + q, p_ret0, sizeof(p_ret0)); q += (int)sizeof(p_ret0);
    porig = q;
    memcpy(b + q, p_orig, sizeof(p_orig)); q += (int)sizeof(p_orig);
    b[q++] = 0x48; b[q++] = 0xB8; memcpy(b + q, &back_addr, 8); q += 8;
    memcpy(b + q, p_jmp, sizeof(p_jmp)); q += (int)sizeof(p_jmp);
    if (q != 69) return 0;
    { LONG r; r = porig - (f1 + 4); memcpy(b + f1, &r, 4);
      r = porig - (f2 + 4); memcpy(b + f2, &r, 4);
      r = porig - (f3 + 4); memcpy(b + f3, &r, 4); }
    return q;
}

/* ---------- registry BootStatus (readable key=value fields) ---------- */
static WCHAR g_fields[704];
static int g_pos;
static char g_code[32] = "enter";
static void set_code(const char *c) { int i = 0; while (c[i] && i < 31) { g_code[i] = c[i]; i++; } g_code[i] = 0; }
static void sa(const char *s) { while (*s && g_pos < 695) g_fields[g_pos++] = (WCHAR)(unsigned char)*s++; }
static void sdecu(unsigned int v) { char b[16]; int i = 0; if (!v) b[i++] = '0'; while (v > 0 && i < 15) { b[i++] = (char)('0' + v % 10); v /= 10; } while (i > 0) { WCHAR c = (WCHAR)b[--i]; if (g_pos < 695) g_fields[g_pos++] = c; } }
static void snum(int v) { if (v < 0) { sa("-"); sdecu((unsigned int)(-(long long)v)); } else sdecu((unsigned int)v); }
static void shex(ULONG64 v) { char b[20]; int i = 0; sa("0x"); if (!v) { sa("0"); return; } while (v && i < 16) { int d = (int)(v & 15); b[i++] = (char)(d < 10 ? '0' + d : 'a' + d - 10); v >>= 4; } while (i > 0) { WCHAR c = (WCHAR)b[--i]; if (g_pos < 695) g_fields[g_pos++] = c; } }
static void write_status(void)
{
    WCHAR out[768];
    int k = 0, j;
    const char *p = "status=";
    while (*p && k < 755) out[k++] = (WCHAR)(unsigned char)*p++;
    for (j = 0; g_code[j] && k < 755; j++) out[k++] = (WCHAR)(unsigned char)g_code[j];
    {
        const char *pl = g_page_lock ? " page_locked=1" : " page_locked=0";
        while (*pl && k < 755) out[k++] = (WCHAR)(unsigned char)*pl++;
    }
    if (g_pos > 0 && k < 755) out[k++] = L' ';
    for (j = 0; j < g_pos && k < 764; j++) out[k++] = g_fields[j];
    out[k] = 0;
    RtlWriteRegistryValue(RTL_REGISTRY_ABSOLUTE, L"\\Registry\\Machine\\SOFTWARE\\ZstdMem", L"Status", REG_SZ, out, (ULONG)((k + 1) * sizeof(WCHAR)));
    RtlWriteRegistryValue(RTL_REGISTRY_ABSOLUTE, L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\zstdmem", L"BootStatus", REG_SZ, out, (ULONG)((k + 1) * sizeof(WCHAR)));
}

/* ---------- IOCTL / stats ---------- */
typedef struct {
    ULONG64 c_calls, c_bytes, c_err, d_calls, d_bytes, d_err, level, ntbase;
    ULONG64 dict_prefix_compress_calls, fb_calls, fb_err, last_zerr, last_srcsize, last_src8, last_flags;
    ULONG64 prev_store_mb, current_store_mb, store_clamp_immediate, store_check_immediate, trim_entry_first_byte, trim_mode_value;
    ULONG64 ws_pid, ws_old_min, ws_old_max, ws_flags_old, d_slot_miss;
    ULONG64 hc_calls, hc_dict_calls, hc_err;
} ZP_STATS;
#define ZP_IOCTL_GET_STATS 0x222000
#define ZP_IOCTL_SET_MINWS 0x22200C
#define ZP_IOCTL_SET_MODE 0x222010
#define ZP_IOCTL_WATCHDOG 0x222008
static PDEVICE_OBJECT g_dev = NULL;
static ULONG g_prev_store_mb = 0;

#ifdef ZP_DEBUG_IOCTLS
/* Dangerous debug-only helpers (default OFF): arbitrary-PID working-set floor and a bugcheck
   watchdog.  Compile with -DZP_DEBUG_IOCTLS to enable. */
static volatile ULONG g_ws_pid = 0; static volatile ULONG64 g_ws_old_min = 0, g_ws_old_max = 0; static volatile ULONG g_ws_flags_old = 0;
static volatile LONG g_wd_countdown = 0;
static HANDLE g_wd_handle = NULL;
static VOID wd_thread(PVOID ctx)
{
    UNREFERENCED_PARAMETER(ctx);
    for (;;) {
        LARGE_INTEGER iv;
        iv.QuadPart = -10000000LL; /* 1 s */
        KeDelayExecutionThread(KernelMode, FALSE, &iv);
        if (g_wd_countdown > 0) {
            if (InterlockedDecrement(&g_wd_countdown) == 0)
                KeBugCheckEx(0xDEAD0006, (ULONG64)g_prev_store_mb, 0, 0, 0);
        }
    }
}
#endif

static NTSTATUS zp_dispatch(PDEVICE_OBJECT dev, PIRP irp)
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    NTSTATUS st = STATUS_SUCCESS;
    UNREFERENCED_PARAMETER(dev);
    if (sp->MajorFunction == IRP_MJ_DEVICE_CONTROL && sp->Parameters.DeviceIoControl.IoControlCode == ZP_IOCTL_SET_MODE &&
               sp->Parameters.DeviceIoControl.InputBufferLength >= sizeof(ULONG) && irp->AssociatedIrp.SystemBuffer) {
        ULONG en = *(ULONG *)irp->AssociatedIrp.SystemBuffer;
        irp->IoStatus.Information = 0;
        if (g_ts_rva && g_ts_cave) {
            if (en > 1) st = STATUS_INVALID_PARAMETER;
            else g_mc_trim_mode = (LONG)en;  /* 0 = normal, 1 = keep-in-ram; .text is never rewritten */
        } else {
            st = STATUS_INVALID_DEVICE_REQUEST;
        }
    } else if (sp->MajorFunction == IRP_MJ_DEVICE_CONTROL && sp->Parameters.DeviceIoControl.IoControlCode == ZP_IOCTL_GET_STATS &&
        sp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(ZP_STATS) && irp->AssociatedIrp.SystemBuffer) {
        ZP_STATS *s = (ZP_STATS *)irp->AssociatedIrp.SystemBuffer;
        s->c_calls = (ULONG64)g_c_calls; s->c_bytes = (ULONG64)g_c_bytes; s->c_err = (ULONG64)g_c_err;
        s->d_calls = (ULONG64)g_d_calls; s->d_bytes = (ULONG64)g_d_bytes; s->d_err = (ULONG64)g_d_err;
        s->d_slot_miss = (ULONG64)g_d_slot_miss;
        s->hc_calls = (ULONG64)g_hc_calls; s->hc_dict_calls = (ULONG64)g_hc_dict_calls; s->hc_err = (ULONG64)g_hc_err;
        s->level = ZP_LEVEL; s->ntbase = (ULONG64)g_nt;
        s->dict_prefix_compress_calls = (ULONG64)g_dict_prefix_compress_calls; s->fb_calls = (ULONG64)g_fb_calls; s->fb_err = (ULONG64)g_fb_err;
        s->last_zerr = (ULONG64)g_d_last_zerr; s->last_srcsize = (ULONG64)g_d_last_srcsize; s->last_src8 = (ULONG64)g_d_last_src8; s->last_flags = (ULONG64)g_d_last_flags;
        s->prev_store_mb = (ULONG64)g_prev_store_mb;
        { UCHAR *psp = *(UCHAR **)(g_nt + 0xFC7EE0); UCHAR *smp = psp ? *(UCHAR **)(psp + 0x18) : NULL;
          s->current_store_mb = smp ? (ULONG64)*(ULONG *)(smp + 0x8B4) : 0; }
        s->store_clamp_immediate = g_rva_store_clamp ? (ULONG64)*(ULONG *)(g_nt + g_rva_store_clamp + 1) : 0;
        s->store_check_immediate = g_rva_store_check ? (ULONG64)*(ULONG *)(g_nt + g_rva_store_check + 3) : 0;
        s->trim_entry_first_byte = g_ts_rva ? (ULONG64)g_nt[g_ts_rva] : 0;
        s->trim_mode_value = (ULONG64)g_mc_trim_mode;
#ifdef ZP_DEBUG_IOCTLS
        s->ws_pid = (ULONG64)g_ws_pid; s->ws_old_min = g_ws_old_min; s->ws_old_max = g_ws_old_max; s->ws_flags_old = (ULONG64)g_ws_flags_old;
#endif
        irp->IoStatus.Information = sizeof(ZP_STATS);
    }
#ifdef ZP_DEBUG_IOCTLS
    else if (sp->MajorFunction == IRP_MJ_DEVICE_CONTROL && sp->Parameters.DeviceIoControl.IoControlCode == ZP_IOCTL_WATCHDOG &&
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
            *pmin = 0x40000;
            if (*pmax < 0x100000) *pmax = 0x100000;
            g_ws_pid = pid;
            ObDereferenceObject(proc);
        }
        irp->IoStatus.Information = 0;
    }
#endif
    else {
        irp->IoStatus.Information = 0;
        if (sp->MajorFunction == IRP_MJ_DEVICE_CONTROL) st = STATUS_INVALID_DEVICE_REQUEST;
    }
    irp->IoStatus.Status = st;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return st;
}

/* ---------- device creation with an explicit SYSTEM/Administrators-only DACL ---------- */
static NTSTATUS zp_create_secure_device(PDRIVER_OBJECT drv, PUNICODE_STRING name, PDEVICE_OBJECT *out)
{
    /* equivalent of SDDL_DEVOBJ_SYS_ALL_ADM_ALL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)" */
    struct zp_sid2 { UCHAR rev, cnt; UCHAR auth[6]; ULONG sub[2]; };   /* SID layout for 1- and 2-subauthority SIDs */
    static const UCHAR nt_auth[6] = { 0, 0, 0, 0, 0, 5 };
    struct zp_sid2 sid_sys, sid_adm;
    UCHAR buf[sizeof(SECURITY_DESCRIPTOR) + 96];
    SECURITY_DESCRIPTOR *sd = (SECURITY_DESCRIPTOR *)buf;
    PACL acl = (PACL)(buf + sizeof(SECURITY_DESCRIPTOR));
    NTSTATUS st;
    memset(&sid_sys, 0, sizeof(sid_sys)); memset(&sid_adm, 0, sizeof(sid_adm));
    sid_sys.rev = SID_REVISION; sid_sys.cnt = 1; memcpy(sid_sys.auth, nt_auth, 6); sid_sys.sub[0] = 0x12;           /* S-1-5-18 LocalSystem */
    sid_adm.rev = SID_REVISION; sid_adm.cnt = 2; memcpy(sid_adm.auth, nt_auth, 6); sid_adm.sub[0] = 0x20; sid_adm.sub[1] = 0x220; /* S-1-5-32-544 Administrators */
    if (!NT_SUCCESS(RtlCreateSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION))) return STATUS_INVALID_PARAMETER;
    if (!NT_SUCCESS(RtlCreateAcl(acl, 96, ACL_REVISION))) return STATUS_INVALID_ACL;
    if (!NT_SUCCESS(RtlAddAccessAllowedAce(acl, ACL_REVISION, GENERIC_ALL, (PSID)&sid_sys))) return STATUS_INVALID_ACL;
    if (!NT_SUCCESS(RtlAddAccessAllowedAce(acl, ACL_REVISION, GENERIC_ALL, (PSID)&sid_adm))) return STATUS_INVALID_ACL;
    if (!NT_SUCCESS(RtlSetDaclSecurityDescriptor(sd, TRUE, acl, FALSE))) return STATUS_INVALID_SECURITY_DESCR;
    sd->Control |= SE_DACL_PROTECTED;
    /* FILE_DEVICE_SECURE_OPEN applies the device DACL (SYSTEM/Administrators only) to relative
     * opens as well, closing \\.\ZstdMem\<anything> bypasses of the device ACL. */
    st = IoCreateDevice(drv, 0, name, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, out);
    if (NT_SUCCESS(st) && *out) {
        NTSTATUS ss = ObSetSecurityObjectByPointer(*out, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
        if (!NT_SUCCESS(ss)) {
            IoDeleteDevice(*out);
            *out = NULL;
            return ss;
        }
    }
    return st;
}

/* ---- dynamic size parameters (install script writes them under the service's Parameters key) ---- */
static ULONG g_store_cap_mb = 0x20000;     /* per-process keyed store size, MB (registry MaxStoreSizeMB, default 128 GB) */
static ULONG g_vspf_cap_pages = 0x400000;  /* Virtual Store Paging File cap, pages (registry MaxStorePagefilePages, default 16 GB) */
static ULONG g_use_original_lz4_def = 0;
static ULONG g_use_original_lz4 = 0;       /* registry Parameters\UseOriginalLz4: 1 = relax store caps only, keep native LZ4 codec */
static ULONG g_keep_in_ram_def = 0;
static ULONG g_keep_in_ram = 0;            /* registry Parameters\KeepInRam: 1 = boot in keep-in-ram trim mode (full zstd mode only) */
static VOID zp_read_params(VOID) {
    RTL_QUERY_REGISTRY_TABLE tab[5];
    memset(tab, 0, sizeof(tab));
    tab[0].Flags = RTL_QUERY_REGISTRY_DIRECT; tab[0].Name = L"MaxStoreSizeMB";
    tab[0].EntryContext = &g_store_cap_mb; tab[0].DefaultType = REG_DWORD; tab[0].DefaultData = &g_store_cap_mb; tab[0].DefaultLength = sizeof(ULONG);
    tab[1].Flags = RTL_QUERY_REGISTRY_DIRECT; tab[1].Name = L"MaxStorePagefilePages";
    tab[1].EntryContext = &g_vspf_cap_pages; tab[1].DefaultType = REG_DWORD; tab[1].DefaultData = &g_vspf_cap_pages; tab[1].DefaultLength = sizeof(ULONG);
    tab[2].Flags = RTL_QUERY_REGISTRY_DIRECT; tab[2].Name = L"UseOriginalLz4";
    tab[2].EntryContext = &g_use_original_lz4; tab[2].DefaultType = REG_DWORD; tab[2].DefaultData = &g_use_original_lz4_def; tab[2].DefaultLength = sizeof(ULONG);
    tab[3].Flags = RTL_QUERY_REGISTRY_DIRECT; tab[3].Name = L"KeepInRam";
    tab[3].EntryContext = &g_keep_in_ram; tab[3].DefaultType = REG_DWORD; tab[3].DefaultData = &g_keep_in_ram_def; tab[3].DefaultLength = sizeof(ULONG);
    /* tab[4] left all-zero as terminator */
    RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\zstdmem\\Parameters", tab, NULL, NULL);
    if (g_store_cap_mb < 0x100 || g_store_cap_mb > 0x100000) g_store_cap_mb = 0x20000;   /* clamp 256 MB .. 1 TB */
    if (g_vspf_cap_pages < 0x40000 || g_vspf_cap_pages > 0xFFFFFFFE) g_vspf_cap_pages = 0x400000;  /* clamp 1 GB .. 16 TB */
    g_use_original_lz4 = g_use_original_lz4 ? 1 : 0;
    g_keep_in_ram = g_keep_in_ram ? 1 : 0;
}

/* Apply the store capacity relaxation patches (r_clamp, r_chk, r_vspf immediates via wp_write
 * and SmPartition+0x8B4 store cap in non-paged pool), backing up and verifying each and rolling
 * back all four to their original values if any write fails verification.  On success sets
 * g_rva_store_clamp / g_rva_store_check / g_rva_vspf to their RVAs and returns 1; on rollback returns 0
 * with each rva variable kept non-zero only if that site still differs from original after the
 * rollback attempt (so limits=N/3 never understates sites still modified in the kernel). */
static int zp_apply_store_caps(ULONG r_clamp, ULONG r_chk, ULONG r_vspf, UCHAR *smp)
{
    ULONG nv = g_store_cap_mb * 8;
    UCHAR orig_clamp[4], orig_chk[4], orig_vspf[7], nv7[7];
    int c1 = 0, c2 = 0, c3 = 0, cap_fail = 0;
    if (!smp) return 0;
    if (nv > 0x0FFFFFFF) nv = 0x0FFFFFFF;   /* region count clamp = MaxStoreSizeMB * 8 */
    memcpy(orig_clamp, g_nt + r_clamp + 1, 4);
    memcpy(orig_chk, g_nt + r_chk + 3, 4);
    memcpy(orig_vspf, g_nt + r_vspf, 7);
    g_prev_store_mb = *(ULONG *)(smp + 0x8B4);

    nv7[0] = 0xB8;
    nv7[1] = (UCHAR)(g_vspf_cap_pages);
    nv7[2] = (UCHAR)(g_vspf_cap_pages >> 8);
    nv7[3] = (UCHAR)(g_vspf_cap_pages >> 16);
    nv7[4] = (UCHAR)(g_vspf_cap_pages >> 24);
    nv7[5] = 0x90; nv7[6] = 0x90;

    if (wp_write(g_nt + r_clamp + 1, &nv, 4) && *(volatile ULONG *)(g_nt + r_clamp + 1) == nv) {
        c1 = 1; g_rva_store_clamp = r_clamp;
    } else cap_fail = 1;

    { ULONG nv_chk = nv - 1;
      if (wp_write(g_nt + r_chk + 3, &nv_chk, 4) && *(volatile ULONG *)(g_nt + r_chk + 3) == nv_chk) {
          c2 = 1; g_rva_store_check = r_chk;
      } else cap_fail = 1; }

    if (wp_write(g_nt + r_vspf, nv7, 7) && memcmp(g_nt + r_vspf, nv7, 7) == 0) {
        c3 = 1; g_rva_vspf = r_vspf;
    } else cap_fail = 1;

    *(ULONG *)(smp + 0x8B4) = g_store_cap_mb;
    if (*(volatile ULONG *)(smp + 0x8B4) != g_store_cap_mb) cap_fail = 1;

    if (cap_fail) {
        *(ULONG *)(smp + 0x8B4) = g_prev_store_mb;
        if (c3 || memcmp(g_nt + r_vspf, orig_vspf, 7) != 0) wp_write(g_nt + r_vspf, orig_vspf, 7);
        if (c2 || memcmp(g_nt + r_chk + 3, orig_chk, 4) != 0) wp_write(g_nt + r_chk + 3, orig_chk, 4);
        if (c1 || memcmp(g_nt + r_clamp + 1, orig_clamp, 4) != 0) wp_write(g_nt + r_clamp + 1, orig_clamp, 4);
        g_rva_store_clamp = (memcmp(g_nt + r_clamp + 1, orig_clamp, 4) != 0) ? r_clamp : 0;
        g_rva_store_check   = (memcmp(g_nt + r_chk + 3, orig_chk, 4) != 0) ? r_chk : 0;
        g_rva_vspf     = (memcmp(g_nt + r_vspf, orig_vspf, 7) != 0) ? r_vspf : 0;
        return 0;
    }
    return 1;
}

static void sa_hook_fields(int rb_state)
{
    int i, n = 0, lim = 0;
    for (i = 0; i < 6; i++) if (g_hk[i].active) n++;
    if (g_rva_store_clamp) lim++;
    if (g_rva_store_check) lim++;
    if (g_rva_vspf) lim++;
    sa(" codec_hooks="); snum(n); sa("/6");
    sa(" limits="); snum(lim); sa("/3");
    sa(" trim_hook="); snum((g_ts_rva && g_ts_cave) ? 1 : 0);
    sa(" trim_mode="); sa(g_mc_trim_mode == 1 ? "keep-in-ram" : "normal");
    sa(" use_original_lz4="); snum(g_use_original_lz4 ? 1 : 0);
    sa(" rollback="); snum(rb_state);
}
static void sa_size_fields(void)
{
    sa(" max_store_mb="); sdecu((unsigned int)g_store_cap_mb);
    sa(" max_vspf_pages="); sdecu((unsigned int)g_vspf_cap_pages);
    sa(" prev_store_mb="); sdecu((unsigned int)g_prev_store_mb);
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    ULONG fn_compress_fast_reset = 0, fn_compress_dict_prefix = 0, fn_decompress = 0, fn_decompress_dict_prefix = 0;
    ULONG fn_compress_hc = 0, fn_compress_hc_dict_prefix = 0;
    ULONG site_compress_fast_reset = 0, site_compress_dict_prefix = 0, site_decompress = 0, site_decompress_dict_prefix = 0;
    ULONG site_compress_hc = 0, site_compress_hc_dict_prefix = 0;
    ULONG r_ts = 0, r_clamp = 0, r_chk = 0, r_vspf = 0;
    UCHAR *cave = NULL, *cave_ts = NULL;
    UCHAR orig_cave[96];
    UCHAR *psp = NULL, *smp = NULL;
    int ok_dec;
    UNREFERENCED_PARAMETER(RegistryPath);
    g_pos = 0;
    g_fields[0] = 0;
    set_code("enter");
    write_status();
    g_nt = find_nt();
    if (!g_nt) { set_code("NT_NOT_FOUND"); write_status(); return STATUS_UNSUCCESSFUL; }
    zp_text_init();
    sa(" ntbase="); shex((ULONG64)g_nt);
    zp_read_params();

    /* ---- build validation: refuse to patch an unknown kernel ---- */
    if (!zp_check_rsds()) { set_code("KERNEL_BUILD_MISMATCH"); write_status(); return STATUS_REVISION_MISMATCH; }
    sa(" kernel_match=ok");

    /* lock the pageable PAGE section before scanning/patching it (see header comment 5) */
    if (!zp_lock_page()) { set_code("ABORT_PAGELOCK"); write_status(); return STATUS_UNSUCCESSFUL; }
   

    /* ---- phase A: locate & validate every site (read-only) ---- */
    {
        static const UCHAR p_fast[] = {0x48,0x8b,0xc4,0x44,0x89,0x48,0x20,0x4c,0x89,0x40,0x18,0x48,0x89,0x50,0x10,0x48,0x89,0x48,0x08};
        static const UCHAR p_dictc[] = {0x48,0x89,0x5c,0x24,0x08,0x57,0x48,0x83,0xec,0x30,0x8b,0x82,0x28,0x40,0x00,0x00,0x49,0x8b,0xd8};
        static const UCHAR p_dictd[] = {0x48,0x83,0xec,0x38,0x49,0x8b,0xc0,0x44,0x8b,0xc2,0x48,0x8b,0xd0,0xe8};
        static const UCHAR pre_fast[] = {0x48,0x8b,0xd6,0x44,0x89,0x4c,0x24,0x20};
        static const UCHAR pre_dictc[] = {0x48,0x89,0x6c,0x24,0x20};
        static const UCHAR pre_dictd[] = {0x48,0x89,0x44,0x24,0x30};
        /* HC wrapper bodies and the unique instruction prefixes immediately before their call sites */
        static const UCHAR p_hc[] = {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x10,0x57,0x48,0x83,0xec,0x30,0x48,0x8b,0xda,0x49,0x8b,0xf1,0x8b,0x54,0x24,0x70,0x48,0x8b,0xf9};
        static const UCHAR p_hcp[] = {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x10,0x57,0x48,0x83,0xec,0x30,0x8b,0x82,0x40,0x00,0x04,0x00,0x49,0x8b,0xf8,0x48,0x03,0x82,0x38,0x00,0x04,0x00};
        static const UCHAR pre_hc[] = {0x48,0x89,0x44,0x24,0x28,0x44,0x89,0x4c,0x24,0x20,0x4c,0x8b,0xcd};
        static const UCHAR pre_hcp[] = {0x45,0x89,0x4b,0xb0,0x4d,0x89,0x43,0xa8,0x4c,0x8b,0xc6};
        site_compress_fast_reset = find_site(p_fast, sizeof(p_fast), pre_fast, sizeof(pre_fast), &fn_compress_fast_reset);
        site_compress_dict_prefix = find_site(p_dictc, sizeof(p_dictc), pre_dictc, sizeof(pre_dictc), &fn_compress_dict_prefix);
        site_decompress_dict_prefix = find_site(p_dictd, sizeof(p_dictd), pre_dictd, sizeof(pre_dictd), &fn_decompress_dict_prefix);
        site_compress_hc = find_site(p_hc, sizeof(p_hc), pre_hc, sizeof(pre_hc), &fn_compress_hc);
        site_compress_hc_dict_prefix = find_site(p_hcp, sizeof(p_hcp), pre_hcp, sizeof(pre_hcp), &fn_compress_hc_dict_prefix);
        /* the non-prefix LZ4 decompress call sits 12 bytes after the dict-prefix call: jmp +0x0a; mov [rsp+20h],rax; call */
        if (site_decompress_dict_prefix) {
            UCHAR *q = g_nt + site_decompress_dict_prefix;
            if (q[5] == 0xEB && q[6] == 0x0A && q[7] == 0x48 && q[8] == 0x89 && q[9] == 0x44 && q[10] == 0x24 && q[11] == 0x20 && q[12] == 0xE8) {
                LONG d = *(LONG *)(q + 13);
                fn_decompress = (ULONG)((ULONG64)(q + 17 + d) - (ULONG64)g_nt);
                site_decompress = site_decompress_dict_prefix + 12;
            }
        }
        sa(" site_rvas=");
        shex(site_compress_fast_reset); sa("/");
        shex(site_compress_dict_prefix); sa("/");
        shex(site_decompress); sa("/");
        shex(site_decompress_dict_prefix);

        cave = find_cave(96);
        /* trim-skip site */
        {
            static const UCHAR s_trim[] = {0x48,0x89,0x5c,0x24,0x10,0x55,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41,0x57,0x48,0x83,0xec,0x40,0x8b,0x99,0xb8,0x00,0x00,0x00};
            r_ts = zp_sig(s_trim, sizeof(s_trim));
            cave_ts = find_cave_from(0x6CF2F7, 96);
        }
        /* store size patch sites */
        {
            static const UCHAR s_clamp[] = {0xb9,0x00,0x00,0x04,0x00,0x48,0x3b,0xc1,0x48,0x0f,0x43,0xc1,0x45,0x33,0xc9};
            static const UCHAR s_cmp[] = {0xff,0xc8,0x3d,0xff,0xff,0x03,0x00,0x77,0x30,0x41,0x8b,0x57,0x08};
            static const UCHAR s_vspf[] = {0x48,0x8b,0x81,0xc8,0x41,0x00,0x00,0x8b,0x91,0xbc,0x04,0x00,0x00,0x48,0x05,0xff,0xff,0x03,0x00,0x48,0x25};
            r_clamp = zp_sig(s_clamp, sizeof(s_clamp));
            r_chk = zp_sig(s_cmp, sizeof(s_cmp));
            r_vspf = zp_sig(s_vspf, sizeof(s_vspf));
        }
        /* decode checks via Zydis before touching anything */
        {
            ZydisDecodedInstruction ins; ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
            ok_dec = 1;
            if (r_clamp) ok_dec = ok_dec && (zp_dec(r_clamp, &ins, ops) == 5 && ins.mnemonic == ZYDIS_MNEMONIC_MOV && *(ULONG *)(g_nt + r_clamp + 1) == 0x40000);
            else ok_dec = 0;
            if (r_chk) ok_dec = ok_dec && (zp_dec(r_chk + 2, &ins, ops) == 5 && ins.mnemonic == ZYDIS_MNEMONIC_CMP && *(ULONG *)(g_nt + r_chk + 3) == 0x3FFFF);
            else ok_dec = 0;
            if (r_vspf) ok_dec = ok_dec && (zp_dec(r_vspf, &ins, ops) == 7 && ins.mnemonic == ZYDIS_MNEMONIC_MOV);
            else ok_dec = 0;
            if (r_ts) ok_dec = ok_dec && (zp_dec(r_ts, &ins, ops) == 5 && ins.mnemonic == ZYDIS_MNEMONIC_MOV);
            else ok_dec = 0;
        }
        /* SmPartition (PspSystemPartition global is a fixed offset of this RSDS-validated build) */
        psp = *(UCHAR **)(g_nt + 0xFC7EE0);
        smp = psp ? *(UCHAR **)(psp + 0x18) : NULL;

        if (!(fn_compress_fast_reset && fn_compress_dict_prefix && fn_decompress && fn_decompress_dict_prefix && fn_compress_hc && fn_compress_hc_dict_prefix && site_compress_fast_reset && site_compress_dict_prefix && site_compress_hc && site_compress_hc_dict_prefix && site_decompress && site_decompress_dict_prefix)) { zp_unlock_page(); set_code("ABORT_SIG"); write_status(); return STATUS_UNSUCCESSFUL; }
        if (!cave || !r_ts || !cave_ts || (cave_ts < cave + 96 && cave_ts + 96 > cave)) { zp_unlock_page(); set_code("ABORT_CAVE"); write_status(); return STATUS_UNSUCCESSFUL; }
        /* Section residency facts verified on baseline ntoskrnl:
         * r_clamp=0xA4565C is inside PAGE [0x704000, 0xB5E928); r_chk=0x3E7E1C, r_vspf=0x4F6B88
         * and r_ts=0x2BA760 are inside non-pageable .text [0x200000, 0x70380D). */
        if (r_clamp && !(r_clamp >= g_page_start && r_clamp < g_page_end)) ok_dec = 0;
        if (r_chk && !(r_chk >= g_text_start && r_chk < g_text_end)) ok_dec = 0;
        if (r_vspf && !(r_vspf >= g_text_start && r_vspf < g_text_end)) ok_dec = 0;
        if (r_ts && !(r_ts >= g_text_start && r_ts < g_text_end)) ok_dec = 0;
        if (!r_clamp || !r_chk || !r_vspf || !ok_dec) { zp_unlock_page(); set_code("ABORT_DEC"); write_status(); return STATUS_UNSUCCESSFUL; }
        if (!smp) { zp_unlock_page(); set_code("ABORT_SMP"); write_status(); return STATUS_UNSUCCESSFUL; }
    }

    /* ---- init static zstd contexts (before any hook can fire; also done in UseOriginalLz4 mode) ---- */
    if (!zp_init_ctx()) { zp_free_ctx(); zp_unlock_page(); set_code("ABORT_CTX"); write_status(); return STATUS_INSUFFICIENT_RESOURCES; }
    sa(" cctx="); snum(g_n_cctx); sa(" dctx="); snum(g_n_dctx);
    sa(" cctx_bytes="); shex((ULONG64)g_cctx_size); sa(" dctx_bytes="); shex((ULONG64)g_dctx_size);

    /* ---- phase B: apply patches (all writes via MDL-backed wp_write) ----
       Residency rules:
       - Patch decompression hooks (site_decompress, site_decompress_dict_prefix) FIRST, before any compression hook.
       - Never install compression hooks unless BOTH decompression hooks are active.
       - On compression hook failure, stop installing further compression hooks, roll back
         already-installed compression hooks to LZ4 and KEEP decompression hooks active.
       - g_any_hook_written is set to 1 BEFORE any call-site or trim-entry write attempt and is
         NEVER cleared.  Once g_any_hook_written == 1, DriverEntry MUST stay resident with PAGE
         locked and return STATUS_SUCCESS (even if write verification or restore fails).
       - Never call zp_apply_store_caps when neither decompression hook is installed.
       - Only when g_any_hook_written == 0 may DriverEntry return failure, and only after
         leaving ZERO kernel modifications (cave padding restored, caps and SmPartition
         untouched, context pool freed, PAGE unlocked). */
    g_orig_dec0 = (orig_dec0_t)(g_nt + fn_decompress);
    g_orig_decP = (orig_decP_t)(g_nt + fn_decompress_dict_prefix);
    g_hk[0].rva = site_compress_fast_reset; g_hk[0].expect_rva = fn_compress_fast_reset;  g_hk[0].cave_off = 0;    /* #1 zstd_compress */
    g_hk[1].rva = site_compress_dict_prefix; g_hk[1].expect_rva = fn_compress_dict_prefix; g_hk[1].cave_off = 16;   /* #2 zstd_compress_dict */
    g_hk[2].rva = site_decompress; g_hk[2].expect_rva = fn_decompress; g_hk[2].cave_off = 32;   /* #3 zstd_page_decompress */
    g_hk[3].rva = site_decompress_dict_prefix; g_hk[3].expect_rva = fn_decompress_dict_prefix; g_hk[3].cave_off = 48;   /* #4 zstd_page_decompress_dict */
    g_hk[4].rva = site_compress_hc; g_hk[4].expect_rva = fn_compress_hc; g_hk[4].cave_off = 64;   /* #5 zstd_compress_hc */
    g_hk[5].rva = site_compress_hc_dict_prefix; g_hk[5].expect_rva = fn_compress_hc_dict_prefix; g_hk[5].cave_off = 80; /* #6 zstd_compress_hc_dict */

    if (g_use_original_lz4) {
        /* UseOriginalLz4 registry mode ("relax caps only, keep original LZ4"): same binary,
         * zstd contexts were allocated by zp_init_ctx() above, but NO codec hook and NO
         * trim-skip hook is installed.  g_mc_trim_mode is forced to 0 (normal); only store
         * size limits are relaxed so pages use native kernel LZ4 compress and decompress. */
        int cap_ok, rb_lz;
        g_mc_trim_mode = 0;
        g_ts_rva = 0; g_ts_cave = NULL;
        cap_ok = zp_apply_store_caps(r_clamp, r_chk, r_vspf, smp);
        rb_lz = cap_ok ? 0 : 3;
        sa_hook_fields(rb_lz);
        sa_size_fields();
        set_code("DONE");
        write_status();
    } else {
    /* Codec cave thunks are data only until a call site jumps to them. */
    {
        UCHAR tbuf[96];
        memcpy(orig_cave, cave, sizeof(orig_cave));
        memset(tbuf, 0xCC, sizeof(tbuf));
        put_abs_jmp(tbuf + 0, (ULONG64)&zstd_compress);
        put_abs_jmp(tbuf + 16, (ULONG64)&zstd_compress_dict);
        put_abs_jmp(tbuf + 32, (ULONG64)&zstd_page_decompress);
        put_abs_jmp(tbuf + 48, (ULONG64)&zstd_page_decompress_dict);
        put_abs_jmp(tbuf + 64, (ULONG64)&zstd_compress_hc);
        put_abs_jmp(tbuf + 80, (ULONG64)&zstd_compress_hc_dict);
        if (!wp_write(cave, tbuf, sizeof(tbuf))) {
            /* g_any_hook_written == 0: zero call sites and zero trim-entry writes attempted. */
            if (memcmp(cave, orig_cave, sizeof(orig_cave)) != 0) wp_write(cave, orig_cave, sizeof(orig_cave));
            zp_free_ctx();
            zp_unlock_page();
            set_code("FAIL_CAVE");
            sa_hook_fields(0);
            sa_size_fields();
            write_status();
            return STATUS_UNSUCCESSFUL;
        }
    }

    {
        int r_sd, r_sq, comp_failed = 0, rb_state = 0;
        int normal_mode = 0;
        /* 1) Decompression hooks first (indices 2 and 3). */
        r_sd = zp_patch_hook(2, cave + 32);
        r_sq = zp_patch_hook(3, cave + 48);

        /* 2) Compression hooks ONLY if both decompression hooks succeeded. */
        if (r_sd == 1 && r_sq == 1) {
            static const int comp_order[4] = { 0, 1, 4, 5 };   /* indices 0 (#1), 1 (#2), 4 (#5), 5 (#6) */
            int k;
            for (k = 0; k < 4; k++) {
                int i = comp_order[k];
                if (!zp_patch_hook(i, cave + g_hk[i].cave_off)) { comp_failed = 1; break; }
            }
            if (comp_failed) {
                int rb_ok;
                g_mc_trim_mode = 0;
                rb_ok = zp_rollback_comp_keep_dec();
                rb_state = rb_ok ? 1 : 2;   /* 1 = comp rolled back clean & dec kept; 2 = restore verify error */
            } else {
                normal_mode = 1;
            }
        } else {
            /* Dec hooks not both active: compression hooks are never installed. */
            g_mc_trim_mode = 0;
        }

        /* 3) Trim-skip trampoline only in full normal zstd mode.  KeepInRam=1 sets
         *    g_mc_trim_mode = 1 BEFORE installing the trim hook. */
        if (normal_mode) {
            g_mc_trim_mode = g_keep_in_ram ? 1 : 0;
#ifndef ZP_NO_TRIMSKIP
            UCHAR s4[96];
            int q = zp_build_ts_tramp(s4, (ULONG64)&g_mc_trim_mode, (ULONG64)(g_nt + r_ts + 5));
            if (q > 0 && q <= (int)sizeof(s4) && wp_write(cave_ts, s4, (SIZE_T)q)) {
                UCHAR j4[5];
                LONG rel = (LONG)((ULONG64)cave_ts - (ULONG64)(g_nt + r_ts + 5));
                memcpy(g_ts_orig5, g_nt + r_ts, 5);
                g_ts_orig_saved = 1;
                j4[0] = 0xE9; memcpy(j4 + 1, &rel, 4);
                g_any_hook_written = 1;   /* before the trim entry write attempt; never cleared */
                if (wp_write(g_nt + r_ts, j4, 5) && g_nt[r_ts] == 0xE9 && *(volatile LONG *)(g_nt + r_ts + 1) == rel) {
                    g_ts_rva = r_ts; g_ts_cave = cave_ts;
                } else {
                    if (memcmp(g_nt + r_ts, g_ts_orig5, 5) != 0) wp_write(g_nt + r_ts, g_ts_orig5, 5);
                    g_ts_orig_saved = (memcmp(g_nt + r_ts, g_ts_orig5, 5) == 0) ? 0 : 1;
                    /* Even if the E9 stayed in ntoskrnl, cave_ts reads g_mc_trim_mode == 0 and
                     * tail-jumps to r_ts+5; driver stays resident so cave_ts never unmaps. */
                    g_ts_rva = 0; g_ts_cave = NULL; g_mc_trim_mode = 0;
                }
            } else {
                g_mc_trim_mode = 0;
            }
#endif
        }

        /* KeepInRam invariant: UseOriginalLz4 or ANY degraded mode (trim_hook == 0) forces 0. */
        if (!g_ts_rva || !g_ts_cave) g_mc_trim_mode = 0;

        /* 4) Store capacity patches (r_clamp in locked PAGE; r_chk / r_vspf in .text):
         *    NEVER call zp_apply_store_caps when neither decompression hook is installed. */
        if (r_sd || r_sq) {
            int cap_ok = zp_apply_store_caps(r_clamp, r_chk, r_vspf, smp);
            if (!cap_ok && rb_state == 0) rb_state = 3;
        } else {
            /* Both decompression hooks failed to install: caps were never applied. */
            g_rva_store_clamp = 0; g_rva_store_check = 0; g_rva_vspf = 0;
            g_mc_trim_mode = 0;
        }

        /* 5) Residency gate:
         *    g_any_hook_written == 0 -> no call-site or trim-entry write was ever attempted;
         *      restore cave padding, free preallocated context pool, unlock PAGE, return failure
         *      with ZERO kernel modifications remaining.
         *    g_any_hook_written == 1 -> a write was attempted (even if it failed or rollback
         *      failed): stay resident with PAGE locked and return STATUS_SUCCESS. */
        if (!g_any_hook_written) {
            if (memcmp(cave, orig_cave, sizeof(orig_cave)) != 0) wp_write(cave, orig_cave, sizeof(orig_cave));
            zp_free_ctx();
            zp_unlock_page();
            set_code("FAIL_PATCH");
           
            sa_hook_fields(rb_state);
            sa_size_fields();
            write_status();
            return STATUS_UNSUCCESSFUL;
        }

        sa_hook_fields(rb_state);
        sa_size_fields();
        set_code("DONE");
        write_status();
    }
    }

    /* ---- control device (SYSTEM / Administrators only, FILE_DEVICE_SECURE_OPEN) ---- */
    {
        UNICODE_STRING dn, sl;
        NTSTATUS ds, ls;
        RtlInitUnicodeString(&dn, L"\\Device\\ZstdMem");
        RtlInitUnicodeString(&sl, L"\\DosDevices\\ZstdMem");
        ds = zp_create_secure_device(DriverObject, &dn, &g_dev);
        ls = STATUS_UNSUCCESSFUL;
        if (NT_SUCCESS(ds)) {
            ls = IoCreateSymbolicLink(&sl, &dn);
            DriverObject->MajorFunction[IRP_MJ_CREATE] = zp_dispatch;
            DriverObject->MajorFunction[IRP_MJ_CLOSE] = zp_dispatch;
            DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = zp_dispatch;
        }
        sa(" device_status="); shex((ULONG64)(ULONG)ds);
        sa(" symlink_status="); shex((ULONG64)(ULONG)ls);
        write_status();
    }
    return STATUS_SUCCESS;
}
