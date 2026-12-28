/* os2/iwm_d32_fw.c -- ring-0 firmware staging, category 0x91 IOCTL,
 * and M2 FH service-channel INIT loader for IWMFWLD.EXE.
 * Declarations: Dev32lib.h, Dev32Help.h, strategy.h (OS2Stuff/Drv32). */
#include "Dev32lib.h"
#include "iwm_hw.h"
#include "iwm_fw_loader.h"
#include "iwm_rx.h"
#include "iwm_tx.h"
#include "iwm_init_fw.h"
#include "iwm_rt_fw.h"
#include "iwm_assoc.h"
#include "iwm_sta.h"
#include "iwm_data.h"
#include "iwm_crypto.h"
#include "iwm_pmf.h"
#include "iwm_supp.h"
#include "iwm_sae.h"
#include "iwm_roam.h"
#include "iwm_iwpa_oid.h"
#include "iwm_ndis.h"
#include "iwm_os2.h"
#include "iwm_d32.h"
#include "iwm_version.h"

/* d120/d122 (moved here in d124) */
#ifndef IWM_PMF_KEY_FLAG
#define IWM_PMF_KEY_FLAG 1      /* STA_KEY_MFP on the keys of an MFP link */
#endif
/* d122: on by default.  naslow.log: the AP accepted the encrypted ADDBA
 * response (pmf tx ok 1, reorder queued 3840245), so encrypted block-ack
 * action frames work; without a transmit agreement every data frame of an
 * SAE link went out alone (txba req 0, ba-notif 0, 802396 single TX
 * responses).  -dIWM_PMF_TXBA=0 restores the d115-d121 behaviour. */
#ifndef IWM_PMF_TXBA
#define IWM_PMF_TXBA 1          /* 1: also request transmit BA under MFP */
#endif

/* d148: link supervision and roaming (include/iwm_roam.h).
 *   IWM_BCN_LOSS  1: the firmware's missed-beacon notifications take a dead
 *                 link down (move.log: 984 of them were ignored).
 *   IWM_ROAM      1: a weak or beaconless link scans for a stronger BSS of
 *                 the same SSID and security and moves to it (internal WPA,
 *                 WPA3 or open; not with WPA_SUPPLICANT.EXE, not with a
 *                 BSSID set through OID_802_11_BSSID).
 *   IWM_ASSOC_SCAN 1: an XWLAN scan request while associated runs a real
 *                 scan (off-channel time limited, iwm_rt_fw.h) when the
 *                 last one is IWM_ASSOC_SCAN_MIN_MS old; 0 = d147 (cache).
 *   IWM_PMKSA     1: SAE PMKSA caching (an association to a BSS with a
 *                 cached PMK skips SAE).
 * The roam service runs at the end of each GenMAC IOCTL (XWLAN polls the
 * driver every few seconds); without IOCTLs nothing roams. */
#ifndef IWM_BCN_LOSS
#define IWM_BCN_LOSS 1
#endif
#ifndef IWM_ROAM
#define IWM_ROAM 1
#endif
#ifndef IWM_ASSOC_SCAN
#define IWM_ASSOC_SCAN 1
#endif
#ifndef IWM_ASSOC_SCAN_MIN_MS
#define IWM_ASSOC_SCAN_MIN_MS 30000UL
#endif
#ifndef IWM_PMKSA
#define IWM_PMKSA 1
#endif

/* Linux cfg/9000.c mac_addr_from_csr. */
#define IWM_9000_MAC_CSR_BASE 0x380UL

/* memcpy/memset come from Dev32lib.h (compiler intrinsics); the core files
 * use them the same way, so nothing is supplied here. */

/* Firmware store: fixed, contiguous memory with a flat address, so the image
 * is directly readable now and its physical address is known for the later
 * FH DMA step. */
static struct {
    void *base;
    ULONG phys;
    ULONG size;
} g_fw;

static int fws_resize(void *c, uint32_t n)
{
    (void)c;
    if (g_fw.base) {
        D32FreeMem(g_fw.base);
        g_fw.base = 0;
        g_fw.phys = 0;
        g_fw.size = 0;
    }
    if (n == 0)
        return IWM_OK;
    g_fw.base = D32AllocMem(n, &g_fw.phys, 0);
    if (!g_fw.base) {
        dprintf(0, "iwm: fw store alloc of %lu bytes failed\n", (ULONG)n);
        return IWM_ENOMEM;
    }
    g_fw.size = n;
    dprintf(0, "iwm: fw store %lu bytes at phys %08lx\n", (ULONG)n, g_fw.phys);
    return IWM_OK;
}

static int fws_write(void *c, uint32_t off, const uint8_t *d, uint16_t n)
{
    (void)c;
    if (!g_fw.base || off > g_fw.size || (ULONG)n > g_fw.size - off)
        return IWM_EOVERFLOW;
    memcpy((uint8_t *)g_fw.base + off, d, n);
    return IWM_OK;
}

static int fws_read(void *c, uint32_t off, uint8_t *d, uint16_t n)
{
    (void)c;
    if (!g_fw.base || off > g_fw.size || (ULONG)n > g_fw.size - off)
        return IWM_EOVERFLOW;
    memcpy(d, (uint8_t *)g_fw.base + off, n);
    return IWM_OK;
}

static void fws_reset(void *c)
{
    (void)c;
    if (g_fw.base)
        D32FreeMem(g_fw.base);
    g_fw.base = 0;
    g_fw.phys = 0;
    g_fw.size = 0;
}

static const struct iwm_blob_ops g_store_ops = {
    fws_resize, fws_write, fws_read, fws_reset
};

/* CSR access through the window iwm_d32_m1() mapped. */
static uint32_t d_rd(void *c, uint32_t off)
{
    volatile unsigned long *csr = iwm_d32_csr();

    (void)c;
    return csr ? csr[off / 4] : 0xFFFFFFFFUL;
}

/* ---- register-write coverage trace (diagnostic) -------------------------
 * Every CSR write the core makes passes through d_wr(). Writes to the PRPH
 * and MEM gateways are folded into one record per target register, so the
 * table says what was written, not how. One row per distinct register:
 * first value, last value, write count and the ordinal of the first write.
 * "mark" is the ordinal of the first FH_UCODE_LOAD_STATUS = 0xffffffff
 * write, i.e. the end of the firmware load; the table is frozen there, so it
 * holds exactly the writes up to the end of the load ("post" counts the rest).
 * iwm_tracediff.py compares the dump with a Linux iwlwifi trace of the same
 * card. Task-level writes only: the interrupt handler's acknowledge writes
 * are not recorded. */
/* Data size budget.  The d41 build did not load.  Its IWM32.map has
 * "DGROUP 0001:00000000 00010088" (65,672 bytes, 136 over 64 KB), and the NDIS
 * tables ProtCC (0001:0000ffc0) and ProtDT (0001:00010000) from Drv32.lib
 * straddle the 64 KB line.  d40 loaded; a host estimate puts it about 49 bytes
 * under 64 KB (d41 added about 185 bytes of message strings).  This is the
 * suspected cause, not a proven one.  The w18 run used 71 of the former 256
 * rows, so the table is halved: 128 rows still leave 57 spare, and "lost" in
 * the wtrace line reports an overflow.  After every build the DGROUP size in
 * IWM32.map has to be below 0000FFFF, with room for the next patch. */
#define IWM_TR_ROWS      128
#define IWM_TR_PRPH      0x01000000UL
#define IWM_TR_MEM       0x02000000UL
#define IWM_TR_PAD       0xFFFFFFFFUL

struct iwm_tr_row {
    ULONG key;
    ULONG first;
    ULONG last;
    ULONG count;
    ULONG seq;
};

static struct iwm_tr_row g_tr[IWM_TR_ROWS];
static unsigned g_tr_n;
static ULONG g_tr_total;
static ULONG g_tr_lost;
static ULONG g_tr_mark;
static ULONG g_tr_post;
static ULONG g_tr_waddr;
static ULONG g_tr_maddr;

static void tr_note(ULONG key, ULONG val)
{
    unsigned i;

    ++g_tr_total;
    for (i = 0; i < g_tr_n; ++i) {
        if (g_tr[i].key == key) {
            g_tr[i].last = val;
            ++g_tr[i].count;
            return;
        }
    }
    if (g_tr_n >= IWM_TR_ROWS) {
        ++g_tr_lost;
        return;
    }
    g_tr[g_tr_n].key = key;
    g_tr[g_tr_n].first = val;
    g_tr[g_tr_n].last = val;
    g_tr[g_tr_n].count = 1;
    g_tr[g_tr_n].seq = g_tr_total;
    ++g_tr_n;
}

static void iwm_tr_w(uint32_t off, uint32_t v)
{
    if (g_tr_mark) {                  /* load finished: table is frozen */
        ++g_tr_post;
        return;
    }
    switch (off) {
    case 0x444:                       /* HBUS_TARG_PRPH_WADDR */
        g_tr_waddr = v & 0x000fffffUL;
        return;
    case 0x448:                       /* HBUS_TARG_PRPH_RADDR: read gateway */
        return;
    case 0x44c:                       /* HBUS_TARG_PRPH_WDAT */
        tr_note(IWM_TR_PRPH | g_tr_waddr, v);
        return;
    case 0x410:                       /* HBUS_TARG_MEM_WADDR */
        g_tr_maddr = v;
        return;
    case 0x418:                       /* HBUS_TARG_MEM_WDAT */
        tr_note(IWM_TR_MEM | (g_tr_maddr & 0x00ffffffUL), v);
        return;
    default:
        tr_note((ULONG)off, v);
        break;
    }
    if (off == 0x1af0 && v == 0xFFFFFFFFUL && g_tr_mark == 0)
        g_tr_mark = g_tr_total;
}

static const char *tr_kind(ULONG key)
{
    if (key == IWM_TR_PAD)
        return "-";
    if (key & IWM_TR_PRPH)
        return "p";
    if (key & IWM_TR_MEM)
        return "m";
    return "c";
}

static void iwm_d32_trace_dump(void)
{
    static const struct iwm_tr_row pad = { IWM_TR_PAD, 0, 0, 0, 0 };
    unsigned i;

    dprintf(0, "iwm: wtrace rows %u total %lu lost %lu mark %lu post %lu\n",
            g_tr_n, g_tr_total, g_tr_lost, g_tr_mark, g_tr_post);
    for (i = 0; i < g_tr_n; i += 3) {
        const struct iwm_tr_row *r0 = &g_tr[i];
        const struct iwm_tr_row *r1 = (i + 1 < g_tr_n) ? &g_tr[i + 1] : &pad;
        const struct iwm_tr_row *r2 = (i + 2 < g_tr_n) ? &g_tr[i + 2] : &pad;

        dprintf(0,
            "iwm: wt %s%lx=%08lx/%08lx*%lu@%lu %s%lx=%08lx/%08lx*%lu@%lu %s%lx=%08lx/%08lx*%lu@%lu\n",
            tr_kind(r0->key), r0->key & 0x00ffffffUL, r0->first, r0->last,
            r0->count, r0->seq,
            tr_kind(r1->key), r1->key & 0x00ffffffUL, r1->first, r1->last,
            r1->count, r1->seq,
            tr_kind(r2->key), r2->key & 0x00ffffffUL, r2->first, r2->last,
            r2->count, r2->seq);
    }
}

static void d_wr(void *c, uint32_t off, uint32_t v)
{
    volatile unsigned long *csr = iwm_d32_csr();

    (void)c;
    iwm_tr_w(off, v);
    if (off == 0x00cUL) {           /* CSR_INT_MASK: keep the ISR shadow */
        iwm_d32_set_int_mask(v);
        return;
    }
    if (csr)
        csr[off / 4] = v;
}

/* Nothing waits on hardware yet. Replace with udelay() once its prototype is
 * confirmed in Dev32lib.h, before iwm_prepare_card_hw() is ever called. */
static void msi_watch(void);

/* Every wait in the driver is a busy wait in d_delay(): command responses,
 * the firmware loads, the 1.2-4 s UMAC scan behind every XWLAN scan request
 * and the association exchange.  The kernel does not preempt a thread in
 * ring 0, so a long wait in the IOCTL path stalled the whole system.  While
 * an IOCTL is being handled (task time, no spinlock held) the waiting thread
 * gives up the processor once per IWM_YIELD_US of delay.  Not used during
 * INIT or from the interrupt handler. */
#define IWM_YIELD_US 1000UL
static int g_task_time;
static ULONG g_wait_us;          /* delay accumulated since the last yield */
static ULONG g_ioctl_wait_us;    /* delay within the current IOCTL */
static ULONG g_yields;
/* d100: IOCTLs run one at a time (iwm_d32_ioctl()).  An IOCTL that waits
 * yields (above), and the request it is serving lives in a static block, so
 * a second process's IOCTL entering during the yield overwrote it, and on
 * leaving cleared g_task_time under the first.  All eight d98/d99 logs
 * show it: "oidtr get oid 00010114 len 4 ... v0 0000000e" right after the
 * association - the media-status GET's OID and length with the first dword
 * of the SET OID_802_11_SSID buffer (SSID length 14) that ran the
 * association. */
static int g_ioctl_busy;
static ULONG g_ioctl_queued;     /* IOCTLs that had to wait for another */
static ULONG g_ioctl_queue_yields;
/* Set by the RX drain owner while it drains (isr_drain()).  d117a: defined
 * here (was further down) because d_delay() tests it. */
static int g_in_isr;
static ULONG g_isr_delay_noyield;   /* d117a: see d_delay() */

static void d_delay(void *c, uint32_t us)
{
    (void)c;
    msi_watch();
    udelay((ULONG)us);
    if (!g_task_time)
        return;
    /* d117a: g_task_time is global.  ioctl_body() sets it before it waits
     * for an interrupt-time drain on another processor to finish, so a
     * delay inside that drain would see it and yield from interrupt
     * context.  Only the IOCTL thread may yield; the drain owner never. */
    if (g_in_isr) {
        ++g_isr_delay_noyield;
        return;
    }
    g_ioctl_wait_us += us;
    g_wait_us += us;
    if (g_wait_us >= IWM_YIELD_US) {
        g_wait_us = 0;
        /* d104: g_task_time is global, so a transmit that waits (while the
         * NDIS transmit spinlock is held) used to yield here too.  A thread
         * that yields while it owns a spinlock leaves every other taker
         * spinning with interrupts off. */
        if (iwm_d32_ndis_tx_busy())
            return;
        ++g_yields;
        Dev32Help_Yield();
    }
}

static int d_dma_alloc(void *c, uint32_t size, uint32_t alignment,
                       struct iwm_dma_block *block)
{
    ULONG raw_phys, total, shift;
    void *raw;

    (void)c;
    if (!block || size == 0 || alignment == 0 ||
        (alignment & (alignment - 1U)) ||
        size > 0xFFFFFFFFUL - (alignment - 1U))
        return IWM_EINVAL;
    memset(block, 0, sizeof(*block));
    total = (ULONG)size + (ULONG)alignment - 1UL;
    raw = D32AllocMem(total, &raw_phys, 0);
    if (!raw)
        return IWM_ENOMEM;
    shift = (0UL - raw_phys) & ((ULONG)alignment - 1UL);
    block->alloc_vaddr = raw;
    block->alloc_size = total;
    block->vaddr = (uint8_t *)raw + shift;
    block->paddr = raw_phys + shift;
    block->size = size;
    block->alignment = alignment;
    if (iwm_dma32_check(block->paddr, size, alignment) != IWM_OK) {
        D32FreeMem(raw);
        memset(block, 0, sizeof(*block));
        return IWM_ERANGE;
    }
    memset(block->vaddr, 0, size);
    return IWM_OK;
}

static void d_dma_free(void *c, struct iwm_dma_block *block)
{
    void *raw;

    (void)c;
    if (!block)
        return;
    raw = block->alloc_vaddr ? block->alloc_vaddr : block->vaddr;
    if (raw)
        D32FreeMem(raw);
    memset(block, 0, sizeof(*block));
}

static void d_lock(void *c)
{
    (void)c;
    iwm_d32_lock();
}

static void d_unlock(void *c)
{
    (void)c;
    iwm_d32_unlock();
}

static const struct iwm_os_ops g_ops = {
    d_rd, d_wr, d_delay, d_dma_alloc, d_dma_free, d_lock, d_unlock, 0
};

/* 1: use the OTP MAC with the locally-administered bit set (see the attach
 * code); 0: the OTP MAC as is, the address Linux uses on this card
 * (d4:3b:04:c3:04:74).  Default 0 since w21: the override was added in d39 to
 * test whether the AP kept per-MAC state; w18 to w21 ran with it and changed
 * nothing, and it made the OS/2 frames differ from the Linux capture in the
 * source address. */
#ifndef IWM_MAC_LAA
#define IWM_MAC_LAA 0
#endif
static struct iwm_adapter g_ad;
static struct iwm_blob g_store;
static struct iwm_fw_loader g_loader;
static struct iwm_rx_queue g_rxq;
static struct iwm_ndis_context g_ndis;
/* DGROUP is limited to 64 KB because the 16-bit NDIS and Resource Manager
 * structures in it are reached through a 16:16 selector.  The large
 * 32-bit-only state lives in one fixed block from D32AllocMem() instead,
 * allocated at the start of iwm_d32_fw_attach().  Nothing in this block may
 * be passed to FlatToFar16().  The old names stay as macros, so the rest of
 * the file is unchanged.  The block is zeroed when allocated, like BSS. */
/* d93: block-ack capture (O1-O4 of the BA test plan).  From association to
 * disconnect: a count of every firmware packet by group and command, and the
 * raw payload of the first IWM_BA_KEEP BA notifications (0xc5) and of the
 * first IWM_BA_KEEP TX responses on the data queue with frame_count > 1,
 * each with the data queue's write/read index and the last QoS sequence at
 * that moment.  Printed at disconnect ("iwm: ba ...").  Kept in the
 * allocated block, not in DGROUP.  -dIWM_BADIAG=0 removes it. */
#ifndef IWM_BADIAG
#define IWM_BADIAG 1
#endif
#define IWM_BA_KEEP   16U
#define IWM_BA_BYTES  80U
#define IWM_BA_GROUPS 4U
#define IWM_BA_CMD_NOTIF 0xc5U
struct iwm_ba_rec {
    uint8_t cmd;
    uint8_t group;
    uint16_t seq;
    uint16_t len;
    uint16_t qwr;             /* data queue write index when received */
    uint16_t qrd;             /* data queue read index when received */
    uint16_t qos_seq;         /* last 802.11 sequence number used on data */
    uint8_t b[IWM_BA_BYTES];
};
struct iwm_badiag {
    uint16_t hist[IWM_BA_GROUPS][256];
    ULONG other_groups;
    uint16_t n_ba;
    uint16_t n_agg;
    ULONG ba_total;
    ULONG agg_total;
    struct iwm_ba_rec ba[IWM_BA_KEEP];
    struct iwm_ba_rec agg[IWM_BA_KEEP];
    uint8_t on;
};

/* d139: data that used to be static and is only touched after
 * iwm_d32_fw_attach() allocated g_big.  The d138 build linked DGROUP at
 * 0x104b8 (66,744 bytes, 1,208 over 64 KB) and OS/2 refused to load it
 * (SYS1719); the same limit as d41 (see "Data size budget" above).  EAPOL
 * queue (2,056 bytes) and the d138 receive ADDBA records moved here. */
#define IWM_EAPOLQ_N    4U
#define IWM_EAPOLQ_LEN  512U
#define IWM_ABR_N        12U
#define IWM_ADDBA_LOG    16U
struct iwm_addba_rec {
    uint8_t tid;
    uint8_t dialog;
    uint8_t why;
    uint8_t amsdu;
    uint16_t win;              /* buffer size requested */
    uint16_t use;              /* buffer size answered */
    uint16_t timeout;
    uint16_t ssn;
    ULONG fw;                  /* ADD_STA status, if it got that far */
    uint8_t evict;             /* d140: TID evicted for it + 1, 0 none */
};
struct iwm_addba_diag {
    ULONG evicted;             /* d140: idle sessions given up for a request */
    ULONG evict_busy;          /* d140: all full, none idle long enough */
    int evict_rc;              /* d140: DELBA send result, last eviction */
    ULONG why[IWM_ABR_N];
    ULONG tid_req[8];
    ULONG tid_ok[8];
    ULONG clamped;
    struct iwm_addba_rec log[IWM_ADDBA_LOG];
    unsigned log_n;
    unsigned cur;              /* record of the pending request + 1, 0 none */
    char line[200];            /* addba_log() output line */
};

struct iwm_fwbig {
    struct iwm_scan_cache scan;
    struct iwm_tx_transport tx;
    struct iwm_init_fw init;
    struct iwm_rt_fw rt;
    struct iwm_assoc assoc;
    struct iwm_sta sta;
    struct iwm_data data;
#if IWM_BADIAG
    struct iwm_badiag bad;
#endif
    uint8_t eapolq[IWM_EAPOLQ_N][IWM_EAPOLQ_LEN];   /* d139 */
    uint16_t eapolq_len[IWM_EAPOLQ_N];
    struct iwm_addba_diag abd;                       /* d139 */
    /* d148: roaming and the SAE PMKSA cache (not in DGROUP) */
    struct iwm_roam roam;
    struct iwm_roam_cfg roam_cfg;
    struct iwm_pmksa pmksa;
    struct iwm_scan_result roam_cand;
    uint8_t pmksa_pmk[32];      /* PMK of the cached entry this link uses */
    uint8_t pmksa_on;           /* this association skipped SAE */
    uint8_t mb_logged;          /* first missed-beacon notification shown */
    ULONG pmksa_ptk0;           /* g_supp.ptk_installs at association */
    ULONG assoc_scan_ms;        /* last scan while associated (0 none) */
    ULONG assoc_scans, assoc_scan_fail;
    /* d148a: d148 linked DGROUP at 0x100ec (65,772 bytes, 236 over 64 KB)
     * and did not load.  The BSS being associated (about 396 bytes), the
     * association response copy (320) and the scan log's SSID buffer moved
     * here; every user runs after iwm_d32_fw_attach() (IOCTLs need
     * g_attached, set after g_big). */
    struct iwm_scan_result as_bss;
    uint8_t as_resp[320];       /* w3 log: the AP's response is 227 bytes */
    char scan_ssid[33];
};
static struct iwm_fwbig *g_big;
static void silicon_log(void);          /* d132; d139: before first use (W131) */
#define g_scan (g_big->scan)
#define g_tx   (g_big->tx)
#define g_init (g_big->init)
#define g_rt   (g_big->rt)
#define g_as   (g_big->assoc)
#define g_sta  (g_big->sta)
#define g_data (g_big->data)
#define g_bdg  (g_big->bad)
#define g_roam     (g_big->roam)
#define g_roam_cfg (g_big->roam_cfg)
#define g_pmksa    (g_big->pmksa)
#define g_as_bss   (g_big->as_bss)       /* d148a: was static (DGROUP) */
#define g_as_resp  (g_big->as_resp)      /* d148a: was static (DGROUP) */
static int g_attached;
/* d129: set when iwm_d32_fw_autoload() committed an image at init time; the
 * first IOCTL then boots it (see ioctl_body()). */
static int g_fw_boot_deferred;
/* d130: autoload requested by StratInit, run inside iwm_d32_fw_attach()
 * before NDIS start; its lantran.log message is written after NDIS start. */
static int g_fw_auto_req;
static const char *g_fw_auto_file;
static const char *g_fw_auto_dir;
static unsigned g_fw_log_num;
static char g_fw_log_ins[260];

void iwm_d32_fw_autoload_request(const char *file, const char *dir)
{
    g_fw_auto_req = 1;
    g_fw_auto_file = file;
    g_fw_auto_dir = dir;
}

static void fw_log_defer(unsigned num, const char *ins)
{
    g_fw_log_num = num;
    g_fw_log_ins[0] = 0;
    if (ins) {
        unsigned n = 0;
        while (ins[n] && n + 1U < sizeof(g_fw_log_ins)) {
            g_fw_log_ins[n] = ins[n];
            ++n;
        }
        g_fw_log_ins[n] = 0;
    }
}

int iwm_d32_fw_attach(void)
{
    int rc;

    if (g_attached)
        return IWM_EBUSY;
    if (!iwm_d32_csr())
        return IWM_ENODEV;
    if (!g_big) {
        ULONG big_phys;

        g_big = (struct iwm_fwbig *)D32AllocMem(sizeof(struct iwm_fwbig),
                                                &big_phys, 0);
        if (!g_big) {
            dprintf(0, "iwm: state block alloc of %lu bytes failed\n",
                    (ULONG)sizeof(struct iwm_fwbig));
            return IWM_ENOMEM;
        }
        memset(g_big, 0, sizeof(struct iwm_fwbig));
        iwm_roam_cfg_default(&g_roam_cfg);           /* d148 */
        /* d124: this file's build time and the rate-table switches, so a
         * log shows which build ran (bup.log: the d123 floor and "lq live"
         * lines were absent; the only build stamp was iwm_d32_ndis.c's) */
        dprintf(0, "iwm: fw build %s (%s %s) lq legacy-head %d siso-ant %d max-width %d ldpc %d mimo-max %u multi-down %d pmf-txba %d\n",
                IWM_VERSION, __DATE__, __TIME__, (int)IWM_LQ_LEGACY_HEAD,
                (int)IWM_LQ_SISO_ANT, (int)IWM_LQ_MAX_WIDTH, (int)IWM_LQ_LDPC,
                (unsigned)IWM_LQ_MIMO_MAX, (int)IWM_LQ_MULTI_DOWN,
                (int)IWM_PMF_TXBA);
        dprintf(0, "iwm: state block %lu bytes at %08lx\n",
                (ULONG)sizeof(struct iwm_fwbig), (ULONG)g_big);
    }
    iwm_adapter_init(&g_ad, &g_ops, 0);
    iwm_genmac_bind_scan_cache(&g_ad, &g_scan);
    if (!iwm_m1_device)
        return IWM_ESTATE;   /* iwm_d32_m1() did not select a device */
    rc = iwm_adapter_probe(&g_ad, (uint16_t)iwm_m1_vendor,
                           (uint16_t)iwm_m1_device, 0, (uint8_t)iwm_m1_irq);
    if (rc != IWM_OK)
        return rc;
    dprintf(0, "iwm: cfg %04x %s xtal %u us shared-clk %u\n",
            (unsigned)g_ad.cfg->device_id, g_ad.cfg->name,
            (unsigned)g_ad.cfg->xtal_latency,
            (unsigned)((g_ad.cfg->phy_flags & IWM_CFG_SHARED_CLK) != 0));
    silicon_log();                                    /* d132 */
    {
        static uint32_t raw[4];   /* static: see W112 note */
        int mrc = iwm_adapter_read_csr_mac(&g_ad, IWM_9000_MAC_CSR_BASE, raw);
        dprintf(0, "iwm: csr mac rc %d strap %08lx %08lx otp %08lx %08lx "
                "addr %02x:%02x:%02x:%02x:%02x:%02x\n", mrc,
                (ULONG)raw[0], (ULONG)raw[1], (ULONG)raw[2], (ULONG)raw[3],
                g_ad.mac[0], g_ad.mac[1], g_ad.mac[2],
                g_ad.mac[3], g_ad.mac[4], g_ad.mac[5]);
#if IWM_MAC_LAA
        /* The same MAC has been used by Linux and by every earlier OS/2 run on
         * this AP, which keeps per-MAC state (block-ack agreements, sequence
         * numbers, DHCP lease) and answers none of the OS/2 data frames.  With
         * the locally-administered bit set the AP sees a new client. */
        if (mrc == IWM_OK) {
            uint8_t lm[6];
            memcpy(lm, g_ad.mac, 6);
            lm[0] = (uint8_t)(lm[0] | 0x02U);
            if (iwm_adapter_set_mac(&g_ad, lm) == IWM_OK)
                dprintf(0, "iwm: mac override (locally administered) %02x:%02x:%02x:%02x:%02x:%02x\n",
                        g_ad.mac[0], g_ad.mac[1], g_ad.mac[2],
                        g_ad.mac[3], g_ad.mac[4], g_ad.mac[5]);
        }
#endif
    }
    iwm_rx_init(&g_rxq, &g_ad);
    rc = iwm_rx_alloc(&g_rxq);
    if (rc != IWM_OK) {
        dprintf(0, "iwm: rx alloc rc %d\n", rc);
        return rc;
    }
    dprintf(0, "iwm: rxq free %08lx used %08lx status %08lx buffers %08lx/%lu\n",
            (ULONG)g_rxq.free_desc.paddr, (ULONG)g_rxq.used_desc.paddr,
            (ULONG)g_rxq.status.paddr, (ULONG)g_rxq.buffers.paddr,
            (ULONG)g_rxq.buffers.size);
    iwm_tx_init(&g_tx, &g_ad);
    rc = iwm_tx_alloc(&g_tx);
    if (rc != IWM_OK) {
        dprintf(0, "iwm: tx transport alloc rc %d\n", rc);
        iwm_rx_free(&g_rxq);
        return rc;
    }
    dprintf(0,
        "iwm: tx kw %08lx bc %08lx/%lu tfd %08lx/%lu first %08lx cmd %08lx\n",
        (ULONG)g_tx.keep_warm.paddr, (ULONG)g_tx.scd_bc_table.paddr,
        (ULONG)g_tx.scd_bc_table.size, (ULONG)g_tx.cmd_tfds.paddr,
        (ULONG)g_tx.cmd_tfds.size, (ULONG)g_tx.cmd_first_tb.paddr,
        (ULONG)g_tx.cmd_buffers.paddr);
    iwm_blob_bind(&g_store, &g_store_ops, 0);
    rc = iwm_adapter_set_fw_store(&g_ad, &g_store);
    if (rc == IWM_OK) {
        iwm_fw_loader_init(&g_loader, &g_ad);
        iwm_fw_loader_bind_rx(&g_loader, &g_rxq);
        iwm_fw_loader_bind_tx(&g_loader, &g_tx);
        g_attached = 1;
        if (g_fw_auto_req) {
            int arc;

            IWM_BT("firmware autoload start");
            arc = iwm_d32_fw_autoload(g_fw_auto_file, g_fw_auto_dir);
            dprintf(0, "iwm: fw autoload %d\n", arc);
            IWM_BT1("firmware autoload rc %d", arc);
        }
        iwm_d32_ndis_bind(&g_ndis, &g_ad);
        IWM_BT("NDIS start");
        rc = iwm_ndis_start(&g_ndis);
        dprintf(0, "iwm: NDIS start %d\n", rc);
        IWM_BT1("NDIS start rc %d", rc);
        if (g_fw_log_num) {
            iwm_d32_log_msg(g_fw_log_num, g_fw_log_ins[0] ? g_fw_log_ins : 0);
            g_fw_log_num = 0;
        }
    } else {
        iwm_tx_free(&g_tx);
        iwm_rx_free(&g_rxq);
    }
    return rc;
}

static void isr_drain(void);

/* d60: crash locator.  w32: the first teardown command after the WPA
 * disconnect timed out and the UMAC error table held an assert, but nothing
 * showed whether the firmware died at the disconnect or earlier (after the
 * EAPOL frames were queued, while nothing else was sent).  g_phase names the
 * last driver action; the ISR records the first SW_ERR/HW_ERR interrupt with
 * the phase and counters at that moment, and crash_probe() logs it. */
enum {
    PH_IDLE, PH_ASSOC_UP, PH_EAPOL_TX, PH_KEY, PH_DISC, PH_DEAUTH_SENT,
    PH_TEARDOWN, PH_ASSOC_START, PH_PHASES
};
static const char *const g_phase_name[PH_PHASES] = {
    "idle", "assoc-up", "eapol-tx", "key", "disconnect", "deauth-sent",
    "teardown", "assoc-start"
};
static volatile unsigned g_phase;
static volatile ULONG g_err_cause;      /* first SW/HW_ERR cause, 0 none */
static volatile unsigned g_err_phase;
static volatile ULONG g_err_dq_resp, g_err_eapol_tx, g_err_ints;
static volatile ULONG g_eapol_sent;     /* ffffff0e frames queued */
static volatile ULONG g_dq_seen;        /* data-queue TX responses */
static ULONG g_irq_count;
static ULONG g_err_logged;
/* d106: task-time transmit-kick deferral.  The hard interrupt must not take
 * the NDIS transmit spinlock (g_tx_lock): isr_drain() already holds g_lock,
 * and acquiring g_tx_lock there nests one device-driver spinlock inside
 * another and can spin in interrupt context against a task-time
 * NdisDriverStartXmit() that already owns it.  Arm a context hook instead and
 * drain the NDIS software queue from task time. */
static ULONG g_tx_kick_hook;        /* KernAllocateContextHook handle, 0 = none */
static volatile int g_tx_kick_pending;

/* d107: the kernel calls a KEE context hook on a 16-bit stack (trap 000e,
 * SS 1530 SSACC 1097 = 16-bit expand-down, CR2 = EDX = 00004f28 = a stack
 * offset used as a flat address).  The driver is built without -zu, so the
 * compiler assumes SS == DS and every &local below here would be a bad flat
 * pointer.  Switch to the 32-bit stack alias first and back before
 * returning.  No locals and no parameter use here. */
static void APIENTRY tx_kick_hook(ULONG data)
{
    (void)data;
    D32ThunkStackTo32();
    g_tx_kick_pending = 0;
    iwm_d32_ndis_tx_kick();         /* task time: taking g_tx_lock is safe here */
    KernThunkStackTo16();
}

void iwm_d32_tx_kick_init(void)
{
    APIRET hrc;

    if (g_tx_kick_hook)
        return;
    hrc = KernAllocateContextHook((PFNCXTHOOK)tx_kick_hook, 0, &g_tx_kick_hook);
    if (hrc)
        g_tx_kick_hook = 0;
    dprintf(0, "iwm: tx kick hook rc %lu handle %08lx\n", (ULONG)hrc,
            g_tx_kick_hook);
}

void iwm_d32_irq_notify(unsigned long cause)
{
    if (!g_attached)
        return;
    ++g_irq_count;
    if ((cause & 0x22000000UL) && cause != 0xffffffffUL && !g_err_cause) {
        g_err_cause = cause;                  /* SW_ERR 0x02000000 / HW_ERR */
        g_err_phase = g_phase;
        g_err_dq_resp = g_dq_seen;
        g_err_eapol_tx = g_eapol_sent;
        g_err_ints = g_irq_count;
    }
    iwm_fw_loader_note_irq(&g_loader, (uint32_t)cause);
    isr_drain();
}

/* Milestone B: the INIT command sequence (NVM, TX antennas, PHY config,
 * calibration results, MCC), then stop INIT firmware so the runtime image
 * can be loaded next. */

/* ---- Milestone F: data path.  Received frames are drained from the
 * interrupt handler whenever no IOCTL is running (an IOCTL drains RX itself
 * while it waits), converted to Ethernet II and handed to iwm_ndis_receive().
 * The Drv32 NDIS MAC registered during attach indicates them to the bound
 * protocol; iwm_d32_data_tx() is its transmit entry point. */
static uint8_t g_rx_eth[IWM_DATA_ETH_MAX];
static struct iwm_dma_block g_reorder_pool;
static ULONG g_isr_drains;
/* d108: RX drain ownership.  The drain indicates frames to the protocol
 * (NdisRcvLkAhead / NdisIndicationsComplete), so it must not run under the
 * g_lock spinlock: see isr_drain().  g_rx_owner and g_rx_again change only
 * under g_lock; the drain itself runs with no spinlock held. */
static int g_rx_owner;
static int g_rx_again;
static ULONG g_rx_deferred;
/* d116: passes of the isr_drain() loop per call (g_rx_again repeats it,
 * with no bound) and how many calls needed more than one.  Diagnostic for
 * an interrupt-time drain that keeps itself running before Dev32Help_EOI. */
static ULONG g_isr_pass_max;
static ULONG g_isr_repeat;
static ULONG g_data_lock_waits;     /* d116: data_locked() yields */
/* d117a: bounded drain passes.  The d116 loop has no bound: every interrupt
 * that arrives while a drain runs sets g_rx_again and the owner goes round
 * again, so under steady traffic one call can run for as long as the
 * traffic lasts - in the interrupt handler before Dev32Help_EOI(), or (the
 * IOCTL's closing drain) in the thread of whatever process made the IOCTL.
 * A drain now stops after IWM_ISR_MAX_PASSES passes (one pass for the
 * IOCTL's closing drain) and arms the one-shot RX periodic interrupt if
 * buffers are left, so the rest is taken at interrupt time about 8 ms later
 * (Linux uses the same interrupt to catch dangling RX). */
#ifndef IWM_ISR_MAX_PASSES
#define IWM_ISR_MAX_PASSES 4UL
#endif
static ULONG g_rx_pass_limit;       /* drains stopped by the pass bound */
static ULONG g_rx_periodic_arms;
static volatile int g_deauth_pending;
/* A firmware scan is running (XWLAN, association, d148 roam); was defined
 * with run_xwlan_scan(), os2_notif() needs it now. */
static int g_scan_busy;
static uint16_t g_deauth_reason;
static uint8_t g_deauth_fc;
/* d112: AP-side disconnects.  a.log (d111, LWEmp): a disassociation with
 * reason 250 was followed by six deauthentications with reason 7 (answers
 * to DHCP discovers sent after it); only the last was kept, so the log said
 * "deauth reason 7".  The first one is the cause: later ones no longer
 * overwrite it.  g_ap_lost_* survive the teardown for the status OID. */
static ULONG g_deauth_frames;      /* deauth/disassoc frames to us */
static ULONG g_ap_lost_count;
static ULONG g_ap_lost_info;       /* fc << 16 | reason of the last loss */
static uint8_t g_ap_lost_now;      /* this association ended by the AP */
static ULONG g_tx_after_lost;      /* sends refused while the loss waited */
/* d126: how the reason of the first deauth/disassoc was obtained: 0 sent in
 * the clear, 1 protected and decrypted by the firmware, 2 protected and
 * decrypted here (iwm_ccmp_mgmt_decrypt()), 3 protected and not decryptable
 * (no key, MIC mismatch, replay, malformed: reason 65535 as before d126).
 * nip.log (d125, LWEmp SAE): the AP ended the association with 25 protected
 * frames and the cause could not be read. */
static uint8_t g_deauth_prot;

#define IWM_RXLOG 8U
struct iwm_rxlog {
    uint16_t len;
    uint8_t dst[6];
    uint8_t src[6];
    uint8_t b[16];              /* ethertype and first payload bytes */
};
static struct iwm_rxlog g_rxlog[IWM_RXLOG];
static unsigned g_rxlog_n;
static ULONG g_dhcp_replies;    /* UDP to port 68 */
/* Data-queue (4) TX responses.  The d17 log showed only queue-5 responses
 * because the four-entry station log was already full.  Layout read from
 * the logged queue-5 responses (byte_cnt 30/66 at +30, frame control at
 * +34) and Linux struct iwl_mvm_tx_resp from memory: failure_frame +3,
 * initial_rate +4, status le16 +36 (low byte 1 = success). */
static ULONG g_dq_resp;
static ULONG g_dq_ok;
/* d67: 44 bytes = the whole single-frame iwl_mvm_tx_resp_v3 (status le16 at
 * 36, sequence le16 at 38) plus the SCD SSN le32 that follows the status
 * array (offset 40 with frame_count 1).  Mgmt responses in w37 confirm it:
 * byte_cnt at 30 = 26/30/130 (deauth/auth/assoc), the dword at 40 = 1/2/3. */
#define IWM_DQ_RESP_KEEP 44U
static uint8_t g_dq_last[IWM_DQ_RESP_KEEP];
static uint32_t g_dq_last_len;
static ULONG g_addba_req;         /* ADDBA requests from the BSS */
static ULONG g_addba_ok;          /* accepted and queued */
static ULONG g_addba_declined;
static ULONG g_delba;
static int g_addba_rc;
static uint8_t g_addba_frame[48];
static uint16_t g_addba_len;
static struct iwm_addba g_addba;
static int g_addba_pending;
/* d138: why each receive ADDBA request ended as it did (check.log: 27
 * requests, 2 accepted, 25 declined, and no record of which TID, window or
 * check).  Driver-lifetime totals, like the counters above; the first
 * IWM_ADDBA_LOG requests are kept and printed with the data summary (the
 * requests arrive in RX drains, where nothing is printed). */
#define IWM_ABR_OK       0U   /* accepted by firmware, response sent */
#define IWM_ABR_POLICY   1U   /* delayed block ack requested */
#define IWM_ABR_TID      2U   /* TID 8-15 */
#define IWM_ABR_WIN0     3U   /* buffer size 0 (IWM_ADDBA_CLAMP=0) */
#define IWM_ABR_WINBIG   4U   /* buffer size > 64 (IWM_ADDBA_CLAMP=0) */
#define IWM_ABR_BUSY     5U   /* another request waiting for firmware */
#define IWM_ABR_SLOTS    6U   /* all sessions active, none idle (d140) */
#define IWM_ABR_DATA     7U   /* reorder storage missing / other */
#define IWM_ABR_STA      8U   /* ADD_STA could not be queued */
#define IWM_ABR_FW       9U   /* firmware refused the ADD_STA */
#define IWM_ABR_TX       10U  /* accepted, response not sent */
#define IWM_ABR_WAIT     11U  /* still waiting for firmware */
static const char *const g_abr_name[IWM_ABR_N] = {
    "ok", "policy", "tid", "win0", "winbig", "busy", "slots", "data",
    "sta", "fw", "tx", "wait"
};
/* d138: a request for buffer size 0 or above 64 is answered with 64, as
 * the recipient may choose its own buffer size (Linux mac80211 does the
 * same); d87-d137 declined it.  0 = d137 behaviour. */
#ifndef IWM_ADDBA_CLAMP
#define IWM_ADDBA_CLAMP  1
#endif
/* d139: the counters and records are in the allocated block (g_big->abd),
 * see struct iwm_addba_diag. */
#define g_addba_why     (g_big->abd.why)
#define g_addba_tid_req (g_big->abd.tid_req)
#define g_addba_tid_ok  (g_big->abd.tid_ok)
#define g_addba_clamped (g_big->abd.clamped)
#define g_addba_log     (g_big->abd.log)
#define g_addba_log_n   (g_big->abd.log_n)
/* d88 transmit block ack: request TID 0 after initial traffic, then enable the
 * already-aggregate queue only after the AP accepts the agreement. */
#define IWM_TX_BA_TRIGGER_FRAMES 8UL
#define IWM_TX_BA_RETRY_FRAMES   64UL
#define IWM_TX_BA_MAX_TRIES      3U
static uint8_t g_txba_frame[40];
static uint8_t g_txba_dialog;
static uint8_t g_txba_tries;
static int g_txba_wait;
static int g_txba_fw_pending;
static ULONG g_txba_next;
static ULONG g_txba_req;
static ULONG g_txba_ok;
static ULONG g_txba_reject;

/* d27 log: after association the only receive evidence was "rx ok 2" (two
 * IGMP queries) and "notdata 33".  Nothing said whether the AP answered the
 * DHCP requests at all.  These counters cover every 802.11 frame the firmware
 * hands up, by type and subtype, separately for frames addressed to this
 * station; the first few data frames iwm_data_rx() refused keep their header;
 * the first few management frames to or from the BSS (not beacons) keep their
 * header and first body bytes.  Reset at the start of each association. */
static ULONG g_rxt_all[3][16];
static ULONG g_rxt_us[3][16];
#define IWM_REJLOG 8U
struct iwm_rej {
    uint8_t fc0, fc1;
    uint16_t len;
    int rc;
    uint16_t qos;           /* QoS control (0xffff: not a QoS frame or too short) */
    uint8_t a1[6], a2[6], a3[6];
};
static struct iwm_rej g_rej[IWM_REJLOG];
static unsigned g_rej_n;
static ULONG g_rej_more;
#define IWM_MGMTRX 12U
struct iwm_mgmtrx {
    uint8_t fc0, fc1;
    uint16_t len;
    uint8_t a1[6];
    uint8_t body[8];
};
static struct iwm_mgmtrx g_mgmtrx[IWM_MGMTRX];
static unsigned g_mgmtrx_n;
static ULONG g_mgmtrx_more;

/* w5 log: after association the card logged 707 interrupt-driven RX drains in
 * a minute but only one beacon, and not one data frame, so the per-type
 * counters above (which only see frames that passed iwm_rx_mpdu_frame())
 * cannot say whether the firmware hands up nothing or hands up frames that
 * are thrown away.  These count every notification BEFORE any validation:
 * a histogram by (group, command), the RX MPDUs split into accepted and
 * refused (with the first descriptors of the refused ones), TX responses of
 * queues the driver does not own (frames the firmware sends by itself, e.g.
 * null frames that set the power-management bit), and the traffic indication
 * map of the BSS's own beacons. */
#define IWM_NHIST 16U
struct iwm_nh {
    uint8_t cmd, grp;
    uint16_t maxlen;
    ULONG count;
};
static struct iwm_nh g_nh[IWM_NHIST];
static unsigned g_nh_n;
static ULONG g_nh_lost;
static ULONG g_mpdu_total, g_mpdu_eio, g_mpdu_fmt, g_mpdu_data;
#define IWM_BADLOG 4U
#define IWM_BADBYTES 72U
struct iwm_badmpdu {
    uint16_t len;
    int rc;
    uint8_t b[IWM_BADBYTES];
};
static struct iwm_badmpdu g_bad[IWM_BADLOG];
static unsigned g_bad_n;
#define IWM_TXO 4U
struct iwm_txo {
    uint8_t queue;
    uint16_t fc, status;
    ULONG rate;
};
static struct iwm_txo g_txo[IWM_TXO];
static unsigned g_txo_n;
static ULONG g_txo_count;
static ULONG g_tim_own, g_tim_aid, g_tim_grp;
static uint8_t g_tim_last[4];        /* dtim count, period, control, aid bit */
static ULONG g_rx_pk0, g_rx_nt0;     /* rxq counters at the association start */
static uint16_t g_tim_aidval;        /* AID the TIM bit is tested for */
/* Frames that belong to OUR BSS (management: BSSID field; data: the BSSID of the
 * ToDS/FromDS pair), whoever they are addressed to, by type and subtype.  Other
 * BSSs of the same AP radio add to every other counter; with the promiscuous
 * build these are the only counters that say whether the AP sent anything on
 * this BSS after our DHCPDISCOVERs.  The first IWM_OWNLOG non-null data frames
 * keep their first 64 bytes (header, SNAP, start of the IP header). */
static ULONG g_own[3][16];
static ULONG g_own_us[3][16];       /* of those, receiver address is our MAC */
static ULONG g_mpdu_short;          /* refused: 10..23 byte frame (ACK, CTS ...) */
#define IWM_OWNLOG 6U
#define IWM_OWNBYTES 64U
struct iwm_ownrx {
    uint16_t len;
    uint8_t b[IWM_OWNBYTES];
};
static struct iwm_ownrx g_ownrx[IWM_OWNLOG];
static unsigned g_ownrx_n;
static ULONG g_ownrx_more;

#ifndef IWM_DIAG
#define IWM_DIAG 0
#endif
#if IWM_DIAG
static void rxraw_note(uint8_t cmd, uint8_t group, uint16_t seq,
                       const uint8_t *payload, uint32_t len)
{
    unsigned i;
    for (i = 0; i < g_nh_n; ++i)
        if (g_nh[i].cmd == cmd && g_nh[i].grp == group)
            break;
    if (i == g_nh_n) {
        if (g_nh_n >= IWM_NHIST) {
            ++g_nh_lost;
            i = IWM_NHIST;
        } else {
            g_nh[i].cmd = cmd;
            g_nh[i].grp = group;
            g_nh[i].maxlen = 0;
            g_nh[i].count = 0;
            ++g_nh_n;
        }
    }
    if (i < IWM_NHIST) {
        ++g_nh[i].count;
        if (len > g_nh[i].maxlen)
            g_nh[i].maxlen = (uint16_t)(len > 0xffffUL ? 0xffffUL : len);
    }
    if (group <= 1U && cmd == IWM_CMD_RX_MPDU) {
        const uint8_t *f;
        uint32_t fl;
        int rc = iwm_rx_mpdu_frame(payload, len, &f, &fl);
        ++g_mpdu_total;
        if (rc == IWM_OK) {
            if ((f[0] & 0x0cU) == 0x08U)
                ++g_mpdu_data;
        } else {
            if (rc == IWM_EIO)
                ++g_mpdu_eio;
            else
                ++g_mpdu_fmt;
            if (rc == IWM_EFORMAT && len >= IWM_RX_MPDU_DESC_SIZE + 10U) {
                /* ACK, CTS, PS-Poll ...: shorter than a management header, so
                 * iwm_rx_mpdu_frame() refuses them.  Counted, not dumped. */
                uint32_t ml = iwm_get_le16(payload + IWM_RX_MPDU_LEN_OFF);
                uint16_t sw = iwm_get_le16(payload + IWM_RX_MPDU_STATUS_OFF);
                if (ml >= 10U && ml < IWM_80211_HDR_LEN && (sw & 3U) == 3U) {
                    ++g_mpdu_short;
                    --g_mpdu_fmt;
                    return;
                }
            }
            if (g_bad_n < IWM_BADLOG) {
                struct iwm_badmpdu *b = &g_bad[g_bad_n++];
                b->len = (uint16_t)(len > 0xffffUL ? 0xffffUL : len);
                b->rc = rc;
                memset(b->b, 0, sizeof(b->b));
                memcpy(b->b, payload, len < IWM_BADBYTES ? (unsigned)len
                                                          : IWM_BADBYTES);
            }
        }
    }
    if (group == 0 && cmd == IWM_TX_CMD_TX) {
        unsigned q = (seq >> 8) & 0x1fU;
        if (q != IWM_TX_DATA_QUEUE && q != IWM_TX_MGMT_QUEUE) {
            ++g_txo_count;
            if (g_txo_n < IWM_TXO) {
                struct iwm_txo *t = &g_txo[g_txo_n++];
                t->queue = (uint8_t)q;
                t->fc = len >= 36U ? iwm_get_le16(payload + 34) : 0;
                t->status = len >= 38U ? iwm_get_le16(payload + 36) : 0;
                t->rate = len >= 8U ? iwm_get_le32(payload + 4) : 0;
            }
        }
    }
}
#endif

static void rxdiag_reset(void)
{
    memset(g_nh, 0, sizeof(g_nh));
    g_nh_n = 0;
    g_nh_lost = 0;
    g_mpdu_total = g_mpdu_eio = g_mpdu_fmt = g_mpdu_data = 0;
    g_mpdu_short = 0;
    memset(g_own, 0, sizeof(g_own));
    memset(g_own_us, 0, sizeof(g_own_us));
    g_ownrx_n = 0;
    g_ownrx_more = 0;
    g_bad_n = 0;
    g_txo_n = 0;
    g_txo_count = 0;
    g_tim_own = g_tim_aid = g_tim_grp = 0;
    memset(g_tim_last, 0, sizeof(g_tim_last));
    g_rx_pk0 = g_rxq.packets;
    g_rx_nt0 = g_rxq.notifications;
    memset(g_rxt_all, 0, sizeof(g_rxt_all));
    memset(g_rxt_us, 0, sizeof(g_rxt_us));
    g_rej_n = 0;
    g_rej_more = 0;
    g_mgmtrx_n = 0;
    g_mgmtrx_more = 0;
}

/* Called for every 802.11 frame with a valid hardware status. */
static void rxdiag_frame(const uint8_t *f, uint32_t n, const uint8_t *bssid,
                         uint16_t aid, int up)
{
    unsigned t = (f[0] >> 2) & 3U, st = f[0] >> 4;
    int to_us;
    if (t > 2U || n < 24U)
        return;
    to_us = memcmp(f + 4, g_ad.mac, 6) == 0;
    ++g_rxt_all[t][st];
    if (to_us)
        ++g_rxt_us[t][st];
    /* Frames of our own BSS, whoever they are for. */
    {
        const uint8_t *own = 0;
        if (t == 0U)
            own = f + 16;                              /* BSSID */
        else if (t == 2U && (f[1] & 3U) == 2U)
            own = f + 10;                              /* FromDS: A2 is the BSSID */
        else if (t == 2U && (f[1] & 3U) == 1U)
            own = f + 4;                               /* ToDS: A1 is the BSSID */
        if (own && memcmp(own, bssid, 6) == 0) {
            ++g_own[t][st];
            if (to_us)
                ++g_own_us[t][st];
            if (t == 2U && !(f[0] & 0x40U)) {          /* data, not null */
                if (g_ownrx_n < IWM_OWNLOG) {
                    struct iwm_ownrx *o = &g_ownrx[g_ownrx_n++];
                    o->len = (uint16_t)(n > 0xffffUL ? 0xffffUL : n);
                    memset(o->b, 0, sizeof(o->b));
                    memcpy(o->b, f, n < IWM_OWNBYTES ? (unsigned)n : IWM_OWNBYTES);
                } else {
                    ++g_ownrx_more;
                }
            }
        }
    }
    /* Beacon of our own BSS while associated: does the AP hold frames for us? */
    g_tim_aidval = aid;
    if (t == 0U && st == 8U && up && memcmp(f + 16, bssid, 6) == 0) {
        struct iwm_tim_info ti;
        if (iwm_beacon_tim(f, n, aid, &ti) == IWM_OK && ti.present) {
            ++g_tim_own;
            if (ti.aid_set)
                ++g_tim_aid;
            if (ti.group_set)
                ++g_tim_grp;
            g_tim_last[0] = ti.dtim_count;
            g_tim_last[1] = ti.dtim_period;
            g_tim_last[2] = ti.bitmap_ctl;
            g_tim_last[3] = ti.aid_set;
        }
    }
    /* Management frames of the BSS, except beacons and probe responses. */
    if (t == 0U && st != 8U && st != 5U &&
        (to_us || memcmp(f + 10, bssid, 6) == 0)) {
        if (g_mgmtrx_n < IWM_MGMTRX) {
            struct iwm_mgmtrx *m = &g_mgmtrx[g_mgmtrx_n++];
            m->fc0 = f[0];
            m->fc1 = f[1];
            m->len = (uint16_t)(n > 0xffffUL ? 0xffffUL : n);
            memcpy(m->a1, f + 4, 6);
            memset(m->body, 0, sizeof(m->body));
            memcpy(m->body, f + 24, n - 24U < 8U ? (unsigned)(n - 24U) : 8U);
        } else {
            ++g_mgmtrx_more;
        }
    }
}

/* A data-type frame iwm_data_rx() refused: remember its header. */
static void rxdiag_reject(const uint8_t *payload, uint32_t len, int rc)
{
    const uint8_t *f;
    uint32_t fl;
    struct iwm_rej *r;
    if (iwm_rx_mpdu_frame(payload, len, &f, &fl) != IWM_OK ||
        (f[0] & 0x0cU) != 0x08U)
        return;
    if (g_rej_n >= IWM_REJLOG) {
        ++g_rej_more;
        return;
    }
    r = &g_rej[g_rej_n++];
    r->fc0 = f[0];
    r->fc1 = f[1];
    r->len = (uint16_t)(fl > 0xffffUL ? 0xffffUL : fl);
    r->rc = rc;
    r->qos = ((f[0] & 0x80U) && fl >= 26U) ?
             (uint16_t)(f[24] | ((unsigned)f[25] << 8)) : 0xffffU;
    memcpy(r->a1, f + 4, 6);
    memcpy(r->a2, f + 10, 6);
    memcpy(r->a3, f + 16, 6);
}

static int why_is(const char *why, const char *want)
{
    while (*want && *why == *want) {
        ++why;
        ++want;
    }
    return *want == 0 && *why == 0;
}

static void log_frame(const char *tag, const uint8_t *f, unsigned n);

static void log_rxdiag(const char *why)
{
    static const char *const tname[3] = { "mgmt", "ctrl", "data" };
    unsigned t, s, i;
    int detail = !why_is(why, "periodic");
    dprintf(0,
        "iwm: rxraw %s rxq pkts %lu notif %lu malformed %lu mpdu %lu data-ok %lu bad-status %lu bad-format %lu hist-lost %lu\n",
        why, (ULONG)(g_rxq.packets - g_rx_pk0),
        (ULONG)(g_rxq.notifications - g_rx_nt0), (ULONG)g_rxq.malformed,
        g_mpdu_total, g_mpdu_data, g_mpdu_eio, g_mpdu_fmt, g_nh_lost);
    dprintf(0, "iwm: rxshort %s control frames shorter than a header %lu\n",
            why, g_mpdu_short);
    for (t = 0; t < 3U; ++t)
        for (s = 0; s < 16U; ++s)
            if (g_own[t][s])
                dprintf(0, "iwm: ownbss %s %s subtype %u count %lu to-us %lu\n",
                        why, tname[t], s, g_own[t][s], g_own_us[t][s]);
    dprintf(0,
        "iwm: tim %s own-beacons %lu aid %u set %lu group-set %lu last dtim %u/%u ctl %02x aidbit %u txresp-other %lu\n",
        why, g_tim_own, (unsigned)g_tim_aidval, g_tim_aid, g_tim_grp,
        (unsigned)g_tim_last[0], (unsigned)g_tim_last[1],
        (unsigned)g_tim_last[2], (unsigned)g_tim_last[3], g_txo_count);
    for (t = 0; t < 3U; ++t)
        for (s = 0; s < 16U; ++s)
            if (g_rxt_all[t][s])
                dprintf(0, "iwm: rxtype %s %s %s subtype %u all %lu to-us %lu\n",
                        why, tname[t], t == 2U ? "data" : "frame", s,
                        g_rxt_all[t][s], g_rxt_us[t][s]);
    if (!detail)
        return;
    for (i = 0; i < g_ownrx_n; ++i) {
        dprintf(0, "iwm: ownbss data %u len %u\n", i, (unsigned)g_ownrx[i].len);
        log_frame("ownbss", g_ownrx[i].b, IWM_OWNBYTES);
    }
    if (g_ownrx_more)
        dprintf(0, "iwm: ownbss data more %lu\n", g_ownrx_more);
    for (i = 0; i < g_nh_n; ++i)
        dprintf(0, "iwm: rxhist grp %02x cmd %02x count %lu maxlen %u\n",
                (unsigned)g_nh[i].grp, (unsigned)g_nh[i].cmd, g_nh[i].count,
                (unsigned)g_nh[i].maxlen);
    for (i = 0; i < g_txo_n; ++i)
        dprintf(0, "iwm: txresp-other %u queue %u fc %04x status %04x rate %08lx\n",
                i, (unsigned)g_txo[i].queue, (unsigned)g_txo[i].fc,
                (unsigned)g_txo[i].status, (ULONG)g_txo[i].rate);
    for (i = 0; i < g_bad_n; ++i) {
        dprintf(0, "iwm: badmpdu %u len %u rc %d\n", i,
                (unsigned)g_bad[i].len, g_bad[i].rc);
        log_frame("badmpdu", g_bad[i].b, IWM_BADBYTES);
    }
    for (i = 0; i < g_rej_n; ++i) {
        const struct iwm_rej *r = &g_rej[i];
        dprintf(0,
            "iwm: datarej %u fc %02x%02x len %u rc %d qos %04x a1 %02x:%02x:%02x:%02x:%02x:%02x a2 %02x:%02x:%02x:%02x:%02x:%02x a3 %02x:%02x:%02x:%02x:%02x:%02x\n",
            i, (unsigned)r->fc0, (unsigned)r->fc1, (unsigned)r->len, r->rc,
            (unsigned)r->qos,
            r->a1[0], r->a1[1], r->a1[2], r->a1[3], r->a1[4], r->a1[5],
            r->a2[0], r->a2[1], r->a2[2], r->a2[3], r->a2[4], r->a2[5],
            r->a3[0], r->a3[1], r->a3[2], r->a3[3], r->a3[4], r->a3[5]);
    }
    if (g_rej_more)
        dprintf(0, "iwm: datarej more %lu\n", g_rej_more);
    for (i = 0; i < g_mgmtrx_n; ++i) {
        const struct iwm_mgmtrx *m = &g_mgmtrx[i];
        dprintf(0,
            "iwm: mgmtrx %u fc %02x%02x len %u da %02x:%02x:%02x:%02x:%02x:%02x body %02x%02x%02x%02x %02x%02x%02x%02x\n",
            i, (unsigned)m->fc0, (unsigned)m->fc1, (unsigned)m->len,
            m->a1[0], m->a1[1], m->a1[2], m->a1[3], m->a1[4], m->a1[5],
            m->body[0], m->body[1], m->body[2], m->body[3], m->body[4],
            m->body[5], m->body[6], m->body[7]);
    }
    if (g_mgmtrx_more)
        dprintf(0, "iwm: mgmtrx more %lu\n", g_mgmtrx_more);
}

/* d56: the OS/2 wpa_supplicant's l2_packet (as rtl_nic.c answers it) moves
 * EAPOL frames through four private GenMAC OIDs instead of the NDIS protocol
 * stack:  SET ffffff0b 802.1X state (1 = start), GET ffffff0c number of EAPOL
 * frames waiting, GET ffffff0d next EAPOL frame (Ethernet), SET ffffff0e send
 * an Ethernet frame.  w30: all four answered NOT_SUPPORTED, so the 4-way
 * handshake could never run.  While 802.1X is on, received EAPOL frames are
 * queued here and not indicated to NDIS. */
/* d139: the queue (2 KB) is in the allocated block, see struct iwm_fwbig.
 * Frames are queued only from the RX path, which runs after attach. */
#define g_eapolq     (g_big->eapolq)
#define g_eapolq_len (g_big->eapolq_len)
static unsigned g_eapolq_head, g_eapolq_count;
static uint8_t g_eapol_on;
#define IWM_DQ_TXLOG 24U
#if IWM_DIAG
static unsigned g_dq_txlog;     /* d59: data TX responses logged */
#endif
static ULONG g_eapol_q_in, g_eapol_q_out, g_eapol_q_drop, g_eapol_tx_ok,
             g_eapol_tx_err;
static ULONG g_pkt_filter;      /* OID_GEN_CURRENT_PACKET_FILTER, stored */

static void eapolq_put(const uint8_t *eth, uint16_t n)
{
    unsigned slot;
    if (n > IWM_EAPOLQ_LEN || g_eapolq_count >= IWM_EAPOLQ_N) {
        ++g_eapol_q_drop;
        return;
    }
    slot = (g_eapolq_head + g_eapolq_count) % IWM_EAPOLQ_N;
    memcpy(g_eapolq[slot], eth, n);
    g_eapolq_len[slot] = n;
    ++g_eapolq_count;
    ++g_eapol_q_in;
}

/* d111: in-driver WPA2-PSK supplicant (see the iwpa block before as_up). */
static int iwpa_active(void);
static void iwpa_rx(const uint8_t *eth, uint16_t n);
static void iwpa_service(void);

static void data_deliver(uint16_t n)
{
    if (n >= 50U && g_rx_eth[12] == 0x08 && g_rx_eth[13] == 0x00 &&
        g_rx_eth[23] == 17 && g_rx_eth[36] == 0 && g_rx_eth[37] == 68)
        ++g_dhcp_replies;                 /* UDP to port 68 */
    if (g_rxlog_n < IWM_RXLOG) {
        struct iwm_rxlog *l = &g_rxlog[g_rxlog_n++];
        l->len = n;
        memcpy(l->dst, g_rx_eth, 6);
        memcpy(l->src, g_rx_eth + 6, 6);
        memcpy(l->b, g_rx_eth + 12, n >= 28U ? 16U : (unsigned)(n - 12U));
    }
    if (n >= 14U && g_rx_eth[12] == 0x88 && g_rx_eth[13] == 0x8e &&
        iwpa_active()) {
        iwpa_rx(g_rx_eth, n);             /* d111: the driver's supplicant */
        return;
    }
    if (g_eapol_on && n >= 14U && g_rx_eth[12] == 0x88 && g_rx_eth[13] == 0x8e) {
        eapolq_put(g_rx_eth, n);          /* for the supplicant, not TCP/IP */
        return;
    }
    iwm_ndis_receive(&g_ndis, g_rx_eth, n);
}

static void data_rx(const uint8_t *payload, uint32_t len)
{
    uint16_t n = 0;
    int drc;
    g_data.rx_pkt_flags = g_rxq.last_flags;
    drc = iwm_data_rx(&g_data, payload, len, g_rx_eth, sizeof(g_rx_eth), &n);
    if (drc == IWM_OK)
        data_deliver(n);
    else if (drc != IWM_EBUSY)
        rxdiag_reject(payload, len, drc);
    while (iwm_data_reorder_next(&g_data, g_rx_eth, sizeof(g_rx_eth), &n) ==
           IWM_OK)
        data_deliver(n);
}

#ifndef IWM_DIAG
#define IWM_DIAG 0
#endif

/* Notification hook: station layer (time event, TX responses) and data. */
/* d69: what the BSS sends after this station's first data frame.  w38w: the
 * AP acknowledged message 2 on air (status 0201, no retries, air time of one
 * 1 Mb/s attempt plus ACK) and answered seconds later with a new message 1;
 * w38o: two DHCP DISCOVERs acknowledged, no OFFER.  This shows whether a
 * reply (message 3, OFFER) reaches the receiver and is lost on the way to the
 * supplicant/NDIS, or never arrives.  Every MPDU from the BSS except beacons,
 * from the first data-queue TX response on: frame control, length, RX status
 * word, mac_flags2, QoS control and the first 16 body bytes (SNAP, ethertype
 * and, for EAPOL, version/type/length/descriptor/key info). */
#ifndef IWM_RXAFTER_N
#define IWM_RXAFTER_N 60U
#endif
#if IWM_DIAG
static unsigned g_rxafter_n;
static ULONG g_rxafter_more;

/* d77: decode the payload of a data frame from the BSS: ARP (op, sender and
 * target IP), IPv4 (protocol, addresses, UDP ports) and, for BOOTP, the DHCP
 * message type, xid and yiaddr.  off = first byte after the 802.11 header,
 * pad and CCMP header (the RFC 1042 SNAP header). */
static void rxip_note(const uint8_t *f, uint32_t fl, uint32_t off)
{
    const uint8_t *b = f + off, *ip, *u, *bp;
    uint32_t n, ihl, k;
    unsigned et, mt = 0;
    if (off + 8U > fl)
        return;
    n = fl - off;
    et = ((unsigned)b[6] << 8) | b[7];
    if (et == 0x0806U && n >= 8U + 28U) {
        ip = b + 8;
        dprintf(0, "iwm: rxip arp op %u sender %u.%u.%u.%u target %u.%u.%u.%u\n",
                (unsigned)ip[7], ip[14], ip[15], ip[16], ip[17],
                ip[24], ip[25], ip[26], ip[27]);
        return;
    }
    if (et != 0x0800U || n < 8U + 20U) {
        dprintf(0, "iwm: rxip ethertype %04x len %lu\n", et, (ULONG)n);
        return;
    }
    ip = b + 8;
    ihl = (ip[0] & 0x0fU) * 4U;
    if (ihl < 20U || 8U + ihl > n)
        return;
    if (ip[9] != 17U || 8U + ihl + 8U > n) {
        dprintf(0, "iwm: rxip ip proto %u %u.%u.%u.%u > %u.%u.%u.%u\n",
                (unsigned)ip[9], ip[12], ip[13], ip[14], ip[15],
                ip[16], ip[17], ip[18], ip[19]);
        return;
    }
    u = ip + ihl;
    if ((u[3] == 68U && u[2] == 0U) || (u[1] == 67U && u[0] == 0U)) {
        bp = u + 8;
        if (8U + ihl + 8U + 240U <= n) {
            for (k = 240U; 8U + ihl + 8U + k + 2U < n && bp[k] != 255U;
                 k += (bp[k] == 0U) ? 1U : 2U + bp[k + 1U])
                if (bp[k] == 53U) {
                    mt = bp[k + 2U];
                    break;
                }
            dprintf(0, "iwm: rxip dhcp op %u type %u xid %02x%02x%02x%02x flags %02x%02x yiaddr %u.%u.%u.%u from %u.%u.%u.%u to %u.%u.%u.%u\n",
                    (unsigned)bp[0], mt, bp[4], bp[5], bp[6], bp[7], bp[10],
                    bp[11], bp[16], bp[17], bp[18], bp[19], ip[12], ip[13],
                    ip[14], ip[15], ip[16], ip[17], ip[18], ip[19]);
            return;
        }
    }
    dprintf(0, "iwm: rxip udp %u.%u.%u.%u:%u > %u.%u.%u.%u:%u\n",
            ip[12], ip[13], ip[14], ip[15], ((unsigned)u[0] << 8) | u[1],
            ip[16], ip[17], ip[18], ip[19], ((unsigned)u[2] << 8) | u[3]);
}

static void rxafter_note(const uint8_t *payload, uint32_t len)
{
    const uint8_t *f, *b;
    uint32_t fl, hdr, i;
    uint8_t body[16];
    if (!g_dq_seen || iwm_rx_mpdu_frame(payload, len, &f, &fl) != IWM_OK ||
        fl < 24U || memcmp(f + 10, g_data.bssid, 6) != 0)
        return;
    if ((f[0] & 0x0cU) == 0x00U && (f[0] & 0xf0U) == 0x80U)
        return;                                   /* beacon */
    if (g_rxafter_n >= IWM_RXAFTER_N) {
        ++g_rxafter_more;
        return;
    }
    ++g_rxafter_n;
    hdr = 24U;
    if ((f[0] & 0x0cU) == 0x08U && (f[0] & 0x80U))
        hdr = 26U;
    if ((f[0] & 0x0cU) == 0x08U && (f[0] & 0x80U) && (f[1] & 0x80U))
        hdr += 4U;
    if (payload[IWM_RX_MPDU_MFLG2_OFF] & IWM_RX_MPDU_MFLG2_PAD)
        hdr += 2U;
    memset(body, 0, sizeof(body));
    b = f + hdr;
    for (i = 0; i < 16U && hdr + i < fl; ++i)
        body[i] = b[i];
    /* d77: what the data frame carries (home/l2n: decrypted frames arrive but
     * nothing shows whether one is a DHCP reply) */
    if ((f[0] & 0x0cU) == 0x08U && !(f[0] & 0x40U))
        rxip_note(f, fl, hdr + ((f[1] & 0x40U) ? IWM_CCMP_HDR_LEN : 0U));
    dprintf(0, "iwm: rxafter %u fc %02x%02x len %lu st %04x mf2 %02x qos %04x a1 %02x%02x body %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x tx %lu\n",
            g_rxafter_n, f[0], f[1], (ULONG)fl,
            (unsigned)iwm_get_le16(payload + IWM_RX_MPDU_STATUS_OFF),
            payload[IWM_RX_MPDU_MFLG2_OFF],
            (f[0] & 0x80U) && fl >= 26U ? (unsigned)(f[24] | (f[25] << 8)) : 0xffffU,
            f[8], f[9], body[0], body[1], body[2], body[3], body[4], body[5],
            body[6], body[7], body[8], body[9], body[10], body[11], body[12],
            body[13], body[14], body[15], (ULONG)g_dq_seen);
}
#endif

#if IWM_BADIAG
static char *put_dec(char *o, long v);
static char *put_hex(char *o, unsigned long v, unsigned digits);

static void ba_keep(struct iwm_ba_rec *r, uint8_t cmd, uint8_t group,
                    uint16_t seq, const uint8_t *payload, uint32_t len)
{
    const struct iwm_tx_fq *dq = iwm_tx_fq_get(&g_tx, IWM_TX_DATA_QUEUE);
    r->cmd = cmd;
    r->group = group;
    r->seq = seq;
    r->len = (uint16_t)(len > 0xffffUL ? 0xffffUL : len);
    r->qwr = dq ? dq->write : 0;
    r->qrd = dq ? dq->read : 0;
    r->qos_seq = g_data.seq;
    memset(r->b, 0, sizeof(r->b));
    memcpy(r->b, payload, len < IWM_BA_BYTES ? len : IWM_BA_BYTES);
}

static void ba_note(uint8_t cmd, uint8_t group, uint16_t seq,
                    const uint8_t *payload, uint32_t len)
{
    if (!g_bdg.on)
        return;
    if (group < IWM_BA_GROUPS) {
        if (g_bdg.hist[group][cmd] != 0xffffU)
            ++g_bdg.hist[group][cmd];
    } else {
        ++g_bdg.other_groups;
    }
    if (group == 0 && cmd == IWM_BA_CMD_NOTIF) {
        ++g_bdg.ba_total;
        if (g_bdg.n_ba < IWM_BA_KEEP)
            ba_keep(&g_bdg.ba[g_bdg.n_ba++], cmd, group, seq, payload, len);
    } else if (group == 0 && cmd == IWM_TX_CMD_TX && len >= 1U &&
               payload[0] > 1U &&
               ((seq >> 8) & 0x1fU) == IWM_TX_DATA_QUEUE) {
        ++g_bdg.agg_total;
        if (g_bdg.n_agg < IWM_BA_KEEP)
            ba_keep(&g_bdg.agg[g_bdg.n_agg++], cmd, group, seq, payload, len);
    }
}

static void ba_start(void)
{
    memset(&g_bdg, 0, sizeof(g_bdg));
    g_bdg.on = 1;
}

static void ba_dump_rec(const char *tag, unsigned i, const struct iwm_ba_rec *r)
{
    unsigned off, n = r->len < IWM_BA_BYTES ? r->len : IWM_BA_BYTES;
    dprintf(0, "iwm: ba %s %u cmd %02x grp %u seq %04x len %u q wr %u rd %u qos %u\n",
            tag, i, (unsigned)r->cmd, (unsigned)r->group, (unsigned)r->seq,
            (unsigned)r->len, (unsigned)r->qwr, (unsigned)r->qrd,
            (unsigned)r->qos_seq);
    for (off = 0; off < n; off += 16U)
        dprintf(0, "iwm: ba %s %u +%02x %08lx %08lx %08lx %08lx\n", tag, i, off,
                (ULONG)iwm_get_le32(r->b + off), (ULONG)iwm_get_le32(r->b + off + 4U),
                (ULONG)iwm_get_le32(r->b + off + 8U),
                (ULONG)iwm_get_le32(r->b + off + 12U));
}

/* At disconnect: the histogram (non-zero entries, eight per line) and the
 * kept payloads.  Little-endian dwords, like the Linux iwl-notif.txt. */
static void ba_dump(const char *why)
{
    static char line[120];   /* static: see W112 note */
    unsigned g, c, k = 0;
    char *o = line;
    if (!g_bdg.on)
        return;
    line[0] = 0;
    dprintf(0, "iwm: ba %s summary ba-notif %lu kept %u agg-txresp %lu kept %u other-groups %lu adapt %u agg %u\n",
            why, g_bdg.ba_total, (unsigned)g_bdg.n_ba, g_bdg.agg_total,
            (unsigned)g_bdg.n_agg, g_bdg.other_groups, (unsigned)IWM_LQ_ADAPT,
            (unsigned)IWM_DATA_AGG);
    for (g = 0; g < IWM_BA_GROUPS; ++g)
        for (c = 0; c < 256U; ++c) {
            if (!g_bdg.hist[g][c])
                continue;
            *o++ = ' ';
            o = put_dec(o, (long)g);
            *o++ = ':';
            o = put_hex(o, (unsigned long)c, 2U);
            *o++ = '=';
            o = put_dec(o, (long)g_bdg.hist[g][c]);
            *o = 0;
            if (++k == 8U) {
                dprintf(0, "iwm: ba hist%s\n", line);
                o = line;
                k = 0;
            }
        }
    if (k)
        dprintf(0, "iwm: ba hist%s\n", line);
    for (c = 0; c < g_bdg.n_ba; ++c)
        ba_dump_rec("notif", c, &g_bdg.ba[c]);
    for (c = 0; c < g_bdg.n_agg; ++c)
        ba_dump_rec("aggresp", c, &g_bdg.agg[c]);
    g_bdg.on = 0;
}
#else
#define ba_note(c, g, s, p, l) ((void)0)
#define ba_start()             ((void)0)
#define ba_dump(w)             ((void)0)
#endif

/* d120: management frame protection for block-ack action frames.
 *
 * A WPA3 (SAE) association negotiates MFP required (RSN capabilities 0x00cc,
 * iwm_wpa_build_sae_ie()).  The AP then sends every ADDBA request and DELBA
 * as a CCMP-protected robust action frame (slow.log: "mgmtrx 8-11 fc d040
 * len 49", CCMP header with ExtIV, PN 3/5/6/7).  Up to d119 the ADDBA parser
 * dropped every protected frame (iwm_assoc_build_addba_response()), so no
 * receive block-ack agreement was ever made ("addba req 0", "reorder queued
 * 0") and the AP had to send each MPDU on its own, without A-MPDU.  WPA2-PSK
 * associations advertise no MFP, so their ADDBA requests arrive unprotected
 * and were accepted.
 *
 * Receive: os2_notif() records the RX descriptor status word and the packet
 * flags before the runtime layer hands the frame to as_mgmt_rx().  A frame
 * the firmware reports decrypted (security CCM, MIC ok; Linux relies on that
 * for keys added with STA_KEY_MFP) loses its CCMP header and MIC here; any
 * other protected action frame is decrypted in software with the pairwise
 * key (iwm_ccmp_mgmt_decrypt()).  The log line says which path was taken.  Management frames have their own replay
 * counter.  The plaintext copy, Protected bit cleared, goes through the
 * existing ADDBA/DELBA code.  While MFP is in use an unprotected block-ack
 * action frame is discarded (802.11w: robust action frame).
 *
 * Transmit: ADDBA responses (and, with IWM_PMF_TXBA, ADDBA requests) are
 * encrypted in software with a packet number from a block taken out of the
 * data path's sequence when the pairwise key is installed
 * (iwm_data_reserve_pn()), so a PN is never used twice with one key.  The
 * firmware sends the finished frame as it sends any management frame.
 *
 * Everything here runs as the RX drain owner (as_mgmt_rx(), os2_notif(),
 * iwpa_service(), txba_maybe_start()), except pmf_reset() and pmf_log(),
 * which run at task time after the association is down. */
/* d124: IWM_PMF_KEY_FLAG and IWM_PMF_TXBA are defined near the top of
 * this file (the build-stamp line uses them). */
#define IWM_PMF_PN_BLOCK 4096UL /* management PNs per pairwise key */
#define IWM_PMF_LOG 8U
static uint8_t g_pmf_assoc;     /* this association uses MFP (SAE) */
static uint8_t g_pmf_on;        /* ... and its pairwise key is installed */
static uint8_t g_pmf_tk[16];
static uint8_t g_pmf_pn[6];     /* next transmit PN, PN0 first */
static ULONG g_pmf_pn_left;
static uint32_t g_pmf_rx_pn_lo; /* last accepted receive PN */
static uint16_t g_pmf_rx_pn_hi;
static uint8_t g_pmf_rx_pn_valid;
static struct iwm_bip_key g_pmf_igtk;
static struct iwm_bip_key g_pmf_bigtk;
static uint8_t g_pmf_beacon_assoc;
static uint8_t g_mgmt_beacon_ok;
static uint16_t g_mgmt_rx_status;   /* RX descriptor status of this MPDU */
static uint32_t g_mgmt_rx_flags;    /* its packet header word */
static uint8_t g_pmf_rx[96];        /* decrypted action frame */
static uint8_t g_pmf_tx[96];        /* encrypted action frame */
static ULONG g_pmf_rx_n, g_pmf_rx_fw, g_pmf_rx_sw, g_pmf_rx_mic;
static ULONG g_pmf_rx_replay, g_pmf_rx_nokey, g_pmf_rx_bad;
static ULONG g_pmf_unprot_drop, g_pmf_tx_ok, g_pmf_tx_err, g_pmf_installs;
static ULONG g_pmf_bip_ok, g_pmf_bip_bad, g_pmf_beacon_ok, g_pmf_beacon_bad;
static ULONG g_sa_query_req_rx, g_sa_query_resp_rx, g_sa_query_tx;
static ULONG g_sa_query_timeout, g_sa_query_drop;
static uint8_t g_sa_query_pending;
static uint8_t g_sa_query_trans[2];
static uint8_t g_sa_query_tries;
static uint8_t g_sa_query_frame[32];
static unsigned g_pmf_log_n;
static struct {
    uint16_t status;            /* RX descriptor status word */
    uint16_t len;               /* protected length */
    uint8_t path;               /* 1 firmware, 2 software, 0 dropped */
    uint8_t cat, act;
} g_pmf_logs[IWM_PMF_LOG];

static void pmf_note(uint16_t len, uint8_t path, const uint8_t *plain)
{
    if (g_pmf_log_n >= IWM_PMF_LOG)
        return;
    g_pmf_logs[g_pmf_log_n].status = g_mgmt_rx_status;
    g_pmf_logs[g_pmf_log_n].len = len;
    g_pmf_logs[g_pmf_log_n].path = path;
    g_pmf_logs[g_pmf_log_n].cat = plain ? plain[24] : 0;
    g_pmf_logs[g_pmf_log_n].act = plain ? plain[25] : 0;
    ++g_pmf_log_n;
}

/* New association: counters and log start again. */
static void pmf_start(int pmf)
{
    g_pmf_assoc = (uint8_t)(pmf != 0);
    g_pmf_beacon_assoc = (uint8_t)(g_pmf_assoc && g_as.beacon_prot);
    g_pmf_on = 0;
    g_pmf_pn_left = 0;
    g_pmf_rx_pn_valid = 0;
    g_pmf_rx_n = g_pmf_rx_fw = g_pmf_rx_sw = g_pmf_rx_mic = 0;
    g_pmf_rx_replay = g_pmf_rx_nokey = g_pmf_rx_bad = 0;
    g_pmf_unprot_drop = g_pmf_tx_ok = g_pmf_tx_err = g_pmf_installs = 0;
    g_pmf_bip_ok = g_pmf_bip_bad = 0;
    g_pmf_beacon_ok = g_pmf_beacon_bad = 0;
    g_sa_query_req_rx = g_sa_query_resp_rx = g_sa_query_tx = 0;
    g_sa_query_timeout = g_sa_query_drop = 0;
    g_sa_query_pending = g_sa_query_tries = 0;
    iwm_bip_clear(&g_pmf_igtk);
    iwm_bip_clear(&g_pmf_bigtk);
    g_pmf_log_n = 0;
}

/* Pairwise key installed (iwpa_ptk_fn(), under the transmit lock). */
static void pmf_key_install(const uint8_t tk[16])
{
    g_pmf_on = 0;
    if (!g_pmf_assoc)
        return;
    memcpy(g_pmf_tk, tk, 16);
    g_pmf_rx_pn_valid = 0;               /* a new key: new replay counter */
    if (iwm_data_reserve_pn(&g_data, IWM_PMF_PN_BLOCK, g_pmf_pn) == IWM_OK) {
        g_pmf_pn_left = IWM_PMF_PN_BLOCK;
        g_pmf_on = 1;
        ++g_pmf_installs;
    } else {
        g_pmf_pn_left = 0;
    }
}

/* Association down (iwpa_link_down()).  g_pmf_assoc stays for the "down"
 * summary; pmf_start() of the next association sets it again, and nothing
 * here runs before that while the association is not up. */
static void pmf_reset(void)
{
    g_pmf_on = 0;
    g_pmf_pn_left = 0;
    iwm_crypto_wipe(g_pmf_tk, sizeof(g_pmf_tk));
    iwm_crypto_wipe(g_pmf_rx, sizeof(g_pmf_rx));
    iwm_crypto_wipe(g_pmf_tx, sizeof(g_pmf_tx));
    iwm_bip_clear(&g_pmf_igtk);
    iwm_bip_clear(&g_pmf_bigtk);
    g_sa_query_pending = 0;
}

/* A protected action frame f[0..n) from the RX path: returns the length of
 * its plaintext copy in g_pmf_rx (Protected cleared), or 0 to drop it. */
static uint16_t pmf_rx_unprotect(const uint8_t *f, uint32_t n)
{
    uint16_t st = g_mgmt_rx_status, out = 0;
    uint32_t lo;
    uint16_t hi;
    uint8_t pn[6];
    uint8_t path;
    ++g_pmf_rx_n;
    if (!g_pmf_on) {
        ++g_pmf_rx_nokey;
        pmf_note((uint16_t)n, 0, 0);
        return 0;
    }
    if (n < 24U + IWM_CCMP_MGMT_OVERHEAD ||
        n > sizeof(g_pmf_rx) + IWM_CCMP_MGMT_OVERHEAD ||
        !(f[27] & 0x20U) || memcmp(f + 4, g_ad.mac, 6) != 0 ||
        memcmp(f + 10, g_as.bss.bssid, 6) != 0 ||
        memcmp(f + 16, g_as.bss.bssid, 6) != 0) {
        ++g_pmf_rx_bad;
        pmf_note((uint16_t)n, 0, 0);
        return 0;
    }
    if ((st & IWM_RX_MPDU_STATUS_SEC_MASK) == IWM_RX_MPDU_STATUS_SEC_CCM &&
        (st & IWM_RX_MPDU_STATUS_MIC_OK)) {
        /* Decrypted by the firmware: header, CCMP header, body, MIC (unless
         * the packet flags say it was stripped), as in data_rx_convert(). */
        uint32_t body = n - 24U - IWM_CCMP_HDR_LEN;
        if (!(g_mgmt_rx_flags & IWM_RX_PKT_RADA))
            body -= IWM_CCMP_MIC_LEN;
        if (body < 2U || 24U + body > sizeof(g_pmf_rx)) {
            ++g_pmf_rx_bad;
            pmf_note((uint16_t)n, 0, 0);
            return 0;
        }
        pn[0] = f[24];
        pn[1] = f[25];
        pn[2] = f[28];
        pn[3] = f[29];
        pn[4] = f[30];
        pn[5] = f[31];
        memcpy(g_pmf_rx, f, 24);
        g_pmf_rx[1] = (uint8_t)(g_pmf_rx[1] & (uint8_t)~IWM_FC1_PROTECTED);
        memcpy(g_pmf_rx + 24, f + 24U + IWM_CCMP_HDR_LEN, body);
        out = (uint16_t)(24U + body);
        path = 1;
    } else if (iwm_ccmp_mgmt_decrypt(g_pmf_tk, f, (uint16_t)n, g_pmf_rx,
                                     (uint16_t)sizeof(g_pmf_rx), &out,
                                     pn) == IWM_OK) {
        path = 2;                         /* left encrypted by the firmware */
    } else {
        ++g_pmf_rx_mic;
        pmf_note((uint16_t)n, 0, 0);
        return 0;
    }
    lo = (uint32_t)pn[0] | ((uint32_t)pn[1] << 8) | ((uint32_t)pn[2] << 16) |
         ((uint32_t)pn[3] << 24);
    hi = (uint16_t)(pn[4] | (pn[5] << 8));
    if (g_pmf_rx_pn_valid &&
        (hi < g_pmf_rx_pn_hi ||
         (hi == g_pmf_rx_pn_hi && lo <= g_pmf_rx_pn_lo))) {
        ++g_pmf_rx_replay;
        pmf_note((uint16_t)n, 0, 0);
        return 0;
    }
    if (out < 26U) {                      /* no category/action */
        ++g_pmf_rx_bad;
        pmf_note((uint16_t)n, 0, 0);
        return 0;
    }
    g_pmf_rx_pn_lo = lo;
    g_pmf_rx_pn_hi = hi;
    g_pmf_rx_pn_valid = 1;
    if (path == 1)
        ++g_pmf_rx_fw;
    else
        ++g_pmf_rx_sw;
    pmf_note((uint16_t)n, path, g_pmf_rx);
    return out;
}

/* Send an individually addressed robust management frame (Protected clear);
 * under MFP encrypt it first.  The caller owns the RX drain or is at task
 * time, so g_pmf_tx and g_pmf_pn are serialized. */
static int pmf_mgmt_send(const uint8_t *frame, uint16_t len)
{
    uint16_t pl;
    unsigned i;
    int rc;
    if (!g_pmf_assoc)
        return iwm_sta_tx_mgmt(&g_sta, frame, len);
    if (!g_pmf_on || !g_pmf_pn_left) {
        ++g_pmf_tx_err;
        return IWM_ESTATE;
    }
    pl = iwm_ccmp_mgmt_encrypt(g_pmf_tk, g_pmf_pn, 0, frame, len, g_pmf_tx,
                               (uint16_t)sizeof(g_pmf_tx));
    if (!pl) {
        ++g_pmf_tx_err;
        return IWM_EINVAL;
    }
    for (i = 0; i < 6U; ++i)              /* the PN is used up either way */
        if (++g_pmf_pn[i] != 0)
            break;
    --g_pmf_pn_left;
    rc = iwm_sta_tx_mgmt(&g_sta, g_pmf_tx, pl);
    if (rc == IWM_OK)
        ++g_pmf_tx_ok;
    else
        ++g_pmf_tx_err;
    return rc;
}

static int pmf_bip_accept(const uint8_t *f, uint32_t n, int beacon)
{
    struct iwm_bip_key *k = beacon ? &g_pmf_bigtk : &g_pmf_igtk;
    int rc;
    if (n > 0xffffUL)
        rc = IWM_EOVERFLOW;
    else
        rc = iwm_bip_verify(k, f, (uint16_t)n);
    if (rc == IWM_OK) {
        if (beacon)
            ++g_pmf_beacon_ok;
        else
            ++g_pmf_bip_ok;
        return 1;
    }
    if (beacon)
        ++g_pmf_beacon_bad;
    else
        ++g_pmf_bip_bad;
    return 0;
}

static int sa_query_send(uint8_t action, const uint8_t trans[2])
{
    uint16_t n = iwm_assoc_build_sa_query(&g_as, action, trans,
                                           g_sa_query_frame,
                                           sizeof(g_sa_query_frame));
    int rc = n ? pmf_mgmt_send(g_sa_query_frame, n) : IWM_EINVAL;
    if (rc == IWM_OK)
        ++g_sa_query_tx;
    return rc;
}

/* A cleartext unicast deauth/disassoc on an MFP link is not trusted.  Start
 * the SA Query immediately; task time performs the retry/timeout sequence. */
static void sa_query_start(uint8_t fc, uint16_t reason)
{
    ULONG t;
    if (g_sa_query_pending)
        return;
    t = iwm_d32_tsc();
    g_sa_query_trans[0] = (uint8_t)t;
    g_sa_query_trans[1] = (uint8_t)(t >> 8);
    g_deauth_fc = fc;
    g_deauth_reason = reason;
    g_deauth_prot = 5;                  /* clear, awaiting SA Query */
    g_sa_query_pending = 1;
    g_sa_query_tries = 1;
    if (sa_query_send(IWM_80211_SA_QUERY_REQ, g_sa_query_trans) != IWM_OK)
        ++g_sa_query_drop;
}

/* Called from handle_deauth() at task time.  802.11 uses a 201-TU retry and
 * a 1000-TU timeout; five 205-ms windows are close without another timer. */
static void sa_query_task(void)
{
    ULONG us;
    while (g_sa_query_pending && g_sa_query_tries <= 5U) {
        for (us = 0; us < 205000UL && g_sa_query_pending; us += 100UL) {
            (void)iwm_rx_drain(&g_rxq);
            d_delay(0, 100U);
        }
        if (!g_sa_query_pending)
            return;
        if (g_sa_query_tries == 5U)
            break;
        ++g_sa_query_tries;
        if (sa_query_send(IWM_80211_SA_QUERY_REQ, g_sa_query_trans) != IWM_OK)
            ++g_sa_query_drop;
    }
    if (g_sa_query_pending) {
        g_sa_query_pending = 0;
        ++g_sa_query_timeout;
        g_deauth_prot = 5;
        g_deauth_pending = 1;             /* original clear frame now wins */
    }
}

static void pmf_log(const char *why)
{
    unsigned i;
    dprintf(0,
        "iwm: pmf %s assoc %u beacon %u on %u installs %lu | rx %lu fw %lu sw %lu mic %lu replay %lu nokey %lu bad %lu unprot-drop %lu | tx ok %lu err %lu pn-left %lu | bip %lu/%lu beacon %lu/%lu saq tx %lu req %lu resp %lu timeout %lu drop %lu\n",
        why, (unsigned)g_pmf_assoc, (unsigned)g_pmf_beacon_assoc,
        (unsigned)g_pmf_on, g_pmf_installs,
        g_pmf_rx_n, g_pmf_rx_fw, g_pmf_rx_sw, g_pmf_rx_mic, g_pmf_rx_replay,
        g_pmf_rx_nokey, g_pmf_rx_bad, g_pmf_unprot_drop, g_pmf_tx_ok,
        g_pmf_tx_err, g_pmf_pn_left, g_pmf_bip_ok, g_pmf_bip_bad,
        g_pmf_beacon_ok, g_pmf_beacon_bad, g_sa_query_tx,
        g_sa_query_req_rx, g_sa_query_resp_rx, g_sa_query_timeout,
        g_sa_query_drop);
    for (i = 0; i < g_pmf_log_n; ++i)
        dprintf(0, "iwm: pmf rx %u len %u status %04x path %u cat %u act %u\n",
                i, (unsigned)g_pmf_logs[i].len,
                (unsigned)g_pmf_logs[i].status, (unsigned)g_pmf_logs[i].path,
                (unsigned)g_pmf_logs[i].cat, (unsigned)g_pmf_logs[i].act);
}

static void os2_notif(void *ctx, uint8_t cmd, uint8_t group, uint16_t seq,
                      const uint8_t *payload, uint32_t len)
{
    /* d120: for as_mgmt_rx(), which the runtime layer calls after this hook
     * with the frame alone */
    if (group <= 1U && cmd == IWM_CMD_RX_MPDU) {
        g_mgmt_rx_status = len >= IWM_RX_MPDU_DESC_SIZE ?
                           iwm_get_le16(payload + IWM_RX_MPDU_STATUS_OFF) : 0;
        g_mgmt_rx_flags = g_rxq.last_flags;
    }
    ba_note(cmd, group, seq, payload, len);
#if IWM_DIAG
    rxraw_note(cmd, group, seq, payload, len);
#endif
#if IWM_BCN_LOSS || IWM_ROAM
    /* d148: our own off-channel scan misses beacons by design */
    if (group <= 1U && cmd == IWM_CMD_MISSED_BEACONS && !g_scan_busy)
        (void)iwm_roam_missed_beacons(&g_roam, &g_roam_cfg, payload, len);
#endif
    iwm_sta_notif(ctx, cmd, group, seq, payload, len);
    if (g_addba_pending && g_sta.ba_done) {
        uint8_t tid = 0;
        uint32_t status = 0;
        int brc = iwm_sta_rx_ba_result(&g_sta, &tid, &status);
        unsigned why;
        if (brc != IWM_OK) {
            iwm_data_ba_stop(&g_data, g_addba.tid);
            g_addba_frame[27] = (uint8_t)IWM_80211_STATUS_REQUEST_DECLINED;
            g_addba_frame[28] = 0;
            ++g_addba_declined;
        }
        g_addba_rc = pmf_mgmt_send(g_addba_frame, g_addba_len);  /* d120 */
        if (brc == IWM_OK && g_addba_rc == IWM_OK)
            ++g_addba_ok;
        else if (brc == IWM_OK && g_addba_rc != IWM_OK)
            iwm_data_ba_stop(&g_data, tid);
        /* d138 */
        why = brc != IWM_OK ? IWM_ABR_FW :
              g_addba_rc != IWM_OK ? IWM_ABR_TX : IWM_ABR_OK;
        ++g_addba_why[why];
        if (why == IWM_ABR_OK && g_addba.tid < 8U)
            ++g_addba_tid_ok[g_addba.tid];
        if (g_big->abd.cur && g_big->abd.cur <= g_addba_log_n) {
            g_addba_log[g_big->abd.cur - 1U].why = (uint8_t)why;
            g_addba_log[g_big->abd.cur - 1U].fw = (ULONG)status;
        }
        g_big->abd.cur = 0;
        if (!g_in_isr)
            dprintf(0,
                "iwm: addba fw tid %u ssn %u win %u status %08lx rc %d tx %d\n",
                (unsigned)g_addba.tid, (unsigned)g_addba.ssn,
                (unsigned)g_addba.window, (ULONG)status, brc, g_addba_rc);
        g_addba_pending = 0;
    }
    if (g_txba_fw_pending && g_sta.tx_ba_done) {
        uint8_t tid = 0xff;
        uint32_t status = 0;
        int trc = iwm_sta_tx_ba_result(&g_sta, &tid, &status);
        g_txba_fw_pending = 0;
        if (trc == IWM_OK)
            ++g_txba_ok;
        else
            ++g_txba_reject;
        if (!g_in_isr)
            dprintf(0, "iwm: txba fw tid %u status %08lx rc %d active %u\n",
                    (unsigned)tid, (ULONG)status, trc,
                    (unsigned)g_sta.tx_ba_active);
    }
    /* Beacons of the BSS seen while the association runs: once BIGTK is
     * installed, authenticate the trailing MMIE before using their timestamp
     * and DTIM information.  The following management callback sees the flag
     * set here for this same notification. */
    if (group <= 1U && cmd == IWM_CMD_RX_MPDU) {
        const uint8_t *bf = 0;
        uint32_t bn = 0;
        g_mgmt_beacon_ok = 1;
        if (iwm_rx_mpdu_frame(payload, len, &bf, &bn) == IWM_OK && bn >= 24U &&
            bf[0] == 0x80U && g_pmf_beacon_assoc && g_pmf_bigtk.valid &&
            memcmp(bf + 10, g_as.bss.bssid, 6) == 0)
            g_mgmt_beacon_ok = (uint8_t)pmf_bip_accept(bf, bn, 1);
        if (g_mgmt_beacon_ok)
            iwm_sta_beacon_sync((struct iwm_sta *)ctx, payload, len);
    }
    if (group == 0 && cmd == IWM_TX_CMD_TX &&
        ((seq >> 8) & 0x1fU) == IWM_TX_DATA_QUEUE) {
        ++g_dq_resp;
        ++g_dq_seen;
        g_dq_last_len = len;
        memset(g_dq_last, 0, sizeof(g_dq_last));
        memcpy(g_dq_last, payload, len < sizeof(g_dq_last) ? len : sizeof(g_dq_last));
        if (len >= 38U && g_dq_last[36] == 0x01)  /* TX_STATUS_SUCCESS */
            ++g_dq_ok;
        /* d59: w32/ws.log - message 2 left the supplicant twice (tx 0/2) and
         * the AP answered each time with a new message 1, never message 3.
         * Either the AP never acknowledged M2 on air, or it got M2 and
         * rejected the MIC.  One line per data TX response while 802.1X is
         * on: status 0001 = acknowledged by the AP; 0x82/0x83 = retry limit
         * (no ACK); retries = failure_frame, rate = initial rate. */
#if IWM_DIAG
        if (g_eapol_on && g_dq_txlog < IWM_DQ_TXLOG && len >= 38U) {
            ++g_dq_txlog;
            dprintf(0, "iwm: dqtx %lu seq %04x status %04x retries %u rts %u rate %08lx fc %04x seqctl %04x bytes %u ssn %lu\n",
                    g_dq_resp, (unsigned)seq,
                    (unsigned)iwm_get_le16(g_dq_last + 36),
                    (unsigned)g_dq_last[3], (unsigned)g_dq_last[2],
                    (ULONG)iwm_get_le32(g_dq_last + 4),
                    (unsigned)iwm_get_le16(g_dq_last + 34),
                    (unsigned)iwm_get_le16(g_dq_last + 28),
                    (unsigned)iwm_get_le16(g_dq_last + 30),
                    len >= 44U ? (ULONG)(iwm_get_le32(g_dq_last + 40) & 0xfffUL)
                               : 0UL);
            /* d61: w33 decoded only part of the response ("status 0201");
             * the raw words settle the layout against the Linux capture. */
            log_frame("dqtxraw", g_dq_last,
                      len < IWM_DQ_RESP_KEEP ? (unsigned)len : IWM_DQ_RESP_KEEP);
        }
#endif
    }
#if IWM_DIAG
    if (group == 0 && cmd == IWM_TX_CMD_TX && g_eapol_on && len >= 38U &&
        ((seq >> 8) & 0x1fU) == IWM_TX_MGMT_QUEUE && g_dq_txlog < IWM_DQ_TXLOG) {
        ++g_dq_txlog;                             /* d70: EAPOL on queue 5 */
        dprintf(0, "iwm: mqtx seq %04x status %04x retries %u rate %08lx fc %04x seqctl %04x bytes %u ssn %lu\n",
                (unsigned)seq, (unsigned)iwm_get_le16(payload + 36),
                (unsigned)payload[3], (ULONG)iwm_get_le32(payload + 4),
                (unsigned)iwm_get_le16(payload + 34),
                (unsigned)iwm_get_le16(payload + 28),
                (unsigned)iwm_get_le16(payload + 30),
                len >= 44U ? (ULONG)(iwm_get_le32(payload + 40) & 0xfffUL) : 0UL);
    }
#endif
    if (group <= 1U && cmd == IWM_CMD_RX_MPDU && g_data.up) {
#if IWM_DIAG
        rxafter_note(payload, len);
#endif
        data_rx(payload, len);
    }
}

static int sta_is_up(void);

/* d70: EAPOL before the pairwise key goes as non-QoS data on the management
 * queue (5, TID 8), the path Linux uses for non-QoS data.  w33-w39: the
 * second frame on data queue 4 asserted the firmware in every WPA run,
 * whatever its TX command (flags 0x818/0x8, LQ/explicit rate, pm_frame_timeout
 * 2/0), TID (0/7) or aggregation (on/off); queue 5 carried every management
 * frame of every run without one.  The 802.11 sequence number continues the
 * management counter (non-QoS frames share it).  -dIWM_EAPOL_MGMTQ=0 sends
 * EAPOL on queue 4 again. */
#ifndef IWM_EAPOL_MGMTQ
#define IWM_EAPOL_MGMTQ 1
#endif
#if IWM_EAPOL_MGMTQ
#define IWM_EAPOL_MQ_MAX 512U  /* EAPOL body; M2 is 121 bytes (DGROUP: keep small) */
static uint8_t g_mq_frame[24U + 8U + IWM_EAPOL_MQ_MAX];

static int eapol_tx_mgmtq(const uint8_t *eth, unsigned short len)
{
    uint16_t n;
    unsigned sq;
    int rc;
    if (!sta_is_up() || !g_data.up)
        return IWM_ESTATE;
    if (len < 14U || len > 14U + IWM_EAPOL_MQ_MAX)
        return IWM_EINVAL;
    n = (uint16_t)(24U + 8U + (len - 14U));
    g_mq_frame[0] = 0x08;                         /* data, non-QoS */
    g_mq_frame[1] = 0x01;                         /* ToDS */
    g_mq_frame[2] = 0;
    g_mq_frame[3] = 0;
    memcpy(g_mq_frame + 4, g_data.bssid, 6);
    memcpy(g_mq_frame + 10, g_data.own, 6);
    memcpy(g_mq_frame + 16, eth, 6);              /* DA */
    sq = ((unsigned)g_as.seq & 0x0fffU) << 4;
    g_as.seq = (uint16_t)((g_as.seq + 1U) & 0x0fffU);
    g_mq_frame[22] = (uint8_t)sq;
    g_mq_frame[23] = (uint8_t)(sq >> 8);
    g_mq_frame[24] = 0xaa;
    g_mq_frame[25] = 0xaa;
    g_mq_frame[26] = 0x03;
    g_mq_frame[27] = 0;
    g_mq_frame[28] = 0;
    g_mq_frame[29] = 0;
    g_mq_frame[30] = eth[12];
    g_mq_frame[31] = eth[13];
    memcpy(g_mq_frame + 32, eth + 14, (unsigned)len - 14U);
    rc = iwm_sta_tx_mgmt(&g_sta, g_mq_frame, n);
    if (eth[12] != 0x88 || eth[13] != 0x8e)
        return rc;                     /* d78: other data is not logged here */
    dprintf(0, "iwm: eapolmq len %u seq %u rc %d sent %lu resp %lu\n",
            (unsigned)n, sq >> 4, rc, (ULONG)g_sta.tx_sent,
            (ULONG)g_sta.tx_resp);
    log_frame("eapolmq", g_mq_frame, n < 64U ? n : 64U);
    return rc;
}
#endif

static void log_txdump(const char *why);

static void txba_maybe_start(void)
{
#if IWM_DATA_AGG
    uint16_t n;
    int rc;
    if (g_txba_wait && g_data.tx_ok >= g_txba_next) {
        g_txba_wait = 0;                 /* response lost: permit bounded retry */
        ++g_txba_reject;
    }
    if (g_as.state != IWM_AS_UP || !sta_is_up() || !g_data.up ||
        g_sta.tx_ba_active || g_txba_wait || g_txba_fw_pending ||
        g_txba_tries >= IWM_TX_BA_MAX_TRIES || g_data.tx_ok < g_txba_next ||
        (g_data.secure && !g_data.ptk_valid))
        return;
    ++g_txba_dialog;
    if (!g_txba_dialog)
        ++g_txba_dialog;
    n = iwm_assoc_build_addba_request(&g_as, IWM_DATA_TID, g_txba_dialog,
                                      g_data.seq, 64U, 1, g_txba_frame,
                                      sizeof(g_txba_frame));
    if (!n)
        return;
    rc = pmf_mgmt_send(g_txba_frame, n);                /* d120 */
    ++g_txba_tries;
    ++g_txba_req;
    g_txba_next = g_data.tx_ok + IWM_TX_BA_RETRY_FRAMES;
    if (rc == IWM_OK)
        g_txba_wait = 1;
    dprintf(0, "iwm: txba request tid %u dialog %u ssn %u try %u rc %d\n",
            (unsigned)IWM_DATA_TID, (unsigned)g_txba_dialog,
            (unsigned)g_data.seq, (unsigned)g_txba_tries, rc);
#endif
}

unsigned iwm_d32_data_inflight(void)
{
    struct iwm_tx_fq *q = iwm_tx_fq_get(&g_tx, IWM_TX_DATA_QUEUE);
    return q ? (unsigned)((q->write - q->read) &
                          (IWM_TX_HW_QUEUE_SIZE - 1U)) : 0U;
}

int iwm_d32_data_tx(const void *eth, unsigned short len)
{
    /* d74: the first two encrypted data frames, TX command and 802.11
     * header exactly as queued (offload_assist must read 3100 after d73;
     * w45 could not show it: log_txdump ran only on the EAPOL path). */
    static unsigned enc_dumped;
    int rc;
    /* The link is set early (see as_up); the TX queue is ready with the station */
    if (!sta_is_up())
        return IWM_ESTATE;
    /* d112: the AP has ended the association; the teardown waits for the
     * next IOCTL (it sends firmware commands).  Sending on meanwhile only
     * draws more deauthentications (a.log: six, reason 7). */
    if (g_deauth_pending) {
        ++g_tx_after_lost;
        return IWM_ESTATE;
    }
    /* d104: the rate-adaptation LQ command (a synchronous firmware command:
     * it waits for its response by draining RX) used to be sent from here.
     * This function runs under the NDIS transmit spinlock, and that RX drain
     * indicates frames to the protocol, which may transmit again -> lock
     * taken twice by one context.  See rate_adapt_service(). */
    rc = iwm_data_tx(&g_data, (const uint8_t *)eth, (uint16_t)len);
    /* d116: txba_maybe_start() is no longer called here.  It queues an ADDBA
     * request on the management queue (5) with the shared g_sta_tx buffer,
     * and this function runs under g_tx_lock on any processor, while the
     * RX drain owner queues ADDBA responses and EAPOL frames on the same
     * queue without that lock.  It now runs from isr_drain() as the drain
     * owner (see there), like rate_adapt_service() since d104. */
#if IWM_DIAG
    if (rc == IWM_OK && g_data.ptk_valid && enc_dumped < 2U) {
        ++enc_dumped;
        if (!g_in_isr)
            log_txdump("encdata");
    }
#else
    (void)enc_dumped;
#endif
    return rc;
}

/* d104: rate adaptation, moved out of iwm_d32_data_tx().  Called from
 * isr_drain() only, after the RX drain and the transmit kick, so no NDIS
 * transmit lock is held and no indication is in progress.  d105: the LQ
 * command is asynchronous now, so nothing here waits for the firmware. */
/* d123: the rate-adaptation and transmit-aggregation counters while the
 * association runs.  down.log and sup.log ended before the disconnect, so
 * the d122 summary lines (lq single, ba agg, txba) never appeared.  Printed
 * from rate_adapt_service(), the context the "lq adapt" lines come from,
 * after 32 and 128 rate decisions and then every 1024th. */
static ULONG g_lq_live_next = 32UL;
static ULONG g_lq_live_seen;

/* d137: what the data actually used on the air, per association.  "tx":
 * data-queue MPDUs (acked/sent per modulation, the other counters acked
 * ones); "rx": unicast data MPDUs from the AP.  "lq table" says what was
 * offered; these lines say whether VHT, 80/160 MHz, two streams, short GI
 * and LDPC were used, and how much went out at legacy rates (never
 * aggregated), which IWM_LQ_LEGACY_HEAD=1 allows. */
static void rate_hist_log(const char *dir, const char *why,
                          const struct iwm_rate_hist *h)
{
    dprintf(0,
        "iwm: rates %s %s legacy %lu/%lu ht %lu/%lu vht %lu/%lu norate %lu | bw20 %lu bw40 %lu bw80 %lu bw160 %lu | ss1 %lu ss2 %lu sgi %lu ldpc %lu stbc %lu\n",
        dir, why, (ULONG)h->ok[IWM_RH_LEGACY], (ULONG)h->att[IWM_RH_LEGACY],
        (ULONG)h->ok[IWM_RH_HT], (ULONG)h->att[IWM_RH_HT],
        (ULONG)h->ok[IWM_RH_VHT], (ULONG)h->att[IWM_RH_VHT],
        (ULONG)h->norate, (ULONG)h->bw[0], (ULONG)h->bw[1], (ULONG)h->bw[2],
        (ULONG)h->bw[3], (ULONG)h->nss[0], (ULONG)h->nss[1],
        (ULONG)h->sgi, (ULONG)h->ldpc, (ULONG)h->stbc);
    dprintf(0,
        "iwm: rates %s %s mcs %lu %lu %lu %lu %lu %lu %lu %lu %lu %lu | last %08lx %lu kbps\n",
        dir, why, (ULONG)h->mcs[0], (ULONG)h->mcs[1], (ULONG)h->mcs[2],
        (ULONG)h->mcs[3], (ULONG)h->mcs[4], (ULONG)h->mcs[5],
        (ULONG)h->mcs[6], (ULONG)h->mcs[7], (ULONG)h->mcs[8],
        (ULONG)h->mcs[9], (ULONG)h->last, (ULONG)iwm_rate_kbps(h->last));
}

/* d138: probes of the entry above the head and their outcome; age is how
 * many decisions the entry above has gone without a new window. */
static void lq_probe_log(const char *why)
{
    unsigned s = g_sta.lq_start;
    dprintf(0,
        "iwm: lq probe %s ok %lu fail %lu up-stale %u (base %u max %u) | head %u above sr %d age %u\n",
        why, (ULONG)g_sta.lq_probe_ok, (ULONG)g_sta.lq_probe_fail,
        (unsigned)(g_sta.lq_up_stale ? g_sta.lq_up_stale : IWM_LQ_STALE_UP),
        (unsigned)IWM_LQ_STALE_UP, (unsigned)IWM_LQ_STALE, s,
        s ? (int)g_sta.lq_sr[s - 1U] : -1,
        s ? (unsigned)g_sta.lq_age[s - 1U] : 0U);
}

static void lq_live_log(void)
{
    dprintf(0,
        "iwm: lq live dec %lu start %u upd %lu down %lu up %lu hold %lu miss %lu floor %lu | single final %lu initial %lu clean %lu other %lu retries %lu | last %08lx agg %08lx\n",
        (ULONG)g_sta.lq_decisions, (unsigned)g_sta.lq_start,
        (ULONG)g_sta.lq_updates, (ULONG)g_sta.lq_down, (ULONG)g_sta.lq_up,
        (ULONG)g_sta.lq_hold, (ULONG)g_sta.lq_attr_miss,
        (ULONG)g_sta.lq_floor, (ULONG)g_sta.lq_sf_final,
        (ULONG)g_sta.lq_sf_initial, (ULONG)g_sta.lq_sf_clean,
        (ULONG)g_sta.lq_sf_other, (ULONG)g_sta.lq_sf_retries,
        (ULONG)g_sta.lq_last_rate, (ULONG)g_sta.lq_agg_rate);
    dprintf(0,
        "iwm: lq live sr %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d\n",
        (int)g_sta.lq_sr[0], (int)g_sta.lq_sr[1], (int)g_sta.lq_sr[2],
        (int)g_sta.lq_sr[3], (int)g_sta.lq_sr[4], (int)g_sta.lq_sr[5],
        (int)g_sta.lq_sr[6], (int)g_sta.lq_sr[7], (int)g_sta.lq_sr[8],
        (int)g_sta.lq_sr[9], (int)g_sta.lq_sr[10], (int)g_sta.lq_sr[11],
        (int)g_sta.lq_sr[12], (int)g_sta.lq_sr[13], (int)g_sta.lq_sr[14],
        (int)g_sta.lq_sr[15]);
    dprintf(0,
        "iwm: lq live txba req %lu ok %lu reject %lu active %u fwstatus %08lx | ba notifs %lu mpdus %lu acked %lu all-lost %lu partial %lu | dq resp %lu ok %lu tx ok %lu\n",
        g_txba_req, g_txba_ok, g_txba_reject, (unsigned)g_sta.tx_ba_active,
        (ULONG)g_sta.tx_ba_status, (ULONG)g_sta.ba_notifs,
        (ULONG)g_sta.ba_mpdus, (ULONG)g_sta.ba_acked,
        (ULONG)g_sta.ba_all_lost, (ULONG)g_sta.ba_partial, g_dq_resp,
        g_dq_ok, (ULONG)g_data.tx_ok);
    lq_probe_log("live");                               /* d138 */
    rate_hist_log("tx", "live", &g_sta.tx_rates);       /* d137 */
    rate_hist_log("rx", "live", &g_data.rx_rates);
}

static void rate_adapt_service(void)
{
    ULONG lq_updates;
    int rc;

    if (g_sta.lq_decisions < g_lq_live_seen)
        g_lq_live_next = 32UL;          /* d123: counters restarted */
    g_lq_live_seen = g_sta.lq_decisions;
    if (sta_is_up() && g_sta.lq_decisions >= g_lq_live_next) {
        lq_live_log();
        g_lq_live_next = g_lq_live_next < 128UL ? 128UL :
                         g_lq_live_next < 1024UL ? 1024UL :
                         g_lq_live_next + 1024UL;
    }
    if (!g_sta.lq_pending || !sta_is_up())
        return;
    lq_updates = g_sta.lq_updates;
    rc = iwm_sta_rate_adapt_poll(&g_sta);
    if (rc != IWM_OK)
        dprintf(0, "iwm: lq adapt rc %d start %u updates %lu\n", rc,
                (unsigned)g_sta.lq_start, (ULONG)g_sta.lq_updates);
    /* d100: the first 16 changes, then every 256th (check.log and check1.log
     * filled all 64 KB with these lines; the disconnect summary was lost).
     * "lq summary" at disconnect has the totals. */
    else if (g_sta.lq_updates != lq_updates &&
             (g_sta.lq_updates <= 16UL || !(g_sta.lq_updates & 255UL)))
        dprintf(0,
            "iwm: lq adapt start %u updates %lu down %lu up %lu last %08lx\n",
            (unsigned)g_sta.lq_start, (ULONG)g_sta.lq_updates,
            (ULONG)g_sta.lq_down, (ULONG)g_sta.lq_up,
            (ULONG)g_sta.lq_last_rate);
}

/* From the interrupt handler: drain RX when the runtime firmware is up and
 * no IOCTL owns the queue.  g_task_time changes only under the same lock.
 * d117a: at most max_passes passes; see IWM_ISR_MAX_PASSES. */
static void isr_drain_n(ULONG max_passes)
{
    int arm = 0;
    int bounded = 0;                    /* d117a */
    ULONG passes = 0;                   /* d116 */

    if (g_ad.firmware.state != IWM_FW_RUNNING || !g_rxq.programmed)
        return;
    /* d108: the drain calls up into the protocol stack.  Doing that while
     * holding g_lock (a KEE spinlock: interrupts off, not recursive) let
     * foreign code run inside our critical section; NDIS 2 protocols may
     * enable interrupts during an indication, and an MSI then taken on the
     * same processor spins on g_lock forever (SMP only; the UNI kernel does
     * not spin).  Take ownership under g_lock, drain without it, and let
     * a caller that finds the drain busy leave the work to the owner. */
    iwm_d32_lock();
    if (g_task_time || g_rx_owner) {
        g_rx_again = 1;
        ++g_rx_deferred;
        iwm_d32_unlock();
        return;
    }
    g_rx_owner = 1;
    g_rx_again = 0;
    iwm_d32_unlock();
    for (;;) {
        ++passes;                       /* d116 */
        g_in_isr = 1;
        ++g_isr_drains;
        (void)iwm_rx_drain(&g_rxq);
        iwm_d32_ndis_rx_service();      /* d140: refused frames, again */
        /* d109: BA notifications may have freed the TX window; kick below,
         * after g_rx_owner is released (see there). */
        if (iwm_d32_ndis_tx_pending())
            arm = 1;
        rate_adapt_service();           /* d104: not from the TX path */
        txba_maybe_start();             /* d116: not from the TX path */
        iwpa_service();                 /* d111: still the drain owner */
        g_in_isr = 0;
        iwm_d32_lock();
        if (!g_rx_again || g_task_time || passes >= max_passes) {
            bounded = g_rx_again && !g_task_time;   /* d117a */
            g_rx_owner = 0;
            iwm_d32_unlock();
            break;
        }
        g_rx_again = 0;
        iwm_d32_unlock();
    }
    if (bounded)                        /* d117a */
        ++g_rx_pass_limit;
    if (passes > g_isr_pass_max)        /* d116 */
        g_isr_pass_max = passes;
    if (passes > 1UL)
        ++g_isr_repeat;
    /* d109: send queued frames directly, no context hook.  The hook was
     * needed only while this drain ran under g_lock (d106: g_lock ->
     * g_tx_lock nesting); since d108 no spinlock is held here, and taking
     * g_tx_lock from interrupt time is what every protocol transmit from a
     * receive indication already does during an upload.  The hook ran on a
     * kernel 16-bit stack (d107 trap 000e: ~3.8 KB left, ESP 4f00 above a
     * 4000 floor) and after D32ThunkStackTo32 an overflow there is no longer
     * caught by the expand-down limit: it silently overwrites whatever lies
     * below.  It ran only with frames queued, i.e. only during uploads. */
    if (arm)
        iwm_d32_ndis_tx_kick();
    /* d117a: buffers left behind (pass bound, IWM_RX_DRAIN_CAP, or frames
     * that closed after the last pass) are taken by the next interrupt.  An
     * IOCTL in progress drains them itself and is not counted on here. */
    if (!g_task_time && (iwm_rx_pending(&g_rxq) ||
                         iwm_d32_ndis_rx_held())) {   /* d140 */
        ++g_rx_periodic_arms;
        iwm_d32_rx_periodic_arm();
    }
}

static void isr_drain(void)
{
    isr_drain_n(IWM_ISR_MAX_PASSES);
}

/* d51: the first data-queue TX commands and 802.11 frames exactly as queued,
 * as little-endian dwords.  They line up with the Linux kprobe dumps in
 * iwl-tx-payloads.txt: the cmd dwords are t0[0..13] and the frame dwords are
 * t0[14..]/f0 (frame control first).  Dwords 14 and 15 of cmd are padding.
 * dram_lsb (cmd dword 11) differs on purpose: Linux fills it after the
 * probe point. */
static void log_txdump(const char *why)
{
#if IWM_DIAG
    unsigned i, j;

    for (i = 0; i < g_tx.dump_n; ++i) {
        const struct iwm_tx_dump *t = &g_tx.dump[i];

        dprintf(0, "iwm: txdump %s %u seq %04x len %u hdr %u kept %u\n",
                why, i, (unsigned)t->seq, (unsigned)t->length,
                (unsigned)t->hdr_len, (unsigned)t->frame_len);
        for (j = 0; j < IWM_TX_TXCMD_SIZE; j += 16U)
            dprintf(0, "iwm: txdump %u cmd +%02x %08lx %08lx %08lx %08lx\n",
                    i, j, (ULONG)iwm_get_le32(t->cmd + j),
                    (ULONG)iwm_get_le32(t->cmd + j + 4U),
                    (ULONG)iwm_get_le32(t->cmd + j + 8U),
                    (ULONG)iwm_get_le32(t->cmd + j + 12U));
        for (j = 0; j < t->frame_len; j += 16U)
            dprintf(0, "iwm: txdump %u frm +%02x %08lx %08lx %08lx %08lx\n",
                    i, j, (ULONG)iwm_get_le32(t->frame + j),
                    (ULONG)iwm_get_le32(t->frame + j + 4U),
                    (ULONG)iwm_get_le32(t->frame + j + 8U),
                    (ULONG)iwm_get_le32(t->frame + j + 12U));
    }
#else
    (void)why;
#endif
    g_tx.dump_n = 0;
}

/* d138: receive ADDBA outcomes by reason and TID, and the first requests */
static char *put_dec(char *o, long v);
static void addba_log(const char *why)
{
    char *line = g_big->abd.line;   /* 11 x (8 + 10) max; not on the stack:
                                     * see W112 note */
    char *o = line;
    unsigned i;
    for (i = 0; i < IWM_ABR_N - 1U; ++i) {
        const char *n = g_abr_name[i];
        *o++ = ' ';
        while (*n)
            *o++ = *n++;
        *o++ = ' ';
        o = put_dec(o, (long)g_addba_why[i]);
    }
    *o = 0;
    dprintf(0, "iwm: addba why%s | clamp %d clamped %lu\n", line,
            (int)IWM_ADDBA_CLAMP, g_addba_clamped);
    {   /* d140 */
        unsigned k;
        o = line;
        for (k = 0; k < g_data.reorder_n && k < IWM_DATA_BA_SESSIONS; ++k) {
            const struct iwm_reorder_session *s = &g_data.reorder[k];
            *o++ = ' ';
            if (!s->active) {
                *o++ = '-';
                continue;
            }
            o = put_dec(o, (long)s->tid);
            *o++ = ':';
            o = put_dec(o, (long)s->frames);
        }
        *o = 0;
        dprintf(0,
            "iwm: addba sessions %u of %u tid:frames%s | evicted %lu none-idle %lu delba rc %d idle-us %lu\n",
            g_data.reorder_n, (unsigned)IWM_DATA_BA_SESSIONS, line,
            g_big->abd.evicted, g_big->abd.evict_busy, g_big->abd.evict_rc,
            (ULONG)IWM_DATA_BA_IDLE_US);
    }
    dprintf(0,
        "iwm: addba tid req/ok 0:%lu/%lu 1:%lu/%lu 2:%lu/%lu 3:%lu/%lu 4:%lu/%lu 5:%lu/%lu 6:%lu/%lu 7:%lu/%lu\n",
        g_addba_tid_req[0], g_addba_tid_ok[0], g_addba_tid_req[1],
        g_addba_tid_ok[1], g_addba_tid_req[2], g_addba_tid_ok[2],
        g_addba_tid_req[3], g_addba_tid_ok[3], g_addba_tid_req[4],
        g_addba_tid_ok[4], g_addba_tid_req[5], g_addba_tid_ok[5],
        g_addba_tid_req[6], g_addba_tid_ok[6], g_addba_tid_req[7],
        g_addba_tid_ok[7]);
    (void)why;
    for (i = 0; i < g_addba_log_n; ++i) {
        const struct iwm_addba_rec *r = &g_addba_log[i];
        dprintf(0,
            "iwm: addba rec %u tid %u dialog %u win %u use %u timeout %u ssn %u amsdu %u why %s fw %08lx evict %d\n",
            i, (unsigned)r->tid, (unsigned)r->dialog, (unsigned)r->win,
            (unsigned)r->use, (unsigned)r->timeout, (unsigned)r->ssn,
            (unsigned)r->amsdu,
            r->why < IWM_ABR_N ? g_abr_name[r->why] : "-", r->fw,
            (int)r->evict - 1);
    }
}

static void log_data(const char *why)
{
#if IWM_DIAG
    unsigned i;
#endif
    dprintf(0,
        "iwm: data %s up %u tx ok %lu err %lu busy %lu rc %ld rx ok %lu (ucast %lu bcast %lu mcast %lu) dhcp %lu notdata %lu otherbss %lu echo %lu prot %lu amsdu %lu null %lu bad %lu isr drains %lu\n",
        why, (unsigned)g_data.up, (ULONG)g_data.tx_ok, (ULONG)g_data.tx_err,
        (ULONG)g_data.tx_busy,
        (long)g_data.tx_last_rc, (ULONG)g_data.rx_ok, (ULONG)g_data.rx_ucast,
        (ULONG)g_data.rx_bcast, (ULONG)g_data.rx_mcast, g_dhcp_replies,
        (ULONG)g_data.rx_not_data, (ULONG)g_data.rx_other_bss,
        (ULONG)g_data.rx_echo, (ULONG)g_data.rx_protected,
        (ULONG)g_data.rx_amsdu, (ULONG)g_data.rx_null, (ULONG)g_data.rx_bad,
        g_isr_drains);
    dprintf(0,
        "iwm: dataq resp %lu ok %lu len %lu fail %u rate %08lx bytes %u fc %04x status %04x\n",
        g_dq_resp, g_dq_ok, (ULONG)g_dq_last_len, (unsigned)g_dq_last[3],
        (ULONG)iwm_get_le32(g_dq_last + 4), (unsigned)iwm_get_le16(g_dq_last + 30),
        (unsigned)iwm_get_le16(g_dq_last + 34), (unsigned)iwm_get_le16(g_dq_last + 36));
    dprintf(0,
        "iwm: addba req %lu accepted %lu declined %lu delba %lu pending %u rc %d | reorder queued %lu released %lu dup %lu old %lu timeout %lu jump %lu\n",
        g_addba_req, g_addba_ok, g_addba_declined, g_delba,
        (unsigned)g_addba_pending, g_addba_rc,
        (ULONG)g_data.reorder_queued, (ULONG)g_data.reorder_released,
        (ULONG)g_data.reorder_duplicate, (ULONG)g_data.reorder_old,
        (ULONG)g_data.reorder_timeout, (ULONG)g_data.reorder_jump);
    addba_log(why);                      /* d138 */
    pmf_log(why);                        /* d120 */
    /* d97: old drops with Retry set are AP retransmissions; without it they
     * are first transmissions the head had passed (lost here). */
    dprintf(0,
        "iwm: reorder old retry %lu noretry %lu skipped %lu qos-retry %lu amsdu-sub %lu rxdup %lu | first %u: %u/%u/%u %u/%u/%u %u/%u/%u %u/%u/%u (seq/head/flag)\n",
        (ULONG)g_data.reorder_old_retry,
        (ULONG)(g_data.reorder_old - g_data.reorder_old_retry),
        (ULONG)g_data.reorder_skipped, (ULONG)g_data.rx_qos_retry,
        (ULONG)g_data.rx_amsdu_sub, (ULONG)g_data.rx_dup,
        (unsigned)g_data.reorder_old_n,
        (unsigned)g_data.reorder_old_seq[0], (unsigned)g_data.reorder_old_head[0],
        (unsigned)g_data.reorder_old_flag[0],
        (unsigned)g_data.reorder_old_seq[1], (unsigned)g_data.reorder_old_head[1],
        (unsigned)g_data.reorder_old_flag[1],
        (unsigned)g_data.reorder_old_seq[2], (unsigned)g_data.reorder_old_head[2],
        (unsigned)g_data.reorder_old_flag[2],
        (unsigned)g_data.reorder_old_seq[3], (unsigned)g_data.reorder_old_head[3],
        (unsigned)g_data.reorder_old_flag[3]);
    /* EAPOL: messages 1-4 of the 4-way handshake, group messages 1-2, other
     * (EAP).  A secured network sends message 1 right after association. */
    dprintf(0,
        "iwm: eapol rx m1 %lu m2 %lu m3 %lu m4 %lu g1 %lu g2 %lu other %lu info %04x | tx m1 %lu m2 %lu m3 %lu m4 %lu g1 %lu g2 %lu other %lu info %04x | key oids %lu\n",
        (ULONG)g_data.eapol_rx[1], (ULONG)g_data.eapol_rx[2],
        (ULONG)g_data.eapol_rx[3], (ULONG)g_data.eapol_rx[4],
        (ULONG)g_data.eapol_rx[5], (ULONG)g_data.eapol_rx[6],
        (ULONG)g_data.eapol_rx[7], (unsigned)g_data.eapol_rx_info,
        (ULONG)g_data.eapol_tx[1], (ULONG)g_data.eapol_tx[2],
        (ULONG)g_data.eapol_tx[3], (ULONG)g_data.eapol_tx[4],
        (ULONG)g_data.eapol_tx[5], (ULONG)g_data.eapol_tx[6],
        (ULONG)g_data.eapol_tx[7], (unsigned)g_data.eapol_tx_info,
        (ULONG)g_ad.key_oids);
    /* d135: late = TX responses for frames a block-ack notification had
     * already reclaimed (normal under aggregation); stale = the rest. */
    dprintf(0, "iwm: txq stale data %lu late %lu mgmt %lu late %lu nested rx drains %lu drain max %lu capped %lu deferred %lu passes max %lu repeat %lu lockwait %lu\n",
            (ULONG)iwm_tx_fq_get(&g_tx, IWM_TX_DATA_QUEUE)->stale,
            (ULONG)iwm_tx_fq_get(&g_tx, IWM_TX_DATA_QUEUE)->late,
            (ULONG)iwm_tx_fq_get(&g_tx, IWM_TX_MGMT_QUEUE)->stale,
            (ULONG)iwm_tx_fq_get(&g_tx, IWM_TX_MGMT_QUEUE)->late,
            (ULONG)g_rxq.nested_drains, (ULONG)g_rxq.drain_iter_max,
            (ULONG)g_rxq.drain_capped, g_rx_deferred, g_isr_pass_max,
            g_isr_repeat, g_data_lock_waits);
    dprintf(0, "iwm: d117a passlimit %lu periodic arms %lu isr-delay %lu\n",
            g_rx_pass_limit, g_rx_periodic_arms, g_isr_delay_noyield);
    log_rxdiag(why);
    iwm_d32_isr_log(why);
    iwm_d32_ndis_log(why);
    iwm_d32_ndis_log_rx(why);
    log_txdump(why);
#if IWM_DIAG
    for (i = 0; i < g_rxlog_n; ++i) {
        const struct iwm_rxlog *l = &g_rxlog[i];
        dprintf(0,
            "iwm: datarx %u len %u dst %02x:%02x:%02x:%02x:%02x:%02x src %02x:%02x:%02x:%02x:%02x:%02x %02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x\n",
            i, (unsigned)l->len, l->dst[0], l->dst[1], l->dst[2], l->dst[3],
            l->dst[4], l->dst[5], l->src[0], l->src[1], l->src[2], l->src[3],
            l->src[4], l->src[5], l->b[0], l->b[1], l->b[2], l->b[3], l->b[4],
            l->b[5], l->b[6], l->b[7], l->b[8], l->b[9], l->b[10], l->b[11],
            l->b[12], l->b[13], l->b[14], l->b[15]);
    }
#endif
    g_rxlog_n = 0;
}

/* d20: the first disconnect left the firmware silent.  Teardown command 45
 * timed out, so did every command after it, and no interrupt arrived again
 * (isr 351 / msi 348 unchanged), but the log held nothing to say why.  When
 * the command-timeout count has grown since the last call, log what Linux's
 * iwl_mvm_dump_nic_error_log() reads: the LMAC and UMAC error tables (LMAC
 * dword 0 is "valid", dword 1 the error id; UMAC dword 0 is the error id),
 * the interrupt registers and the CPU program counters. */
static ULONG g_health_seen;

static ULONG health_prph(ULONG reg)
{
    d_wr(0, 0x448UL, (uint32_t)(reg | 0x03000000UL));    /* PRPH_RADDR */
    return (ULONG)d_rd(0, 0x450UL);                      /* PRPH_RDAT */
}

static void health_mem(ULONG addr, ULONG *out, unsigned n)
{
    unsigned i;
    for (i = 0; i < n; ++i)
        out[i] = 0;
    if (!addr)
        return;
    d_wr(0, 0x40cUL, (uint32_t)addr);                    /* MEM_RADDR */
    for (i = 0; i < n; ++i)
        out[i] = (ULONG)d_rd(0, 0x41cUL);                /* MEM_RDAT */
}

/* d60: the error tables of the running image.  Linux reads them at the
 * addresses the runtime ALIVE reports; the TLV/catalog addresses are a
 * fallback (w32: the LMAC table read there began 2440f406, not a "valid"
 * count, so the address may be the INIT image's).  Logged with names:
 * LMAC iwl_error_event_table words 0-23, UMAC iwl_umac_error_event_table
 * words 0-14 (word 0 is "valid" in both). */
static ULONG err_lmac_addr(void)
{
    return g_rxq.alive.lmac_err ? (ULONG)g_rxq.alive.lmac_err
                                : (ULONG)g_ad.firmware.catalog.lmac_err_addr;
}

static ULONG err_umac_addr(void)
{
    return g_rxq.alive.umac_err ? (ULONG)g_rxq.alive.umac_err
                                : (ULONG)g_ad.firmware.catalog.umac_err_addr;
}

static void log_err_tables(const char *why)
{
    static ULONG lm[24], um[15];   /* static: see W112 note */
    int nrc = iwm_grab_nic_access(&g_ad);
    if (nrc != IWM_OK) {
        dprintf(0, "iwm: errtab %s nic access rc %d\n", why, nrc);
        return;
    }
    health_mem(err_lmac_addr(), lm, 24U);
    health_mem(err_umac_addr(), um, 15U);
    iwm_release_nic_access(&g_ad);
    dprintf(0,
        "iwm: errtab %s addr lmac %08lx (alive %08lx tlv %08lx) umac %08lx (alive %08lx tlv %08lx)\n",
        why, err_lmac_addr(), (ULONG)g_rxq.alive.lmac_err,
        (ULONG)g_ad.firmware.catalog.lmac_err_addr, err_umac_addr(),
        (ULONG)g_rxq.alive.umac_err,
        (ULONG)g_ad.firmware.catalog.umac_err_addr);
    dprintf(0,
        "iwm: errtab lmac valid %08lx id %08lx trm %08lx %08lx blink2 %08lx ilink %08lx %08lx data %08lx %08lx %08lx\n",
        lm[0], lm[1], lm[2], lm[3], lm[4], lm[5], lm[6], lm[7], lm[8], lm[9]);
    dprintf(0,
        "iwm: errtab lmac bcon %08lx tsf %08lx%08lx gp1 %08lx gp2 %08lx rev %08lx ver %08lx.%08lx hw %08lx log_pc %08lx fp %08lx sp %08lx hcmd %08lx\n",
        lm[10], lm[12], lm[11], lm[13], lm[14], lm[15], lm[16], lm[17],
        lm[18], lm[20], lm[21], lm[22], lm[23]);
    dprintf(0,
        "iwm: errtab umac valid %08lx id %08lx blink %08lx %08lx ilink %08lx %08lx data %08lx %08lx %08lx ver %08lx.%08lx fp %08lx sp %08lx hcmd %08lx isr %08lx\n",
        um[0], um[1], um[2], um[3], um[4], um[5], um[6], um[7], um[8], um[9],
        um[10], um[11], um[12], um[13], um[14]);
}

/* Logged once, the first time the ISR has recorded an error interrupt, from
 * whichever task-time point notices it first; with force it also runs when
 * nothing was seen, so a quiet firmware is shown as such. */
static void crash_probe(const char *tag, int force)
{
    int seen = g_err_cause != 0;
    if (g_ad.firmware.state != IWM_FW_RUNNING)
        return;
    if ((seen && g_err_logged) || (!seen && !force))
        return;
    {
        const struct iwm_tx_fq *dq = iwm_tx_fq_get(&g_tx, IWM_TX_DATA_QUEUE);
        const struct iwm_tx_fq *mq = iwm_tx_fq_get(&g_tx, IWM_TX_MGMT_QUEUE);
        dprintf(0,
            "iwm: crashq %s data wr %u rd %u sent %lu done %lu stale %lu late %lu | mgmt wr %u rd %u sent %lu done %lu | cmd wr %u rd %u\n",
            tag, (unsigned)dq->write, (unsigned)dq->read, (ULONG)dq->sent,
            (ULONG)dq->done, (ULONG)dq->stale, (ULONG)dq->late,
            (unsigned)mq->write,
            (unsigned)mq->read, (ULONG)mq->sent, (ULONG)mq->done,
            (unsigned)g_tx.write, (unsigned)g_tx.read);
    }
    dprintf(0,
        "iwm: crashprobe %s phase %s err %08lx at-phase %s irq %lu/%lu dq %lu/%lu eapol-tx %lu/%lu int %08lx fh %08lx tmo %u\n",
        tag, g_phase_name[g_phase < PH_PHASES ? g_phase : 0],
        (ULONG)g_err_cause,
        seen ? g_phase_name[g_err_phase < PH_PHASES ? g_err_phase : 0] : "-",
        (ULONG)g_err_ints, g_irq_count, (ULONG)g_err_dq_resp,
        (ULONG)g_dq_seen, (ULONG)g_err_eapol_tx, (ULONG)g_eapol_sent,
        (ULONG)d_rd(0, 0x008UL), (ULONG)d_rd(0, 0x010UL),
        (unsigned)g_rt.cmd_timeouts);
    if (seen) {
        g_err_logged = 1;
        log_err_tables("crash");
    }
}

static void fw_health(void)
{
    static ULONG lm[8], um[8];   /* static: see W112 note */
    ULONG sb1 = 0, sb2 = 0, upc = 0, lpc = 0;
    int nrc;
    if (g_rt.cmd_timeouts == g_health_seen)
        return;
    g_health_seen = g_rt.cmd_timeouts;
    nrc = iwm_grab_nic_access(&g_ad);
    if (nrc == IWM_OK) {
        sb1 = health_prph(0x00a01e30UL);
        sb2 = health_prph(0x00a01e34UL);
        upc = health_prph(0x00a05c18UL);
        lpc = health_prph(0x00a05c1cUL);
        health_mem(err_lmac_addr(), lm, 8U);
        health_mem(err_umac_addr(), um, 8U);
        iwm_release_nic_access(&g_ad);
    }
    dprintf(0,
        "iwm: fwhealth timeouts %u in-a-row %u dead %u failcmd %02x seq %04x nic %d int %08lx mask %08lx fh %08lx gp %08lx reset %08lx\n",
        (unsigned)g_rt.cmd_timeouts, (unsigned)g_rt.consec_timeouts,
        (unsigned)g_rt.dead, (unsigned)g_rt.fail_cmd, (unsigned)g_rt.fail_seq,
        nrc, (ULONG)d_rd(0, 0x008UL), (ULONG)d_rd(0, 0x00cUL),
        (ULONG)d_rd(0, 0x010UL), (ULONG)d_rd(0, 0x024UL),
        (ULONG)d_rd(0, 0x020UL));
    dprintf(0,
        "iwm: fwhealth sb1 %08lx sb2 %08lx umacpc %08lx lmacpc %08lx tx wr %u rd %u rx read %u closed %u pkts %lu\n",
        sb1, sb2, upc, lpc, (unsigned)g_tx.write, (unsigned)g_tx.read,
        (unsigned)g_rxq.read, (unsigned)g_rxq.last_closed,
        (ULONG)g_rxq.packets);
    dprintf(0,
        "iwm: fwerr lmac @%08lx %08lx %08lx %08lx %08lx %08lx %08lx %08lx %08lx\n",
        err_lmac_addr(), lm[0], lm[1], lm[2],
        lm[3], lm[4], lm[5], lm[6], lm[7]);
    dprintf(0,
        "iwm: fwerr umac @%08lx %08lx %08lx %08lx %08lx %08lx %08lx %08lx %08lx\n",
        err_umac_addr(), um[0], um[1], um[2],
        um[3], um[4], um[5], um[6], um[7]);
    if (g_rt.cmd_timeouts == 1U)          /* first timeout: named tables */
        log_err_tables("timeout");
    crash_probe("timeout", 1);
}

/* d5 log: MSI Enable went 1 -> 0 between "intdump initload" (isr 7) and
 * "intdump initseq" (isr 11) and stayed set for 120+ interrupts after the
 * re-arm, so the clear is tied to something in the INIT command phase.
 * While g_msi_watch is set, every task-level delay (all command and RX
 * waits poll through d_delay) samples the control word once and logs the
 * first observation of the clear with the command/RX position. */
static int g_msi_watch;
static int g_msi_off_seen;

static void msi_watch(void)
{
    unsigned ctl;
    if (!g_msi_watch || g_msi_off_seen)
        return;
    ctl = iwm_d32_msi_ctl();
    if (ctl & 0x0001U)
        return;
    g_msi_off_seen = 1;
    dprintf(0,
        "iwm: msi off seen ctl %04x isr-msi %lu stage %u nvm %lu phydb %u notif %lu rx pkts %lu last cmd %02x grp %02x seq %04x tx wr %u rd %u\n",
        ctl, (ULONG)iwm_m1_irq_count, (unsigned)g_init.stage,
        (ULONG)g_init.nvm_used, (unsigned)g_init.phydb_count,
        (ULONG)g_init.notif_count, (ULONG)g_rxq.packets,
        (unsigned)g_rxq.last_cmd, (unsigned)g_rxq.last_group,
        (unsigned)g_rxq.last_seq, (unsigned)g_tx.write, (unsigned)g_tx.read);
}

/* One line per replayed Linux command from cmd_log[first..]. */
static void log_rt_cmds(unsigned first)
{
    unsigned i;
    for (i = first; i < g_rt.cmd_count && i < IWM_RT_CMD_LOG; ++i)
        dprintf(0, "iwm: rtcmd %u id %03x len %u rc %d resp %u %08lx %08lx\n",
                i, (unsigned)g_rt.cmd_log[i].id, (unsigned)g_rt.cmd_log[i].len,
                (int)g_rt.cmd_log[i].rc, (unsigned)g_rt.cmd_log[i].resp_len,
                (ULONG)g_rt.cmd_log[i].resp0, (ULONG)g_rt.cmd_log[i].resp1);
}

/* d145: the regulatory state the firmware reported for each MCC_UPDATE: the
 * country it now holds (mcc, source), and the flags of the NVM channel entries
 * 14-17, channels 36, 40, 44 and 48 in this family's order (bit meanings:
 * NVM_CHANNEL_* in Linux iwl-nvm-parse.c).  In every earlier log the replay
 * left the firmware in the world domain "00" (mcc 3030). */
static void log_rt_mcc(void)
{
    unsigned i;
    for (i = 0; i < g_rt.mcc_n; ++i) {
        const struct iwm_rt_mcc_rec *m = &g_rt.mcc[i];
        dprintf(0,
            "iwm: mcc %u sent %04x src %u rc %d | resp len %u status %lu mcc %04x cap %02x src %u channels %lu | flags n %u %04x %04x %04x %04x\n",
            i, (unsigned)m->sent_mcc, (unsigned)m->sent_source, (int)m->rc,
            (unsigned)m->resp_len, (ULONG)m->status, (unsigned)m->mcc,
            (unsigned)m->cap, (unsigned)m->source, (ULONG)m->n_channels,
            (unsigned)m->flags_n, (unsigned)m->flags[0], (unsigned)m->flags[1],
            (unsigned)m->flags[2], (unsigned)m->flags[3]);
    }
}

/* Milestone D, first step: the remaining Linux runtime commands and one UMAC
 * scan.  Logs every command result, the notification histogram, the scan
 * complete payload and the first RX MPDU frames for the result parser.  The
 * firmware session stays LOADING, so XWLAN scan requests remain gated. */
/* Scan-cache contents and per-scan parse counters. */
static void log_scan_cache(const char *why, int rc)
{
    static char ssid[33];   /* static: see W112 note */
    unsigned i, k;
    dprintf(0,
        "iwm: scan %s rc %d frames %lu parsed %lu skipped %lu bad %lu lost %lu wait %lu us cache %u\n",
        why, rc, (ULONG)g_rt.scan_frames, (ULONG)g_rt.scan_parsed,
        (ULONG)g_rt.scan_skipped, (ULONG)g_rt.scan_bad,
        (ULONG)g_rt.scan_lost, (ULONG)g_rt.scan_wait_us,
        (unsigned)g_scan.count);
    for (i = 0; i < g_scan.count; ++i) {
        const struct iwm_scan_result *s = &g_scan.result[i];
        for (k = 0; k < s->ssid_length && k < 32U; ++k)
            ssid[k] = (s->ssid[k] < 0x20 || s->ssid[k] > 0x7e) ?
                      '?' : (char)s->ssid[k];
        ssid[k] = 0;
        dprintf(0,
            "iwm: bss %02x:%02x:%02x:%02x:%02x:%02x khz %lu rssi %ld priv %u sec %u mode %u ies %u ssid '%s'\n",
            s->bssid[0], s->bssid[1], s->bssid[2], s->bssid[3],
            s->bssid[4], s->bssid[5], (ULONG)s->ds_config_khz,
            (long)s->rssi_dbm, (unsigned)s->privacy, (unsigned)s->sec_flags,
            (unsigned)s->infrastructure_mode, (unsigned)s->ie_length, ssid);
    }
}

/* d148: one firmware scan for the roam service or an XWLAN request while
 * associated (assoc != 0: off-channel time limited, see iwm_rt_fw.h).  The
 * results carry g_rt.scan_seq; after a scan while associated, entries no
 * scan of the last two saw are dropped, so XWLAN's list is current.
 * Logged: the summary and the BSSs of the current SSID only (a roam scan
 * repeats; the full list stays with the XWLAN and association scans). */
#if IWM_ASSOC_SCAN || IWM_ROAM || IWM_BCN_LOSS
static int assoc_scan(const char *why, int assoc)
{
    char *ssid = g_big->scan_ssid;   /* d148a: not DGROUP, not the stack */
    unsigned i, k, pruned = 0;
    int rc;
    if (g_scan_busy)
        return IWM_EBUSY;
    (void)iwm_d32_msi_rearm(why);        /* as run_xwlan_scan() */
    g_scan_busy = 1;
    g_rt.scan_assoc = (uint8_t)(assoc != 0);
    rc = iwm_rt_fw_scan(&g_rt);
    g_rt.scan_assoc = 0;
    g_scan_busy = 0;
    if (assoc) {
        ++g_big->assoc_scans;
        if (rc != IWM_OK)
            ++g_big->assoc_scan_fail;
        g_big->assoc_scan_ms = iwm_d32_ms();
        if (rc == IWM_OK)
            pruned = iwm_genmac_scan_prune(&g_ad, 2U);
    }
    for (k = 0; k < g_ad.ssid_length && k < 32U; ++k)
        ssid[k] = (g_ad.ssid[k] < 0x20 || g_ad.ssid[k] > 0x7e) ?
                  '?' : (char)g_ad.ssid[k];
    ssid[k] = 0;
    dprintf(0,
        "iwm: scan %s assoc %d rc %d seq %u frames %lu parsed %lu lost %lu wait %lu us cache %u pruned %u link %ld ssid '%s'\n",
        why, assoc, rc, (unsigned)g_rt.scan_seq, (ULONG)g_rt.scan_frames,
        (ULONG)g_rt.scan_parsed, (ULONG)g_rt.scan_lost,
        (ULONG)g_rt.scan_wait_us, (unsigned)g_scan.count, pruned,
        (long)g_ad.rssi_dbm, ssid);
    for (i = 0; i < g_scan.count; ++i) {
        const struct iwm_scan_result *b = &g_scan.result[i];
        if (b->ssid_length != g_ad.ssid_length ||
            memcmp(b->ssid, g_ad.ssid, g_ad.ssid_length) != 0)
            continue;
        dprintf(0, "iwm: roam bss %02x:%02x:%02x:%02x:%02x:%02x khz %lu rssi %ld seen %u priv %u\n",
                b->bssid[0], b->bssid[1], b->bssid[2], b->bssid[3],
                b->bssid[4], b->bssid[5], (ULONG)b->ds_config_khz,
                (long)b->rssi_dbm, (unsigned)b->seen, (unsigned)b->privacy);
    }
    return rc;
}
#endif

/* XWLAN OID_802_11_BSSID_LIST_SCAN: GenMAC has emptied the cache and set
 * SCANNING; run one firmware scan synchronously, then complete it so the
 * following OID_802_11_BSSID_LIST query returns the results. */

static void run_xwlan_scan(void)
{
    int rc;
    if (g_scan_busy) {
        dprintf(0, "iwm: scan request while a scan is running, ignored\n");
        return;
    }
    if (g_ad.radio_off) {
        /* d127: OID_IWM_RADIO off - GenMAC emptied the cache; no firmware
         * scan, nothing transmitted. */
        iwm_genmac_scan_complete(&g_ad, IWM_OK);
        return;
    }
    if (g_ad.connected) {
#if IWM_ASSOC_SCAN
        /* d148: move.log - while associated XWLAN only ever saw the list
         * from before the connect, so it could not show (or pick) a closer
         * AP.  A real scan, off-channel time limited, unless the last one
         * is under IWM_ASSOC_SCAN_MIN_MS old. */
        if (sta_is_up() && (!g_big->assoc_scan_ms ||
                            iwm_d32_ms() - g_big->assoc_scan_ms >=
                                IWM_ASSOC_SCAN_MIN_MS)) {
            (void)assoc_scan("xwlan", 1);
            iwm_genmac_scan_complete(&g_ad, IWM_OK);   /* keeps ASSOCIATED */
            return;
        }
#endif
        /* Associated: answer from the cache; GenMAC kept it and the
         * ASSOCIATED state.  No off-channel firmware scan. */
        iwm_genmac_scan_complete(&g_ad, IWM_OK);
        dprintf(0, "iwm: scan xwlan answered from cache %u entries\n",
                (unsigned)g_scan.count);
        log_data("periodic");
        return;
    }
    g_scan_busy = 1;
    (void)iwm_d32_msi_rearm("xwlan");
    rc = iwm_rt_fw_scan(&g_rt);
    iwm_genmac_scan_complete(&g_ad, rc);
    log_scan_cache("xwlan", rc);
    iwm_d32_int_dump("xwlan");
    g_scan_busy = 0;
}

/* ---- Milestones E1/E2: association.  E1 (core/iwm_assoc.c) runs the 802.11
 * exchange; E2 (core/iwm_sta.c) replays the captured Linux firmware commands
 * and sends the frames on queue 5.  Both bands are used (IWM_ASSOC_BAND). */
#define IWM_AS_MAX_WAIT_US 4000000UL
/* Band policy.  IWM_ASSOC_BAND: 0 = the strongest BSS on either band, 24 = 2.4
 * GHz only (the behaviour up to d48), 5 = 5 GHz only.  5 GHz needs
 * IWM_BAND_5GHZ (include/iwm_sta.h); without it only 2.4 GHz is used.  The d48
 * scan lists 5 GHz BSSs already ("fradypondfarms Guest" open on channel 36,
 * 5180000 kHz, and the encrypted "fradypondfarms"). */
#ifndef IWM_ASSOC_BAND
#define IWM_ASSOC_BAND 0
#endif
#if !IWM_BAND_5GHZ || IWM_ASSOC_BAND == 24
#define IWM_AS_MIN_KHZ     0UL
#define IWM_AS_MAX_KHZ     3000000UL
#elif IWM_ASSOC_BAND == 5
#define IWM_AS_MIN_KHZ     3000000UL
#define IWM_AS_MAX_KHZ     0UL
#else
#define IWM_AS_MIN_KHZ     0UL
#define IWM_AS_MAX_KHZ     0UL
#endif
/* d18 log: each scan reports only 2-4 BSSs and replaces the cache; the
 * 2.4 GHz "fradypondfarms Guest" entry appeared in 4 of 19 scans and was
 * missing from the cache both times XWLAN asked to connect.  On a miss,
 * scan again (results are added to the cache, not replacing it) before
 * giving up. */
#define IWM_AS_SCAN_RETRIES 4U

/* Build-time policy, set on the command line:
 *   wmake -f makefile.wat driver IWM_DEFS=-dIWM_HT=1
 * IWM_HT=1 announces HT and, on 5 GHz, VHT; d87 selects 40/80 MHz from the
 * AP's operation elements and accepts up to two 64-frame receive BA sessions.
 * 0 keeps a legacy association for comparison. */
#define IWM_HT 1
#ifndef IWM_HT
#define IWM_HT 0
#endif
/* d130: wmake -f makefile.wat driver IWM_DEFS=-dIWM_CAPS=0
 * IWM_CAPS=1 builds the HT and VHT capabilities elements of the association
 * request from the firmware PHY_SKU TLV and the NVM sections the INIT image
 * read (iwm_caps.c), and drops them when the SKU disables 802.11n/ac.  On the
 * 9560 the result is byte for byte the element previously replayed from a
 * Linux capture; the "iwm: caps" log lines state whether it is on this card.
 * 0 announces the captured elements as before.  A card whose NVM sections are
 * unusable always keeps the captured elements. */
#ifndef IWM_CAPS
#define IWM_CAPS 1
#endif
/* d132: with IWM_CAPS=1 and valid capabilities, the card's own limits also
 * reach the rest of the driver.  IWM_CAPS_CHAINS=1: the chains the firmware
 * and the NVM both allow go into TX_ANT_CONFIGURATION, SCAN_CFG_CMD,
 * PHY_CONFIGURATION and the replayed PHY_CONTEXT commands, and the rate
 * table sends no more streams than the transmitter has chains and uses only
 * its chain.  IWM_CAPS_WIDTH=1: no channel wider than the capabilities allow
 * (160 MHz needs a 160 MHz channel flag in the NVM).  On a 2x2 card with
 * 160 MHz channels both change nothing; 0 restores the unlimited d131
 * behaviour. */
#ifndef IWM_CAPS_CHAINS
#define IWM_CAPS_CHAINS 1
#endif
#ifndef IWM_CAPS_WIDTH
#define IWM_CAPS_WIDTH 1
#endif
/* d132: 1 = skip LTR_CONFIG while PCIe Device Control 2 has LTR Mechanism
 * Enable clear, as Linux does.  Off by default: this driver never sets that
 * bit and no log shows its state on the a370, where every OS/2 run so far
 * sent LTR_CONFIG, so skipping it could change a tested sequence.  The
 * "iwm: ltr" line reports the bit either way. */
#ifndef IWM_LTR_FOLLOW_BUS
#define IWM_LTR_FOLLOW_BUS 0
#endif
static struct iwm_caps g_caps;
static void silicon_log(void);          /* d132 */
static void caps_apply_sta(void);       /* d132 */
/* Experiment, off by default: wmake -f makefile.wat driver IWM_DEFS=-dIWM_RXPROMISC=1
 * ORs the promiscuous and control/management filter bits into filter_flags of
 * every replayed MAC context (struct iwm_sta.filter_or), so the firmware hands
 * up frames of other stations too.  The command sequence itself is unchanged
 * (w6-c: an extra MAC context after association broke beacon tracking and data
 * TX).  Judge a run by the "ownbss" lines, not by the totals: other BSSs of
 * the same AP fill the totals. */
#ifndef IWM_RXPROMISC
#define IWM_RXPROMISC 0
#endif
/* d148a: g_as_bss is in g_big (struct iwm_fwbig). */
static ULONG g_as_ms;
/* d20: association succeeded but the AP never answered a data frame.  What the
 * AP agreed to (WMM parameter element, HT, rates) is in its association
 * response, which was never logged. */
/* d148a: g_as_resp is in g_big (struct iwm_fwbig). */
static unsigned g_as_resp_len;

static void log_frame(const char *tag, const uint8_t *f, unsigned n)
{
    static char line[33];   /* static: see W112 note */
    static const char hex[] = "0123456789abcdef";
    unsigned off, k, w;
    for (off = 0; off < n; off += 16U) {
        w = n - off < 16U ? n - off : 16U;
        for (k = 0; k < w; ++k) {
            line[2U * k] = hex[f[off + k] >> 4];
            line[2U * k + 1U] = hex[f[off + k] & 15U];
        }
        line[2U * w] = 0;
        dprintf(0, "iwm: %s +%02x %s\n", tag, off, line);
    }
}

/* The driver log ends at 65535 bytes: w14.log is exactly that long and stops in
 * the middle of a word, three failed association attempts into the run, before
 * the beacon time sync, the final MAC context, the data-path experiments or
 * the firmware statistics were reached.  A repeated line costs the same on
 * every attempt, so the per-attempt output is kept short: the helpers below
 * build one compact line instead of several. */
static char *put_dec(char *o, long v)
{
    char t[12];
    unsigned n = 0;
    unsigned long u;
    if (v < 0) {
        *o++ = '-';
        u = (unsigned long)(-v);
    } else {
        u = (unsigned long)v;
    }
    do {
        t[n++] = (char)('0' + (unsigned)(u % 10UL));
        u /= 10UL;
    } while (u);
    while (n)
        *o++ = t[--n];
    return o;
}

static char *put_hex(char *o, unsigned long v, unsigned digits)
{
    static const char hex[] = "0123456789abcdef";
    unsigned i;
    for (i = digits; i; --i)
        *o++ = hex[(unsigned)((v >> (4U * (i - 1U))) & 15UL)];
    return o;
}

/* Every firmware command the station layer sent since index first, four per
 * line as id:rc[:resp0[:resp1:resp2]], resp words only when the response had
 * data (resp1 and resp2 only when not both zero; the time event id is the
 * last word of the time-event response). */
static void log_sta_cmds(unsigned first)
{
    static char line[176];   /* static: see W112 note */
    char *o = line;
    unsigned i, n = 0, start = first;
    for (i = first; i < g_sta.log_n; ++i) {
        const struct iwm_sta_log *l = &g_sta.log[i];
        if (n == 0)
            start = i;
        else
            *o++ = ' ';
        o = put_hex(o, (unsigned long)l->id, 3);
        *o++ = ':';
        o = put_dec(o, (long)l->rc);
        if (l->resp_len) {
            *o++ = ':';
            o = put_hex(o, (unsigned long)l->resp0, 8);
            if (l->resp1 || l->resp2) {
                *o++ = ':';
                o = put_hex(o, (unsigned long)l->resp1, 8);
                *o++ = ':';
                o = put_hex(o, (unsigned long)l->resp2, 8);
            }
        }
        if (++n == 4U || i + 1U == g_sta.log_n) {
            *o = 0;
            dprintf(0, "iwm: stacmd %u+ %s\n", start, line);
            o = line;
            n = 0;
        }
    }
}

/* ---- Milestone G diagnostics.  w11: association (HT=1) completes, data TX
 * is acknowledged by the firmware, management RX works, and not one data MPDU
 * reaches the host.  What is still unknown, and what these lines answer:
 *   cmdx    every station-layer command as it was actually sent, decoded with
 *           the layouts of if_iwmreg.h (BSD iwm, = Linux fw-api): MAC context
 *           (filter_flags, assoc, AID, DTIM), ADD_STA (station flags/mask,
 *           modify mask, queues, AID), SCD_QUEUE_CFG, PHY context, binding,
 *           power table, beacon filter, multicast filter, LQ rate table.
 *   fwstat  firmware statistics (STATISTICS_CMD 0x9c, flags 0 = no clear)
 *           before and after the DHCP probe: does the PHY receive and ACK
 *           frames for this station (crc32_good, sent_ack_cnt,
 *           directed_data_mpdu) while the host gets none, or does nothing
 *           arrive at all?  Decoded as STATISTICS_RX_API_S_VER_3 (offset 4
 *           onwards); the raw response is dumped so the layout of the API-46
 *           notification can be checked.
 *   rxdesc  the 48-byte RX MPDU descriptor of the first frames of our BSS
 *           after association: sta_id (0x1f = no station matched), mac
 *           context, filter_match, rate_n_flags, status.
 *   ie      the BSS's beacon IEs and the association response IEs, with HT
 *           operation, HT capabilities, ERP and WMM decoded (what the MAC
 *           context protection/QoS words and the LQ table must agree with).
 *   rxregs  RFH DMA config, active queues, queue-0 indices.
 * Build with IWM_DIAG=0 to drop all of it. */
#if IWM_DIAG

static void mac_str(char *o, const uint8_t *m)
{
    static const char hex[] = "0123456789abcdef";
    unsigned i;
    for (i = 0; i < 6U; ++i) {
        o[3U * i] = hex[m[i] >> 4];
        o[3U * i + 1U] = hex[m[i] & 15U];
        o[3U * i + 2U] = i < 5U ? ':' : 0;
    }
}

/* A repeated association attempt sends the same commands in the same order.
 * Each command is remembered by position (hash of id, result and payload);
 * in a later attempt a command identical to the one at the same position of
 * the previous attempt is not logged again, only counted. */
#define IWM_CMDX_SLOTS 64U
static uint32_t cx_hash[IWM_CMDX_SLOTS];
static unsigned cx_pos;
static ULONG cx_skipped;

static void cmdx_epoch(void)
{
    cx_pos = 0;
    cx_skipped = 0;
}

static void cmdx_epoch_end(void)
{
    if (cx_skipped)
        dprintf(0, "iwm: cmdx %lu commands identical to the previous attempt, not logged\n",
                cx_skipped);
    cx_skipped = 0;
    cx_pos = IWM_CMDX_SLOTS;     /* commands after the attempt are not matched */
}

static int cmdx_repeat(uint16_t id, const uint8_t *b, uint16_t len, int rc)
{
    uint32_t h = 2166136261UL ^ (uint32_t)id ^ ((uint32_t)(unsigned)rc << 16);
    unsigned i;
    int same;
    for (i = 0; i < len; ++i)
        h = (h ^ b[i]) * 16777619UL;
    if (h == 0)
        h = 1;
    if (cx_pos >= IWM_CMDX_SLOTS)
        return 0;
    same = cx_hash[cx_pos] == h;
    cx_hash[cx_pos++] = h;
    if (same)
        ++cx_skipped;
    return same;
}

static void cmdx_hook(void *ctx, uint16_t id, const uint8_t *b, uint16_t len,
                      int rc, uint16_t rlen, const uint8_t *resp)
{
    static char m1[18], m2[18];   /* static: see W112 note */
    unsigned i;
    (void)ctx;
    if (cmdx_repeat(id, b, len, rc))
        return;
    switch (id) {
    case 0x028U: {                /* MAC_CONTEXT_CMD, struct iwm_mac_ctx_cmd */
        static uint8_t mac_prev[0x90];
        static uint8_t ac_prev[40];
        static unsigned mac_prev_ok, ac_prev_ok;
        static char acl[120];
        char *o;
        if (len < 0x90U)
            break;
        /* The replay sends the same context several times (w14: 112 lines,
         * 11 KB, for three attempts); a repeat is one short line. */
        if (mac_prev_ok && memcmp(b, mac_prev, sizeof(mac_prev)) == 0) {
            dprintf(0, "iwm: cmdx mac rc %d same\n", rc);
            return;
        }
        memcpy(mac_prev, b, sizeof(mac_prev));
        mac_prev_ok = 1;
        mac_str(m2, b + 24);
        dprintf(0,
            "iwm: cmdx mac rc %d act %lu bssid %s cck %02lx ofdm %02lx prot %08lx pre %02lx slot %02lx filt %08lx qos %08lx\n",
            rc, (ULONG)iwm_get_le32(b + 4), m2,
            (ULONG)iwm_get_le32(b + 32), (ULONG)iwm_get_le32(b + 36),
            (ULONG)iwm_get_le32(b + 40), (ULONG)iwm_get_le32(b + 44),
            (ULONG)iwm_get_le32(b + 48), (ULONG)iwm_get_le32(b + 52),
            (ULONG)iwm_get_le32(b + 56));
        /* ac[5] at 60: cw_min, cw_max (le16), aifsn, fifos_mask, txop (le16);
         * printed as cwmin/cwmax/aifsn/fifos/txop, only when it changed. */
        if (!ac_prev_ok || memcmp(b + 60, ac_prev, sizeof(ac_prev)) != 0) {
            memcpy(ac_prev, b + 60, sizeof(ac_prev));
            ac_prev_ok = 1;
            o = acl;
            for (i = 0; i < 5U; ++i) {
                const uint8_t *a = b + 60U + 8U * i;
                if (i)
                    *o++ = ' ';
                o = put_dec(o, (long)iwm_get_le16(a));
                *o++ = '/';
                o = put_dec(o, (long)iwm_get_le16(a + 2));
                *o++ = '/';
                o = put_dec(o, (long)a[4]);
                *o++ = '/';
                o = put_hex(o, (unsigned long)a[5], 2);
                *o++ = '/';
                o = put_dec(o, (long)iwm_get_le16(a + 6));
            }
            *o = 0;
            dprintf(0, "iwm: cmdx mac ac %s\n", acl);
        }
        /* struct iwm_mac_data_sta at 0x64 */
        dprintf(0,
            "iwm: cmdx mac sta assoc %lu dtim_time %08lx dtim_tsf %08lx%08lx bi %lu bi_recip %08lx dtim_int %lu dtim_recip %08lx listen %lu aid %lu arrive %08lx\n",
            (ULONG)iwm_get_le32(b + 0x64), (ULONG)iwm_get_le32(b + 0x68),
            (ULONG)iwm_get_le32(b + 0x70), (ULONG)iwm_get_le32(b + 0x6c),
            (ULONG)iwm_get_le32(b + 0x74), (ULONG)iwm_get_le32(b + 0x78),
            (ULONG)iwm_get_le32(b + 0x7c), (ULONG)iwm_get_le32(b + 0x80),
            (ULONG)iwm_get_le32(b + 0x84), (ULONG)iwm_get_le32(b + 0x88),
            (ULONG)iwm_get_le32(b + 0x8c));
        return;
    }
    case 0x018U: {                /* ADD_STA, 48-byte iwm_add_sta_cmd */
        ULONG f;
        if (len < 48U)
            break;
        f = (ULONG)iwm_get_le32(b + 20);
        mac_str(m1, b + 8);
        dprintf(0,
            "iwm: cmdx sta rc %d status %08lx mode %u awake %02x tid_dis %04x macidc %08lx addr %s id %u modmask %02x flags %08lx mask %08lx\n",
            rc, rlen >= 4U ? (ULONG)iwm_get_le32(resp) : 0xffffffffUL,
            (unsigned)b[0], (unsigned)b[1], (unsigned)iwm_get_le16(b + 2),
            (ULONG)iwm_get_le32(b + 4), m1, (unsigned)b[16], (unsigned)b[17],
            f, (ULONG)iwm_get_le32(b + 24));
        dprintf(0,
            "iwm: cmdx sta flags dis_tx %u ps %u assoc-class %u aggsize %lu dens %lu fat %lu mimo %lu addba %02x rmba %02x ssn %u sleeptx %u sleep %02x type %u aid %u bf %04x tfdq %08lx rxba %u sp %u uapsd %02x\n",
            (unsigned)((f >> 4) & 1UL), (unsigned)((f >> 8) & 1UL),
            (unsigned)((f >> 14) & 3UL), (f >> 19) & 7UL, (f >> 23) & 7UL,
            (f >> 26) & 3UL, (f >> 28) & 3UL, (unsigned)b[28],
            (unsigned)b[29], (unsigned)iwm_get_le16(b + 30),
            (unsigned)iwm_get_le16(b + 32), (unsigned)b[34], (unsigned)b[35],
            (unsigned)iwm_get_le16(b + 36), (unsigned)iwm_get_le16(b + 38),
            (ULONG)iwm_get_le32(b + 40), (unsigned)iwm_get_le16(b + 44),
            (unsigned)b[46], (unsigned)b[47]);
        return;
    }
    case 0x01dU:                  /* SCD_QUEUE_CFG, iwm_scd_txq_cfg_cmd */
        if (len < 10U)
            break;
        dprintf(0,
            "iwm: cmdx txq rc %d token %u sta %u tid %u queue %u enable %u aggregate %u fifo %u window %u ssn %u resp %08lx\n",
            rc, (unsigned)b[0], (unsigned)b[1], (unsigned)b[2], (unsigned)b[3],
            (unsigned)b[4], (unsigned)b[5], (unsigned)b[6], (unsigned)b[7],
            (unsigned)iwm_get_le16(b + 8),
            rlen >= 4U ? (ULONG)iwm_get_le32(resp) : 0UL);
        return;
    case 0x008U:                  /* PHY_CONTEXT, channel info v2 at 16 */
        if (len < 32U)
            break;
        dprintf(0,
            "iwm: cmdx phy rc %d idc %08lx action %lu apply %08lx channel %lu band %u width %u ctrlpos %u txchain %08lx rxchain %08lx\n",
            rc, (ULONG)iwm_get_le32(b), (ULONG)iwm_get_le32(b + 4),
            (ULONG)iwm_get_le32(b + 8), (ULONG)iwm_get_le32(b + 16),
            (unsigned)b[20], (unsigned)b[21], (unsigned)b[22],
            (ULONG)iwm_get_le32(b + 24), (ULONG)iwm_get_le32(b + 28));
        return;
    case 0x02bU:                  /* BINDING_CONTEXT, iwm_binding_cmd */
        if (len < 24U)
            break;
        dprintf(0,
            "iwm: cmdx binding rc %d idc %08lx action %lu macs %08lx %08lx %08lx phy %08lx\n",
            rc, (ULONG)iwm_get_le32(b), (ULONG)iwm_get_le32(b + 4),
            (ULONG)iwm_get_le32(b + 8), (ULONG)iwm_get_le32(b + 12),
            (ULONG)iwm_get_le32(b + 16), (ULONG)iwm_get_le32(b + 20));
        return;
    case 0x0a9U:                  /* MAC_PM_POWER_TABLE: flags bit 0 = PS on */
        if (len < 8U)
            break;
        dprintf(0,
            "iwm: cmdx power rc %d idc %08lx flags %04x keepalive %u s words %08lx %08lx %08lx %08lx\n",
            rc, (ULONG)iwm_get_le32(b), (unsigned)iwm_get_le16(b + 4),
            (unsigned)iwm_get_le16(b + 6),
            len >= 12U ? (ULONG)iwm_get_le32(b + 8) : 0UL,
            len >= 16U ? (ULONG)iwm_get_le32(b + 12) : 0UL,
            len >= 20U ? (ULONG)iwm_get_le32(b + 16) : 0UL,
            len >= 24U ? (ULONG)iwm_get_le32(b + 20) : 0UL);
        return;
    case 0x0d2U:                  /* REPLY_BEACON_FILTERING_CMD, 11 le32 */
        if (len < 44U)
            break;
        dprintf(0,
            "iwm: cmdx bfilter rc %d energy %lu roam %lu/%lu temp %lu/%lu/%lu enable %lu debug %lu escape %lu ba_escape %lu ba_abort %lu\n",
            rc, (ULONG)iwm_get_le32(b), (ULONG)iwm_get_le32(b + 4),
            (ULONG)iwm_get_le32(b + 8), (ULONG)iwm_get_le32(b + 12),
            (ULONG)iwm_get_le32(b + 16), (ULONG)iwm_get_le32(b + 20),
            (ULONG)iwm_get_le32(b + 24), (ULONG)iwm_get_le32(b + 28),
            (ULONG)iwm_get_le32(b + 32), (ULONG)iwm_get_le32(b + 36),
            (ULONG)iwm_get_le32(b + 40));
        return;
    case 0x0d0U:                  /* MCAST_FILTER_CMD */
        if (len < 12U)
            break;
        mac_str(m1, b + 4);
        dprintf(0,
            "iwm: cmdx mcast rc %d filter_own %u port %u count %u pass_all %u bssid %s\n",
            rc, (unsigned)b[0], (unsigned)b[1], (unsigned)b[2],
            (unsigned)b[3], m1);
        for (i = 0; i < b[2] && 12U + 6U * (i + 1U) <= len; ++i) {
            mac_str(m2, b + 12U + 6U * i);
            dprintf(0, "iwm: cmdx mcast addr %u %s\n", i, m2);
        }
        return;
    case 0x04eU:                  /* LQ_CMD, iwl_lq_cmd (88 bytes) */
        if (len < 88U)
            break;
        dprintf(0,
            "iwm: cmdx lq rc %d sta %u tpc %u control %04x flags %02x mimo_delim %u ss_ant %02x ds_ant %02x agg_time %u agg_dis_th %u agg_frames %u rs %08lx %08lx %08lx %08lx ... %08lx ss_params %08lx\n",
            rc, (unsigned)b[0], (unsigned)b[1], (unsigned)iwm_get_le16(b + 2),
            (unsigned)b[4], (unsigned)b[5], (unsigned)b[6], (unsigned)b[7],
            (unsigned)iwm_get_le16(b + 12), (unsigned)b[14], (unsigned)b[15],
            (ULONG)iwm_get_le32(b + 20), (ULONG)iwm_get_le32(b + 24),
            (ULONG)iwm_get_le32(b + 28), (ULONG)iwm_get_le32(b + 32),
            (ULONG)iwm_get_le32(b + 80), (ULONG)iwm_get_le32(b + 84));
        return;
    case 0x029U:                  /* TIME_EVENT_CMD */
        if (len < 36U)
            break;
        dprintf(0,
            "iwm: cmdx te rc %d words %08lx %08lx %08lx %08lx %08lx %08lx %08lx %08lx %08lx resp %08lx %08lx %08lx\n",
            rc, (ULONG)iwm_get_le32(b), (ULONG)iwm_get_le32(b + 4),
            (ULONG)iwm_get_le32(b + 8), (ULONG)iwm_get_le32(b + 12),
            (ULONG)iwm_get_le32(b + 16), (ULONG)iwm_get_le32(b + 20),
            (ULONG)iwm_get_le32(b + 24), (ULONG)iwm_get_le32(b + 28),
            (ULONG)iwm_get_le32(b + 32), (ULONG)iwm_get_le32(resp),
            (ULONG)iwm_get_le32(resp + 4), (ULONG)iwm_get_le32(resp + 8));
        return;
    case 0x09cU:                  /* STATISTICS_CMD: 1 clear, 2 disable notif */
        if (len < 4U)
            break;
        dprintf(0, "iwm: cmdx stats rc %d flags %08lx resp %u\n", rc,
                (ULONG)iwm_get_le32(b), (unsigned)rlen);
        return;
    default:
        break;
    }
    dprintf(0, "iwm: cmdx id %03x len %u rc %d resp %u\n", (unsigned)id,
            (unsigned)len, rc, (unsigned)rlen);
    if (len)
        log_frame("cmdx", b, len < 48U ? len : 48U);
}

/* ---- information elements */
/* One id/len list for the whole block, then the decoded elements; the raw
 * bytes of every element only the first time a block of this kind is logged
 * (earlier logs have them: each repeat cost 3.6 KB). */
static unsigned g_ie_raw_done[2];     /* 0: bss, 1: assocresp */

static void ie_log(const char *tag, const uint8_t *p, unsigned n)
{
    static char list[100];   /* static: see W112 note */
    unsigned pos = 0, cnt = 0;
    unsigned kind = tag[0] == 'b' ? 0U : 1U;
    unsigned raw = !g_ie_raw_done[kind];
    char *o = list;
    while (pos + 2U <= n) {
        unsigned l = p[pos + 1U];
        if (pos + 2U + l > n)
            break;
        if (cnt)
            *o++ = ' ';
        o = put_dec(o, (long)p[pos]);
        *o++ = '/';
        o = put_dec(o, (long)l);
        if (++cnt == 10U) {
            *o = 0;
            dprintf(0, "iwm: ie %s list %s\n", tag, list);
            o = list;
            cnt = 0;
        }
        pos += 2U + l;
    }
    if (cnt) {
        *o = 0;
        dprintf(0, "iwm: ie %s list %s\n", tag, list);
    }
    g_ie_raw_done[kind] = 1;
    pos = 0;
    while (pos + 2U <= n) {
        unsigned id = p[pos], l = p[pos + 1U];
        const uint8_t *v = p + pos + 2U;
        if (pos + 2U + l > n) {
            dprintf(0, "iwm: ie %s truncated at %u id %u len %u of %u\n", tag,
                    pos, id, l, n);
            return;
        }
        if (raw) {
            dprintf(0, "iwm: ie %s id %u len %u\n", tag, id, l);
            if (l)
                log_frame(tag, v, l < 32U ? l : 32U);
        }
        if (id == 45U && l >= 26U) {
            dprintf(0,
                "iwm: ie %s htcap cap %04x ampdu %02x (factor %u density %u) mcs %02x %02x %02x %02x ext %04x txbf %08lx asel %02x\n",
                tag, (unsigned)iwm_get_le16(v), (unsigned)v[2],
                (unsigned)(v[2] & 3U), (unsigned)((v[2] >> 2) & 7U),
                (unsigned)v[3], (unsigned)v[4], (unsigned)v[5], (unsigned)v[6],
                (unsigned)iwm_get_le16(v + 19), (ULONG)iwm_get_le32(v + 21),
                (unsigned)v[25]);
        } else if (id == 61U && l >= 22U) {
            dprintf(0,
                "iwm: ie %s htop primary %u secoff %u width %u rifs %u opmode %u nongf %u obss %u stbc %04x basic-mcs %02x %02x\n",
                tag, (unsigned)v[0], (unsigned)(v[1] & 3U),
                (unsigned)((v[1] >> 2) & 1U), (unsigned)((v[1] >> 3) & 1U),
                (unsigned)(iwm_get_le16(v + 2) & 3U),
                (unsigned)((iwm_get_le16(v + 2) >> 2) & 1U),
                (unsigned)((iwm_get_le16(v + 2) >> 4) & 1U),
                (unsigned)iwm_get_le16(v + 4), (unsigned)v[6], (unsigned)v[7]);
        } else if (id == 42U && l >= 1U) {
            dprintf(0, "iwm: ie %s erp nonerp %u protect %u barker %u\n", tag,
                    (unsigned)(v[0] & 1U), (unsigned)((v[0] >> 1) & 1U),
                    (unsigned)((v[0] >> 2) & 1U));
        } else if (id == 221U && l >= 24U && v[0] == 0x00U && v[1] == 0x50U &&
                   v[2] == 0xf2U && v[3] == 2U && v[4] == 1U) {
            unsigned a;
            dprintf(0, "iwm: ie %s wmm param qosinfo %02x\n", tag,
                    (unsigned)v[6]);
            for (a = 0; a < 4U; ++a) {
                const uint8_t *r = v + 8U + 4U * a;
                dprintf(0,
                    "iwm: ie %s wmm aci %u acm %u aifsn %u ecwmin %u ecwmax %u txop %u\n",
                    tag, (unsigned)((r[0] >> 5) & 3U),
                    (unsigned)((r[0] >> 4) & 1U), (unsigned)(r[0] & 15U),
                    (unsigned)(r[1] & 15U), (unsigned)(r[1] >> 4),
                    (unsigned)iwm_get_le16(r + 2));
            }
        }
        pos += 2U + l;
    }
}

static void assocresp_log(void)
{
    if (g_as_resp_len < 30U)
        return;
    dprintf(0, "iwm: ie assocresp cap %04x status %u aid %u ies %u\n",
            (unsigned)iwm_get_le16(g_as_resp + 24),
            (unsigned)iwm_get_le16(g_as_resp + 26),
            (unsigned)(iwm_get_le16(g_as_resp + 28) & 0x3fffU),
            g_as_resp_len - 30U);
    ie_log("assocresp", g_as_resp + 30, g_as_resp_len - 30U);
}

static void bssie_log(void)
{
    /* ies[] starts with the 12 fixed beacon fields (timestamp, interval, cap) */
    if (g_as_bss.ie_length <= IWM_80211_FIXED_LEN)
        return;
    dprintf(0, "iwm: ie bss cap %04x bi %u ies %u of %u\n",
            (unsigned)iwm_get_le16(g_as_bss.ies + 10),
            (unsigned)g_as_bss.beacon_period,
            (unsigned)(g_as_bss.ie_length - IWM_80211_FIXED_LEN),
            (unsigned)g_as_bss.ie_total);
    ie_log("bss", g_as_bss.ies + IWM_80211_FIXED_LEN,
           g_as_bss.ie_length - IWM_80211_FIXED_LEN);
}

#else
#define cmdx_epoch()     ((void)0)
#define cmdx_epoch_end() ((void)0)
#endif /* IWM_DIAG */

/* A Deauthentication to the AP before the Authentication, as a client that
 * knows the AP may still hold state for it does.  Linux ends every connection
 * with a deauthentication; an OS/2 run ends by unloading the driver, so the AP
 * keeps the previous association (block-ack agreement, sequence window) until
 * its inactivity timeout.  Build with -dIWM_PRE_DEAUTH=0 to leave it out. */
#ifndef IWM_PRE_DEAUTH
#define IWM_PRE_DEAUTH 1
#endif
#ifndef IWM_PRE_DEAUTH_MS
#define IWM_PRE_DEAUTH_MS 150UL
#endif
#if IWM_PRE_DEAUTH
static void pre_deauth(void)
{
    ULONG us;
    int rc;
    (void)iwm_assoc_build_deauth(&g_as, IWM_80211_REASON_LEAVING);
    rc = iwm_sta_tx_mgmt(&g_sta, g_as.frame, g_as.frame_len);
    for (us = 0; us < IWM_PRE_DEAUTH_MS * 1000UL; us += 100UL) {
        (void)iwm_rx_drain(&g_rxq);
        d_delay(0, 100U);
    }
    dprintf(0, "iwm: predeauth tx rc %d len %u waited %lu ms\n", rc,
            (unsigned)g_as.frame_len, IWM_PRE_DEAUTH_MS);
}
#endif

/* d115: WPA3-Personal.  The password is configured through
 * OID_IWM_IWPA_CONFIG2; an association to that SSID authenticates with the
 * SAE exchange of core/iwm_sae.c and then runs the supplicant's 4-way
 * handshake with AKM 8 (see the iwpa block below). */
static struct iwm_sae g_sae;

/* The security element of this association, from the BSS's RSN or WPA element
 * and the modes WPA_SUPPLICANT.EXE set through OID_802_11_AUTHENTICATION_MODE
 * and OID_802_11_ENCRYPTION_STATUS before OID_802_11_SSID. */
static void wpa_prepare(void)
{
    static uint8_t sie[IWM_ASSOC_SEC_MAX];
    static char hex[2U * IWM_ASSOC_SEC_MAX + 1U];
    char *o = hex;
    unsigned i;
    int n;
    g_as.sae = 0;
    g_as.sae_h2e = 0;
    g_as.beacon_prot = 0;
    if (iwm_sae_wants(&g_sae, g_ad.ssid, g_ad.ssid_length)) {
        ULONG t = iwm_d32_tsc();
        iwm_sae_mix(&g_sae, &t, sizeof(t));
        n = iwm_wpa_build_sae_ie(&g_as_bss, sie, sizeof(sie));
        if (n > 0) {
            iwm_assoc_set_security(&g_as, sie, (unsigned)n);
            g_as.sae = &g_sae;
            g_as.sae_h2e = (uint8_t)iwm_wpa_sae_h2e(&g_as_bss);
            g_as.beacon_prot = (uint8_t)iwm_wpa_beacon_prot(&g_as_bss);
            iwm_sae_set_h2e(&g_sae, g_as.sae_h2e);
        }
        for (i = 0; n > 0 && i < (unsigned)n; ++i)
            o = put_hex(o, (unsigned long)sie[i], 2);
        *o = 0;
        dprintf(0, "iwm: sae prepare bss privacy %u h2e %u beacon-prot %u ie %d %s%s\n",
                (unsigned)g_as_bss.privacy, (unsigned)g_as.sae_h2e,
                (unsigned)g_as.beacon_prot, n, hex,
                n == IWM_ENOTSUP ? " (the BSS offers no WPA3: SAE with CCMP and management frame protection)" : "");
        return;
    }
    n = iwm_wpa_build_ie(&g_as_bss, g_ad.authentication_mode,
                         g_ad.encryption_status, sie, sizeof(sie));
    if (n > 0)
        iwm_assoc_set_security(&g_as, sie, (unsigned)n);
    if (n <= 0 && !g_as_bss.privacy && g_ad.authentication_mode < IWM_AUTH_WPA)
        return;                                   /* an open association */
    for (i = 0; n > 0 && i < (unsigned)n; ++i)
        o = put_hex(o, (unsigned long)sie[i], 2);
    *o = 0;
    dprintf(0,
        "iwm: wpa auth %lu enc %lu bss privacy %u sec %u ie %d %s%s\n",
        (ULONG)g_ad.authentication_mode, (ULONG)g_ad.encryption_status,
        (unsigned)g_as_bss.privacy, (unsigned)g_as_bss.sec_flags, n, hex,
        n == IWM_ENOTSUP ? " (the BSS offers no matching security)" : "");
}

static int sta_is_up(void)
{
    return g_sta.phase == IWM_STP_UP;
}

/* d115: what the SAE exchange of this attempt did. */
static void sae_report(const char *why)
{
    if (!g_as.sae)
        return;
    dprintf(0,
        "iwm: sae %s state %u err %u ap status %u h2e %u/%lu tx commit %lu confirm %lu rx commit %lu confirm %lu drops %lu hnp %lu comebacks %u\n",
        why, (unsigned)g_sae.state, (unsigned)g_sae.last_err,
        (unsigned)g_sae.status, (unsigned)g_sae.h2e, (ULONG)g_sae.h2e_runs,
        (ULONG)g_sae.tx_commit, (ULONG)g_sae.tx_confirm,
        (ULONG)g_sae.rx_commit, (ULONG)g_sae.rx_confirm, (ULONG)g_sae.drops,
        (ULONG)g_sae.hnp_iter, (unsigned)g_as.comebacks);
}

static int as_prepare(void *c, const struct iwm_scan_result *bss)
{
    int rc;
    (void)c;
    rc = iwm_sta_prepare(&g_sta, bss, g_ad.mac);
    log_sta_cmds(0);
    dprintf(0,
        "iwm: sta prepare rc %d phase %u ch %u bi %u te id %08lx started %u wait %lu us notif %u %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x\n",
        rc, (unsigned)g_sta.phase, (unsigned)g_sta.channel,
        (unsigned)g_sta.beacon_int, (ULONG)g_sta.te_id,
        (unsigned)g_sta.te_started, (ULONG)g_sta.te_wait_us,
        (unsigned)g_sta.te_notif_len,
        g_sta.te_notif[0], g_sta.te_notif[1], g_sta.te_notif[2], g_sta.te_notif[3],
        g_sta.te_notif[4], g_sta.te_notif[5], g_sta.te_notif[6], g_sta.te_notif[7],
        g_sta.te_notif[8], g_sta.te_notif[9], g_sta.te_notif[10], g_sta.te_notif[11],
        g_sta.te_notif[12], g_sta.te_notif[13], g_sta.te_notif[14], g_sta.te_notif[15],
        g_sta.te_notif[16], g_sta.te_notif[17], g_sta.te_notif[18], g_sta.te_notif[19]);
#if IWM_PRE_DEAUTH
    if (rc == IWM_OK)
        pre_deauth();
#endif
    return rc;
}

static int as_tx_mgmt(void *c, const uint8_t *f, uint16_t n)
{
    unsigned first = g_sta.log_n;
    const uint8_t *shown = f;
    uint16_t shown_n = n;
    int rc;
    (void)c;
    if (g_as.state == IWM_AS_UP && g_pmf_assoc &&
        (f[0] == IWM_FC0_DEAUTH || f[0] == IWM_FC0_DISASSOC))
        rc = pmf_mgmt_send(f, n);
    else
        rc = iwm_sta_tx_mgmt(&g_sta, f, n);
    if (rc == IWM_OK && g_as.state == IWM_AS_UP && g_pmf_assoc && g_pmf_on &&
        (f[0] == IWM_FC0_DEAUTH || f[0] == IWM_FC0_DISASSOC)) {
        shown = g_pmf_tx;
        shown_n = (uint16_t)(n + IWM_CCMP_MGMT_OVERHEAD);
    }
    log_sta_cmds(first);
    dprintf(0, "iwm: assoc tx fc %02x len %u rc %d phase %u sent %lu resp %lu\n",
            (unsigned)shown[0], (unsigned)shown_n, rc, (unsigned)g_sta.phase,
            (ULONG)g_sta.tx_sent, (ULONG)g_sta.tx_resp);
    log_frame("txfrm", shown, shown_n);
    return rc;
}

/* WPA2 state in one line: secure = association announced a security element,
 * ptk = pairwise key installed/installs, pn = last PN sent, enc = frames sent
 * encrypted, held = frames held until the key, dec = frames decrypted, pdrop =
 * protected frames dropped, keys = OIDs/added/removed/failed.  EAPOL: messages
 * 1-4 of the 4-way handshake, 5-6 of the group key handshake (rx, then tx). */
static void log_wpa(const char *why)
{
    dprintf(0,
        "iwm: wpa %s sec %u ptk %u/%lu pn %lu enc %lu held %lu dec %lu pdrop %lu keys %lu/%lu/%lu/%lu eapol rx %lu/%lu/%lu/%lu/%lu/%lu tx %lu/%lu/%lu/%lu/%lu/%lu\n",
        why, (unsigned)g_data.secure, (unsigned)g_data.ptk_valid,
        (ULONG)g_data.ptk_installs,
        (ULONG)g_data.ptk_pn_lo, (ULONG)g_data.tx_enc, (ULONG)g_data.tx_held,
        (ULONG)g_data.rx_decrypted, (ULONG)g_data.rx_protected,
        (ULONG)g_ad.key_oids, (ULONG)g_ad.key_added, (ULONG)g_ad.key_removed,
        (ULONG)g_ad.key_failed,
        (ULONG)g_data.eapol_rx[1], (ULONG)g_data.eapol_rx[2],
        (ULONG)g_data.eapol_rx[3], (ULONG)g_data.eapol_rx[4],
        (ULONG)g_data.eapol_rx[5], (ULONG)g_data.eapol_rx[6],
        (ULONG)g_data.eapol_tx[1], (ULONG)g_data.eapol_tx[2],
        (ULONG)g_data.eapol_tx[3], (ULONG)g_data.eapol_tx[4],
        (ULONG)g_data.eapol_tx[5], (ULONG)g_data.eapol_tx[6]);
}

/* ---- d111: in-driver WPA2-PSK supplicant ("internal WPA") ----
 *
 * The alternative to WPA_SUPPLICANT.EXE: SSIDCONNECT /IWPA computes the PMK
 * and hands it over with OID_IWM_IWPA_CONFIG (iwm_iwpa_oid.h); the driver
 * then runs the 4-way and group key handshakes itself (core/iwm_supp.c).
 *
 * Contexts.  EAPOL frames arrive in data_deliver(), i.e. inside an RX drain:
 * at interrupt time, in an IOCTL, or inside a firmware-command wait.  The
 * handshake itself (a few dozen SHA-1 blocks) runs right there, and replies
 * that go out unencrypted (the initial 4-way handshake) are queued on the
 * management queue at once, as the supplicant path does.  Everything else
 * is deferred to iwpa_service(), which runs at the end of each isr_drain()
 * pass while this context still owns the drain (no IOCTL can be sending a
 * synchronous command then):
 *   - encrypted EAPOL (rekey message 2/4, group message 2) and the switch of
 *     the data-path PTK go through the NDIS transmit lock, taken only when
 *     no context holds it (never nested: d104);
 *   - firmware keys go out as asynchronous ADD_STA_KEY commands (one at a
 *     time, answered through iwm_sta_notif()), never a waiting command.
 * Order: EAPOL reply first (a rekey's message 4 must use the old PTK), then
 * the pairwise key (firmware, then data path), then the group key.
 * Key bytes are never logged. */
#define IWPA_P_TX        0x01U   /* g_iwpa_eth through the data path */
#define IWPA_P_PTK_FW    0x02U
#define IWPA_P_PTK_DATA  0x04U
#define IWPA_P_GTK_FW    0x08U
/* d114: an unencrypted handshake reply (message 2) built while the station
 * was still being brought up: LW1.log, the AP's message 1 arrived during
 * iwm_sta_up() (station phase AUTHED), eapol_tx_mgmtq() refused it and the
 * reply was lost ("tx ... err 1").  It is sent by as_up() as soon as
 * iwm_sta_up() has finished. */
#define IWPA_P_TXQ       0x10U
#define IWPA_P_IGTK_FW   0x20U
#define IWPA_P_BIGTK_FW  0x40U
#ifndef IWPA_KEY_WAIT_POLLS
#define IWPA_KEY_WAIT_POLLS 64U  /* drain passes before a key response is lost */
#endif
static struct iwm_supp g_supp;
static uint8_t g_iwpa_on;        /* runs the current association */
static uint8_t g_iwpa_initial;   /* the running handshake is the first one */
static volatile uint8_t g_iwpa_pend;
static uint8_t g_iwpa_eth[14U + IWM_SUPP_TX_MAX];
static uint16_t g_iwpa_eth_len;
static uint8_t g_iwpa_tk[16];
static uint8_t g_iwpa_gtk[16];
static uint8_t g_iwpa_gtk_idx;
static uint8_t g_iwpa_igtk_key[16], g_iwpa_igtk_ipn[6];
static uint8_t g_iwpa_bigtk_key[16], g_iwpa_bigtk_ipn[6];
static uint8_t g_iwpa_igtk_idx, g_iwpa_bigtk_idx;
static ULONG g_iwpa_tx_plain, g_iwpa_tx_enc, g_iwpa_tx_err, g_iwpa_busy;
static ULONG g_iwpa_foreign, g_iwpa_key_rc_err;
/* d112: keys this association put into the firmware, removed again at link
 * down (d111 left them: a.log, group key id 1 of Link_to_Nowhere was still
 * in slot 1 while LWEmp used slot 2).  Bit 0 pairwise, bit 1 + id group. */
static uint16_t g_iwpa_fw_keys;
static ULONG g_iwpa_key_removed, g_iwpa_key_remove_err;
static ULONG g_iwpa_tx_deferred;   /* d114: replies held for station up */
static ULONG g_iwpa_igtk;          /* IGTKs received and queued for install */
static ULONG g_iwpa_mq_ok0, g_iwpa_mq_fail0;  /* mgmt TX counts at link up */

static int iwpa_active(void)
{
    return g_iwpa_on && g_supp.state != IWM_SUPP_OFF;
}

static void iwpa_drop_pending(void)
{
    g_iwpa_pend = 0;
    iwm_crypto_wipe(g_iwpa_tk, sizeof(g_iwpa_tk));
    iwm_crypto_wipe(g_iwpa_gtk, sizeof(g_iwpa_gtk));
    iwm_crypto_wipe(g_iwpa_igtk_key, sizeof(g_iwpa_igtk_key));
    iwm_crypto_wipe(g_iwpa_igtk_ipn, sizeof(g_iwpa_igtk_ipn));
    iwm_crypto_wipe(g_iwpa_bigtk_key, sizeof(g_iwpa_bigtk_key));
    iwm_crypto_wipe(g_iwpa_bigtk_ipn, sizeof(g_iwpa_bigtk_ipn));
}

static void iwpa_mix_tsc(void)
{
    ULONG t = iwm_d32_tsc();
    iwm_supp_mix(&g_supp, &t, sizeof(t));
}

/* Association up (as_up(), before the post-association commands: message 1
 * follows the association response within milliseconds). */
static void iwpa_link_up(void)
{
    static uint8_t supp_ie[IWM_SUPP_IE_MAX];
    const uint8_t *ap_ie;
    unsigned ap_len = 0, supp_len;
    int rc;

    iwpa_drop_pending();
    g_iwpa_on = 0;
    g_ap_lost_now = 0;
    g_iwpa_fw_keys = 0;
    g_iwpa_mq_ok0 = g_sta.mq_ok;
    g_iwpa_mq_fail0 = g_sta.mq_fail;
    if (!iwm_supp_wants(&g_supp, g_ad.ssid, g_ad.ssid_length)) {
        if (g_supp.enabled)
            dprintf(0, "iwm: iwpa idle: configured for another SSID\n");
        return;
    }
    if (g_supp.akm_sae) {                /* d115: the PMK is the SAE result */
#if IWM_PMKSA
        if (g_big->pmksa_on) {           /* d148: cached PMKSA, no SAE */
            iwm_supp_set_pmk(&g_supp, g_big->pmksa_pmk);
            g_big->pmksa_ptk0 = g_supp.ptk_installs;
        } else
#endif
        if (g_as.sae != &g_sae || g_sae.state != IWM_SAE_ACCEPTED) {
            dprintf(0, "iwm: iwpa idle: SAE did not complete\n");
            return;
        } else {
            iwm_supp_set_pmk(&g_supp, g_sae.pmk);
#if IWM_PMKSA
            (void)iwm_pmksa_add(&g_pmksa, g_as_bss.bssid, g_ad.ssid,
                                g_ad.ssid_length, g_sae.pmk, g_sae.pmkid,
                                iwm_d32_ms());
#endif
        }
    }
    if (!g_as.sec_len) {
        dprintf(0, "iwm: iwpa idle: association carries no security element\n");
        return;
    }
    ap_ie = iwm_wpa_find_ie(&g_as_bss, 1, &ap_len);
    iwpa_mix_tsc();
    supp_len = g_as.sec_len;
    memcpy(supp_ie, g_as.sec, supp_len);
    if (g_as.sae_h2e && supp_len + 3U <= sizeof(supp_ie)) {
        supp_ie[supp_len++] = 244;
        supp_ie[supp_len++] = 1;
        supp_ie[supp_len++] = 0x20;
    }
    rc = iwm_supp_start(&g_supp, g_ad.mac, g_as_bss.bssid, supp_ie,
                         supp_len, ap_ie, ap_ie ? ap_len : 0U);
    g_iwpa_on = rc == IWM_OK;
    g_iwpa_initial = 1;
    dprintf(0, "iwm: iwpa start rc %d ie %u ap-ie %u akm %s%s\n", rc,
            (unsigned)g_as.sec_len, ap_ie ? ap_len : 0U,
            g_supp.akm_sae ? "SAE" : "PSK",
            rc == IWM_EINVAL ? " (internal WPA is WPA2/RSN only)" : "");
}

static void iwpa_log(const char *why)
{
    dprintf(0,
        "iwm: iwpa %s state %u err %u m1 %lu m2 %lu m3 %lu m4 %lu g1 %lu g2 %lu ptk %lu gtk %lu fail %lu drop %lu m3re %lu | tx plain %lu enc %lu err %lu busy %lu | fwkey ok %lu rej %lu lost %lu rcerr %lu foreign %lu removed %lu/%lu | rxdup %lu | deferred %lu mq ok %lu fail %lu last st %04x retries %u\n",
        why, (unsigned)g_supp.state, (unsigned)g_supp.last_err,
        (ULONG)g_supp.rx_m1, (ULONG)g_supp.tx_m2, (ULONG)g_supp.rx_m3,
        (ULONG)g_supp.tx_m4, (ULONG)g_supp.rx_g1, (ULONG)g_supp.tx_g2,
        (ULONG)g_supp.ptk_installs, (ULONG)g_supp.gtk_installs,
        (ULONG)g_supp.failures, (ULONG)g_supp.drops,
        (ULONG)g_supp.m3_retrans, g_iwpa_tx_plain, g_iwpa_tx_enc,
        g_iwpa_tx_err, g_iwpa_busy, (ULONG)g_sta.key_acked,
        (ULONG)g_sta.key_rejected, (ULONG)g_sta.key_lost,
        g_iwpa_key_rc_err, g_iwpa_foreign, g_iwpa_key_removed,
        g_iwpa_key_remove_err, (ULONG)g_data.rx_dup, g_iwpa_tx_deferred,
        (ULONG)(g_sta.mq_ok - g_iwpa_mq_ok0),
        (ULONG)(g_sta.mq_fail - g_iwpa_mq_fail0),
        (unsigned)g_sta.mq_last_status, (unsigned)g_sta.mq_last_retries);
}

/* Association down (as_down(), handle_deauth()): keys and nonces go, the
 * PMK stays for the next association. */
static void iwpa_link_down(void)
{
    struct iwm_sta_key sk;
    uint32_t st;
    unsigned i;
    int rc;

    pmf_reset();                         /* d120 */
#if IWM_PMKSA
    if (g_big->pmksa_on) {
        /* d148: the cached PMK gave no PTK (the AP took the association but
         * the 4-way handshake did not finish): do not offer it again */
        if (g_supp.ptk_installs == g_big->pmksa_ptk0 &&
            iwm_pmksa_remove(&g_pmksa, g_as_bss.bssid))
            dprintf(0, "iwm: pmksa dropped: no PTK from the cached PMK\n");
        g_big->pmksa_on = 0;
        iwm_crypto_wipe(g_big->pmksa_pmk, sizeof(g_big->pmksa_pmk));
    }
#endif
    if (!g_iwpa_on) {
        if (g_supp.akm_sae) {            /* d115: no PMK outlives its link */
            iwm_supp_set_pmk(&g_supp, NULL);
            iwm_sae_stop(&g_sae);
        }
        return;
    }
    g_iwpa_on = 0;
    iwpa_drop_pending();
    /* d112: remove what this association installed, while the firmware
     * station still exists (callers run before iwm_sta_teardown(), at task
     * time).  A key command still in flight is answered through
     * iwm_sta_notif() during the waits below. */
    for (i = 0; i < 9U; ++i) {
        if (!(g_iwpa_fw_keys & (1U << i)))
            continue;
        memset(&sk, 0, sizeof(sk));
        sk.pairwise = (uint8_t)(i == 0U);
        sk.keyid = (uint8_t)(i ? i - 1U : 0U);
        sk.cipher = (uint8_t)(i >= 5U ? IWM_STA_KEY_CIPHER_CMAC :
                                        IWM_STA_KEY_CIPHER_CCM);
        sk.mfp = (uint8_t)(i >= 5U);
        st = 0;
        rc = iwm_sta_set_key(&g_sta, &sk, 1, &st);
        if (rc == IWM_OK)
            ++g_iwpa_key_removed;
        else
            ++g_iwpa_key_remove_err;
        dprintf(0, "iwm: iwpa key remove %s id %u rc %d st %08lx\n",
                i >= 5U ? "management" : (i ? "group" : "pairwise"),
                (unsigned)sk.keyid, rc, (ULONG)st);
    }
    g_iwpa_fw_keys = 0;
    iwpa_log("down");
    iwm_supp_stop(&g_supp);
    if (g_supp.akm_sae) {                /* d115: the PMK is per association */
        iwm_supp_set_pmk(&g_supp, NULL);
        iwm_sae_stop(&g_sae);
    }
}

static void iwpa_flush_txq(void);

static int iwpa_tx_fn(void *c)
{
    (void)c;
    return iwm_d32_data_tx(g_iwpa_eth, g_iwpa_eth_len);
}

static int iwpa_ptk_fn(void *c)
{
    int rc;
    (void)c;
    rc = iwm_data_set_ptk(&g_data, g_iwpa_tk, 0U);
    if (rc == IWM_OK)
        pmf_key_install(g_iwpa_tk);      /* d120: under the same lock */
    return rc;
}

/* d116: data-path state changes made at task time (IOCTL) go through the
 * NDIS transmit lock, as the in-driver supplicant's do (iwpa_ptk_fn), so a
 * transmit on another processor never sees a half-written PTK, a PN reset
 * under its feet, or a link taken down in the middle of iwm_data_tx().
 * Task time only: the caller yields while another context owns the lock.
 * g_data_lock_waits is declared with the d116 isr_drain() counters. */

static int data_unlink_fn(void *c)
{
    (void)c;
    iwm_data_unlink(&g_data);
    return IWM_OK;
}

static int data_set_ptk_fn(void *c)
{
    return iwm_data_set_ptk(&g_data, (const uint8_t *)c, 0U);
}

static int data_clear_ptk_fn(void *c)
{
    (void)c;
    iwm_data_clear_ptk(&g_data);
    return IWM_OK;
}

static int data_locked(int (*fn)(void *), void *ctx)
{
    int rc;
    /* fn never returns IWM_EBUSY itself: EBUSY means the lock was owned */
    while ((rc = iwm_d32_ndis_try_locked(fn, ctx)) == IWM_EBUSY) {
        ++g_data_lock_waits;
        Dev32Help_Yield();
    }
    return rc;
}

static void iwpa_rx(const uint8_t *eth, uint16_t n)
{
    unsigned act;
    uint8_t had_ptk = g_supp.ptk_valid;
    int rc;

    iwpa_mix_tsc();
    if (memcmp(eth + 6, g_as_bss.bssid, 6) != 0 ||
        memcmp(eth, g_ad.mac, 6) != 0) {
        ++g_iwpa_foreign;
        return;
    }
    act = iwm_supp_rx(&g_supp, eth + 14, (unsigned)n - 14U);
#if !IWM_EAPOL_MGMTQ
    (void)rc;
#endif
    if (act & IWM_SUPP_ACT_TX) {
        /* A new 4-way handshake (message 2 just built) is the first one
         * unless a PTK was in use when its message 1 arrived. */
        if (g_supp.state == IWM_SUPP_WAIT_M3)
            g_iwpa_initial = (uint8_t)!had_ptk;
        memcpy(g_iwpa_eth, g_as_bss.bssid, 6);
        memcpy(g_iwpa_eth + 6, g_ad.mac, 6);
        g_iwpa_eth[12] = 0x88;
        g_iwpa_eth[13] = 0x8e;
        memcpy(g_iwpa_eth + 14, g_supp.tx, g_supp.tx_len);
        g_iwpa_eth_len = (uint16_t)(14U + g_supp.tx_len);
        /* Pairwise replies of the first handshake go out in the clear (the
         * AP has no PTK until message 4), also a repeated message 4 after
         * our PTK is in.  Rekey and group replies are encrypted. */
#if IWM_EAPOL_MGMTQ
        if ((g_supp.tx[6] & 0x08U) && g_iwpa_initial) {
            rc = eapol_tx_mgmtq(g_iwpa_eth, g_iwpa_eth_len);
            if (rc == IWM_OK) {
                ++g_iwpa_tx_plain;
                g_iwpa_pend &= (uint8_t)~IWPA_P_TXQ;
            } else if (rc == IWM_ESTATE && g_data.up &&
                       g_sta.phase != IWM_STP_UP) {
                g_iwpa_pend |= IWPA_P_TXQ;   /* d114: send after sta up */
                ++g_iwpa_tx_deferred;
            } else {
                ++g_iwpa_tx_err;
            }
        } else
#endif
        {
            g_iwpa_pend |= IWPA_P_TX;
        }
    }
    if (act & IWM_SUPP_ACT_PTK) {
        memcpy(g_iwpa_tk, g_supp.tk, 16);
        g_iwpa_pend |= IWPA_P_PTK_FW | IWPA_P_PTK_DATA;
    }
    if (act & IWM_SUPP_ACT_GTK) {
        memcpy(g_iwpa_gtk, g_supp.gtk, 16);
        g_iwpa_gtk_idx = g_supp.gtk_idx;
        g_iwpa_pend |= IWPA_P_GTK_FW;
    }
    if (act & IWM_SUPP_ACT_IGTK) {
        memcpy(g_iwpa_igtk_key, g_supp.igtk, 16);
        memcpy(g_iwpa_igtk_ipn, g_supp.igtk_ipn, 6);
        g_iwpa_igtk_idx = (uint8_t)g_supp.igtk_id;
        (void)iwm_bip_install(&g_pmf_igtk, g_supp.igtk_id, g_supp.igtk,
                              g_supp.igtk_ipn);
        g_iwpa_pend |= IWPA_P_IGTK_FW;
        ++g_iwpa_igtk;
    }
    if (act & IWM_SUPP_ACT_BIGTK) {
        memcpy(g_iwpa_bigtk_key, g_supp.bigtk, 16);
        memcpy(g_iwpa_bigtk_ipn, g_supp.bigtk_ipn, 6);
        g_iwpa_bigtk_idx = (uint8_t)g_supp.bigtk_id;
        (void)iwm_bip_install(&g_pmf_bigtk, g_supp.bigtk_id, g_supp.bigtk,
                              g_supp.bigtk_ipn);
        g_iwpa_pend |= IWPA_P_BIGTK_FW;
    }
    iwm_supp_wipe_keys(&g_supp);
    dprintf(0, "iwm: iwpa rx len %u info %02x%02x act %x state %u err %u pend %x\n",
            (unsigned)n, n > 20U ? eth[19] : 0, n > 20U ? eth[20] : 0, act,
            (unsigned)g_supp.state, (unsigned)g_supp.last_err,
            (unsigned)g_iwpa_pend);
    if (act & IWM_SUPP_ACT_FAIL)
        iwpa_log(g_supp.last_err == IWM_SUPP_E_MIC ?
                 "fail (MIC: wrong passphrase?)" : "fail");
}

/* Deferred work; see the block comment.  Runs inside isr_drain() as the
 * drain owner. */
static void iwpa_service(void)
{
    struct iwm_sta_key sk;
    int rc;

    if (!g_iwpa_pend)
        return;
    if (!g_iwpa_on || g_as.state != IWM_AS_UP || !sta_is_up() ||
        g_deauth_pending) {
        iwpa_drop_pending();
        return;
    }
    if (g_iwpa_pend & IWPA_P_TXQ)
        iwpa_flush_txq();              /* d114: normally sent by as_up() */
    if (g_iwpa_pend & IWPA_P_TX) {
        rc = iwm_d32_ndis_try_locked(iwpa_tx_fn, 0);
        if (rc == IWM_EBUSY) {
            ++g_iwpa_busy;               /* lock held or ring full: later */
            return;
        }
        g_iwpa_pend &= (uint8_t)~IWPA_P_TX;
        if (rc == IWM_OK)
            ++g_iwpa_tx_enc;
        else
            ++g_iwpa_tx_err;
    }
    if (g_sta.key_wait) {
        if (++g_sta.key_wait_polls < IWPA_KEY_WAIT_POLLS)
            return;
        g_sta.key_wait = 0;              /* response lost: carry on */
        ++g_sta.key_lost;
    }
    if (g_iwpa_pend & IWPA_P_PTK_FW) {
        memset(&sk, 0, sizeof(sk));
        sk.pairwise = 1;
        sk.keyid = 0;
        sk.keylen = 16;
        sk.mfp = (uint8_t)(IWM_PMF_KEY_FLAG && g_pmf_assoc);   /* d120 */
        memcpy(sk.key, g_iwpa_tk, 16);
        rc = iwm_sta_set_key_async(&g_sta, &sk, 0);
        iwm_crypto_wipe(&sk, sizeof(sk));
        if (rc == IWM_EBUSY)
            return;
        g_iwpa_pend &= (uint8_t)~IWPA_P_PTK_FW;
        if (rc != IWM_OK)
            ++g_iwpa_key_rc_err;
        else
            g_iwpa_fw_keys |= 1U;
        dprintf(0, "iwm: iwpa key pairwise fw rc %d\n", rc);
    }
    if (g_iwpa_pend & IWPA_P_PTK_DATA) {
        rc = iwm_d32_ndis_try_locked(iwpa_ptk_fn, 0);
        if (rc == IWM_EBUSY) {
            ++g_iwpa_busy;
            return;
        }
        g_iwpa_pend &= (uint8_t)~IWPA_P_PTK_DATA;
        iwm_crypto_wipe(g_iwpa_tk, sizeof(g_iwpa_tk));
        if (rc == IWM_OK)
            ++g_ad.key_added;
        else
            ++g_ad.key_failed;
        g_ad.pairwise_key = g_data.ptk_valid;  /* encryption reads Enabled */
        dprintf(0, "iwm: iwpa key pairwise data rc %d ptk %u\n", rc,
                (unsigned)g_data.ptk_valid);
    }
    if ((g_iwpa_pend & IWPA_P_GTK_FW) && !g_sta.key_wait) {
        memset(&sk, 0, sizeof(sk));
        sk.pairwise = 0;
        sk.keyid = (uint8_t)(g_iwpa_gtk_idx & 3U);
        sk.keylen = 16;
        sk.mfp = (uint8_t)(IWM_PMF_KEY_FLAG && g_pmf_assoc);   /* d120 */
        memcpy(sk.key, g_iwpa_gtk, 16);
        rc = iwm_sta_set_key_async(&g_sta, &sk, 0);
        iwm_crypto_wipe(&sk, sizeof(sk));
        if (rc == IWM_EBUSY)
            return;
        g_iwpa_pend &= (uint8_t)~IWPA_P_GTK_FW;
        iwm_crypto_wipe(g_iwpa_gtk, sizeof(g_iwpa_gtk));
        if (rc == IWM_OK) {
            ++g_ad.key_added;
            g_iwpa_fw_keys |= (uint8_t)(2U << (g_iwpa_gtk_idx & 3U));
        } else {
            ++g_ad.key_failed;
            ++g_iwpa_key_rc_err;
        }
        dprintf(0, "iwm: iwpa key group id %u fw rc %d\n",
                (unsigned)g_iwpa_gtk_idx, rc);
        if (g_supp.state == IWM_SUPP_DONE)
            iwpa_log("keys");
    }
    if ((g_iwpa_pend & IWPA_P_IGTK_FW) && !g_sta.key_wait) {
        memset(&sk, 0, sizeof(sk));
        sk.keyid = g_iwpa_igtk_idx;
        sk.keylen = 16;
        sk.cipher = IWM_STA_KEY_CIPHER_CMAC;
        sk.mfp = 1;
        sk.rx_seq_valid = 1;
        memcpy(sk.key, g_iwpa_igtk_key, 16);
        memcpy(sk.rx_seq, g_iwpa_igtk_ipn, 6);
        rc = iwm_sta_set_key_async(&g_sta, &sk, 0);
        iwm_crypto_wipe(&sk, sizeof(sk));
        if (rc == IWM_EBUSY)
            return;
        g_iwpa_pend &= (uint8_t)~IWPA_P_IGTK_FW;
        iwm_crypto_wipe(g_iwpa_igtk_key, sizeof(g_iwpa_igtk_key));
        iwm_crypto_wipe(g_iwpa_igtk_ipn, sizeof(g_iwpa_igtk_ipn));
        if (rc == IWM_OK) {
            ++g_ad.key_added;
            g_iwpa_fw_keys |= (uint16_t)(1U << (1U + g_iwpa_igtk_idx));
        } else {
            ++g_ad.key_failed;
            ++g_iwpa_key_rc_err;
        }
        dprintf(0, "iwm: iwpa key igtk id %u fw rc %d\n",
                (unsigned)g_iwpa_igtk_idx, rc);
    }
    if ((g_iwpa_pend & IWPA_P_BIGTK_FW) && !g_sta.key_wait) {
        memset(&sk, 0, sizeof(sk));
        sk.keyid = g_iwpa_bigtk_idx;
        sk.keylen = 16;
        sk.cipher = IWM_STA_KEY_CIPHER_CMAC;
        sk.mfp = 1;
        sk.rx_seq_valid = 1;
        memcpy(sk.key, g_iwpa_bigtk_key, 16);
        memcpy(sk.rx_seq, g_iwpa_bigtk_ipn, 6);
        rc = iwm_sta_set_key_async(&g_sta, &sk, 0);
        iwm_crypto_wipe(&sk, sizeof(sk));
        if (rc == IWM_EBUSY)
            return;
        g_iwpa_pend &= (uint8_t)~IWPA_P_BIGTK_FW;
        iwm_crypto_wipe(g_iwpa_bigtk_key, sizeof(g_iwpa_bigtk_key));
        iwm_crypto_wipe(g_iwpa_bigtk_ipn, sizeof(g_iwpa_bigtk_ipn));
        if (rc == IWM_OK) {
            ++g_ad.key_added;
            g_iwpa_fw_keys |= (uint16_t)(1U << (1U + g_iwpa_bigtk_idx));
        } else {
            ++g_ad.key_failed;
            ++g_iwpa_key_rc_err;
        }
        dprintf(0, "iwm: iwpa key bigtk id %u fw rc %d\n",
                (unsigned)g_iwpa_bigtk_idx, rc);
    }
}

/* OID_IWM_IWPA_CONFIG / OID_IWM_IWPA_STATUS.  Returns 1 when handled. */
static int iwpa_oid(struct iwm_os2_ioctl *r, int *rc)
{
    ULONG oid = r->parameters[0];
    int set = r->function == GENMAC_WRAPPER_OID_SET;
    uint8_t *d = (uint8_t *)r->data;
    ULONG room = r->data_length;
    ULONG v[20];
    unsigned i, nv;

    if (oid != OID_IWM_IWPA_CONFIG && oid != OID_IWM_IWPA_STATUS &&
        oid != OID_IWM_IWPA_CONFIG2)
        return 0;
    r->parameters[2] = 0;
    r->parameters[3] = 0;
    r->data_actual = 0;
    *rc = IWM_OK;
    if (set != (oid != OID_IWM_IWPA_STATUS)) {
        r->parameters[3] = IWM_NDIS_STATUS_NOT_SUPPORTED;
        *rc = IWM_ENOTSUP;
        return 1;
    }
    if (oid == OID_IWM_IWPA_STATUS) {
        if (!d || room < IWM_IWPA_STATUS_LEN) {
            r->parameters[2] = IWM_IWPA_STATUS_LEN;
            r->parameters[3] = IWM_NDIS_STATUS_INVALID_DATA;
            *rc = IWM_EINVAL;
            return 1;
        }
        v[0] = IWM_IWPA_VERSION;
        v[1] = g_supp.enabled;
        v[2] = g_supp.state;
        v[3] = g_supp.last_err;
        v[4] = g_supp.rx_m1;
        v[5] = g_supp.tx_m2;
        v[6] = g_supp.rx_m3;
        v[7] = g_supp.tx_m4;
        v[8] = g_supp.rx_g1;
        v[9] = g_supp.tx_g2;
        v[10] = g_supp.ptk_installs;
        v[11] = g_supp.gtk_installs;
        v[12] = g_supp.failures;
        v[13] = g_sta.key_acked;
        v[14] = g_sta.key_rejected + g_sta.key_lost + g_iwpa_key_rc_err;
        v[15] = (g_iwpa_on ? IWM_IWPA_S_ACTIVE : 0UL) |
                (g_iwpa_on && g_data.ptk_valid ? IWM_IWPA_S_PTK_IN_USE : 0UL) |
                (g_iwpa_pend ? IWM_IWPA_S_PENDING : 0UL) |
                (g_ap_lost_now ? IWM_IWPA_S_LINK_LOST : 0UL);
        v[16] = g_ap_lost_info;
        v[17] = g_ap_lost_count;
        v[18] = g_supp.akm_sae ?
                ((ULONG)g_sae.state | ((ULONG)g_sae.last_err << 8) | (1UL << 16)) :
                0UL;
        v[19] = g_sae.status;
        nv = room >= IWM_IWPA_STATUS_LEN3 ? 20U :
             room >= IWM_IWPA_STATUS_LEN2 ? 18U : 16U;   /* d112, d115 */
        for (i = 0; i < nv; ++i) {
            d[4U * i] = (uint8_t)v[i];
            d[4U * i + 1U] = (uint8_t)(v[i] >> 8);
            d[4U * i + 2U] = (uint8_t)(v[i] >> 16);
            d[4U * i + 3U] = (uint8_t)(v[i] >> 24);
        }
        r->parameters[2] = 4UL * nv;
        r->data_actual = 4UL * nv;
        return 1;
    }
    if (oid == OID_IWM_IWPA_CONFIG2) {       /* d115: WPA3-Personal (SAE) */
        ULONG n, pl;
        if (!d || room < IWM_IWPA_CFG2_LEN ||
            iwm_get_le32(d) != IWM_IWPA_VERSION2) {
            r->parameters[2] = IWM_IWPA_CFG2_LEN;
            r->parameters[3] = IWM_NDIS_STATUS_INVALID_DATA;
            *rc = IWM_EINVAL;
            return 1;
        }
        iwpa_mix_tsc();
        iwm_supp_mix(&g_supp, d + 176, 32U);
        iwm_sae_mix(&g_sae, d + 176, 32U);
        iwm_sae_mix(&g_sae, &g_isr_drains, sizeof(g_isr_drains));
        if (iwm_get_le32(d + 4) & IWM_IWPA_F_ENABLE) {
            n = iwm_get_le32(d + 8);
            pl = iwm_get_le32(d + 44);
#if IWM_PMKSA
            /* d148: XWLAN sends the configuration with every connect; the
             * cached PMKs stay unless the SSID or password changes */
            if (!g_sae.enabled || g_sae.ssid_len != n || g_sae.pwd_len != pl ||
                n > 32UL || pl > IWM_SAE_PWD_MAX ||
                memcmp(g_sae.ssid, d + 12, (unsigned)n) != 0 ||
                memcmp(g_sae.pwd, d + 48, (unsigned)pl) != 0)
                iwm_pmksa_flush(&g_pmksa);
#endif
            if (n < 1UL || n > 32UL || pl < 1UL || pl > IWM_SAE_PWD_MAX ||
                iwm_sae_configure(&g_sae, d + 12, (unsigned)n, d + 48,
                                  (unsigned)pl) != IWM_OK ||
                iwm_supp_configure_sae(&g_supp, d + 12, (unsigned)n) != IWM_OK) {
                (void)iwm_sae_configure(&g_sae, 0, 0, 0, 0);
                r->parameters[3] = IWM_NDIS_STATUS_INVALID_DATA;
                *rc = IWM_EINVAL;
                return 1;
            }
            g_ap_lost_now = 0;
            if (g_eapol_on) {             /* WPA_SUPPLICANT.EXE path off */
                g_eapol_on = 0;
                g_eapolq_count = 0;
            }
            dprintf(0, "iwm: iwpa config on WPA3 (SAE) ssid len %lu password len %lu (802.1X queue off)\n",
                    n, pl);
        } else {
            (void)iwm_sae_configure(&g_sae, 0, 0, 0, 0);
            (void)iwm_supp_configure(&g_supp, 0, 0, 0);
            iwm_pmksa_flush(&g_pmksa);   /* d148 */
            dprintf(0, "iwm: iwpa config off\n");
        }
        r->parameters[2] = IWM_IWPA_CFG2_LEN;
        return 1;
    }
    if (!d || room < IWM_IWPA_CFG_LEN ||
        iwm_get_le32(d) != IWM_IWPA_VERSION) {
        r->parameters[2] = IWM_IWPA_CFG_LEN;
        r->parameters[3] = IWM_NDIS_STATUS_INVALID_DATA;
        *rc = IWM_EINVAL;
        return 1;
    }
    iwpa_mix_tsc();
    iwm_supp_mix(&g_supp, d + 76, 32U);
    if (iwm_get_le32(d + 4) & IWM_IWPA_F_ENABLE) {
        ULONG n = iwm_get_le32(d + 8);
        if (n < 1UL || n > 32UL ||
            iwm_supp_configure(&g_supp, d + 12, (unsigned)n, d + 44) != IWM_OK) {
            r->parameters[3] = IWM_NDIS_STATUS_INVALID_DATA;
            *rc = IWM_EINVAL;
            return 1;
        }
        (void)iwm_sae_configure(&g_sae, 0, 0, 0, 0);   /* d115: not both */
        iwm_pmksa_flush(&g_pmksa);       /* d148 */
        g_ap_lost_now = 0;                /* d112: a new connect */
        if (g_eapol_on) {                 /* WPA_SUPPLICANT.EXE path off */
            g_eapol_on = 0;
            g_eapolq_count = 0;
        }
        dprintf(0, "iwm: iwpa config on ssid len %lu (802.1X queue off)\n", n);
    } else {
        (void)iwm_supp_configure(&g_supp, 0, 0, 0);
        (void)iwm_sae_configure(&g_sae, 0, 0, 0, 0);
        iwm_pmksa_flush(&g_pmksa);       /* d148 */
        dprintf(0, "iwm: iwpa config off\n");
    }
    r->parameters[2] = IWM_IWPA_CFG_LEN;
    return 1;
}

/* d114: the handshake reply held back while the station came up. */
static void iwpa_flush_txq(void)
{
#if IWM_EAPOL_MGMTQ
    int rc;
    if (!(g_iwpa_pend & IWPA_P_TXQ))
        return;
    g_iwpa_pend &= (uint8_t)~IWPA_P_TXQ;
    if (!g_iwpa_on)
        return;
    rc = eapol_tx_mgmtq(g_iwpa_eth, g_iwpa_eth_len);
    if (rc == IWM_OK)
        ++g_iwpa_tx_plain;
    else
        ++g_iwpa_tx_err;
    dprintf(0, "iwm: iwpa deferred reply sent rc %d\n", rc);
#endif
}

/* d137: the AP's HT/VHT capabilities and VHT operation as the association
 * response gave them, and what this association chose, in the default
 * (IWM_DIAG=0) build too.  ie_log() decodes HT only and only with
 * IWM_DIAG=1; the rate table alone does not show why a width, a stream
 * count or short GI was left out. */
static void link_caps_log(const uint8_t *p, unsigned n)
{
    unsigned pos = 0, htcap = 0, ampdu = 0, ht = 0, cap = 0, op = 0;
    ULONG vcap = 0;
    unsigned rxmcs = 0, txmcs = 0, vw = 0, c0 = 0, c1 = 0;
    while (pos + 2U <= n) {
        unsigned id = p[pos], l = p[pos + 1U];
        const uint8_t *v = p + pos + 2U;
        if (pos + 2U + l > n)
            break;
        if (id == 45U && l >= 3U) {
            ht = 1;
            htcap = iwm_get_le16(v);
            ampdu = v[2];
        } else if (id == 191U && l >= 12U) {
            cap = 1;
            vcap = (ULONG)iwm_get_le32(v);
            rxmcs = iwm_get_le16(v + 4);
            txmcs = iwm_get_le16(v + 8);
        } else if (id == 192U && l >= 3U) {
            op = 1;
            vw = v[0];
            c0 = v[1];
            c1 = v[2];
        }
        pos += 2U + l;
    }
    dprintf(0,
        "iwm: link ap ht %u cap %04x sgi20 %u sgi40 %u ampdu %02x | vhtcap %u %08lx widths %lu sgi80 %lu sgi160 %lu rxldpc %lu txstbc %lu ampdu-exp %lu rxmcs %04x txmcs %04x | vhtop %u width %u ccfs0 %u ccfs1 %u\n",
        ht, htcap, (htcap >> 5) & 1U, (htcap >> 6) & 1U, ampdu, cap, vcap,
        (vcap >> 2) & 3UL, (vcap >> 5) & 1UL, (vcap >> 6) & 1UL,
        (vcap >> 4) & 1UL, (vcap >> 7) & 1UL, (vcap >> 23) & 7UL,
        rxmcs, txmcs, op, vw, c0, c1);
    dprintf(0,
        "iwm: link use chan %u band5 %u width %u ctrlpos %u card width-max %u nss-max %u | lq ht %u vht %u mimo %u legacy-head %d max-width %d vht-sgi %d ht-sgi %d agg %u ampdu-exp %d\n",
        (unsigned)g_sta.channel, (unsigned)g_sta.band5,
        (unsigned)g_sta.channel_width, (unsigned)g_sta.ctrl_pos,
        (unsigned)g_sta.width_max, (unsigned)g_sta.nss_max,
        (unsigned)g_sta.lq_ht, (unsigned)g_sta.lq_vht,
        (unsigned)g_sta.lq_mimo, (int)IWM_LQ_LEGACY_HEAD,
        (int)IWM_LQ_MAX_WIDTH, (int)IWM_VHT_SGI, (int)IWM_HT_SGI,
        (unsigned)IWM_DATA_AGG, (int)g_sta.vht_ampdu);
}

/* d148: link supervision of the association that ends, and totals. */
static void roam_log(const char *why)
{
    dprintf(0,
        "iwm: roam %s mb %lu max %lu/%lu last %lu/%lu exp %lu rcv %lu short %lu | scans weak %lu bcn %lu roams %lu fail %lu nocand %lu lost %lu | ascan %lu fail %lu | pmksa add %lu hit %lu miss %lu rm %lu\n",
        why, (ULONG)g_roam.mb_notifs, (ULONG)g_roam.mb_max_rx,
        (ULONG)g_roam.mb_max, (ULONG)g_roam.mb_last_rx, (ULONG)g_roam.mb_last,
        (ULONG)g_roam.mb_expected, (ULONG)g_roam.mb_received,
        (ULONG)g_roam.mb_short, (ULONG)g_roam.scans_weak,
        (ULONG)g_roam.scans_bcn, (ULONG)g_roam.roams,
        (ULONG)g_roam.roam_fail, (ULONG)g_roam.no_cand, (ULONG)g_roam.lost,
        g_big->assoc_scans, g_big->assoc_scan_fail, (ULONG)g_pmksa.adds,
        (ULONG)g_pmksa.hits, (ULONG)g_pmksa.misses, (ULONG)g_pmksa.removed);
}

static void as_up(void *c, uint16_t aid)
{
    unsigned first = g_sta.log_n;
    int rc;
    (void)c;
    /* The data path accepts frames from here on, before the post-association
     * commands: a secured AP sends message 1 of the 4-way handshake within
     * milliseconds of the association response, and with the link set only
     * afterwards (about 20 commands later) it was dropped and had to be
     * retransmitted a second later. */
    g_phase = PH_ASSOC_UP;
    ba_start();
    g_txba_dialog = 0;
    g_txba_tries = 0;
    g_txba_wait = 0;
    g_txba_fw_pending = 0;
    g_txba_req = 0;
    g_txba_ok = 0;
    g_txba_reject = 0;
    iwm_data_link(&g_data, g_ad.mac, g_as_bss.bssid);
    iwm_data_set_band(&g_data, g_sta.band5);   /* d141: TX flags by band */
    g_txba_next = g_data.tx_ok + IWM_TX_BA_TRIGGER_FRAMES;
    iwm_data_set_secure(&g_data, g_as.sec_len != 0U);
    iwpa_link_up();                      /* d111: before message 1 can arrive */
    pmf_start(g_iwpa_on && g_supp.akm_sae);   /* d120: SAE = MFP required */
#if !IWM_PMF_TXBA
    if (g_pmf_assoc)
        g_txba_tries = IWM_TX_BA_MAX_TRIES;   /* d115: no TX block-ack: the
                                         AP drops unprotected robust action
                                         frames of a PMF station.  d120:
                                         they are protected now; d122: the
                                         transmit agreement is requested
                                         unless built with -dIWM_PMF_TXBA=0 */
#endif
    /* EAPOL at the lowest basic rate on antenna B, as Linux sends it before
     * the port is authorized (CCK 1M on 2.4 GHz APs with CCK basic rates). */
    g_data.eapol_rate = g_sta.rate_base ?
                        (g_sta.rate_base | IWM_RATE_ANT_B) :
                        IWM_DATA_EAPOL_RATE_DEF;
    /* d86: the data rate table, from the rates and HT capabilities in the
     * association response; sent once the association commands are done. */
    if (g_as_resp_len > 30U) {
        int n = iwm_sta_rates_from_assoc(&g_sta, g_as_resp + 30,
                                         g_as_resp_len - 30U, g_as.ht);
        dprintf(0,
            "iwm: lq table n %d ht %u vht %u width %u mimo %u rs %08lx %08lx %08lx %08lx %08lx %08lx %08lx %08lx\n",
            n, (unsigned)g_sta.lq_ht, (unsigned)g_sta.lq_vht,
            (unsigned)g_sta.channel_width, (unsigned)g_sta.lq_mimo,
            (ULONG)g_sta.lq[0], (ULONG)g_sta.lq[1], (ULONG)g_sta.lq[2],
            (ULONG)g_sta.lq[3], (ULONG)g_sta.lq[4], (ULONG)g_sta.lq[5],
            (ULONG)g_sta.lq[6], (ULONG)g_sta.lq[7]);
        dprintf(0,
            "iwm: lq table rs+8 %08lx %08lx %08lx %08lx %08lx %08lx %08lx %08lx\n",
            (ULONG)g_sta.lq[8], (ULONG)g_sta.lq[9], (ULONG)g_sta.lq[10],
            (ULONG)g_sta.lq[11], (ULONG)g_sta.lq[12], (ULONG)g_sta.lq[13],
            (ULONG)g_sta.lq[14], (ULONG)g_sta.lq[15]);
        link_caps_log(g_as_resp + 30, g_as_resp_len - 30U);   /* d137 */
    }
    rc = iwm_sta_up(&g_sta, aid);
    log_sta_cmds(first);
    dprintf(0, "iwm: assoc up aid %u sta rc %d phase %u\n", (unsigned)aid, rc,
            (unsigned)g_sta.phase);
    dprintf(0,
        "iwm: tsfsync valid %u beacons %lu dev %lu tsf %08lx%08lx dtimcnt %u dtimperiod %u bi %u\n",
        (unsigned)g_sta.sync_valid, (ULONG)g_sta.sync_count,
        (ULONG)g_sta.sync_dev_ts, (ULONG)iwm_get_le32(g_sta.sync_tsf + 4),
        (ULONG)iwm_get_le32(g_sta.sync_tsf), (unsigned)g_sta.dtim_count,
        (unsigned)g_sta.dtim_period, (unsigned)g_sta.beacon_int);
    dprintf(0, "iwm: rate base %08lx (0 = replayed OFDM 9M table)\n",
            (ULONG)g_sta.rate_base);
    if (rc == IWM_OK) {
        iwpa_flush_txq();                /* d114 */
        iwm_genmac_link_up(&g_ad, g_as_bss.bssid, g_as_bss.rssi_dbm);
        /* d119: band and TX rate for OID_802_11_NETWORK_TYPE_IN_USE and
         * OID_GEN_LINK_SPEED (XWLAN tooltip "x MBit"); was 0 and OFDM24. */
        iwm_genmac_link_info(&g_ad, g_as_bss.network_type,
                             iwm_sta_tx_rate_kbps(&g_sta));
        /* OID_802_11_ASSOCIATION_INFORMATION: what the request announced and
         * what the response said (the supplicant repeats the element in
         * message 2). */
        iwm_genmac_set_assoc_info(&g_ad, g_as.req_cap, IWM_ASSOC_LISTEN_INTERVAL,
                                  g_as_bss.bssid, g_as.sec, g_as.sec_len,
                                  g_as_resp_len >= 26U ?
                                      iwm_get_le16(g_as_resp + 24) : 0U,
                                  0U, (uint16_t)(aid | 0xc000U));
        g_big->mb_logged = 0;                        /* d148 */
        iwm_roam_link_up(&g_roam, &g_roam_cfg, iwm_d32_ms());
    } else {
        (void)data_locked(data_unlink_fn, 0);   /* d116: before the waits */
        iwpa_link_down();                /* d111 */
    }
}

static void as_down(void *c)
{
    unsigned first = g_sta.log_n;
    (void)c;
    g_phase = PH_DEAUTH_SENT;
    crash_probe("down", 1);              /* deauth queued, nothing torn down */
    iwm_roam_link_down(&g_roam);         /* d148 */
    roam_log("down");
    if (g_data.secure)
        log_wpa("down");
    /* d116: stop the data path first.  iwpa_link_down() sends synchronous
     * key-removal commands; transmits on other processors kept going into
     * the station meanwhile. */
    (void)data_locked(data_unlink_fn, 0);
    iwpa_link_down();
    /* d77: data path and NDIS indications of the whole association (home,
     * l2n: 60+ frames decrypted, nothing showed what TCP/IP did with them) */
    log_data("down");
    ba_dump("down");
    dprintf(0,
        "iwm: txba req %lu ok %lu reject %lu active %u lq start %u updates %lu down %lu up %lu last %08lx\n",
        (ULONG)g_txba_req, (ULONG)g_txba_ok, (ULONG)g_txba_reject,
        (unsigned)g_sta.tx_ba_active, (unsigned)g_sta.lq_start,
        (ULONG)g_sta.lq_updates, (ULONG)g_sta.lq_down, (ULONG)g_sta.lq_up,
        (ULONG)g_sta.lq_last_rate);
    /* d98: BA notifications as the station layer took them */
    dprintf(0,
        "iwm: ba agg notifs %lu mpdus %lu acked %lu reclaimed %lu all-lost %lu partial %lu ampdu-exp %d | txq data sent %lu done %lu stale %lu late %lu window %u\n",
        (ULONG)g_sta.ba_notifs, (ULONG)g_sta.ba_mpdus, (ULONG)g_sta.ba_acked,
        (ULONG)g_sta.ba_reclaimed, (ULONG)g_sta.ba_all_lost,
        (ULONG)g_sta.ba_partial, (int)g_sta.vht_ampdu,
        (ULONG)iwm_tx_fq_get(&g_tx, IWM_TX_DATA_QUEUE)->sent,
        (ULONG)iwm_tx_fq_get(&g_tx, IWM_TX_DATA_QUEUE)->done,
        (ULONG)iwm_tx_fq_get(&g_tx, IWM_TX_DATA_QUEUE)->stale,
        (ULONG)iwm_tx_fq_get(&g_tx, IWM_TX_DATA_QUEUE)->late,
        (unsigned)IWM_TX_FRAME_WINDOW);
    dprintf(0,
        "iwm: ba reclaim hist 1 %lu 2-4 %lu 5-8 %lu 9-16 %lu 17-32 %lu 33-48 %lu 49-63 %lu 64+ %lu\n",
        (ULONG)g_sta.ba_reclaim_hist[0], (ULONG)g_sta.ba_reclaim_hist[1],
        (ULONG)g_sta.ba_reclaim_hist[2], (ULONG)g_sta.ba_reclaim_hist[3],
        (ULONG)g_sta.ba_reclaim_hist[4], (ULONG)g_sta.ba_reclaim_hist[5],
        (ULONG)g_sta.ba_reclaim_hist[6], (ULONG)g_sta.ba_reclaim_hist[7]);
    /* d100: rate adaptation totals and the last success ratio (percent,
     * -1 = none) of the first eight table entries; queued IOCTLs. */
    dprintf(0,
        "iwm: lq summary start %u decisions %lu updates %lu down %lu up %lu hold %lu miss %lu | sr %d %d %d %d %d %d %d %d | ioctl queued %lu yields %lu | lq async acked %lu lost %lu\n",
        (unsigned)g_sta.lq_start, (ULONG)g_sta.lq_decisions,
        (ULONG)g_sta.lq_updates, (ULONG)g_sta.lq_down, (ULONG)g_sta.lq_up,
        (ULONG)g_sta.lq_hold, (ULONG)g_sta.lq_attr_miss,
        (int)g_sta.lq_sr[0], (int)g_sta.lq_sr[1], (int)g_sta.lq_sr[2],
        (int)g_sta.lq_sr[3], (int)g_sta.lq_sr[4], (int)g_sta.lq_sr[5],
        (int)g_sta.lq_sr[6], (int)g_sta.lq_sr[7],
        g_ioctl_queued, g_ioctl_queue_yields, (ULONG)g_sta.lq_acked,
        (ULONG)g_sta.lq_lost);
    /* d122: how the firmware reports single-frame TX rates (see
     * lq_single()), and the ratios of the rest of the table */
    dprintf(0,
        "iwm: lq single final %lu initial %lu clean %lu other %lu retries %lu jump %lu | sr8 %d %d %d %d %d %d %d %d\n",
        (ULONG)g_sta.lq_sf_final, (ULONG)g_sta.lq_sf_initial,
        (ULONG)g_sta.lq_sf_clean, (ULONG)g_sta.lq_sf_other,
        (ULONG)g_sta.lq_sf_retries, (ULONG)g_sta.lq_jump,
        (int)g_sta.lq_sr[8], (int)g_sta.lq_sr[9], (int)g_sta.lq_sr[10],
        (int)g_sta.lq_sr[11], (int)g_sta.lq_sr[12], (int)g_sta.lq_sr[13],
        (int)g_sta.lq_sr[14], (int)g_sta.lq_sr[15]);
    lq_probe_log("down");                               /* d138 */
    rate_hist_log("tx", "down", &g_sta.tx_rates);       /* d137 */
    rate_hist_log("rx", "down", &g_data.rx_rates);
    g_txba_wait = 0;
    g_txba_fw_pending = 0;
    g_phase = PH_TEARDOWN;
    iwm_sta_teardown(&g_sta);
    log_sta_cmds(first);
    iwm_genmac_link_down(&g_ad);
    dprintf(0, "iwm: assoc down\n");
}

/* OID_802_11_ADD_KEY / OID_802_11_REMOVE_KEY (WPA_SUPPLICANT.EXE after the
 * 4-way handshake): the key goes into the firmware station table with
 * ADD_STA_KEY and, for the pairwise key, into the data path, which then
 * encrypts every frame.  The group key is used by the firmware alone (receive
 * only).  Runs in the IOCTL, after the OID handler has parsed the request.
 * The key bytes are never logged. */
static void run_key_request(uint32_t *ndis_status)
{
    struct iwm_key_req *k = &g_ad.key_req;
    struct iwm_sta_key sk;
    uint32_t st = 0;
    int rc = IWM_OK, bcast, zero, i;
    const char *what;
    g_phase = PH_KEY;
    k->pending = 0;
    memset(&sk, 0, sizeof(sk));
    sk.pairwise = k->pairwise;
    sk.keyid = k->pairwise ? 0U : (uint8_t)(k->index & 3U);
    sk.keylen = k->keylen;
    memcpy(sk.key, k->key, sizeof(sk.key));
    bcast = zero = 1;
    for (i = 0; i < 6; ++i) {
        if (k->bssid[i] != 0xffU)
            bcast = 0;
        if (k->bssid[i] != 0U)
            zero = 0;
    }
    what = k->remove ? (k->pairwise ? "remove pairwise" : "remove group")
                     : (k->pairwise ? "add pairwise" : "add group");
    if (g_as.state != IWM_AS_UP || !sta_is_up()) {
        if (k->remove) {                       /* nothing left to remove */
            (void)data_locked(data_clear_ptk_fn, 0);   /* d116 */
            rc = IWM_OK;
        } else {
            rc = IWM_ESTATE;
            *ndis_status = IWM_NDIS_STATUS_ADAPTER_NOT_READY;
        }
    } else if (!bcast && !zero &&
               memcmp(k->bssid, g_as_bss.bssid, 6) != 0) {
        rc = IWM_EINVAL;                       /* a key for another AP */
        *ndis_status = IWM_NDIS_STATUS_INVALID_DATA;
    } else {
        rc = iwm_sta_set_key(&g_sta, &sk, k->remove, &st);
        if (rc == IWM_OK && !k->remove && k->pairwise)
            rc = data_locked(data_set_ptk_fn, sk.key);      /* d116 */
        if (rc == IWM_OK && k->remove && k->pairwise)
            (void)data_locked(data_clear_ptk_fn, 0);        /* d116 */
        if (rc != IWM_OK)
            *ndis_status = IWM_NDIS_STATUS_FAILURE;
    }
    if (rc == IWM_OK) {
        if (k->remove)
            ++g_ad.key_removed;
        else
            ++g_ad.key_added;
    } else {
        ++g_ad.key_failed;
    }
    g_ad.pairwise_key = g_data.ptk_valid;   /* encryption status reads Enabled */
    dprintf(0,
        "iwm: key %s idx %u len %u tx %u rsc %u bss %02x%02x%02x%02x%02x%02x rc %d st %08lx\n",
        what, (unsigned)k->index, (unsigned)k->keylen, (unsigned)k->tx,
        (unsigned)k->rsc_valid, k->bssid[0], k->bssid[1], k->bssid[2],
        k->bssid[3], k->bssid[4], k->bssid[5], rc, (ULONG)st);
    log_wpa("key");
    memset(&sk, 0, sizeof(sk));
    memset(k->key, 0, sizeof(k->key));
}

static const struct iwm_assoc_ops g_as_ops = {
    as_prepare, as_tx_mgmt, as_up, as_down
};

/* Raw TX responses of the frames sent (layout not yet decoded). */
static void log_txresp(void)
{
    static char line[IWM_STA_TXRESP_BYTES * 2U + IWM_STA_TXRESP_BYTES / 4U + 1U];
    unsigned i, j;
    char *o;
    for (i = 0; i < g_sta.txresp_n; ++i) {
        o = line;
        for (j = 0; j < IWM_STA_TXRESP_BYTES; ++j) {
            if (j && (j & 3U) == 0U)
                *o++ = ' ';
            o = put_hex(o, (unsigned long)g_sta.txresp[i][j], 2);
        }
        *o = 0;
        dprintf(0, "iwm: txresp %u seq %04x len %u %s\n", i,
                (unsigned)g_sta.txresp_seq[i], (unsigned)g_sta.txresp_len[i],
                line);
    }
}

/* Every received 802.11 frame, from the RX notification path. */
static void as_mgmt_rx(void *c, const uint8_t *f, uint32_t n)
{
    static const uint8_t bc[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    int pmf_plain = 0;
    (void)c;
    if (g_as.state == IWM_AS_UP && n >= 24U && f[0] == 0x80U &&
        g_pmf_beacon_assoc && g_pmf_bigtk.valid && !g_mgmt_beacon_ok)
        return;
    if (g_as.state != IWM_AS_IDLE)
        rxdiag_frame(f, n, g_as_bss.bssid, g_as.aid, g_as.state == IWM_AS_UP);
    if (g_as.state == IWM_AS_AUTH || g_as.state == IWM_AS_ASSOC) {
        if (f[0] == IWM_FC0_ASSOC_RESP && n >= 30U && g_as_resp_len == 0 &&
            memcmp(f + 16, g_as_bss.bssid, 6) == 0) {
            g_as_resp_len = n < sizeof(g_as_resp) ? (unsigned)n
                                                  : (unsigned)sizeof(g_as_resp);
            memcpy(g_as_resp, f, g_as_resp_len);
        }
        iwm_assoc_rx(&g_as, f, (uint16_t)(n > 0xffffUL ? 0xffffUL : n),
                     (uint32_t)g_as_ms);
        return;
    }
    /* d120: a protected action frame continues as its plaintext copy; an
     * unprotected block-ack one is dropped while MFP is in use. */
    if (g_as.state == IWM_AS_UP && n >= 26U && f[0] == IWM_FC0_ACTION) {
        if (f[1] & IWM_FC1_PROTECTED) {
            uint16_t pl = pmf_rx_unprotect(f, n);
            if (!pl)
                return;
            f = g_pmf_rx;
            n = pl;
            pmf_plain = 1;
        } else if (g_pmf_assoc && f[24] == IWM_80211_CAT_BLOCK_ACK) {
            ++g_pmf_unprot_drop;
            return;
        }
    }
    /* SA Query is a robust action.  Reply to a protected request with the
     * same transaction id; a matching protected response proves that the AP
     * still holds this association and cancels a spoofed cleartext teardown. */
    if (g_as.state == IWM_AS_UP && n >= 28U && f[0] == IWM_FC0_ACTION &&
        f[24] == IWM_80211_CAT_SA_QUERY &&
        memcmp(f + 4, g_ad.mac, 6) == 0 &&
        memcmp(f + 10, g_as_bss.bssid, 6) == 0) {
        if (!pmf_plain) {
            ++g_pmf_unprot_drop;
            return;
        }
        if (f[25] == IWM_80211_SA_QUERY_REQ) {
            ++g_sa_query_req_rx;
            (void)sa_query_send(IWM_80211_SA_QUERY_RESP, f + 26);
        } else if (f[25] == IWM_80211_SA_QUERY_RESP) {
            ++g_sa_query_resp_rx;
            if (g_sa_query_pending &&
                memcmp(f + 26, g_sa_query_trans, 2) == 0)
                g_sa_query_pending = 0;
        }
        return;
    }
    /* d88 transmit BA: an accepted ADDBA response is followed by Linux's
     * ADD_STA QUEUES|TID_DISABLE_TX update.  The command is asynchronous; its
     * notification marks the session active in os2_notif(). */
    if (g_as.state == IWM_AS_UP && g_txba_wait && n >= 33U &&
        f[0] == IWM_FC0_ACTION) {
        uint16_t status = 0, window = 0, timeout = 0;
        int trc = iwm_assoc_parse_addba_response(&g_as, f,
                  (uint16_t)(n > 0xffffUL ? 0xffffUL : n), g_txba_dialog,
                  IWM_DATA_TID, &status, &window, &timeout);
        if (trc == IWM_OK) {
            g_txba_wait = 0;
            if (status == IWM_80211_STATUS_SUCCESS && window) {
                trc = iwm_sta_tx_ba_start(&g_sta, IWM_DATA_TID);
                if (trc == IWM_OK)
                    g_txba_fw_pending = 1;
                else
                    ++g_txba_reject;
            } else {
                ++g_txba_reject;
            }
            dprintf(0,
                "iwm: txba response tid %u dialog %u status %u win %u timeout %u rc %d\n",
                (unsigned)IWM_DATA_TID, (unsigned)g_txba_dialog,
                (unsigned)status, (unsigned)window, (unsigned)timeout, trc);
        }
    }
    /* d87: reserve a host reorder session, then queue Linux's ADD_STA receive-
     * BA update without waiting inside the RX callback.  Its notification
     * above sends the success response only after firmware accepted the
     * session.  Unsupported or resource-exhausted requests are declined. */
    if (g_as.state == IWM_AS_UP && n >= 33U && f[0] == IWM_FC0_ACTION) {
        static uint8_t addba[48];   /* static: see W112 note */
        static struct iwm_addba ba;
        uint16_t l = iwm_assoc_build_addba_response(&g_as, f,
                         (uint16_t)(n > 0xffffUL ? 0xffffUL : n),
                         IWM_80211_STATUS_SUCCESS, addba, sizeof(addba), &ba);
        if (l) {
            int brc;
            unsigned why;
            uint8_t evict;
            uint16_t win = ba.window;
            ++g_addba_req;
            if (ba.tid < 8U)
                ++g_addba_tid_req[ba.tid];
#if IWM_ADDBA_CLAMP
            /* d138: answer with the buffer size used (bits 6-15 of the
             * parameter set copied from the request, bytes 29-30) */
            if (ba.immediate && ba.tid < 8U &&
                (!win || win > IWM_DATA_BA_WINDOW_MAX)) {
                uint16_t ps = (uint16_t)(iwm_get_le16(addba + 29) & 0x003fU);
                win = IWM_DATA_BA_WINDOW_MAX;
                ps = (uint16_t)(ps | (uint16_t)(win << 6));
                addba[29] = (uint8_t)ps;
                addba[30] = (uint8_t)(ps >> 8);
                ++g_addba_clamped;
            }
#endif
            why = !ba.immediate ? IWM_ABR_POLICY :
                  ba.tid >= 8U ? IWM_ABR_TID :
                  !win ? IWM_ABR_WIN0 :
                  win > IWM_DATA_BA_WINDOW_MAX ? IWM_ABR_WINBIG :
                  g_addba_pending ? IWM_ABR_BUSY : IWM_ABR_WAIT;
            brc = why != IWM_ABR_WAIT ? IWM_ENOTSUP :
                  iwm_data_ba_start(&g_data, ba.tid, ba.ssn, win);
            evict = 0;
            if (why == IWM_ABR_WAIT && brc == IWM_EBUSY) {
                /* d140: every session in use.  Give up the one idle
                 * longest (at least IWM_DATA_BA_IDLE_US): host state, the
                 * firmware's agreement, and a DELBA so the AP stops using
                 * it, then take its slot. */
                uint8_t old = 0;
                if (iwm_data_ba_idlest(&g_data, IWM_DATA_BA_IDLE_US, &old) ==
                    IWM_OK) {
                    static uint8_t delba[32];   /* static: see W112 note */
                    uint16_t dl;
                    iwm_data_ba_stop(&g_data, old);
                    (void)iwm_sta_rx_ba_remove(&g_sta, old);
                    dl = iwm_assoc_build_delba(&g_as, old, 0,
                             IWM_80211_REASON_QSTA_TIMEOUT, delba,
                             sizeof(delba));
                    g_big->abd.evict_rc = dl ? pmf_mgmt_send(delba, dl) :
                                               IWM_EINVAL;
                    ++g_big->abd.evicted;
                    evict = (uint8_t)(old + 1U);
                    brc = iwm_data_ba_start(&g_data, ba.tid, ba.ssn, win);
                } else {
                    ++g_big->abd.evict_busy;
                }
            }
            if (why == IWM_ABR_WAIT && brc != IWM_OK)
                why = brc == IWM_EBUSY ? IWM_ABR_SLOTS : IWM_ABR_DATA;
            if (brc == IWM_OK) {
                memcpy(g_addba_frame, addba, l);
                g_addba_len = l;
                g_addba = ba;
                g_addba.window = win;
                brc = iwm_sta_rx_ba_start(&g_sta, ba.tid, ba.ssn, win);
                if (brc == IWM_OK) {
                    g_addba_pending = 1;
                } else {
                    iwm_data_ba_stop(&g_data, ba.tid);
                    why = IWM_ABR_STA;
                }
            }
            if (g_addba_log_n < IWM_ADDBA_LOG) {     /* d138 */
                struct iwm_addba_rec *r = &g_addba_log[g_addba_log_n];
                r->tid = ba.tid;
                r->dialog = ba.dialog;
                r->why = (uint8_t)why;
                r->amsdu = ba.amsdu;
                r->win = ba.window;
                r->use = win;
                r->timeout = ba.timeout;
                r->ssn = ba.ssn;
                r->fw = 0;
                r->evict = evict;
                if (brc == IWM_OK)
                    g_big->abd.cur = g_addba_log_n + 1U;
                ++g_addba_log_n;
            }
            if (brc != IWM_OK) {
                addba[27] = (uint8_t)IWM_80211_STATUS_REQUEST_DECLINED;
                addba[28] = 0;
                g_addba_rc = pmf_mgmt_send(addba, l);       /* d120 */
                ++g_addba_declined;
                ++g_addba_why[why];
            }
        }
    }
    /* DELBA has no response.  Stop host reordering immediately; station
     * teardown (or a later ADDBA) replaces the corresponding firmware state. */
    if (g_as.state == IWM_AS_UP && n >= 30U && f[0] == IWM_FC0_ACTION &&
        !(f[1] & IWM_FC1_PROTECTED) && f[24] == IWM_80211_CAT_BLOCK_ACK &&
        f[25] == IWM_80211_BA_DELBA && memcmp(f + 4, g_ad.mac, 6) == 0 &&
        memcmp(f + 10, g_as_bss.bssid, 6) == 0 &&
        memcmp(f + 16, g_as_bss.bssid, 6) == 0) {
        uint8_t tid = (uint8_t)((iwm_get_le16(f + 26) >> 12) & 0x0fU);
        iwm_data_ba_stop(&g_data, tid);
        ++g_delba;
        dprintf(0, "iwm: delba tid %u reason %u\n", (unsigned)tid,
                (unsigned)iwm_get_le16(f + 28));
    }
    /* While associated, a deauthentication or disassociation from the AP is
     * only recorded here: the teardown sends firmware commands and waits,
     * which must not run inside an RX drain (interrupt or IOCTL).  It is
     * handled at the next IOCTL by handle_deauth(). */
    if (g_as.state == IWM_AS_UP && n >= 26U &&
        (f[0] == IWM_FC0_DEAUTH || f[0] == IWM_FC0_DISASSOC) &&
        memcmp(f + 10, g_as_bss.bssid, 6) == 0 &&
        (memcmp(f + 4, g_ad.mac, 6) == 0 || memcmp(f + 4, bc, 6) == 0)) {
        ++g_deauth_frames;
        if (g_pmf_assoc && !(f[1] & IWM_FC1_PROTECTED)) {
            if (memcmp(f + 4, bc, 6) == 0) {
                /* A group-addressed robust frame is valid only with a fresh,
                 * correct IGTK MMIE. */
                if (!g_pmf_igtk.valid || !pmf_bip_accept(f, n, 0)) {
                    ++g_pmf_unprot_drop;
                    return;
                }
            } else {
                /* A clear unicast frame may be forged: do not tear down until
                 * the protected SA Query times out. */
                ++g_pmf_unprot_drop;
                sa_query_start(f[0], (uint16_t)(f[24] | (f[25] << 8)));
                return;
            }
        }
        if ((f[1] & IWM_FC1_PROTECTED) || memcmp(f + 4, bc, 6) == 0)
            g_sa_query_pending = 0;
        if (!g_deauth_pending) {          /* d112: keep the first */
            g_deauth_fc = f[0];
            if (f[1] & IWM_FC1_PROTECTED) {
                /* d115: a protected one (PMF) has its reason encrypted.
                 * d126: unprotect it with the pairwise key, as the protected
                 * action frames above (firmware-decrypted or software CCMP,
                 * same replay counter).  The teardown is unchanged: a frame
                 * that cannot be unprotected still ends the association,
                 * only its reason stays unknown (65535).  Unicast only: a
                 * broadcast deauth under MFP uses BIP, not CCMP, and has
                 * Protected clear. */
                ULONG fw0 = g_pmf_rx_fw, sw0 = g_pmf_rx_sw;
                uint16_t pl = memcmp(f + 4, g_ad.mac, 6) == 0 ?
                              pmf_rx_unprotect(f, n) : 0;
                if (pl >= 26U) {
                    g_deauth_reason = (uint16_t)(g_pmf_rx[24] |
                                                 (g_pmf_rx[25] << 8));
                    g_deauth_prot = (uint8_t)(g_pmf_rx_fw != fw0 ? 1U :
                                              g_pmf_rx_sw != sw0 ? 2U : 3U);
                } else {
                    g_deauth_reason = 0xffffU;
                    g_deauth_prot = 3;
                }
                iwm_crypto_wipe(g_pmf_rx, sizeof(g_pmf_rx));
            } else {
                g_deauth_reason = (uint16_t)(f[24] | (f[25] << 8));
                g_deauth_prot = (uint8_t)(g_pmf_assoc &&
                                  memcmp(f + 4, bc, 6) == 0 ? 4U : 0U);
            }
            g_deauth_pending = 1;
        }
    }
}

static void handle_deauth(void)
{
    unsigned first = g_sta.log_n;
    if (g_sa_query_pending)
        sa_query_task();
    if (!g_deauth_pending)
        return;
    g_deauth_pending = 0;
    if (g_as.state != IWM_AS_UP)
        return;
    ++g_ap_lost_count;
    /* d114: bits 24-27 the supplicant state when the AP ended it (2 =
     * message 2 sent, message 3 never came: with reason 15 almost always a
     * wrong passphrase; a real AP does not send message 3 then, so the
     * supplicant itself never sees a MIC failure). */
    g_ap_lost_info = ((ULONG)(g_iwpa_on ? (g_supp.state & 0x0fU) : 0U) << 24) |
                     ((ULONG)g_deauth_fc << 16) | g_deauth_reason;
    g_ap_lost_now = 1;
    dprintf(0, "iwm: assoc lost: AP sent %s reason %u %s (first of %lu, %lu sends refused since)\n",
            g_deauth_fc == IWM_FC0_DEAUTH ? "deauth" : "disassoc",
            (unsigned)g_deauth_reason,
            g_deauth_prot == 1U ? "protected/fw" :
            g_deauth_prot == 2U ? "protected/sw" :
            g_deauth_prot == 3U ? "protected/undecrypted" :
            g_deauth_prot == 4U ? "bip/igtk" :
            g_deauth_prot == 5U ? "clear/sa-query-timeout" : "clear",
            g_deauth_frames, g_tx_after_lost);
    g_deauth_frames = 0;
    g_tx_after_lost = 0;
    iwm_roam_link_down(&g_roam);         /* d148 */
    roam_log("lost");
    if (g_data.secure)
        log_wpa("lost");
    /* d116: g_deauth_pending is clear again, so the data path must be down
     * before the synchronous key removal in iwpa_link_down(); otherwise
     * every processor transmits to the AP that just left until it ends. */
    (void)data_locked(data_unlink_fn, 0);
    iwpa_link_down();
    dprintf(0,
        "iwm: txba lost req %lu ok %lu reject %lu active %u lq start %u updates %lu\n",
        (ULONG)g_txba_req, (ULONG)g_txba_ok, (ULONG)g_txba_reject,
        (unsigned)g_sta.tx_ba_active, (unsigned)g_sta.lq_start,
        (ULONG)g_sta.lq_updates);
    g_txba_wait = 0;
    g_txba_fw_pending = 0;
    g_as.state = IWM_AS_FAILED;
    g_as.fail = IWM_AF_DEAUTH;
    g_as.status = g_deauth_reason;
    iwm_sta_teardown(&g_sta);
    log_sta_cmds(first);
    iwm_genmac_link_down(&g_ad);
    log_data("lost");
    ba_dump("lost");
}

/* d86: the driver's own DHCP/data probe and the xtest suite (d24-d83)
 * were removed; the OS/2 stack's DHCP has worked since d82. */

/* w14: three of four association attempts ended in an authentication
 * timeout (fail 6, three requests, the firmware acknowledged every one) while
 * w13 and the Linux capture needed up to three requests as well.  "ignored 31"
 * does not say what was ignored.  After a failed attempt: how many management
 * frames of the BSS arrived by subtype as count/to-us (11 = authentication, 12
 * = deauthentication, 5 = probe response, 8 = beacon), and the first of the
 * ones that are neither beacons nor probe responses with their first body
 * bytes (an authentication response carries algorithm, sequence, status). */
static void assoc_fail_report(void)
{
    static char line[120];   /* static: see W112 note */
    char *o = line;
    unsigned s, i;
    for (s = 0; s < 16U; ++s) {
        if (!g_own[0][s])
            continue;
        if (o != line)
            *o++ = ' ';
        o = put_dec(o, (long)s);
        *o++ = '=';
        o = put_dec(o, (long)g_own[0][s]);
        *o++ = '/';
        o = put_dec(o, (long)g_own_us[0][s]);
    }
    *o = 0;
    dprintf(0, "iwm: assocfail bss mgmt by subtype %s\n", line);
    for (i = 0; i < g_mgmtrx_n; ++i) {
        const struct iwm_mgmtrx *m = &g_mgmtrx[i];
        dprintf(0,
            "iwm: assocfail mgmtrx %u fc %02x%02x len %u da %02x:%02x:%02x:%02x:%02x:%02x body %02x%02x%02x%02x %02x%02x%02x%02x\n",
            i, (unsigned)m->fc0, (unsigned)m->fc1, (unsigned)m->len,
            m->a1[0], m->a1[1], m->a1[2], m->a1[3], m->a1[4], m->a1[5],
            m->body[0], m->body[1], m->body[2], m->body[3], m->body[4],
            m->body[5], m->body[6], m->body[7]);
    }
    if (g_mgmtrx_more)
        dprintf(0, "iwm: assocfail mgmtrx more %lu\n", g_mgmtrx_more);
}

/* Association is retried inside the driver when the AP does not answer
 * (authentication or association timeout): one xwlan "connect" ran four
 * attempts by hand before one worked.  Build with -dIWM_ASSOC_RETRIES=0 for the
 * old single attempt. */
#ifndef IWM_ASSOC_RETRIES
#define IWM_ASSOC_RETRIES 2U
#endif
#ifndef IWM_ASSOC_PAUSE_MS
#define IWM_ASSOC_PAUSE_MS 300UL
#endif
/* d135: an AP that requires management frame protection and still holds an
 * association for this MAC (the previous OS/2 session ended without a
 * protected deauthentication; our pre-deauthentication is unprotected and
 * such an AP must ignore it) refuses a new authentication with status 30
 * "rejected temporarily" while its SA Query to the old association runs.
 * refuse.log: SAE commit refused with status 30 after 1 ms, no Timeout
 * Interval element; the same connect a few seconds later succeeded.  The
 * association-response form of status 30 is waited out inside iwm_assoc.c
 * (d115 comeback); the authentication form fails the attempt, and is retried
 * here after IWM_ASSOC_BUSY_PAUSE_MS, longer than an SA Query (802.11 default
 * dot11AssociationSAQueryMaximumTimeout 1000 TU).  Separate from the timeout
 * retries above.  Build with -dIWM_ASSOC_BUSY_RETRIES=0 to leave it out. */
#ifndef IWM_ASSOC_BUSY_RETRIES
#define IWM_ASSOC_BUSY_RETRIES 3U
#endif
#ifndef IWM_ASSOC_BUSY_PAUSE_MS
#define IWM_ASSOC_BUSY_PAUSE_MS 2000UL
#endif

/* Nonzero when the failed attempt was an authentication refused with status
 * 30: SAE (the AP's status in g_sae) or open/PSK (in g_as.status). */
static int assoc_busy_refusal(void)
{
    if (g_as.fail == IWM_AF_SAE && g_as.sae &&
        g_sae.last_err == IWM_SAE_E_STATUS &&
        g_sae.status == IWM_80211_STATUS_TEMPORARY)
        return 1;
    if (g_as.fail == IWM_AF_AUTH_REFUSED &&
        g_as.status == IWM_80211_STATUS_TEMPORARY)
        return 1;
    return 0;
}

/* Management sequence numbers restart at 0 with every attempt; Linux's keep
 * counting for the life of the interface.  Kept here across attempts. */
static uint16_t g_as_seq_keep;

/* OID_802_11_SSID SET (or DISASSOCIATE) recorded an association request. */
static int assoc_attempts(void);

static void run_associate(void)
{
    static char name[33];   /* static: see W112 note */
    unsigned k;
    int rc;
    if (g_ad.assoc_request == 2) {
        g_ad.assoc_request = 0;
        g_phase = PH_DISC;
        crash_probe("disc", 1);          /* before the deauthentication */
        iwm_assoc_stop(&g_as);           /* deauthentication, then down() */
        iwm_sta_teardown(&g_sta);        /* not up: short teardown */
        iwm_genmac_link_down(&g_ad);
        dprintf(0, "iwm: assoc stopped\n");
        return;
    }
    g_ad.assoc_request = 0;
    if (g_ad.radio_off) {                /* d127: GenMAC refuses it; be sure */
        dprintf(0, "iwm: assoc request with the radio off, ignored\n");
        return;
    }
    g_phase = PH_ASSOC_START;
    if (g_as.state == IWM_AS_UP) {       /* new SSID while associated */
        iwm_assoc_stop(&g_as);
        dprintf(0, "iwm: assoc left previous BSS\n");
    }
    iwm_sta_teardown(&g_sta);
    for (k = 0; k < g_ad.ssid_length && k < 32U; ++k)
        name[k] = (g_ad.ssid[k] < 0x20 || g_ad.ssid[k] > 0x7e) ?
                  '?' : (char)g_ad.ssid[k];
    name[k] = 0;
    rc = iwm_assoc_select_range(&g_scan, g_ad.ssid, g_ad.ssid_length,
                               g_ad.req_bssid_valid ? g_ad.req_bssid : 0,
                               IWM_AS_MIN_KHZ, IWM_AS_MAX_KHZ, &g_as_bss);
    for (k = 0; rc != IWM_OK && k < IWM_AS_SCAN_RETRIES && !g_scan_busy; ++k) {
        int src;
        g_scan_busy = 1;
        src = iwm_rt_fw_scan(&g_rt);
        g_scan_busy = 0;
        log_scan_cache("assoc", src);
        if (src != IWM_OK)
            break;
        rc = iwm_assoc_select_range(&g_scan, g_ad.ssid, g_ad.ssid_length,
                                   g_ad.req_bssid_valid ? g_ad.req_bssid : 0,
                                   IWM_AS_MIN_KHZ, IWM_AS_MAX_KHZ, &g_as_bss);
    }
    if (rc != IWM_OK) {
        dprintf(0, "iwm: assoc select '%s' rc %d cache %u scans %u: no matching BSS\n",
                name, rc, (unsigned)g_scan.count, k);
        return;
    }
    dprintf(0,
        "iwm: assoc select '%s' bss %02x:%02x:%02x:%02x:%02x:%02x khz %lu rssi %ld priv %u ies %u of %u wmm %u ht %u\n",
        name, g_as_bss.bssid[0], g_as_bss.bssid[1], g_as_bss.bssid[2],
        g_as_bss.bssid[3], g_as_bss.bssid[4], g_as_bss.bssid[5],
        (ULONG)g_as_bss.ds_config_khz, (long)g_as_bss.rssi_dbm,
        (unsigned)g_as_bss.privacy, (unsigned)g_as_bss.ie_length,
        (unsigned)g_as_bss.ie_total, (unsigned)g_as_bss.wmm,
        (unsigned)g_as_bss.ht);
#if IWM_DIAG
    bssie_log();
#endif
    (void)assoc_attempts();
}

#if IWM_PMKSA
/* d148: an SAE association to a BSS with a cached PMKSA authenticates with
 * Open System and names the PMKID in the RSN element (IEEE 802.11-2020
 * 12.6.10.3, wpa_supplicant does the same); the 4-way handshake then uses the
 * cached PMK.  Call after wpa_prepare(). */
static void pmksa_prepare(void)
{
    const struct iwm_pmksa_entry *e;
    g_big->pmksa_on = 0;
    if (!g_as.sae)
        return;
    e = iwm_pmksa_find(&g_pmksa, g_as_bss.bssid, g_ad.ssid, g_ad.ssid_length,
                       iwm_d32_ms());
    if (!e || iwm_assoc_set_pmkid(&g_as, e->pmkid) != IWM_OK)
        return;
    memcpy(g_big->pmksa_pmk, e->pmk, sizeof(g_big->pmksa_pmk));
    g_big->pmksa_on = 1;
    g_as.sae = 0;                        /* Open System authentication */
    dprintf(0, "iwm: pmksa use: open auth, pmkid %02x%02x%02x%02x...\n",
            e->pmkid[0], e->pmkid[1], e->pmkid[2], e->pmkid[3]);
}
#endif

/* The attempts of one association to g_as_bss (run_associate(), d148 roam).
 * Returns 1 when the association is up. */
static int assoc_attempts(void)
{
    ULONG us, pause_ms;
    unsigned attempt, timeouts = 0, busy = 0;
    int rc;
    /* bounded: busy, timeout and PMKSA retries end it well before */
    for (attempt = 0; attempt < 16U; ++attempt) {
        iwm_assoc_init(&g_as, &g_ad, &g_as_ops, 0);
        g_as.seq = g_as_seq_keep;
        g_as.ht = IWM_HT;
        g_as.caps = IWM_CAPS ? &g_caps : 0;
        wpa_prepare();
#if IWM_PMKSA
        pmksa_prepare();
#endif
        g_sta.filter_or = IWM_RXPROMISC ? (IWM_MAC_FILTER_IN_PROMISC |
                                           IWM_MAC_FILTER_IN_CONTROL_AND_MGMT) : 0UL;
        g_as_ms = 0;
        g_as_resp_len = 0;
        cmdx_epoch();
        rxdiag_reset();
        rc = iwm_assoc_start(&g_as, &g_as_bss, g_ad.ssid, g_ad.ssid_length, 0);
        for (us = 0; (g_as.state == IWM_AS_AUTH || g_as.state == IWM_AS_ASSOC) &&
                     us < IWM_AS_MAX_WAIT_US; us += 100UL) {
            (void)iwm_rx_drain(&g_rxq);
            d_delay(0, 100U);
            g_as_ms = us / 1000UL;
            iwm_assoc_tick(&g_as, (uint32_t)g_as_ms);
        }
        dprintf(0,
            "iwm: assoc rc %d state %u fail %u status %u aid %u tries %u auth %lu assoc %lu ignored %lu ms %lu mgmt rx %lu\n",
            rc, (unsigned)g_as.state, (unsigned)g_as.fail, (unsigned)g_as.status,
            (unsigned)g_as.aid, (unsigned)g_as.tries, (ULONG)g_as.tx_auth,
            (ULONG)g_as.tx_assoc, (ULONG)g_as.rx_ignored, g_as_ms,
            (ULONG)g_rt.mgmt_frames);
        sae_report("attempt");
        log_txresp();
        if (g_as_resp_len)
            log_frame("assocresp", g_as_resp, g_as_resp_len);
#if IWM_DIAG
        assocresp_log();
#endif
        g_as_seq_keep = g_as.seq;
        if (g_as.state == IWM_AS_UP) {
            cmdx_epoch_end();
            return 1;
        }
        {
            unsigned first = g_sta.log_n;
            iwm_sta_teardown(&g_sta);
            log_sta_cmds(first);
            dprintf(0, "iwm: sta torn down after failed attempt\n");
            if (g_as.sae)
                iwm_sae_wipe(&g_sae);        /* keep the diagnostics */
        }
        cmdx_epoch_end();
        assoc_fail_report();
#if IWM_PMKSA
        if (g_big->pmksa_on) {
            /* d148: the AP no longer holds the PMKSA (status 53 INVALID_PMKID
             * or any other refusal): forget it, run SAE at once */
            g_big->pmksa_on = 0;
            iwm_crypto_wipe(g_big->pmksa_pmk, sizeof(g_big->pmksa_pmk));
            (void)iwm_pmksa_remove(&g_pmksa, g_as_bss.bssid);
            dprintf(0, "iwm: pmksa refused (fail %u status %u): full SAE\n",
                    (unsigned)g_as.fail, (unsigned)g_as.status);
            continue;
        }
#endif
        if (assoc_busy_refusal()) {
            /* d135: AP busy with the old association (status 30) */
            if (busy >= IWM_ASSOC_BUSY_RETRIES) {
                dprintf(0, "iwm: assoc refused temporarily (status 30) %u times, giving up\n",
                        busy + 1U);
                return 0;
            }
            ++busy;
            pause_ms = IWM_ASSOC_BUSY_PAUSE_MS;
            dprintf(0, "iwm: assoc refused temporarily (status 30, %s): AP still holds an old association, retry %u of %u in %lu ms\n",
                    g_as.fail == IWM_AF_SAE ? "sae" : "auth", busy,
                    (unsigned)IWM_ASSOC_BUSY_RETRIES, pause_ms);
        } else if (g_as.fail == IWM_AF_AUTH_TIMEOUT ||
                   g_as.fail == IWM_AF_ASSOC_TIMEOUT) {
            if (timeouts >= IWM_ASSOC_RETRIES)
                return 0;
            ++timeouts;
            pause_ms = IWM_ASSOC_PAUSE_MS;
        } else {
            return 0;
        }
        for (us = 0; us < pause_ms * 1000UL; us += 100UL) {
            (void)iwm_rx_drain(&g_rxq);
            d_delay(0, 100U);
        }
        dprintf(0, "iwm: assoc retry %u (timeouts %u of %u, busy %u of %u) after fail %u\n",
                attempt + 1U, timeouts, (unsigned)IWM_ASSOC_RETRIES, busy,
                (unsigned)IWM_ASSOC_BUSY_RETRIES, (unsigned)g_as.fail);
    }
    return 0;
}

#if IWM_BCN_LOSS || IWM_ROAM
/* ---- d148: link supervision and roaming ----
 *
 * Runs at the end of every GenMAC IOCTL (ioctl_body()), in the IOCTL thread
 * that owns the RX drain, like run_associate().  Missed-beacon notifications
 * are counted at notification time (os2_notif()); everything that sends
 * commands or waits happens here.
 *
 * A roam is break-before-make, through the paths an XWLAN connect uses: the
 * old association ends with a deauthentication (iwm_assoc_stop(), as_down()),
 * then assoc_attempts() runs for the chosen BSS (SAE, or the cached PMKSA,
 * then the 4-way handshake of the internal supplicant).  No 802.11r. */

/* The security a roam keeps, or 0 when this link may not roam: a BSSID set
 * by XWLAN, WPA_SUPPLICANT.EXE (it runs its own association state), WEP. */
static int roam_sec(unsigned *sec)
{
    if (g_ad.radio_off || g_ad.req_bssid_valid || g_eapol_on)
        return 0;
    if (!g_as.sec_len && !g_as_bss.privacy) {
        *sec = IWM_ROAM_SEC_OPEN;
        return 1;
    }
    if (!g_as.sec_len)
        return 0;
    if (iwm_sae_wants(&g_sae, g_ad.ssid, g_ad.ssid_length)) {
        *sec = IWM_ROAM_SEC_SAE;
        return 1;
    }
    if (iwm_supp_wants(&g_supp, g_ad.ssid, g_ad.ssid_length)) {
        *sec = IWM_ROAM_SEC_RSN;
        return 1;
    }
    return 0;
}

static int roam_pick(unsigned sec, const uint8_t *exclude, int32_t min_dbm)
{
    int k = iwm_roam_pick(&g_scan, g_ad.ssid, g_ad.ssid_length, sec,
                          g_ad.authentication_mode, g_ad.encryption_status,
                          g_rt.scan_seq, exclude, IWM_AS_MIN_KHZ,
                          IWM_AS_MAX_KHZ, min_dbm);
    if (k >= 0)
        memcpy(&g_big->roam_cand, &g_scan.result[k], sizeof(g_big->roam_cand));
    return k;
}

/* Leave the current BSS (if still up) and associate to g_big->roam_cand. */
static int roam_switch(const char *why, int32_t from_dbm)
{
    const struct iwm_scan_result *c = &g_big->roam_cand;
    int up;
    dprintf(0, "iwm: roam %s to %02x:%02x:%02x:%02x:%02x:%02x khz %lu rssi %ld from %02x:%02x:%02x:%02x:%02x:%02x rssi %ld\n",
            why, c->bssid[0], c->bssid[1], c->bssid[2], c->bssid[3],
            c->bssid[4], c->bssid[5], (ULONG)c->ds_config_khz,
            (long)c->rssi_dbm, g_as_bss.bssid[0], g_as_bss.bssid[1],
            g_as_bss.bssid[2], g_as_bss.bssid[3], g_as_bss.bssid[4],
            g_as_bss.bssid[5], (long)from_dbm);
    g_phase = PH_ASSOC_START;
    if (g_as.state == IWM_AS_UP)
        iwm_assoc_stop(&g_as);           /* deauthentication, as_down() */
    iwm_sta_teardown(&g_sta);
    memcpy(&g_as_bss, c, sizeof(g_as_bss));
    up = assoc_attempts();
    if (up)
        ++g_roam.roams;
    else
        ++g_roam.roam_fail;
    dprintf(0, "iwm: roam %s %s\n", why, up ? "up" : "failed");
    return up;
}

#if IWM_BCN_LOSS
/* Missed-beacon link loss: take the association down as a deauthentication
 * would (status OID: LINK_LOST, fc 0, reason 4 = inactivity), then, when
 * this link may roam, scan and associate to the best BSS of the SSID (the
 * same one included). */
static void roam_lost(void)
{
    unsigned sec = 0;
    int may = IWM_ROAM && roam_sec(&sec);
    int32_t from = g_ad.rssi_dbm;
    ++g_ap_lost_count;
    g_ap_lost_info = ((ULONG)(g_iwpa_on ? (g_supp.state & 0x0fU) : 0U) << 24) |
                     4UL;
    dprintf(0, "iwm: assoc lost: %lu beacons missed, %lu since the last frame (link %ld dBm)\n",
            (ULONG)g_roam.mb_last, (ULONG)g_roam.mb_last_rx, (long)from);
    g_phase = PH_DISC;
    iwm_assoc_stop(&g_as);               /* deauthentication, as_down() */
    iwm_sta_teardown(&g_sta);
    iwm_genmac_link_down(&g_ad);
    g_ap_lost_now = 1;                   /* after as_down(): iwpa resets it */
    if (!may)
        return;
    if (assoc_scan("lost", 0) != IWM_OK || roam_pick(sec, 0, -127L) < 0) {
        dprintf(0, "iwm: roam lost: no BSS of the SSID found\n");
        return;
    }
    (void)roam_switch("lost", from);
}
#endif

static void roam_service(void)
{
    unsigned act, sec = 0;
    int32_t cur;
    if (g_as.state != IWM_AS_UP || !sta_is_up() || g_scan_busy ||
        g_deauth_pending)
        return;
    if (g_roam.mb_notifs && !g_big->mb_logged) {
        g_big->mb_logged = 1;            /* d148: check the layout once */
        dprintf(0, "iwm: missed beacons first: since-rx %lu consec %lu expected %lu received %lu\n",
                (ULONG)g_roam.mb_last_rx, (ULONG)g_roam.mb_last,
                (ULONG)g_roam.mb_expected, (ULONG)g_roam.mb_received);
    }
    cur = g_ad.rssi_dbm;
    act = iwm_roam_check(&g_roam, &g_roam_cfg, cur, iwm_d32_ms());
#if IWM_BCN_LOSS
    if (act == IWM_ROAM_LOST) {
        roam_lost();
        return;
    }
#endif
#if IWM_ROAM
    if (act != IWM_ROAM_SCAN)
        return;
    if (!roam_sec(&sec) ||
        (g_iwpa_on && g_supp.state != IWM_SUPP_DONE)) {
        iwm_roam_scan_done(&g_roam, &g_roam_cfg, 0);
        return;
    }
    if (assoc_scan("roam", 1) != IWM_OK ||
        g_as.state != IWM_AS_UP ||
        roam_pick(sec, g_as_bss.bssid, cur + g_roam_cfg.delta_db) < 0) {
        dprintf(0, "iwm: roam scan: no BSS %ld dB above the link (%ld dBm), next in %lu ms\n",
                (long)g_roam_cfg.delta_db, (long)cur,
                (ULONG)(g_roam.interval_ms < g_roam_cfg.interval_max_ms / 2U ?
                        2U * g_roam.interval_ms : g_roam_cfg.interval_max_ms));
        iwm_roam_scan_done(&g_roam, &g_roam_cfg, 0);
        return;
    }
    iwm_roam_scan_done(&g_roam, &g_roam_cfg, 1);
    if (!roam_switch("weak", cur)) {
        /* back to the best BSS this scan saw, the old one included */
        if (roam_pick(sec, g_big->roam_cand.bssid, -127L) >= 0)
            (void)roam_switch("retry", cur);
    }
#else
    (void)sec;
#endif
}
#endif

static int run_scan_probe(void)
{
    unsigned i, j;
    unsigned first = g_rt.cmd_count;
    int rc;
    (void)iwm_d32_msi_rearm("probe");
    rc = iwm_rt_fw_scan_probe(&g_rt);
    log_rt_cmds(first);
    log_rt_mcc();                                     /* d145 */
    dprintf(0,
        "iwm: scanprobe rc %d stage %u failcmd %02x seq %04x done %u wait %lu us complete len %u %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x hist %u lost %lu mpdu %u\n",
        rc, (unsigned)g_rt.stage, (unsigned)g_rt.fail_cmd,
        (unsigned)g_rt.fail_seq, (unsigned)g_rt.scan_done,
        (ULONG)g_rt.scan_wait_us, (unsigned)g_rt.scan_complete_len,
        g_rt.scan_complete[0], g_rt.scan_complete[1], g_rt.scan_complete[2],
        g_rt.scan_complete[3], g_rt.scan_complete[4], g_rt.scan_complete[5],
        g_rt.scan_complete[6], g_rt.scan_complete[7], g_rt.scan_complete[8],
        g_rt.scan_complete[9], g_rt.scan_complete[10], g_rt.scan_complete[11],
        (unsigned)g_rt.hist_n, (ULONG)g_rt.hist_lost, (unsigned)g_rt.mpdu_n);
    for (i = 0; i < g_rt.hist_n; ++i)
        dprintf(0, "iwm: scanhist grp %02x cmd %02x count %lu maxlen %u\n",
                (unsigned)(g_rt.hist[i].key >> 8),
                (unsigned)(g_rt.hist[i].key & 0xffU),
                (ULONG)g_rt.hist[i].count, (unsigned)g_rt.hist[i].max_len);
    for (i = 0; i < g_rt.mpdu_n; ++i)
        for (j = 0; j < IWM_RT_MPDU_SAMPLE_LEN; j += 16U) {
            const uint8_t *b = &g_rt.mpdu[i][j];
            dprintf(0,
                "iwm: mpdu %u len %u +%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x\n",
                i, (unsigned)g_rt.mpdu_len[i], j, b[0], b[1], b[2], b[3],
                b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12],
                b[13], b[14], b[15]);
        }
    log_scan_cache("probe", rc);
    return rc;
}

/* Milestone C: load the REGULAR image, validate runtime ALIVE, then paging,
 * TX antennas, PHY-DB replay and PHY configuration.  The firmware session
 * stays LOADING (scan remains gated) until scan support exists. */
static void start_runtime_firmware(void)
{
    const uint32_t *e = g_loader.last_lmac_err;
    unsigned i;
    int rc;
    /* d135: a /RADIO on boot runs this again; iwm_rt_fw_init() clears the
     * structure, so keep the paging DMA (same image, same size) instead of
     * leaking it and allocating again. */
    struct iwm_dma_block keep_css = g_rt.css;
    struct iwm_dma_block keep_pages = g_rt.pages;
    iwm_rt_fw_init(&g_rt, &g_ad, &g_rxq, &g_tx, &g_init);
    g_rt.css = keep_css;
    g_rt.pages = keep_pages;
    iwm_rt_fw_set_mgmt_cb(&g_rt, as_mgmt_rx, 0);
    iwm_sta_init(&g_sta, &g_rt, &g_tx);
    caps_apply_sta();                                 /* d132 */
#if IWM_DIAG
    iwm_sta_set_cmd_hook(&g_sta, cmdx_hook, 0);
#endif
    iwm_data_init(&g_data, &g_tx);
    if (!g_reorder_pool.vaddr) {
        /* d140: four sessions (389 KB); if that block is not available,
         * two (the d139 size), so receive aggregation still works */
        uint32_t want = IWM_DATA_REORDER_BYTES;
        rc = d_dma_alloc(0, want, 4U, &g_reorder_pool);
        if (rc != IWM_OK && IWM_DATA_BA_SESSIONS > 2U) {
            dprintf(0, "iwm: reorder pool rc %d bytes %lu, trying 2 sessions\n",
                    rc, (ULONG)want);
            want = IWM_DATA_REORDER_BYTES_N(2U);
            rc = d_dma_alloc(0, want, 4U, &g_reorder_pool);
        }
        dprintf(0, "iwm: reorder pool rc %d bytes %lu at %08lx\n", rc,
                (ULONG)want,
                (ULONG)(rc == IWM_OK ? g_reorder_pool.vaddr : 0));
    }
    if (g_reorder_pool.vaddr)
        (void)iwm_data_reorder_bind(&g_data, g_reorder_pool.vaddr,
                                    g_reorder_pool.size);
    iwm_d32_ndis_bind(&g_ndis, &g_ad);
    iwm_rt_fw_set_notif_hook(&g_rt, os2_notif, &g_sta);
    rc = iwm_rt_fw_prepare_paging(&g_rt);
    dprintf(0,
        "iwm: rt paging rc %d sep %u css %u data %u size %lu blocks %lu last %lu css %08lx pages %08lx\n",
        rc, (unsigned)g_rt.paging_sep, (unsigned)g_rt.css_sec,
        (unsigned)g_rt.data_sec, (ULONG)g_rt.paging_size,
        (ULONG)g_rt.paging_blocks, (ULONG)g_rt.pages_last,
        (ULONG)g_rt.css.paddr, (ULONG)g_rt.pages.paddr);
    if (rc != IWM_OK)
        return;
    rc = iwm_fw_loader_start(&g_loader, IWM_FW_SEC_RUNTIME);
    dprintf(0,
        "iwm: rt load rc %d stage %lu sections %lu bytes %lu dst %08lx aliveirq %lu aliventf %lu csr %08lx fh %08lx load %08lx rx %lu bad %lu closed %lu\n",
        rc, (ULONG)g_loader.stage, (ULONG)g_loader.loaded_sections,
        (ULONG)g_loader.loaded_bytes, (ULONG)g_loader.last_dst,
        (ULONG)g_loader.alive_interrupt, (ULONG)g_loader.alive_notification,
        (ULONG)g_loader.last_csr_int, (ULONG)g_loader.last_fh_int,
        (ULONG)g_loader.last_load_status, (ULONG)g_rxq.packets,
        (ULONG)g_rxq.malformed, (ULONG)g_rxq.last_closed);
    dprintf(0,
        "iwm: rt irqdbg seen %08lx calls %u alive@%u err@%u mask %08lx int %08lx msi %lu t10ms sb1 %08lx sb2 %08lx umacpc %08lx lmacpc %08lx\n",
        (ULONG)g_loader.irq_seen, (unsigned)g_loader.irq_calls,
        (unsigned)g_loader.alive_at, (unsigned)g_loader.err_at,
        (ULONG)d_rd(0, 0x00cUL), (ULONG)d_rd(0, 0x008UL),
        (ULONG)iwm_m1_irq_count,
        (ULONG)g_loader.early_sb[1][0], (ULONG)g_loader.early_sb[1][1],
        (ULONG)g_loader.early_sb[1][2], (ULONG)g_loader.early_sb[1][3]);
    /* No MSI has arrived since the INIT image was stopped (msi count frozen,
     * calls 0) although CSR_INT has unmasked causes pending.  UREG_CHICK is
     * the runtime prepare_card_hw() value pair: before > after the
     * MSI_ENABLE write (0x01000000 = MSI, 0x04000000 = MSI-X).  CSR_RESET
     * shows a STOP_MASTER (0x200) or MASTER_DISABLED (0x100) left behind by
     * iwm_init_fw_stop(). */
    dprintf(0,
        "iwm: rt intdbg chick %08lx>%08lx reset %08lx gp %08lx hwif %08lx wfpm %08lx>%08lx rc %d hpm %08lx fhint %08lx\n",
        (ULONG)g_ad.ureg_chick[0], (ULONG)g_ad.ureg_chick[1],
        (ULONG)d_rd(0, 0x020UL), (ULONG)d_rd(0, 0x024UL),
        (ULONG)d_rd(0, 0x000UL), (ULONG)g_ad.wfpm_ctrl[0],
        (ULONG)g_ad.wfpm_ctrl[1], (int)g_ad.wfpm_rc, (ULONG)g_ad.hpm_debug,
        (ULONG)d_rd(0, 0x010UL));
    iwm_d32_int_dump("rtload");
    if (rc != IWM_OK) {
        dprintf(0,
            "iwm: rt fail sb1 %08lx sb2 %08lx umacpc %08lx lmacpc %08lx lmacerr %08lx %08lx data1 %08lx log_pc %08lx umacerr %08lx %08lx\n",
            (ULONG)g_loader.last_sb[0], (ULONG)g_loader.last_sb[1],
            (ULONG)g_loader.last_sb[2], (ULONG)g_loader.last_sb[3],
            (ULONG)e[0], (ULONG)e[1], (ULONG)e[7], (ULONG)e[20],
            (ULONG)g_loader.last_umac_err[0],
            (ULONG)g_loader.last_umac_err[1]);
        return;
    }
    dprintf(0, "iwm: rt alive status %04x flags %04x lmac %08lx.%08lx scd %08lx\n",
            g_rxq.alive.status, g_rxq.alive.flags,
            (ULONG)g_rxq.alive.lmac_major, (ULONG)g_rxq.alive.lmac_minor,
            (ULONG)g_tx.scd_base);
    rc = iwm_rt_fw_run(&g_rt);
    dprintf(0,
        "iwm: rtseq rc %d stage %u failcmd %02x seq %04x phydb sent %u skipped %u bytes %lu phy %08lx flow %08lx event %08lx notif %lu\n",
        rc, (unsigned)g_rt.stage, (unsigned)g_rt.fail_cmd,
        (unsigned)g_rt.fail_seq, (unsigned)g_rt.phydb_sent,
        (unsigned)g_rt.phydb_skipped, (ULONG)g_rt.phydb_bytes,
        (ULONG)g_rt.phy_cfg, (ULONG)g_rt.flow_trigger,
        (ULONG)g_rt.event_trigger, (ULONG)g_rt.notif_count);
    log_rt_cmds(0);
    for (i = 0; i < IWM_RT_NOTIF_LOG && i < g_rt.notif_count; ++i)
        dprintf(0, "iwm: rt notif %u cmd %02lx grp %02lx len %lu\n", i,
                (ULONG)(g_rt.notif_log[i] & 0xffUL),
                (ULONG)((g_rt.notif_log[i] >> 8) & 0xffUL),
                (ULONG)(g_rt.notif_log[i] >> 16));
    if (rc == IWM_OK) {
        dprintf(0, "iwm: runtime firmware configured\n");
        dprintf(0, "iwm: runtime phy-cfg %08lx tx-ant %lx rx %lx ltr skipped %u\n",
                (ULONG)g_rt.phy_cfg, (ULONG)((g_rt.phy_cfg >> 16) & 0xfUL),
                (ULONG)((g_rt.phy_cfg >> 20) & 0xfUL),
                (unsigned)g_rt.ltr_skipped);
        rc = run_scan_probe();
        /* Runtime ALIVE, configuration and one complete scan: the firmware
         * session becomes RUNNING, which opens OID_802_11_BSSID_LIST_SCAN. */
        if (rc == IWM_OK) {
            rc = iwm_adapter_fw_alive(&g_ad);
            dprintf(0, "iwm: firmware running rc %d state %u fw %u\n", rc,
                    (unsigned)g_ad.state, (unsigned)g_ad.firmware.state);
            iwm_d32_int_dump("running");
        }
    }
}

/* d132: what this silicon is, by the fields Linux decides on, and what Linux
 * would call and load for it.  Logged at attach, before any firmware. */
static void silicon_log(void)
{
    static struct iwm_silicon sil;
    unsigned w = iwm_silicon_decode(&sil, (uint32_t)iwm_m1_hwrev,
                                    (uint32_t)iwm_m1_rfid,
                                    (uint16_t)iwm_m1_subdevice);
    dprintf(0,
        "iwm: silicon mac %03x step %u rf %03x step %u dash %u flavor %u cdb %u subsys %04x rfid %x bwlim %u model %s fw '%s'\n",
        (unsigned)sil.mac_type, (unsigned)sil.mac_step, (unsigned)sil.rf_type,
        (unsigned)sil.rf_step, (unsigned)sil.rf_dash, (unsigned)sil.rf_flavor,
        (unsigned)sil.cdb, (unsigned)sil.subsystem, (unsigned)sil.sub_rf_id,
        (unsigned)sil.bw_limited, sil.model,
        sil.fw_pre[0] ? sil.fw_pre : "?");
    if (w & IWM_SIL_W_STEP)
        dprintf(0, "iwm: WARNING silicon step %u: Linux refuses 9000-family steps other than B and C\n",
                (unsigned)sil.mac_step);
    if (w & IWM_SIL_W_MAC)
        dprintf(0, "iwm: WARNING MAC type %03x is not the 9000 PU (31x) this driver's image and boot sequence were run on\n",
                (unsigned)sil.mac_type);
    if (w & IWM_SIL_W_RF)
        dprintf(0, "iwm: WARNING RF type %03x is not JF1 (108) or JF2 (105)%s\n",
                (unsigned)sil.rf_type,
                sil.rf_type == 0U ? " (zero: blank OTP, Linux reads the RF ID another way)" : "");
    if (w & IWM_SIL_W_CDB)
        dprintf(0, "iwm: WARNING CDB RF: not a 9000-family JF part\n");
}

/* d132: LTR state of the bus, and the limits the NVM-derived capabilities put
 * on the rest of the driver. */
static void caps_apply_adapter(void)
{
    unsigned bus = iwm_m1_devctl2 == 0xFFFFU ? 0U :
                   ((iwm_m1_devctl2 & 0x0400U) ? 2U : 1U);
    const struct iwm_caps *c = &g_caps;
    g_ad.ltr_bus = (uint8_t)bus;
    g_ad.ltr_follow = (uint8_t)(IWM_LTR_FOLLOW_BUS ? 1 : 0);
    g_ad.tx_chains = 0;
    g_ad.rx_chains = 0;
    dprintf(0, "iwm: ltr devctl2 %04x bus %s follow %u\n",
            (unsigned)iwm_m1_devctl2,
            bus == 0U ? "unknown" : (bus == 2U ? "enabled" : "disabled"),
            (unsigned)g_ad.ltr_follow);
    if (IWM_CAPS && IWM_CAPS_CHAINS && c->valid) {
        unsigned fwtx = (g_ad.firmware.catalog.phy_config >> 16) & 0xfU;
        unsigned fwrx = (g_ad.firmware.catalog.phy_config >> 20) & 0xfU;
        g_ad.tx_chains = c->tx_chains;
        g_ad.rx_chains = c->rx_chains;
        dprintf(0, "iwm: chains tx %x rx %x (firmware tx %x rx %x)%s\n",
                (unsigned)c->tx_chains, (unsigned)c->rx_chains, fwtx, fwrx,
                (c->tx_chains != fwtx || c->rx_chains != fwrx) ?
                " WARNING: fewer than the firmware states, commands and rates follow the NVM" : "");
    }
}

static void caps_apply_sta(void)
{
    const struct iwm_caps *c = &g_caps;
    g_sta.width_max = 0;
    g_sta.nss_max = 0;
    g_sta.tx_ant = 0;
    g_sta.rx_ant = 0;
    if (IWM_CAPS && c->valid && IWM_CAPS_WIDTH)
        g_sta.width_max = (uint8_t)iwm_caps_max_width(c);
    if (IWM_CAPS && IWM_CAPS_CHAINS && c->valid) {
        g_sta.nss_max = (uint8_t)iwm_caps_tx_streams(c);
        g_sta.tx_ant = c->tx_chains;
        g_sta.rx_ant = c->rx_chains;
    }
    dprintf(0, "iwm: sta limits width %u nss %u tx-ant %x rx-ant %x (0 = none)\n",
            (unsigned)g_sta.width_max, (unsigned)g_sta.nss_max,
            (unsigned)g_sta.tx_ant, (unsigned)g_sta.rx_ant);
}

/* d130: one line with what the firmware and the NVM state, then whether the
 * computed HT and VHT elements equal the captured ones (when not, the
 * computed bytes). */
static void caps_log_element(const char *what, const uint8_t *got,
                             const uint8_t *ref, unsigned n)
{
    static char hex[2U * IWM_CAPS_HT_LEN + 1U];
    char *o = hex;
    unsigned i, diff = 0;
    for (i = 0; i < n; ++i)
        if (got[i] != ref[i])
            ++diff;
    if (!diff) {
        dprintf(0, "iwm: caps %s element equals the captured one\n", what);
        return;
    }
    for (i = 0; i < n; ++i)
        o = put_hex(o, (unsigned long)got[i], 2);
    *o = 0;
    dprintf(0, "iwm: caps %s element differs from the captured one in %u bytes: %s\n",
            what, diff, hex);
}

static void caps_derive(void)
{
    uint8_t ht[IWM_CAPS_HT_LEN];
    uint8_t vht[IWM_CAPS_VHT_LEN];
    uint16_t pl = 0, rl = 0;
    const uint8_t *phy = iwm_init_fw_nvm(&g_init, IWM_NVM_SEC_PHY_SKU, &pl);
    const uint8_t *reg = iwm_init_fw_nvm(&g_init, IWM_NVM_SEC_REGULATORY, &rl);
    int rc;
    rc = iwm_caps_derive(&g_caps, (uint8_t)(g_ad.cfg ? g_ad.cfg->mq_rx : 0),
                         g_ad.firmware.catalog.phy_config, phy, pl, reg, rl);
    dprintf(0,
        "iwm: caps rc %d valid %u fw %08lx radio %08lx sku %08lx tx %x rx %x ht %u vht %u vht160 %u mimo-off %u mq-rx %u nvm phy %u/%u reg %u/%u use %u\n",
        rc, (unsigned)g_caps.valid, (ULONG)g_caps.fw_phy,
        (ULONG)g_caps.radio_cfg, (ULONG)g_caps.sku,
        (unsigned)g_caps.tx_chains, (unsigned)g_caps.rx_chains,
        (unsigned)g_caps.ht, (unsigned)g_caps.vht, (unsigned)g_caps.vht160,
        (unsigned)g_caps.mimo_off, (unsigned)g_caps.mq_rx,
        (unsigned)g_caps.nvm_phy, (unsigned)pl, (unsigned)g_caps.nvm_reg,
        (unsigned)rl, (unsigned)(IWM_CAPS && g_caps.valid));
    caps_apply_adapter();                             /* d132 */
    if (rc != IWM_OK)
        return;
    if (iwm_caps_build_ht(&g_caps, ht))
        caps_log_element("ht", ht, iwm_assoc_fixed_ht(), IWM_CAPS_HT_LEN);
    else
        dprintf(0, "iwm: caps ht not announced (SKU)\n");
    if (iwm_caps_build_vht(&g_caps, vht))
        caps_log_element("vht", vht, iwm_assoc_fixed_vht(), IWM_CAPS_VHT_LEN);
    else
        dprintf(0, "iwm: caps vht not announced (SKU)\n");
}

static void run_init_sequence(void)
{
    struct iwm_tx_debug txd;
    unsigned i;
    int rc;
    /* d135: kept across a /RADIO on boot, as the paging DMA above. */
    struct iwm_dma_block keep_pool = g_init.pool;
    iwm_init_fw_init(&g_init, &g_ad, &g_rxq, &g_tx);
    g_init.pool = keep_pool;
    g_msi_off_seen = 0;
    g_msi_watch = 1;
    rc = iwm_init_fw_run(&g_init);
    g_msi_watch = 0;
    iwm_tx_debug_snapshot(&g_tx, &txd);
    dprintf(0,
        "iwm: initseq rc %d stage %u failcmd %02x seq %04x tx_ant %lx phy %08lx flow %08lx event %08lx nvm %lu phydb %u/%lu complete %u notif %lu other %lu last %02x\n",
        rc, (unsigned)g_init.stage, (unsigned)g_init.fail_cmd,
        (unsigned)g_init.fail_seq, (ULONG)g_init.tx_ant,
        (ULONG)g_init.phy_cfg, (ULONG)g_init.flow_trigger,
        (ULONG)g_init.event_trigger, (ULONG)g_init.nvm_used,
        (unsigned)g_init.phydb_count, (ULONG)g_init.phydb_used,
        (unsigned)g_init.init_complete, (ULONG)g_init.notif_count,
        (ULONG)g_init.notif_other, (unsigned)g_init.last_notif);
    for (i = 0; i < IWM_INIT_OTHER_LOG && i < g_init.notif_other; ++i)
        dprintf(0, "iwm: init other %u cmd %02lx grp %02lx len %lu\n", i,
                (ULONG)(g_init.other_log[i] & 0xffUL),
                (ULONG)((g_init.other_log[i] >> 8) & 0xffUL),
                (ULONG)(g_init.other_log[i] >> 16));
    for (i = 0; i < IWM_NVM_NUM_SECTIONS; ++i)
        dprintf(0, "iwm: nvm sec %u len %u chunks %u status %04x\n",
                i, (unsigned)g_init.nvm[i].length,
                (unsigned)g_init.nvm[i].chunks,
                (unsigned)g_init.nvm[i].status);
    dprintf(0,
        "iwm: initseq mcc rc %d len %u %02x%02x%02x%02x %02x%02x%02x%02x tx rd %08lx wr %08lx rx pkts %lu bad %lu\n",
        (int)g_init.mcc_rc, (unsigned)g_init.mcc_len,
        g_init.mcc_resp[0], g_init.mcc_resp[1], g_init.mcc_resp[2],
        g_init.mcc_resp[3], g_init.mcc_resp[4], g_init.mcc_resp[5],
        g_init.mcc_resp[6], g_init.mcc_resp[7],
        (ULONG)txd.scd_cmd_rdptr, (ULONG)txd.scd_cmd_wrptr,
        (ULONG)g_rxq.packets, (ULONG)g_rxq.malformed);
    iwm_d32_int_dump("initseq");
    if (rc == IWM_OK)
        caps_derive();
    if (rc == IWM_OK) {
        rc = iwm_init_fw_stop(&g_init);
        dprintf(0, "iwm: init firmware stopped rc %d\n", rc);
        iwm_d32_int_dump("initstop");
        (void)iwm_d32_msi_rearm("initstop");
        if (rc == IWM_OK)
            start_runtime_firmware();
    }
}

static int start_init_firmware(void)
{
    int rc;

    rc = iwm_fw_loader_start(&g_loader, IWM_FW_SEC_INIT);
    dprintf(0,
        "iwm: init load rc %d stage %lu sections %lu bytes %lu dst %08lx aliveirq %lu aliventf %lu csr %08lx fh %08lx load %08lx ints %lu rx %lu bad %lu closed %lu\n",
        rc, (ULONG)g_loader.stage, (ULONG)g_loader.loaded_sections,
        (ULONG)g_loader.loaded_bytes, (ULONG)g_loader.last_dst,
        (ULONG)g_loader.alive_interrupt, (ULONG)g_loader.alive_notification,
        (ULONG)g_loader.last_csr_int,
        (ULONG)g_loader.last_fh_int, (ULONG)g_loader.last_load_status,
        (ULONG)iwm_m1_irq_count, (ULONG)g_rxq.packets,
        (ULONG)g_rxq.malformed, (ULONG)g_rxq.last_closed);
    if (rc != IWM_OK) {
        dprintf(0,
            "iwm: dbg trg %08lx direct %08lx gp %08lx rfh cfg %08lx act %08lx widx %08lx ridx %08lx stts %08lx\n",
            (ULONG)g_rxq.widx_readback, (ULONG)g_rxq.widx_direct,
            (ULONG)g_loader.last_gp_cntrl, (ULONG)g_loader.last_rfh[0],
            (ULONG)g_loader.last_rfh[1], (ULONG)g_loader.last_rfh[2],
            (ULONG)g_loader.last_rfh[3], (ULONG)g_loader.last_rfh[4]);
        dprintf(0,
            "iwm: rxbuf0 %08lx %08lx %08lx %08lx %08lx %08lx %08lx %08lx used %08lx %08lx %08lx %08lx\n",
            (ULONG)g_loader.last_rxbuf[0], (ULONG)g_loader.last_rxbuf[1],
            (ULONG)g_loader.last_rxbuf[2], (ULONG)g_loader.last_rxbuf[3],
            (ULONG)g_loader.last_rxbuf[4], (ULONG)g_loader.last_rxbuf[5],
            (ULONG)g_loader.last_rxbuf[6], (ULONG)g_loader.last_rxbuf[7],
            (ULONG)g_loader.last_used[0], (ULONG)g_loader.last_used[1],
            (ULONG)g_loader.last_used[2], (ULONG)g_loader.last_used[3]);
        dprintf(0,
            "iwm: txdbg state %u/%u/%u kw %08lx cbbc %08lx fh0 %08lx fh7 %08lx chick %08lx scdbase %08lx bc %08lx fact %08lx rd %08lx wr %08lx st %08lx hbus %08lx\n",
            (unsigned)g_loader.last_tx_state[0],
            (unsigned)g_loader.last_tx_state[1],
            (unsigned)g_loader.last_tx_state[2],
            (ULONG)g_loader.last_tx[0], (ULONG)g_loader.last_tx[1],
            (ULONG)g_loader.last_tx[2], (ULONG)g_loader.last_tx[3],
            (ULONG)g_loader.last_tx[4], (ULONG)g_loader.last_tx[5],
            (ULONG)g_loader.last_tx[6], (ULONG)g_loader.last_tx[7],
            (ULONG)g_loader.last_tx[8], (ULONG)g_loader.last_tx[9],
            (ULONG)g_loader.last_tx[10], (ULONG)g_loader.last_tx[11]);
        dprintf(0,
            "iwm: sbdbg hwif %08lx sb1 %08lx sb2 %08lx umacpc %08lx lmacpc %08lx hpm %08lx\n",
            (ULONG)g_loader.last_hw_if, (ULONG)g_loader.last_sb[0],
            (ULONG)g_loader.last_sb[1], (ULONG)g_loader.last_sb[2],
            (ULONG)g_loader.last_sb[3], (ULONG)g_ad.hpm_debug);
        {
            const uint32_t *e = g_loader.last_lmac_err;
            const uint32_t *u = g_loader.last_umac_err;
            dprintf(0,
                "iwm: lmacerr @%08lx %08lx %08lx %08lx %08lx %08lx %08lx %08lx %08lx\n",
                (ULONG)g_loader.last_lmac_err_addr, (ULONG)e[0], (ULONG)e[1],
                (ULONG)e[2], (ULONG)e[3], (ULONG)e[4], (ULONG)e[5],
                (ULONG)e[6], (ULONG)e[7]);
            dprintf(0,
                "iwm: umacerr @%08lx %08lx %08lx %08lx %08lx %08lx %08lx %08lx %08lx\n",
                (ULONG)g_loader.last_umac_err_addr, (ULONG)u[0], (ULONG)u[1],
                (ULONG)u[2], (ULONG)u[3], (ULONG)u[4], (ULONG)u[5],
                (ULONG)u[6], (ULONG)u[7]);
            dprintf(0,
                "iwm: lmacerr2 data2 %08lx data3 %08lx bcon %08lx tsf %08lx.%08lx gp1 %08lx gp2 %08lx rev %08lx\n",
                (ULONG)e[8], (ULONG)e[9], (ULONG)e[10], (ULONG)e[12],
                (ULONG)e[11], (ULONG)e[13], (ULONG)e[14], (ULONG)e[15]);
            dprintf(0,
                "iwm: lmacerr3 major %08lx minor %08lx hw %08lx brd %08lx log_pc %08lx fp %08lx sp %08lx hcmd %08lx\n",
                (ULONG)e[16], (ULONG)e[17], (ULONG)e[18], (ULONG)e[19],
                (ULONG)e[20], (ULONG)e[21], (ULONG)e[22], (ULONG)e[23]);
            dprintf(0,
                "iwm: umacerr2 data2 %08lx data3 %08lx major %08lx minor %08lx fp %08lx sp %08lx hcmd %08lx isr %08lx\n",
                (ULONG)u[7], (ULONG)u[8], (ULONG)u[9], (ULONG)u[10],
                (ULONG)u[11], (ULONG)u[12], (ULONG)u[13], (ULONG)u[14]);
        }
    }
    dprintf(0,
        "iwm: irqdbg seen %08lx calls %u alive@%u err@%u t0 sb1 %08lx sb2 %08lx umacpc %08lx lmacpc %08lx t10ms sb1 %08lx sb2 %08lx umacpc %08lx lmacpc %08lx\n",
        (ULONG)g_loader.irq_seen, (unsigned)g_loader.irq_calls,
        (unsigned)g_loader.alive_at, (unsigned)g_loader.err_at,
        (ULONG)g_loader.early_sb[0][0], (ULONG)g_loader.early_sb[0][1],
        (ULONG)g_loader.early_sb[0][2], (ULONG)g_loader.early_sb[0][3],
        (ULONG)g_loader.early_sb[1][0], (ULONG)g_loader.early_sb[1][1],
        (ULONG)g_loader.early_sb[1][2], (ULONG)g_loader.early_sb[1][3]);
    dprintf(0, "iwm: bootdbg wfpm %08lx>%08lx rc %d hpm %08lx>%08lx chick %08lx>%08lx\n",
            (ULONG)g_ad.wfpm_ctrl[0], (ULONG)g_ad.wfpm_ctrl[1],
            (int)g_ad.wfpm_rc, (ULONG)g_ad.hpm_debug,
            (ULONG)g_ad.hpm_after, (ULONG)g_ad.ureg_chick[0],
            (ULONG)g_ad.ureg_chick[1]);
    iwm_d32_trace_dump();
    iwm_d32_int_dump("initload");
    if (g_loader.alive_notification)
        dprintf(0, "iwm: alive status %04x flags %04x lmac %08lx.%08lx\n",
                g_rxq.alive.status, g_rxq.alive.flags,
                (ULONG)g_rxq.alive.lmac_major,
                (ULONG)g_rxq.alive.lmac_minor);
    if (rc == IWM_OK)
        run_init_sequence();
    return rc;
}

/* d135: radio power (airplane mode).
 *
 * d127's /RADIO off only refused scans and associations; the firmware kept
 * running and the RF stayed powered.  Now off follows Linux's rfkill path
 * (mac80211 stops the driver: iwl_mvm_stop_device() ->
 * iwl_trans_pcie_stop_device()): interrupts masked, TX scheduler and RX DMA
 * stopped, bus master stopped, software reset, then iwl_pcie_apm_stop()
 * clears INIT_DONE.  The firmware no longer exists on the NIC, so nothing
 * is transmitted or received and the NIC sits in its uninitialised
 * low-power state.  On follows iwl_mvm_up() for a non-unified image: the
 * INIT image again (NVM, calibration, PHY DB), then the runtime image and
 * the one scan that marks the session RUNNING - the same path as the boot,
 * from the copy of the firmware file the driver keeps.  Both run in the
 * IOCTL thread, which owns RX (g_task_time) like any firmware command.
 * The device stays in PCI D0; D3hot is not used. */
static int g_rf_down;           /* hardware stopped by /RADIO off */
static ULONG g_rf_cycles;       /* completed off -> on boots */

static void radio_power_off(void)
{
    int rc, src;
    if (g_rf_down)
        return;
    if (g_ad.firmware.state != IWM_FW_RUNNING) {
        dprintf(0, "iwm: radio off: firmware state %d, nothing to power down\n",
                (int)g_ad.firmware.state);
        return;
    }
    /* Nothing may be left to send to a firmware that is going away. */
    g_deauth_pending = 0;
    g_sa_query_pending = 0;
    /* The session first: the ISR drain, crash probe and every periodic
     * path test RUNNING before they touch the NIC. */
    src = iwm_fw_mark_stopped(&g_ad.firmware);
    if (src != IWM_OK) {
        dprintf(0, "iwm: radio off: session rc %d, hardware left running\n",
                src);
        return;
    }
    rc = iwm_init_fw_stop(&g_init);      /* ints, TX, RX, master, SW reset */
    (void)iwm_apm_stop(&g_ad);
    g_rf_down = 1;
    dprintf(0, "iwm: radio off: firmware stopped rc %d, nic low power gp %08lx reset %08lx\n",
            rc, (ULONG)d_rd(0, 0x024UL), (ULONG)d_rd(0, 0x020UL));
    iwm_d32_int_dump("rfoff");
}

static int radio_power_on(void)
{
    int rc;
    if (!g_rf_down)
        return IWM_OK;
    g_rf_down = 0;
    if (g_ad.firmware.state != IWM_FW_LOADING) {
        dprintf(0, "iwm: radio on: firmware state %d, cannot boot\n",
                (int)g_ad.firmware.state);
        return IWM_ESTATE;
    }
    (void)iwm_d32_msi_rearm("rfon");
    rc = start_init_firmware();
    g_health_seen = g_rt.cmd_timeouts;   /* new counters, not new timeouts */
    if (rc == IWM_OK && g_ad.firmware.state != IWM_FW_RUNNING)
        rc = IWM_EIO;
    if (rc == IWM_OK)
        ++g_rf_cycles;
    dprintf(0, "iwm: radio on: boot rc %d state %d fw %d cycles %lu\n", rc,
            (int)g_ad.state, (int)g_ad.firmware.state, g_rf_cycles);
    if (rc != IWM_OK && g_ad.firmware.state == IWM_FW_LOADING) {
        /* The image is still held (a runtime-stage failure does not abort
         * the session): power the NIC down again, so the switch stays off
         * in fact, and let the next /RADIO on retry the boot.  A load
         * failure (session FAILED) has dropped the image: IWMFWLD must
         * transfer it again. */
        (void)iwm_init_fw_stop(&g_init);
        (void)iwm_apm_stop(&g_ad);
        g_rf_down = 1;
        dprintf(0, "iwm: radio on failed: nic powered down again\n");
    }
    return rc;
}

/* One summary line plus one line per section after COMMIT, or the exact
 * record the parser refused. Read it back with "type wrnd32$". */
static void log_commit(int rc)
{
    const struct iwm_fw_image *im = &g_ad.firmware.catalog;
    unsigned i;

    if (rc != IWM_OK) {
        dprintf(0, "iwm: parse refused rc %d reason %lu at %lu type %lu len %lu\n",
                rc, (ULONG)im->diag.reason, (ULONG)im->diag.pos,
                (ULONG)im->diag.type, (ULONG)im->diag.length);
        return;
    }
    dprintf(0, "iwm: image ver %lu build %08lx cpus %lu sections %lu init %lu rt %lu phy %08lx errtab %08lx/%08lx paging %lu calib rt %08lx/%08lx init %08lx/%08lx\n",
            (ULONG)im->version, (ULONG)im->build, (ULONG)im->num_cpus,
            (ULONG)im->section_count, (ULONG)im->init_count,
            (ULONG)im->runtime_count, (ULONG)im->phy_config,
            (ULONG)im->lmac_err_addr, (ULONG)im->umac_err_addr,
            (ULONG)im->paging_mem_size,
            (ULONG)im->calib_flow[IWM_UCODE_TYPE_REGULAR],
            (ULONG)im->calib_event[IWM_UCODE_TYPE_REGULAR],
            (ULONG)im->calib_flow[IWM_UCODE_TYPE_INIT],
            (ULONG)im->calib_event[IWM_UCODE_TYPE_INIT]);
    for (i = 0; i < im->section_count; ++i)
        dprintf(0, "iwm: sec %lu type %lu dst %08lx len %lu flags %02lx\n",
                (ULONG)i, (ULONG)im->section[i].tlv_type,
                (ULONG)im->section[i].dst_addr,
                (ULONG)im->section[i].data_length,
                (ULONG)im->section[i].flags);
}

/* d129: init-time firmware selection and load.
 *
 * File names follow Linux iwlwifi (cfg/9000.c): the 9560 CNVi parts use the
 * "9000-pu-b0-jf-b0" image and the discrete 9260 the "9260-th-b0-jf-b0" one.
 * API 46 is the only API this driver's parser and boot sequence have been
 * run against, so only -46 is named.  The second name of each pair is the
 * deployment name used by install\STARTUP.CMD.example up to d128.
 * A-step silicon would need a different Linux image; supply it with /FW:. */
static const char *const g_fw_9560[] = {
    "iwlwifi-9000-pu-b0-jf-b0-46.ucode", "iwm-9000.ucode", 0
};
static const char *const g_fw_9260[] = {
    "iwlwifi-9260-th-b0-jf-b0-46.ucode", "iwm-9260.ucode", 0
};

static const char *const *fw_names_for(uint16_t device)
{
    switch (device) {
    case 0x9df0: case 0xa370: case 0x30dc: case 0x31dc:
        return g_fw_9560;
    case 0x2526:
        return g_fw_9260;
    default:
        return 0;   /* 7000/8000 families: no boot sequence for them here */
    }
}

static int fw_req(uint8_t fn, void *data, uint32_t len)
{
    static struct iwm_os2_ioctl r;   /* static: see W112 note */

    memset(&r, 0, sizeof(r));
    r.category = IWM_IOCTL_CATEGORY;
    r.function = fn;
    r.data = data;
    r.data_length = len;
    return iwm_os2_ioctl_dispatch(&g_ad, &r);
}

/* Read 'path' twice (CRC, then the chunks) and stage it exactly as
 * IWMFWLD.EXE does, so the same length/CRC/TLV checks apply. */
static int fw_load_file(const char *path)
{
    static struct iwm_fw_begin begin;   /* static: see W112 note */
    struct iwm_fw_chunk *ch;
    ULONG h, size, got, off, phys, frc;
    uint32_t crc;
    uint16_t seq;
    int rc, begun = 0;

    IWM_BT1("fw open %s", path);
    frc = D32FileOpen((char *)path, &h);
    IWM_BT1("fw open rc %lu", frc);
    if (frc) {
        dprintf(0, "iwm: fw file %s open rc %lu\n", path, frc);
        return IWM_ENODEV;
    }
    frc = D32FileSize(h, &size);
    IWM_BT1("fw size %lu", size);
    if (frc || size == 0 || size > IWM_FW_IMAGE_MAX) {
        dprintf(0, "iwm: fw file %s size rc %lu len %lu (max %lu)\n",
                path, frc, size, (ULONG)IWM_FW_IMAGE_MAX);
        D32FileClose(h);
        return IWM_EINVAL;
    }
    ch = (struct iwm_fw_chunk *)D32AllocMem(sizeof(*ch), &phys, 0);
    if (!ch) {
        D32FileClose(h);
        return IWM_ENOMEM;
    }

    crc = 0xFFFFFFFFUL;
    rc = IWM_OK;
    for (off = 0; off < size; off += got) {
        ULONG want = size - off > IWM_FW_CHUNK_MAX ? IWM_FW_CHUNK_MAX
                                                   : size - off;
        got = 0;
        frc = D32FileReadAt(h, off, ch->data, want, &got);
        if (frc || got != want) {
            dprintf(0, "iwm: fw file %s read at %lu rc %lu got %lu/%lu\n",
                    path, off, frc, got, want);
            rc = IWM_EIO;
            goto out;
        }
        crc = iwm_crc32_update(crc, ch->data, got);
    }
    crc ^= 0xFFFFFFFFUL;
    IWM_BT1("fw read pass 1 done, crc %08lx", (ULONG)crc);

    memset(&begin, 0, sizeof(begin));
    begin.magic = IWM_FW_MAGIC;
    begin.total_length = size;
    begin.expected_crc32 = crc;
    rc = fw_req(IWM_IOCTL_FW_BEGIN, &begin, sizeof(begin));
    IWM_BT1("fw begin rc %d", rc);
    if (rc != IWM_OK) {
        dprintf(0, "iwm: fw file %s begin rc %d state %d\n",
                path, rc, (int)g_ad.firmware.state);
        goto out;
    }
    begun = 1;
    for (off = 0, seq = 0; off < size; off += got, ++seq) {
        ULONG want = size - off > IWM_FW_CHUNK_MAX ? IWM_FW_CHUNK_MAX
                                                   : size - off;
        got = 0;
        frc = D32FileReadAt(h, off, ch->data, want, &got);
        if (frc || got != want) {
            dprintf(0, "iwm: fw file %s reread at %lu rc %lu got %lu/%lu\n",
                    path, off, frc, got, want);
            rc = IWM_EIO;
            goto out;
        }
        ch->offset = off;
        ch->length = (uint16_t)got;
        ch->sequence = seq;
        rc = fw_req(IWM_IOCTL_FW_DATA, ch,
                    (uint32_t)(IWM_FW_CHUNK_HEADER + got));
        if (rc != IWM_OK) {
            dprintf(0, "iwm: fw file %s data at %lu rc %d\n", path, off, rc);
            goto out;
        }
    }
    IWM_BT("fw read pass 2 done, commit");
    rc = fw_req(IWM_IOCTL_FW_COMMIT, 0, 0);
    IWM_BT1("fw commit rc %d", rc);
    log_commit(rc);
    dprintf(0, "iwm: fw file %s len %lu crc %08lx commit rc %d state %d\n",
            path, size, (ULONG)crc, rc, (int)g_ad.firmware.state);
    begun = 0;   /* COMMIT leaves LOADING or FAILED; nothing to abort */

out:
    if (begun && g_ad.firmware.state == IWM_FW_RECEIVING)
        (void)fw_req(IWM_IOCTL_FW_ABORT, 0, 0);
    D32FreeMem(ch);
    D32FileClose(h);
    IWM_BT1("fw close, rc %d", rc);
    return rc;
}

int iwm_d32_fw_autoload(const char *file, const char *dir)
{
    static char path[260];
    const char *const *names;
    const char *one[2];
    unsigned i;
    int rc = IWM_ENODEV;

    if (!g_attached || !g_ad.cfg)
        return IWM_ESTATE;
    dprintf(0, "iwm: fw autoload device %04x hwrev %08lx dir '%s' file '%s'\n",
            (unsigned)g_ad.cfg->device_id, iwm_m1_hwrev,
            dir ? dir : "", file ? file : "");
    if (file && *file) {
        one[0] = file;
        one[1] = 0;
        names = one;
    } else {
        names = fw_names_for(g_ad.cfg->device_id);
        if (!names) {
            dprintf(0, "iwm: fw autoload: no image named for %04x %s\n",
                    (unsigned)g_ad.cfg->device_id, g_ad.cfg->name);
            fw_log_defer(10, g_ad.cfg->name);
            return IWM_ENOTSUP;
        }
    }
    path[0] = 0;
    for (i = 0; names[i]; ++i) {
        const char *n = names[i];
        const char *q;
        int full = 0;
        unsigned dl = 0, nl = (unsigned)strlen(n);

        for (q = n; *q; ++q)
            if (*q == '\\' || *q == '/' || *q == ':')
                full = 1;
        if (!full && dir && *dir)
            dl = (unsigned)strlen(dir);
        if (dl + 1U + nl + 1U > sizeof(path)) {
            dprintf(0, "iwm: fw path too long for %s\n", n);
            continue;
        }
        path[0] = 0;
        if (dl) {
            strcpy(path, dir);
            if (path[dl - 1] != '\\' && path[dl - 1] != '/')
                strcat(path, "\\");
        }
        strcat(path, n);
        rc = fw_load_file(path);
        if (rc == IWM_OK) {
            g_fw_boot_deferred = 1;
            fw_log_defer(18, path);
            return IWM_OK;
        }
    }
    fw_log_defer(10, path);
    return rc;
}

/* d56: private 802.1X OIDs and the packet filter (see the EAPOL queue
 * above).  Returns 1 when the request was handled here.  ffffff0d/ffffff0e:
 * the supplicant passes DataLen 4 and the real size in parameters[1]. */
/* d58: w31 - the supplicant's buffer size in parameters[1] was above the old
 * 1600 limit, so room stayed 4 and every ffffff0d answered BUFFER_TOO_SHORT:
 * message 1 never reached the supplicant and the AP gave up (deauth 15).
 * rtl_nic.c accepts up to 9000. */
#define IWM_EAPOL_OID_MAX 9000UL
static ULONG g_eapol_par1;      /* last parameters[1] of ffffff0d, for the log */
static unsigned g_eapol_short;  /* ffffff0d BUFFER_TOO_SHORT answers logged */
static int wrapper_oid(struct iwm_os2_ioctl *r, int *rc)
{
    ULONG oid = r->parameters[0];
    int set = r->function == GENMAC_WRAPPER_OID_SET;
    uint8_t *d = (uint8_t *)r->data;
    ULONG room = r->data_length;
    unsigned slot;
    uint16_t n;

    if (oid != 0xFFFFFF0BUL && oid != 0xFFFFFF0CUL && oid != 0xFFFFFF0DUL &&
        oid != 0xFFFFFF0EUL && oid != 0x0001010EUL)
        return 0;
    if (oid == 0xFFFFFF0DUL)
        g_eapol_par1 = r->parameters[1];
    if ((oid == 0xFFFFFF0DUL || oid == 0xFFFFFF0EUL) &&
        r->parameters[1] > room && r->parameters[1] <= IWM_EAPOL_OID_MAX)
        room = r->parameters[1];
    r->parameters[2] = 0;
    r->parameters[3] = 0;
    r->data_actual = 0;
    *rc = IWM_OK;
    if (oid == 0x0001010EUL) {                    /* packet filter */
        if (!d || room < 4U) {
            r->parameters[3] = IWM_NDIS_STATUS_INVALID_DATA;
            *rc = IWM_EINVAL;
        } else if (set) {
            g_pkt_filter = iwm_get_le32(d);
            r->parameters[2] = 4;
        } else {
            d[0] = (uint8_t)g_pkt_filter;
            d[1] = (uint8_t)(g_pkt_filter >> 8);
            d[2] = (uint8_t)(g_pkt_filter >> 16);
            d[3] = (uint8_t)(g_pkt_filter >> 24);
            r->parameters[2] = 4;
            r->data_actual = 4;
        }
        return 1;
    }
    if (set != (oid == 0xFFFFFF0BUL || oid == 0xFFFFFF0EUL)) {
        r->parameters[3] = IWM_NDIS_STATUS_NOT_SUPPORTED;
        *rc = IWM_ENOTSUP;
        return 1;
    }
    switch (oid) {
    case 0xFFFFFF0BUL:                            /* 802.1X state */
        g_eapol_on = (d && room >= 4U) ? (iwm_get_le32(d) != 0) : 1U;
        if (!g_eapol_on)
            g_eapolq_count = 0;
        if (g_eapol_on && g_supp.enabled) {
            /* d111: WPA_SUPPLICANT.EXE takes over; the internal one stops
             * after the current association and forgets its PMK. */
            (void)iwm_supp_configure(&g_supp, 0, 0, 0);
            (void)iwm_sae_configure(&g_sae, 0, 0, 0, 0);
            iwm_pmksa_flush(&g_pmksa);   /* d148 */
            dprintf(0, "iwm: iwpa config off (WPA_SUPPLICANT.EXE started 802.1X)\n");
        }
        dprintf(0, "iwm: 8021x state %u\n", (unsigned)g_eapol_on);
        break;
    case 0xFFFFFF0CUL:                            /* frames waiting */
        if (g_ad.firmware.state == IWM_FW_RUNNING && g_rxq.programmed)
            (void)iwm_rx_drain(&g_rxq);
        crash_probe("poll", 0);                   /* the supplicant's tick */
        if (!d || room < 4U) {
            r->parameters[3] = IWM_NDIS_STATUS_INVALID_DATA;
            *rc = IWM_EINVAL;
            break;
        }
        d[0] = (uint8_t)g_eapolq_count;
        d[1] = d[2] = d[3] = 0;
        r->parameters[2] = 4;
        r->data_actual = 4;
        break;
    case 0xFFFFFF0DUL:                            /* next frame */
        if (!g_eapolq_count)
            break;                                /* nothing: 0 bytes */
        slot = g_eapolq_head;
        n = g_eapolq_len[slot];
        if (!d || room < n) {
            r->parameters[2] = n;
            r->parameters[3] = 0xC0010016UL;      /* BUFFER_TOO_SHORT */
            *rc = IWM_EOVERFLOW;
            break;
        }
        memcpy(d, g_eapolq[slot], n);
        g_eapolq_head = (g_eapolq_head + 1U) % IWM_EAPOLQ_N;
        --g_eapolq_count;
        ++g_eapol_q_out;
        r->parameters[2] = n;
        r->data_actual = n <= r->data_length ? n : r->data_length;
        break;
    default:                                      /* ffffff0e: send */
        if (!d || room < 14U || room > IWM_DATA_ETH_MAX) {
            r->parameters[3] = IWM_NDIS_STATUS_INVALID_DATA;
            *rc = IWM_EINVAL;
            break;
        }
        g_phase = PH_EAPOL_TX;
        {
            /* d61: w33 - the second EAPOL frame never got a TX response and
             * the firmware asserted (SW_ERR, phase eapol-tx, dq 1 of 2).
             * Queue state before each send, and the TX command and frame
             * exactly as queued, to compare the frame that worked with the
             * one that did not. */
            struct iwm_tx_fq *dq = iwm_tx_fq_get(&g_tx, IWM_TX_DATA_QUEUE);
            dprintf(0, "iwm: eapoltx %lu len %lu dq wr %u rd %u sent %lu done %lu stale %lu seq %u\n",
                    g_eapol_sent + 1UL, room, (unsigned)dq->write,
                    (unsigned)dq->read, (ULONG)dq->sent, (ULONG)dq->done,
                    (ULONG)dq->stale, (unsigned)g_data.seq);
        }
#if IWM_EAPOL_MGMTQ
        if (room >= 14U && d[12] == 0x88 && d[13] == 0x8e && !g_data.ptk_valid)
            *rc = eapol_tx_mgmtq(d, (unsigned short)room);
        else
#endif
        *rc = iwm_d32_ndis_tx_locked(d, (unsigned short)room);
        log_txdump("eapol");
        if (*rc == IWM_OK) {
            ++g_eapol_sent;
            ++g_eapol_tx_ok;
            r->parameters[2] = room;
        } else {
            ++g_eapol_tx_err;
            r->parameters[3] = IWM_NDIS_STATUS_FAILURE;
        }
        break;
    }
    if (oid == 0xFFFFFF0BUL || oid == 0xFFFFFF0EUL ||
        (oid == 0xFFFFFF0DUL && r->parameters[2] &&
         (*rc == IWM_OK || ++g_eapol_short <= 8U)))  /* not the idle polls */
        dprintf(0, "iwm: 8021x %s %08lx len %lu par1 %lu rc %d | q %u in %lu out %lu drop %lu tx %lu/%lu\n",
                set ? "set" : "get", oid, room,
                oid == 0xFFFFFF0DUL ? g_eapol_par1 : r->parameters[1], *rc,
                g_eapolq_count,
                g_eapol_q_in, g_eapol_q_out, g_eapol_q_drop, g_eapol_tx_ok,
                g_eapol_tx_err);
    return 1;
}

/* d52: GenMAC request trace, by value.  Successful GETs are not logged one by
 * one (XWLAN polls them every few seconds), but the log then cannot show what
 * a client such as WPA_SUPPLICANT.EXE was told: it can reject a request that
 * succeeded (a value it does not accept) without a single failure appearing.
 * Every GET and SET of every OID is therefore compared with the last one seen
 * for the same function and OID, and logged when the result, the NDIS status,
 * the length or the first dword differs.  A polled OID answering the same
 * thing is silent; a client's one-off probe, a changed answer and anything
 * unsupported are each logged.  Bounded to IWM_OIDTR_LINES lines. */
#ifndef IWM_OIDTR_LINES
#define IWM_OIDTR_LINES 160U
#endif
#define IWM_OIDTR_SLOTS 40U
struct iwm_oidtr {
    ULONG fn;
    ULONG oid;
    ULONG len;
    ULONG st;
    ULONG v0;
    ULONG n;
    long rc;
    UCHAR used;
};
static struct iwm_oidtr g_oidtr[IWM_OIDTR_SLOTS];
static ULONG g_oidtr_lines;
static ULONG g_oidtr_overflow;

static void oid_trace(ULONG fn, ULONG oid, ULONG len, int rc, ULONG st,
                      const void *data)
{
    unsigned i;
    struct iwm_oidtr *t = 0;
    ULONG v0 = 0;
    if (data && len >= 4U && rc == IWM_OK && st == 0)
        v0 = iwm_get_le32((const uint8_t *)data);   /* meaningless on failure */
    for (i = 0; i < IWM_OIDTR_SLOTS; ++i) {
        if (g_oidtr[i].used && g_oidtr[i].fn == fn && g_oidtr[i].oid == oid) {
            t = &g_oidtr[i];
            break;
        }
        if (!g_oidtr[i].used) {
            t = &g_oidtr[i];
            t->used = 1;
            t->fn = fn;
            t->oid = oid;
            t->n = 0;
            t->len = (ULONG)-1;           /* force the first line */
            break;
        }
    }
    if (!t) {
        ++g_oidtr_overflow;
        return;
    }
    ++t->n;
    if (t->len == len && t->rc == (long)rc && t->st == st && t->v0 == v0)
        return;
    t->len = len;
    t->rc = (long)rc;
    t->st = st;
    t->v0 = v0;
    if (g_oidtr_lines >= IWM_OIDTR_LINES) {
        ++g_oidtr_overflow;
        return;
    }
    ++g_oidtr_lines;
    dprintf(0, "iwm: oidtr %s oid %08lx len %lu rc %d st %08lx v0 %08lx #%lu\n",
            fn == GENMAC_WRAPPER_OID_GET ? "get" : "set", oid, len, rc, st,
            v0, t->n);
}

static void ioctl_body(REQPACKET *prp);

/* d100: serialize IOCTLs (see g_ioctl_busy).  A second caller yields until
 * the first has finished; the flag is taken under the driver spinlock, so
 * two processors cannot both take it. */
void iwm_d32_ioctl(REQPACKET *prp)
{
    int queued = 0;
    for (;;) {
        iwm_d32_lock();
        if (!g_ioctl_busy) {
            g_ioctl_busy = 1;
            iwm_d32_unlock();
            break;
        }
        iwm_d32_unlock();
        if (!queued) {
            queued = 1;
            ++g_ioctl_queued;
        }
        ++g_ioctl_queue_yields;
        Dev32Help_Yield();
    }
    ioctl_body(prp);
    iwm_d32_lock();
    g_ioctl_busy = 0;
    iwm_d32_unlock();
}

static void ioctl_body(REQPACKET *prp)
{
    static struct iwm_os2_ioctl req;   /* static: see W112 note */
    void *data = 0;
    ULONG *parm = 0;
    unsigned parm_n = 0;        /* ULONGs of the caller's parameter packet */
    UCHAR cat = prp->ioctl.bCategory;
    int rc;

    if (cat != IWM_IOCTL_CATEGORY && cat != GENMAC_CATEGORY) {
        prp->usStatus = RPDONE | RPERR_BADCOMMAND;
        return;
    }
    if (!g_attached) {
        dprintf(0, "iwm: ioctl cat %x before attach\n", (int)cat);
        prp->usStatus = RPDONE | RPERR_NOTREADY;
        return;
    }
    memset(&req, 0, sizeof(req));
    req.category = cat;
    req.function = prp->ioctl.bFunction;

    if (prp->ioctl.usDataLen) {
        data = Far16ToFlat(prp->ioctl.pvData);
        if (!data) {
            prp->usStatus = RPDONE | RPERR_PARAMETER;
            return;
        }
    }
    req.data = data;
    req.data_length = prp->ioctl.usDataLen;

    /* GenMAC: OID in parameters[0]; bytes done and NDIS status come back
     * in parameters[2] and [3]. */
    /* d55: the OS/2 wpa_supplicant (packet32.c) passes a 12-byte parameter
     * packet { OID, length, out } and reads the NDIS status from [1] and the
     * byte count from [2]; genmac.dim/XWLAN pass 16 bytes and read the status
     * from [3].  ParmLen 0 is a 16-bit caller with the 16-byte block.  This
     * is the layout rtl_nic.c answers with; d54 required 16 bytes and left
     * [1] = the request length, so the supplicant read "status 6" for
     * OID_802_3_CURRENT_ADDRESS and gave up ("Failed to initialize driver
     * interface"). */
    if (cat == GENMAC_CATEGORY) {
        parm_n = prp->ioctl.usParmLen == 0 ? 4U :
                 (prp->ioctl.usParmLen >= sizeof(req.parameters) ? 4U :
                  (prp->ioctl.usParmLen >= 12U ? 3U : 0U));
        if (!parm_n) {
            dprintf(0, "iwm: genmac fn %x parm len %u too short\n",
                    (int)req.function, (unsigned)prp->ioctl.usParmLen);
            prp->usStatus = RPDONE | RPERR_PARAMETER;
            return;
        }
        parm = (ULONG *)Far16ToFlat(prp->ioctl.pvParm);
        if (!parm) {
            prp->usStatus = RPDONE | RPERR_PARAMETER;
            return;
        }
        memcpy(req.parameters, parm, parm_n * sizeof(ULONG));
    }

    /* d108: an interrupt-time drain may be running on another processor
     * without g_lock now; wait for it before this thread drains RX. */
    for (;;) {
        iwm_d32_lock();
        g_task_time = 1;        /* RX now drained by this thread only */
        if (!g_rx_owner) {
            iwm_d32_unlock();
            break;
        }
        iwm_d32_unlock();
        Dev32Help_Yield();
    }
    g_wait_us = 0;
    g_ioctl_wait_us = 0;
    /* d129: the image read at DEVICE= init is booted here, in the first
     * caller's task context, where d_delay() may yield.  Init time may not
     * yield, and the boot waits for ALIVE and runs the INIT/runtime
     * sequence. */
    if (g_fw_boot_deferred) {
        g_fw_boot_deferred = 0;
        if (g_ad.firmware.state == IWM_FW_LOADING) {
            int boot = start_init_firmware();
            dprintf(0, "iwm: deferred boot of init-time firmware rc %d state %d\n",
                    boot, (int)g_ad.firmware.state);
        }
    }
    handle_deauth();
    /* d119: host rate adaptation moves the start of the rate table; report
     * the current one (XWLAN polls OID_GEN_LINK_SPEED every 500 ms). */
    if (g_ad.connected)
        iwm_genmac_link_info(&g_ad, g_ad.network_type,
                             iwm_sta_tx_rate_kbps(&g_sta));
    if (cat != GENMAC_CATEGORY ||
        (!iwpa_oid(&req, &rc) && !wrapper_oid(&req, &rc)))
        rc = iwm_os2_ioctl_dispatch(&g_ad, &req);
    if (cat == GENMAC_CATEGORY && rc == IWM_OK &&
        req.function == GENMAC_WRAPPER_OID_SET &&
        req.parameters[0] == OID_802_11_BSSID_LIST_SCAN)
        run_xwlan_scan();
    if (cat == GENMAC_CATEGORY && rc == IWM_OK &&
        req.function == GENMAC_WRAPPER_OID_SET &&
        req.parameters[0] == OID_IWM_RADIO)
        dprintf(0, "iwm: radio %s (connected %u)\n",
                g_ad.radio_off ? "off" : "on", (unsigned)g_ad.connected);
    if (cat == GENMAC_CATEGORY && rc == IWM_OK && g_ad.assoc_request) {
        dprintf(0, "iwm: assoc request %u from oid %08lx\n",
                (unsigned)g_ad.assoc_request, (ULONG)req.parameters[0]);
        run_associate();
    }
    /* d135: the radio's power follows the switch, after the disassociation
     * above.  A failed boot leaves the switch off, so GET OID_IWM_RADIO (and
     * SSIDCONNECT's read-back) reports that the radio did not come on. */
    if (cat == GENMAC_CATEGORY && rc == IWM_OK &&
        req.function == GENMAC_WRAPPER_OID_SET &&
        req.parameters[0] == OID_IWM_RADIO) {
        if (g_ad.radio_off)
            radio_power_off();
        else if (g_rf_down && radio_power_on() != IWM_OK) {
            g_ad.radio_off = 1;
            ++g_ad.status_generation;
        }
    }
    if (cat == GENMAC_CATEGORY && rc == IWM_OK && g_ad.key_req.pending)
        run_key_request(&req.parameters[3]);

    if (parm) {
        parm[1] = req.parameters[3];          /* NDIS status (wpa_supplicant) */
        parm[2] = req.parameters[2];          /* bytes done / needed */
        if (parm_n > 3U)
            parm[3] = req.parameters[3];      /* NDIS status (genmac.dim) */
    }
    if (req.data_actual && req.data_actual <= prp->ioctl.usDataLen)
        prp->ioctl.usDataLen = (USHORT)req.data_actual;

    if (cat == GENMAC_CATEGORY)
        oid_trace(req.function, req.parameters[0], req.data_length, rc,
                  req.parameters[3], data);

    if (cat == GENMAC_CATEGORY) {
        /* XWLAN polls about a dozen GET OIDs every few seconds; logging each
         * successful one filled the 64 KB WRND32 log before the connect
         * attempt (d12, d13).  Successful GETs are counted, not logged. */
        static ULONG quiet_gets;
        if ((req.function == GENMAC_WRAPPER_OID_GET && rc == IWM_OK &&
             req.parameters[3] == 0) ||
            req.parameters[0] == 0xFFFFFF0CUL ||
            req.parameters[0] == 0xFFFFFF0DUL) {
            /* d58: the 802.1X polls are logged by wrapper_oid() (w31: their
             * failures filled the 64 KB log before the run ended) */
            ++quiet_gets;
        } else {
            dprintf(0, "iwm: genmac fn %x oid %08lx len %lu rc %d done %lu st %08lx gets %lu\n",
                    (int)req.function, (ULONG)req.parameters[0],
                    (ULONG)req.data_length, rc, (ULONG)req.parameters[2],
                    (ULONG)req.parameters[3], quiet_gets);
        }
        /* d13: SET OID_802_11_SSID returned rc 0 twice but no "assoc select"
         * line followed, so no association request was recorded.  Show what
         * arrived and the state that decided it (fw 4 = RUNNING). */
        if (req.function == GENMAC_WRAPPER_OID_SET &&
            req.parameters[0] == OID_802_11_SSID && data &&
            req.data_length >= 4U) {
            static char sname[33];   /* static: see W112 note */
            ULONG slen = iwm_get_le32((const uint8_t *)data);
            unsigned k;
            for (k = 0; k < slen && k < 32U && 4U + k < req.data_length; ++k) {
                UCHAR ch = ((const UCHAR *)data)[4U + k];
                sname[k] = (ch < 0x20 || ch > 0x7e) ? '?' : (char)ch;
            }
            sname[k] = 0;
            dprintf(0, "iwm: genmac set ssid len %lu '%s' stored %u fw %u request %u\n",
                    slen, sname, (unsigned)g_ad.ssid_length,
                    (unsigned)g_ad.firmware.state,
                    (unsigned)g_ad.assoc_request);
        }
        /* A rejected SET ends XWLAN's connect sequence (d9: REMOVE_WEP), so
         * record the payload of whatever was refused. */
        if (req.function == GENMAC_WRAPPER_OID_SET && rc != IWM_OK && data) {
            static UCHAR rej[8];   /* static: see W112 note */
            unsigned n = req.data_length < 8U ? (unsigned)req.data_length : 8U;
            memset(rej, 0, sizeof(rej));
            memcpy(rej, data, n);
            dprintf(0, "iwm: genmac set rejected oid %08lx data %02x%02x%02x%02x %02x%02x%02x%02x\n",
                    (ULONG)req.parameters[0], rej[0], rej[1], rej[2], rej[3],
                    rej[4], rej[5], rej[6], rej[7]);
        }
    } else {
        if (req.function == IWM_IOCTL_FW_COMMIT) {
            log_commit(rc);
            /* COMMIT reports the transfer (length, CRC, TLV parse). The INIT
             * boot result is logged and kept in firmware.last_error for
             * FW_STATUS; a failed boot still leaves the session FAILED and
             * scan gated, but no longer looks like a failed copy. */
            if (rc == IWM_OK && g_ad.firmware.state == IWM_FW_LOADING) {
                int boot = start_init_firmware();
                if (boot != IWM_OK)
                    dprintf(0, "iwm: transfer ok, init boot failed rc %d\n",
                            boot);
            }
        }
        if (req.function != IWM_IOCTL_FW_DATA || rc != IWM_OK)
            dprintf(0, "iwm: fw fn %d len %lu rc %d state %d accepted %lu\n",
                    (int)req.function, (ULONG)req.data_length, rc,
                    (int)g_ad.firmware.state, (ULONG)g_ad.firmware.accepted);
    }

    handle_deauth();
#if IWM_BCN_LOSS || IWM_ROAM
    if (cat == GENMAC_CATEGORY)
        roam_service();                  /* d148 */
#endif
    iwm_d32_lock();
    g_task_time = 0;
    iwm_d32_unlock();
    /* Frames that arrived while this IOCTL ran and were not drained by it
     * would otherwise wait for the next interrupt.  d117a: one pass in this
     * (the caller's) thread; anything after that goes to the interrupt
     * path through the RX periodic interrupt (isr_drain_n()). */
    isr_drain_n(1UL);
    fw_health();
    crash_probe("ioctl", 0);
    if (g_ioctl_wait_us >= 100000UL)
        dprintf(0, "iwm: ioctl cat %x fn %x waited %lu ms yields %lu\n",
                (int)cat, (int)req.function, g_ioctl_wait_us / 1000UL,
                g_yields);

    /* A syntactically valid GenMAC request reports protocol failures through
     * parameters[3].  Returning an OS/2 request-packet error as well hides the
     * NDIS status from XWLAN and turns ADAPTER_NOT_READY into a generic IOCTL
     * failure. */
    if (cat == GENMAC_CATEGORY && req.parameters[3] != 0) {
        prp->usStatus = RPDONE;
        return;
    }

    switch (rc) {
    case IWM_OK:
        prp->usStatus = RPDONE;
        break;
    case IWM_EINVAL:
    case IWM_EOVERFLOW:
        prp->usStatus = RPDONE | RPERR_PARAMETER;
        break;
    case IWM_ENOTSUP:
        /* An unsupported OID is a normal GenMAC answer: the NDIS status in
         * parameters[3] says NOT_SUPPORTED, so let XWLAN read it. */
        prp->usStatus = cat == GENMAC_CATEGORY ? RPDONE
                                               : (RPDONE | RPERR_BADCOMMAND);
        break;
    default:
        prp->usStatus = RPDONE | RPERR_GENERAL;
        break;
    }
}


