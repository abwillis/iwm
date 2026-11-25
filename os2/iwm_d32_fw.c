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
#include "iwm_ndis.h"
#include "iwm_os2.h"
#include "iwm_d32.h"

#define IWM_VENDOR  0x8086
#define IWM_DEVICE  0xA370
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

static void d_delay(void *c, uint32_t us)
{
    (void)c;
    msi_watch();
    udelay((ULONG)us);
    if (!g_task_time)
        return;
    g_ioctl_wait_us += us;
    g_wait_us += us;
    if (g_wait_us >= IWM_YIELD_US) {
        g_wait_us = 0;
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
struct iwm_fwbig {
    struct iwm_scan_cache scan;
    struct iwm_tx_transport tx;
    struct iwm_init_fw init;
    struct iwm_rt_fw rt;
    struct iwm_assoc assoc;
    struct iwm_sta sta;
};
static struct iwm_fwbig *g_big;
#define g_scan (g_big->scan)
#define g_tx   (g_big->tx)
#define g_init (g_big->init)
#define g_rt   (g_big->rt)
#define g_as   (g_big->assoc)
#define g_sta  (g_big->sta)
static int g_attached;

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
        dprintf(0, "iwm: state block %lu bytes at %08lx\n",
                (ULONG)sizeof(struct iwm_fwbig), (ULONG)g_big);
    }
    iwm_adapter_init(&g_ad, &g_ops, 0);
    iwm_genmac_bind_scan_cache(&g_ad, &g_scan);
    rc = iwm_adapter_probe(&g_ad, IWM_VENDOR, IWM_DEVICE, 0,
                           (uint8_t)iwm_m1_irq);
    if (rc != IWM_OK)
        return rc;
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
        iwm_d32_ndis_bind(&g_ndis, &g_ad);
        rc = iwm_ndis_start(&g_ndis);
        dprintf(0, "iwm: NDIS start %d\n", rc);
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
static struct iwm_data g_data;
static uint8_t g_rx_eth[IWM_DATA_ETH_MAX];
static int g_in_isr;
static ULONG g_isr_drains;
static int g_deauth_pending;
static uint16_t g_deauth_reason;
static uint8_t g_deauth_fc;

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
/* d24 probe: two DHCPDISCOVERs with different xid, one asking for a unicast
 * reply (BOOTP flags 0, as Linux dhcpcd does) and one for a broadcast reply.
 * Replies are matched to a probe by xid and by L2 destination. */
#define IWM_DHCP_PROBES 2U
static uint32_t g_probe_xid[IWM_DHCP_PROBES];
static ULONG g_probe_rep[IWM_DHCP_PROBES];      /* replies per probe */
static ULONG g_probe_rep_bc[IWM_DHCP_PROBES];   /* of those, sent to ff:..:ff */
static ULONG g_dhcp_stray;                      /* port 68, unknown xid */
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
static ULONG g_addba_ok;          /* declined and queued */
static int g_addba_rc;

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
#define IWM_EAPOLQ_N    4U
#define IWM_EAPOLQ_LEN  512U
static uint8_t g_eapolq[IWM_EAPOLQ_N][IWM_EAPOLQ_LEN];
static uint16_t g_eapolq_len[IWM_EAPOLQ_N];
static unsigned g_eapolq_head, g_eapolq_count;
static uint8_t g_eapol_on;
#define IWM_DQ_TXLOG 24U
static unsigned g_dq_txlog;     /* d59: data TX responses logged */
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

static void data_rx(const uint8_t *payload, uint32_t len)
{
    uint16_t n = 0;
    int drc;
    g_data.rx_pkt_flags = g_rxq.last_flags;
    drc = iwm_data_rx(&g_data, payload, len, g_rx_eth, sizeof(g_rx_eth), &n);
    if (drc != IWM_OK) {
        rxdiag_reject(payload, len, drc);
        return;
    }
    if (n >= 50U && g_rx_eth[12] == 0x08 && g_rx_eth[13] == 0x00 &&
        g_rx_eth[23] == 17 && g_rx_eth[36] == 0 && g_rx_eth[37] == 68) {
        /* BOOTP xid: Ethernet 14 + IP 20 + UDP 8 + op/htype/hlen/hops 4. */
        uint32_t xid = ((uint32_t)g_rx_eth[46] << 24) |
                       ((uint32_t)g_rx_eth[47] << 16) |
                       ((uint32_t)g_rx_eth[48] << 8) | g_rx_eth[49];
        unsigned k;
        ++g_dhcp_replies;
        for (k = 0; k < IWM_DHCP_PROBES && xid != g_probe_xid[k]; ++k)
            ;
        if (k < IWM_DHCP_PROBES) {
            ++g_probe_rep[k];
            if ((g_rx_eth[0] & g_rx_eth[1] & g_rx_eth[2] & g_rx_eth[3] &
                 g_rx_eth[4] & g_rx_eth[5]) == 0xffU)
                ++g_probe_rep_bc[k];
        } else {
            ++g_dhcp_stray;
        }
    }
    if (g_rxlog_n < IWM_RXLOG) {
        struct iwm_rxlog *l = &g_rxlog[g_rxlog_n++];
        l->len = n;
        memcpy(l->dst, g_rx_eth, 6);
        memcpy(l->src, g_rx_eth + 6, 6);
        memcpy(l->b, g_rx_eth + 12, n >= 28U ? 16U : (unsigned)(n - 12U));
    }
    if (g_eapol_on && n >= 14U && g_rx_eth[12] == 0x88 && g_rx_eth[13] == 0x8e) {
        eapolq_put(g_rx_eth, n);          /* for the supplicant, not TCP/IP */
        return;
    }
    iwm_ndis_receive(&g_ndis, g_rx_eth, n);
}

#ifndef IWM_DIAG
#define IWM_DIAG 1
#endif
#if IWM_DIAG
static void rxdesc_note(const uint8_t *p, uint32_t len);
static void dirrate_note(const uint8_t *p, uint32_t len);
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

static void os2_notif(void *ctx, uint8_t cmd, uint8_t group, uint16_t seq,
                      const uint8_t *payload, uint32_t len)
{
    rxraw_note(cmd, group, seq, payload, len);
    iwm_sta_notif(ctx, cmd, group, seq, payload, len);
    /* Beacons of the BSS seen while the association runs: the MAC context needs
     * their timestamp, device clock and DTIM count (struct iwm_sta). */
    if (group <= 1U && cmd == IWM_CMD_RX_MPDU)
        iwm_sta_beacon_sync((struct iwm_sta *)ctx, payload, len);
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
    }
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
#if IWM_DIAG
    if (group <= 1U && cmd == IWM_CMD_RX_MPDU && g_data.up) {
        rxdesc_note(payload, len);
        dirrate_note(payload, len);
    }
#endif
    if (group <= 1U && cmd == IWM_CMD_RX_MPDU && g_data.up) {
        rxafter_note(payload, len);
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
/* d79: 1 = all data (open and WPA2, any size) as non-QoS frames on queue 5;
 * 0 = QoS TID 7 data on queue 4 (d77 and earlier). */
/* d81: 0 by default again - data goes as QoS TID 0 on the best-effort queue
 * (IWM_TX_DATA_QUEUE 10).  1 = the d79 non-QoS queue-5 path (fpfww: working
 * WPA2 traffic at 1 Mb/s). */
#ifndef IWM_DATA_NONQOS
#define IWM_DATA_NONQOS 0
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
#if IWM_DATA_NONQOS
    /* d79: fpfg (d78) - on the open BSS, DHCP and ARP sent as non-QoS data on
     * management queue 5 were answered (OFFER, ACK, ARP reply; 192.168.10.20
     * leased) while the same frames as QoS TID 7 data on queue 4 never were.
     * All data now goes this way, encrypted with the pairwise key once it is
     * installed.  Rate and retries are the management TX command's. */
    {
        static uint8_t txc[IWM_TX_TXCMD_SIZE];
        static unsigned nq_logged;
        unsigned sq = ((unsigned)g_as.seq & 0x0fffU) << 4;
        g_as.seq = (uint16_t)((g_as.seq + 1U) & 0x0fffU);
        iwm_sta_mgmt_txcmd_build(&g_sta, 0x08U, txc);
        rc = iwm_data_tx_nonqos(&g_data, (const uint8_t *)eth, (uint16_t)len,
                                IWM_TX_MGMT_QUEUE, txc, (uint16_t)sq);
        if (nq_logged < 6U && !g_in_isr) {
            ++nq_logged;
            dprintf(0, "iwm: nonqos tx len %u type %02x%02x enc %u seq %u rc %d\n",
                    (unsigned)len, ((const uint8_t *)eth)[12],
                    ((const uint8_t *)eth)[13], (unsigned)g_data.ptk_valid,
                    sq >> 4, rc);
        }
        (void)enc_dumped;
        return rc;
    }
#else
    rc = iwm_data_tx(&g_data, (const uint8_t *)eth, (uint16_t)len);
    if (rc == IWM_OK && g_data.ptk_valid && enc_dumped < 2U) {
        ++enc_dumped;
        if (!g_in_isr)
            log_txdump("encdata");
    }
    return rc;
#endif
}

/* From the interrupt handler: drain RX when the runtime firmware is up and
 * no IOCTL owns the queue.  g_task_time changes only under the same lock. */
static void isr_drain(void)
{
    if (g_ad.firmware.state != IWM_FW_RUNNING || !g_rxq.programmed)
        return;
    iwm_d32_lock();
    if (!g_task_time) {
        g_in_isr = 1;
        ++g_isr_drains;
        (void)iwm_rx_drain(&g_rxq);
        g_in_isr = 0;
    }
    iwm_d32_unlock();
}

/* d51: the first data-queue TX commands and 802.11 frames exactly as queued,
 * as little-endian dwords.  They line up with the Linux kprobe dumps in
 * iwl-tx-payloads.txt: the cmd dwords are t0[0..13] and the frame dwords are
 * t0[14..]/f0 (frame control first).  Dwords 14 and 15 of cmd are padding.
 * dram_lsb (cmd dword 11) differs on purpose: Linux fills it after the
 * probe point. */
static void log_txdump(const char *why)
{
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
    g_tx.dump_n = 0;
}

static void log_data(const char *why)
{
    unsigned i;
    dprintf(0,
        "iwm: data %s up %u tx ok %lu err %lu rc %ld rx ok %lu (ucast %lu bcast %lu mcast %lu) dhcp %lu notdata %lu otherbss %lu echo %lu prot %lu amsdu %lu null %lu bad %lu isr drains %lu\n",
        why, (unsigned)g_data.up, (ULONG)g_data.tx_ok, (ULONG)g_data.tx_err,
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
    dprintf(0, "iwm: addba req %lu declined %lu rc %d\n", g_addba_req,
            g_addba_ok, g_addba_rc);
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
    dprintf(0, "iwm: txq stale data %lu mgmt %lu nested rx drains %lu\n",
            (ULONG)iwm_tx_fq_get(&g_tx, IWM_TX_DATA_QUEUE)->stale,
            (ULONG)iwm_tx_fq_get(&g_tx, IWM_TX_MGMT_QUEUE)->stale,
            (ULONG)g_rxq.nested_drains);
    log_rxdiag(why);
    iwm_d32_ndis_log(why);
    iwm_d32_ndis_log_rx(why);
    log_txdump(why);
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
            "iwm: crashq %s data wr %u rd %u sent %lu done %lu stale %lu | mgmt wr %u rd %u sent %lu done %lu | cmd wr %u rd %u\n",
            tag, (unsigned)dq->write, (unsigned)dq->read, (ULONG)dq->sent,
            (ULONG)dq->done, (ULONG)dq->stale, (unsigned)mq->write,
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

/* XWLAN OID_802_11_BSSID_LIST_SCAN: GenMAC has emptied the cache and set
 * SCANNING; run one firmware scan synchronously, then complete it so the
 * following OID_802_11_BSSID_LIST query returns the results. */
static int g_scan_busy;

static void run_xwlan_scan(void)
{
    int rc;
    if (g_scan_busy) {
        dprintf(0, "iwm: scan request while a scan is running, ignored\n");
        return;
    }
    if (g_ad.connected) {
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
 * IWM_HT=1 announces HT (20 MHz, no aggregation) in the association request
 * when the AP has an HT element.  Off by default: it changes what the AP
 * sends, so enable it only after the legacy data path works.  A-MPDU
 * aggregation is declined (see as_mgmt_rx), so no reorder buffer is needed. */
#define IWM_HT 1
#ifndef IWM_HT
#define IWM_HT 0
#endif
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
static struct iwm_scan_result g_as_bss;
static ULONG g_as_ms;
/* d20: association succeeded but the AP never answered a data frame.  What the
 * AP agreed to (WMM parameter element, HT, rates) is in its association
 * response, which was never logged. */
static uint8_t g_as_resp[320];   /* w3 log: the AP's response is 227 bytes */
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

/* log_frame() without the rows that are all zero (the offset is on every row,
 * so a gap is unambiguous). */
static void log_frame_nz(const char *tag, const uint8_t *f, unsigned n)
{
    static char line[33];   /* static: see W112 note */
    static const char hex[] = "0123456789abcdef";
    unsigned off, k, w, nz;
    for (off = 0; off < n; off += 16U) {
        w = n - off < 16U ? n - off : 16U;
        for (nz = 0, k = 0; k < w; ++k)
            nz |= f[off + k];
        if (!nz)
            continue;
        for (k = 0; k < w; ++k) {
            line[2U * k] = hex[f[off + k] >> 4];
            line[2U * k + 1U] = hex[f[off + k] & 15U];
        }
        line[2U * w] = 0;
        dprintf(0, "iwm: %s +%02x %s\n", tag, off, line);
    }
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

/* ---- firmware statistics */
#define IWM_FWSTAT_MAX 640U
static uint8_t g_fwstat[2][IWM_FWSTAT_MAX];
static uint16_t g_fwstat_len[2];
static int g_fwstat_rc[2];

static void fwstat_take(unsigned k)
{
    static const uint8_t flags[4] = { 0, 0, 0, 0 };   /* no clear */
    g_fwstat_len[k] = 0;
    g_fwstat_rc[k] = iwm_rt_fw_send_large(&g_rt, 0x09cU, flags, sizeof(flags),
                                          g_fwstat[k], IWM_FWSTAT_MAX,
                                          &g_fwstat_len[k]);
}

static ULONG fwstat_w(unsigned k, unsigned off)
{
    if (off + 4U > g_fwstat_len[k] || off + 4U > IWM_FWSTAT_MAX)
        return 0;
    return (ULONG)iwm_get_le32(&g_fwstat[k][off]);
}

/* STATISTICS_NTFY_API_S_VER_14 on this firmware (564 bytes), layout from the
 * Linux fw/api/stats.h structures and checked against two Linux captures and
 * both w13 logs (beacon RSSI 24/27 dBm = energy 24/27, interference flag 1,
 * beacon_counter = channel_beacons, beacon_filter average energy 25):
 *   0    flag
 *   4    rx.ofdm  5 words: unresponded_rts, rxe_frame_lmt_overrun,
 *                          sent_ba_rsp_cnt, dsp_self_kill, reserved
 *   24   rx.cck   the same
 *   44   rx.general, 20 words: bogus_cts, bogus_ack, non_channel_beacons,
 *        channel_beacons, num_missed_bcon, adc_rx_saturation_time,
 *        ina_detection_search_time, beacon_silence_rssi_a/b/c,
 *        interference_data_flag, channel_load, beacon_rssi_a/b/c,
 *        beacon_energy_a/b/c, num_bt_kills, mac_id
 *   124  rx.ofdm_ht: mh_format_err, agg_mpdu_cnt, agg_cnt, unsupport_mcs
 *   140  tx (180 bytes, not decoded)
 *   320  general: radio_temperature +0, dbg +4, sleep_time +28, slots_out +32,
 *        slots_idle +36, ttl_timestamp +40, slow_div +44, rx_enable_counter
 *        +68, num_of_sos_states +72, beacon_filtered +76, missed_beacons +80,
 *        beacon_filter_average_energy/reason/current_energy +84.., bt_activity
 *        +92, rx_time +124, on_time_rf +132, on_time_scan +140, tx_time +148
 *        (each le64), beacon_counter[4] +156, beacon_average_energy[4] +172
 *   500  load_stats (64 bytes, not decoded)
 * The old decode used the BSD layout (VER_3): its "sent_ack" at offset 56 is
 * channel_beacons and its "mh_format_err" at 72 is beacon_silence_rssi_a. */
#define IWM_FWS_RXGEN   44U
#define IWM_FWS_RXHT    124U
#define IWM_FWS_GEN     320U
#define FWS(off)  fwstat_w(1, (off))
#define FWD(off)  (fwstat_w(1, (off)) - fwstat_w(0, (off)))

static void fwstat_log(void)
{
    unsigned g = IWM_FWS_GEN;
    dprintf(0, "iwm: fwstat before rc %d len %u after rc %d len %u flag %08lx\n",
            g_fwstat_rc[0], (unsigned)g_fwstat_len[0], g_fwstat_rc[1],
            (unsigned)g_fwstat_len[1], fwstat_w(1, 0));
    if (g_fwstat_rc[1] != IWM_OK || g_fwstat_len[1] < 500U)
        return;
    dprintf(0,
        "iwm: fwstat beacons channel %lu (+%lu) other-channel %lu missed %lu | rssi a/b %lu/%lu energy a/b %lu/%lu | bogus cts/ack %lu/%lu\n",
        FWS(IWM_FWS_RXGEN + 12U), FWD(IWM_FWS_RXGEN + 12U),
        FWS(IWM_FWS_RXGEN + 8U), FWS(IWM_FWS_RXGEN + 16U),
        FWS(IWM_FWS_RXGEN + 48U), FWS(IWM_FWS_RXGEN + 52U),
        FWS(IWM_FWS_RXGEN + 60U), FWS(IWM_FWS_RXGEN + 64U),
        FWS(IWM_FWS_RXGEN), FWS(IWM_FWS_RXGEN + 4U));
    dprintf(0,
        "iwm: fwstat ht agg-mpdu %lu (+%lu) agg %lu (+%lu) mh-err %lu unsupported-mcs %lu | ofdm unresp-rts %lu lmt-overrun %lu ba-rsp %lu | cck %lu %lu %lu\n",
        FWS(IWM_FWS_RXHT + 4U), FWD(IWM_FWS_RXHT + 4U),
        FWS(IWM_FWS_RXHT + 8U), FWD(IWM_FWS_RXHT + 8U),
        FWS(IWM_FWS_RXHT), FWS(IWM_FWS_RXHT + 12U),
        FWS(4U), FWS(8U), FWS(12U), FWS(24U), FWS(28U), FWS(32U));
    dprintf(0,
        "iwm: fwstat radio rx-time %lu (+%lu) tx-time %lu (+%lu) on-rf %lu (+%lu) on-scan %lu | sleep %lu (+%lu) slots out/idle %lu/%lu | bf filtered %lu missed %lu avg/reason/cur %u/%u/%u | beacon-counter %lu avg-energy %u\n",
        FWS(g + 124U), FWD(g + 124U), FWS(g + 148U), FWD(g + 148U),
        FWS(g + 132U), FWD(g + 132U), FWS(g + 140U),
        FWS(g + 28U), FWD(g + 28U), FWS(g + 32U), FWS(g + 36U),
        FWS(g + 76U), FWS(g + 80U),
        (unsigned)g_fwstat[1][g + 84U], (unsigned)g_fwstat[1][g + 85U],
        (unsigned)g_fwstat[1][g + 86U], FWS(g + 156U),
        (unsigned)g_fwstat[1][g + 172U]);
    log_frame_nz("fwstatraw", g_fwstat[1],
                 g_fwstat_len[1] < IWM_FWSTAT_MAX ? g_fwstat_len[1]
                                                  : IWM_FWSTAT_MAX);
}

/* ---- RX MPDU descriptors of our BSS after association */
#define IWM_RXDESC 8U
#define IWM_RXDESC_BYTES 72U        /* 48 descriptor + 24 header */
static uint8_t g_rxdesc[IWM_RXDESC][IWM_RXDESC_BYTES];
static uint16_t g_rxdesc_len[IWM_RXDESC];
static unsigned g_rxdesc_n;
static ULONG g_rxdesc_more;

/* w19, promiscuous window: 1781 data frames of other stations were seen in
 * 1.5 s and none for this station or from its BSS.  Which way they travel and at
 * what rate decides whether this receiver can hear the AP's data frames at all:
 * the 12 samples logged so far (datarej, badmpdu) were all station-to-AP.
 * Frames are counted by direction (0 AP-to-station, 1 station-to-AP, 2 other)
 * and by rate class from the descriptor's rate_n_flags (offset 28): CCK
 * (bit 9), OFDM, HT (bit 8), VHT (bit 26), other (the remaining high flag bits).
 * Data frames that carry a payload only (Data and QoS Data).  Counting runs only
 * while g_dr_on is set. */
#define IWM_DR_DIRS    3U
#define IWM_DR_CLASSES 5U
static ULONG g_dr[IWM_DR_DIRS][IWM_DR_CLASSES];
static ULONG g_dr_tous, g_dr_group, g_dr_bss;
static unsigned g_dr_on;

static void dirrate_note(const uint8_t *p, uint32_t len)
{
    const uint8_t *f;
    uint32_t fl;
    ULONG rate;
    unsigned dir, cls;
    if (!g_dr_on || iwm_rx_mpdu_frame(p, len, &f, &fl) != IWM_OK || fl < 24U)
        return;
    if ((f[0] & 0x0cU) != 0x08U || (f[0] & 0x40U))
        return;
    rate = (ULONG)iwm_get_le32(p + 28U);
    if (rate & 0x200UL)
        cls = 0;                                  /* CCK */
    else if (rate & 0x100UL)
        cls = 2;                                  /* HT */
    else if (rate & (1UL << 26))
        cls = 3;                                  /* VHT */
    else if (rate & 0x0b000000UL)
        cls = 4;                                  /* HE or newer */
    else
        cls = 1;                                  /* OFDM */
    dir = (f[1] & 3U) == 2U ? 0U : ((f[1] & 3U) == 1U ? 1U : 2U);
    ++g_dr[dir][cls];
    if (dir == 0U) {
        if (memcmp(f + 4, g_ad.mac, 6) == 0)
            ++g_dr_tous;
        else if (f[4] & 1U)
            ++g_dr_group;
    }
    if ((dir == 0U && memcmp(f + 10, g_as_bss.bssid, 6) == 0) ||
        (dir == 1U && memcmp(f + 4, g_as_bss.bssid, 6) == 0))
        ++g_dr_bss;
}

static void dirrate_reset(void)
{
    memset(g_dr, 0, sizeof(g_dr));
    g_dr_tous = g_dr_group = g_dr_bss = 0;
}

static void dirrate_log(void)
{
    dprintf(0,
        "iwm: xtest dirrate from-ap cck %lu ofdm %lu ht %lu vht %lu he %lu | to-ap cck %lu ofdm %lu ht %lu vht %lu he %lu | other %lu | from-ap to-us %lu group %lu | our-bss %lu\n",
        g_dr[0][0], g_dr[0][1], g_dr[0][2], g_dr[0][3], g_dr[0][4],
        g_dr[1][0], g_dr[1][1], g_dr[1][2], g_dr[1][3], g_dr[1][4],
        g_dr[2][0] + g_dr[2][1] + g_dr[2][2] + g_dr[2][3] + g_dr[2][4],
        g_dr_tous, g_dr_group, g_dr_bss);
}

static void rxdesc_note(const uint8_t *p, uint32_t len)
{
    const uint8_t *f = p + IWM_RX_MPDU_DESC_SIZE;
    unsigned st;
    if (!g_data.up || len < IWM_RX_MPDU_DESC_SIZE + 24U)
        return;
    st = (f[0] >> 4) & 15U;
    /* our BSS (addr2 or addr3 = BSSID) or addressed to us; not beacons */
    if (!(memcmp(f + 10, g_as_bss.bssid, 6) == 0 ||
          memcmp(f + 16, g_as_bss.bssid, 6) == 0 ||
          memcmp(f + 4, g_ad.mac, 6) == 0) ||
        ((f[0] & 0x0cU) == 0 && st == 8U))
        return;
    if (g_rxdesc_n >= IWM_RXDESC) {
        ++g_rxdesc_more;
        return;
    }
    g_rxdesc_len[g_rxdesc_n] = (uint16_t)(len > 0xffffUL ? 0xffffUL : len);
    memset(g_rxdesc[g_rxdesc_n], 0, IWM_RXDESC_BYTES);
    memcpy(g_rxdesc[g_rxdesc_n], p,
           len < IWM_RXDESC_BYTES ? (unsigned)len : IWM_RXDESC_BYTES);
    ++g_rxdesc_n;
}

static void rxdesc_log(void)
{
    static char m1[18], m2[18];   /* static: see W112 note */
    unsigned i;
    for (i = 0; i < g_rxdesc_n; ++i) {
        const uint8_t *d = g_rxdesc[i], *f = d + IWM_RX_MPDU_DESC_SIZE;
        mac_str(m1, f + 4);
        mac_str(m2, f + 10);
        /* Linux iwl_rx_mpdu_desc v1 (9000): len 0, mac_flags1 2, mac_flags2 3,
         * amsdu 4, phy_info 5, status 12, hash_filter 14, sta_id_flags 15,
         * reorder 16, rss_hash 20, filter_match 24, rate_n_flags 28,
         * energy a/b 32/33, channel 34, mac_context 35. */
        dprintf(0,
            "iwm: rxdesc %u len %u mpdu %u mf1 %02x mf2 %02x amsdu %02x phy %04x status %04x hash %02x sta %u staflg %u reorder %08lx filter %08lx rate %08lx energy %u/%u ch %u macctx %u fc %02x%02x a1 %s a2 %s\n",
            i, (unsigned)g_rxdesc_len[i], (unsigned)iwm_get_le16(d),
            (unsigned)d[2], (unsigned)d[3], (unsigned)d[4],
            (unsigned)iwm_get_le16(d + 5), (unsigned)iwm_get_le16(d + 12),
            (unsigned)d[14], (unsigned)(d[15] & 0x1fU), (unsigned)(d[15] >> 5),
            (ULONG)iwm_get_le32(d + 16), (ULONG)iwm_get_le32(d + 24),
            (ULONG)iwm_get_le32(d + 28), (unsigned)d[32], (unsigned)d[33],
            (unsigned)d[34], (unsigned)d[35], (unsigned)f[0], (unsigned)f[1],
            m1, m2);
    }
    if (g_rxdesc_more)
        dprintf(0, "iwm: rxdesc more %lu\n", g_rxdesc_more);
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

static void rxregs_log(const char *why)
{
    uint32_t r[5];
    iwm_rx_debug(&g_rxq, r);
    dprintf(0,
        "iwm: rxregs %s dmacfg %08lx active %08lx widx %lu ridx %lu closed %lu finished %lu pkts %lu notif %lu malformed %lu nested %lu\n",
        why, (ULONG)r[0], (ULONG)r[1], (ULONG)r[2], (ULONG)r[3],
        (ULONG)(r[4] & 0xffffUL), (ULONG)(r[4] >> 16), (ULONG)g_rxq.packets,
        (ULONG)g_rxq.notifications, (ULONG)g_rxq.malformed,
        (ULONG)g_rxq.nested_drains);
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

/* The security element of this association, from the BSS's RSN or WPA element
 * and the modes WPA_SUPPLICANT.EXE set through OID_802_11_AUTHENTICATION_MODE
 * and OID_802_11_ENCRYPTION_STATUS before OID_802_11_SSID. */
static void wpa_prepare(void)
{
    static uint8_t sie[IWM_ASSOC_SEC_MAX];
    static char hex[2U * IWM_ASSOC_SEC_MAX + 1U];
    char *o = hex;
    unsigned i;
    int n = iwm_wpa_build_ie(&g_as_bss, g_ad.authentication_mode,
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
    int rc;
    (void)c;
    rc = iwm_sta_tx_mgmt(&g_sta, f, n);
    log_sta_cmds(first);
    dprintf(0, "iwm: assoc tx fc %02x len %u rc %d phase %u sent %lu resp %lu\n",
            (unsigned)f[0], (unsigned)n, rc, (unsigned)g_sta.phase,
            (ULONG)g_sta.tx_sent, (ULONG)g_sta.tx_resp);
    log_frame("txfrm", f, n);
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
    iwm_data_link(&g_data, g_ad.mac, g_as_bss.bssid);
    iwm_data_set_secure(&g_data, g_as.sec_len != 0U);
    /* EAPOL at the lowest basic rate on antenna B, as Linux sends it before
     * the port is authorized (CCK 1M on 2.4 GHz APs with CCK basic rates). */
    g_data.eapol_rate = g_sta.rate_base ?
                        (g_sta.rate_base | IWM_RATE_ANT_B) :
                        IWM_DATA_EAPOL_RATE_DEF;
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
        iwm_genmac_link_up(&g_ad, g_as_bss.bssid, g_as_bss.rssi_dbm);
        /* OID_802_11_ASSOCIATION_INFORMATION: what the request announced and
         * what the response said (the supplicant repeats the element in
         * message 2). */
        iwm_genmac_set_assoc_info(&g_ad, g_as.req_cap, IWM_ASSOC_LISTEN_INTERVAL,
                                  g_as_bss.bssid, g_as.sec, g_as.sec_len,
                                  g_as_resp_len >= 26U ?
                                      iwm_get_le16(g_as_resp + 24) : 0U,
                                  0U, (uint16_t)(aid | 0xc000U));
    } else {
        iwm_data_unlink(&g_data);
    }
}

static void as_down(void *c)
{
    unsigned first = g_sta.log_n;
    (void)c;
    g_phase = PH_DEAUTH_SENT;
    crash_probe("down", 1);              /* deauth queued, nothing torn down */
    if (g_data.secure)
        log_wpa("down");
    /* d77: data path and NDIS indications of the whole association (home,
     * l2n: 60+ frames decrypted, nothing showed what TCP/IP did with them) */
    log_data("down");
    iwm_data_unlink(&g_data);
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
            iwm_data_clear_ptk(&g_data);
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
            rc = iwm_data_set_ptk(&g_data, sk.key, 0U);
        if (rc == IWM_OK && k->remove && k->pairwise)
            iwm_data_clear_ptk(&g_data);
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
    (void)c;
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
    /* ADDBA request from the AP: decline it.  Only a frame is queued on
     * management queue 5 (no firmware command, nothing to wait for), so this
     * is safe from the RX callback, including inside an inner drain. */
    if (g_as.state == IWM_AS_UP && n >= 33U && f[0] == IWM_FC0_ACTION) {
        static uint8_t addba[48];   /* static: see W112 note */
        uint16_t l = iwm_assoc_build_addba_decline(&g_as, f,
                         (uint16_t)(n > 0xffffUL ? 0xffffUL : n), addba,
                         sizeof(addba));
        if (l) {
            ++g_addba_req;
            g_addba_rc = iwm_sta_tx_mgmt(&g_sta, addba, l);
            if (g_addba_rc == IWM_OK)
                ++g_addba_ok;
        }
    }
    /* While associated, a deauthentication or disassociation from the AP is
     * only recorded here: the teardown sends firmware commands and waits,
     * which must not run inside an RX drain (interrupt or IOCTL).  It is
     * handled at the next IOCTL by handle_deauth(). */
    if (g_as.state == IWM_AS_UP && n >= 26U &&
        (f[0] == IWM_FC0_DEAUTH || f[0] == IWM_FC0_DISASSOC) &&
        memcmp(f + 10, g_as_bss.bssid, 6) == 0 &&
        (memcmp(f + 4, g_ad.mac, 6) == 0 || memcmp(f + 4, bc, 6) == 0)) {
        g_deauth_fc = f[0];
        g_deauth_reason = (uint16_t)(f[24] | (f[25] << 8));
        g_deauth_pending = 1;
    }
}

static void handle_deauth(void)
{
    unsigned first = g_sta.log_n;
    if (!g_deauth_pending)
        return;
    g_deauth_pending = 0;
    if (g_as.state != IWM_AS_UP)
        return;
    dprintf(0, "iwm: assoc lost: AP sent %s reason %u\n",
            g_deauth_fc == IWM_FC0_DEAUTH ? "deauth" : "disassoc",
            (unsigned)g_deauth_reason);
    if (g_data.secure)
        log_wpa("lost");
    g_as.state = IWM_AS_FAILED;
    g_as.fail = IWM_AF_DEAUTH;
    g_as.status = g_deauth_reason;
    iwm_data_unlink(&g_data);
    iwm_sta_teardown(&g_sta);
    log_sta_cmds(first);
    iwm_genmac_link_down(&g_ad);
    log_data("lost");
}

/* Link test after association: one broadcast DHCPDISCOVER on queue 4, then
 * up to 3 s of RX.  A DHCPOFFER (UDP to port 68) proves both directions. */
/* One DHCPDISCOVER and up to 3 s of RX.  Probe 0 asks for a unicast reply,
 * probe 1 for a broadcast reply (the d24 build sent only the second kind). */
static void dhcp_probe_one(unsigned k, uint16_t flags)
{
    static uint8_t frame[IWM_DATA_DHCP_LEN];
    ULONG us;
    uint16_t n;
    int rc;
    g_probe_xid[k] = 0x49570000UL | ((ULONG)k << 8) | (g_as.aid & 0xffU);
    g_probe_rep[k] = 0;
    g_probe_rep_bc[k] = 0;
    n = iwm_data_dhcp_discover_full(g_ad.mac, g_probe_xid[k], flags, frame,
                                    sizeof(frame));
    rc = iwm_data_tx(&g_data, frame, n);
    dprintf(0, "iwm: dhcp probe %u flags %04x xid %08lx tx rc %d len %u\n", k,
            (unsigned)flags, (ULONG)g_probe_xid[k], rc, (unsigned)n);
    for (us = 0; rc == IWM_OK && !g_probe_rep[k] && us < 3000000UL;
         us += 100UL) {
        (void)iwm_rx_drain(&g_rxq);
        d_delay(0, 100U);
    }
    dprintf(0, "iwm: dhcp probe %u waited %lu ms replies %lu (to broadcast %lu)\n",
            k, us / 1000UL, g_probe_rep[k], g_probe_rep_bc[k]);
}

#if IWM_DIAG
/* Experiments for the missing data RX (cmp-8 run: Linux receives the AP's
 * ADDBA request and DHCP offer, OS/2 receives nothing after association).
 * E1, IWM_PROBE_DELAY_MS: wait before the first DHCPDISCOVER.  Linux idled
 * about 9.6 s between association and DHCP; OS/2 transmits at once.  The wait
 * counts drain passes of 100 us (as dhcp_probe_one() does), so the real time
 * is longer than the nominal one.  Build with -dIWM_PROBE_DELAY_MS=10000. */
#ifndef IWM_PROBE_DELAY_MS
#define IWM_PROBE_DELAY_MS 0UL
#endif
static void probe_delay(void)
{
#if IWM_PROBE_DELAY_MS > 0
    ULONG us;
    for (us = 0; us < IWM_PROBE_DELAY_MS * 1000UL; us += 100UL) {
        (void)iwm_rx_drain(&g_rxq);
        d_delay(0, 100U);
    }
    dprintf(0, "iwm: probedelay %lu ms nominal\n", (ULONG)IWM_PROBE_DELAY_MS);
#endif
}
/* E2: one directed Probe Request to the BSSID right after association.  The
 * AP answers it with a unicast Probe Response whatever its upper layers do,
 * so "rxtype probe mgmt frame subtype 5 all N to-us M" afterwards shows
 * whether a unicast frame reaches the host in the associated state (M above
 * 0: it does, and the problem is specific to data frames or to the AP not
 * accepting the DHCPDISCOVER).  M of 0 is not conclusive on its own: an AP
 * may ignore probe requests from associated stations. */
static void probereq_test(void)
{
    static uint8_t f[48];   /* static: see W112 note */
    static const uint8_t ies[18] = {
        0x00, 0x00,                                   /* SSID: wildcard */
        0x01, 0x08, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24,
        0x32, 0x04, 0x30, 0x48, 0x60, 0x6c            /* extended rates */
    };
    int rc;
    memset(f, 0, sizeof(f));
    f[0] = 0x40;                                      /* probe request */
    memcpy(f + 4, g_as_bss.bssid, 6);
    memcpy(f + 10, g_ad.mac, 6);
    memcpy(f + 16, g_as_bss.bssid, 6);
    f[22] = 0x00;
    f[23] = 0x02;                                     /* sequence number 32 */
    memcpy(f + 24, ies, sizeof(ies));
    rc = iwm_sta_tx_mgmt(&g_sta, f, (uint16_t)(24U + sizeof(ies)));
    dprintf(0, "iwm: probereq tx rc %d len %u\n", rc,
            (unsigned)(24U + sizeof(ies)));
}

/* E3: data frames Linux sent on this AP, to see whether ANY data frame gets an
 * answer (w13, both runs: none ever did, and the 10 s wait changed nothing).
 * The Linux capture (fradypondfarms Guest) shows no DISCOVER at all: dhcpcd
 * sent a DHCPREQUEST for its old address 192.168.10.21 (INIT-REBOOT) and the
 * AP's server ACKed it 10 ms later, then Linux asked the AP for its MAC.  The
 * frames are built with the same bytes as that capture (tests/test_data.c).
 *   dhcp-reboot-linux   the Linux DHCPREQUEST, byte for byte
 *   arp-gateway         ARP who-has 192.168.10.1 tell 192.168.10.21
 *   dhcp-discover-cid   a DISCOVER with the same options and Linux's client id
 * Each line reports the data frames addressed to this station that arrived
 * within IWM_XT_MS.  A frame of any kind back means the path works and the
 * DISCOVER was the problem; silence on all three means the AP does not accept
 * or answer data frames from this station.  Build with -dIWM_XTEST=0 to drop
 * them, -dIWM_XT_IP= and -dIWM_XT_GW= (host order words) for another network. */
#ifndef IWM_XTEST
#define IWM_XTEST 0
#endif
#ifndef IWM_XT_IP
#define IWM_XT_IP 0xC0A80A15UL
#endif
#ifndef IWM_XT_GW
#define IWM_XT_GW 0xC0A80A01UL
#endif
#ifndef IWM_XT_MS
#define IWM_XT_MS 1500UL
#endif

#if IWM_XTEST
/* w18: "answered 1" was a QoS Null (subtype 12) from the AP, which this count
 * included, and it stopped the suite before the promiscuous and tail stages ran.
 * Only data frames that carry a payload count as an answer: Data (0) and QoS
 * Data (8).  Null and QoS Null (subtypes with bit 2 set) are counted apart. */
static ULONG xt_data_to_us(void)
{
    return g_own_us[2][0] + g_own_us[2][8];
}

static ULONG xt_null_to_us(void)
{
    unsigned s;
    ULONG n = 0;
    for (s = 4; s < 16U; ++s)
        if (s & 4U)
            n += g_own_us[2][s];
    return n;
}

/* Data frames of any BSS and station seen by the host (promiscuous window). */
static ULONG xt_data_all(void)
{
    return g_rxt_all[2][0] + g_rxt_all[2][8];
}

/* Management frames addressed to this station, by kind. */
static ULONG xt_mgmt_us(unsigned subtype)
{
    return g_rxt_us[0][subtype & 15U];
}

/* Returns the number of data frames to this station that arrived.  txrate is
 * the rate the firmware reports for the last data frame it sent (initial_rate
 * of the TX response, offset 4); it shows which rate the LQ table gave it. */
static ULONG xt_run(const char *name, const uint8_t *eth, uint16_t n)
{
    ULONG d0 = xt_data_to_us(), ok0 = g_data.rx_ok, pk0 = g_rxq.packets;
    ULONG rep0 = g_dhcp_replies, all0 = xt_data_all(), nul0 = xt_null_to_us();
    ULONG us = 0, got;
    int rc = iwm_data_tx(&g_data, eth, n);
    for (; rc == IWM_OK && us < IWM_XT_MS * 1000UL &&
           xt_data_to_us() == d0 && g_data.rx_ok == ok0; us += 100UL) {
        (void)iwm_rx_drain(&g_rxq);
        d_delay(0, 100U);
    }
    got = (xt_data_to_us() - d0) + (ULONG)(g_data.rx_ok - ok0);
    dprintf(0,
        "iwm: xtest %s tx rc %d len %u waited %lu ms data-to-us +%lu rx-ok +%lu data-all +%lu null-to-us +%lu dhcp-replies +%lu rxq-pkts +%lu txrate %08lx\n",
        name, rc, (unsigned)n, us / 1000UL, xt_data_to_us() - d0,
        (ULONG)(g_data.rx_ok - ok0), xt_data_all() - all0,
        xt_null_to_us() - nul0, (ULONG)(g_dhcp_replies - rep0),
        (ULONG)(g_rxq.packets - pk0), (ULONG)iwm_get_le32(g_dq_last + 4));
    return got;
}

/* w17: every OS/2 data frame is acknowledged by the AP and none is answered,
 * at CCK 1M (what Linux uses on this AP), OFDM 6M and OFDM 9M alike, so the
 * rate is not the cause.  The AP answers management frames (probe request,
 * authentication, association) and never starts the ADDBA exchange that
 * followed the first data frame in the Linux capture.  The suite below runs
 * in stages and stops at the first that gets an answer:
 *   addba   an ADDBA Request (a class 3 action frame) to the AP: any answer,
 *           including a refusal or a deauthentication, shows how the AP sees
 *           this station on the management plane;
 *   base    the three frames of the earlier runs;
 *   sweep   (off by default) the same at other rates;
 *   promisc the receive filter passes every data frame of the channel for the
 *           length of two frames: a data frame to this station that shows up
 *           only now is dropped by the firmware filter, none at all means the
 *           AP does not send;
 *   tail    the Linux commands #96-#99 (power management on, multicast list)
 *           the replay never sent, then ARP and the Linux DHCPREQUEST again. */
#ifndef IWM_XT_SWEEP
#define IWM_XT_SWEEP 0
#endif
#ifndef IWM_XT_ADDBA
#define IWM_XT_ADDBA 1
#endif
/* 1: the ADDBA Request goes before the first data frame (w18); 0: after the
 * base frames, so that the base frames run in the state the Linux DHCPREQUEST
 * had (no client-initiated agreement) and the ADDBA stage is separate. */
#ifndef IWM_XT_ADDBA_FIRST
#define IWM_XT_ADDBA_FIRST 0
#endif
#ifndef IWM_XT_PROMISC
#define IWM_XT_PROMISC 1
#endif
#ifndef IWM_XT_TAIL
#define IWM_XT_TAIL 1
#endif

/* option 61 of the Linux request: type 255, IAID and DUID-LLT */
static const uint8_t g_xt_cid[19] = {
    0xff, 0x04, 0xc3, 0x04, 0x74, 0x00, 0x01, 0x00, 0x01, 0x32,
    0x91, 0xe1, 0x1c, 0xd4, 0x3b, 0x04, 0xc3, 0x04, 0x74
};

/* One frame buffer for xt_frames(), xt_burst() and xtest_suite(): iwm_data_tx()
 * copies the frame, so none of them holds it across a call into another.  It
 * replaces three separate 342-byte buffers (data segment: see IWM_TR_ROWS). */
static uint8_t g_xt_fr[IWM_DATA_DHCP_LEN];

/* ARP who-has the gateway and the Linux DHCPREQUEST. */
static ULONG xt_frames(void)
{
    uint8_t *const fr = g_xt_fr;
    ULONG got = 0;
    uint16_t n;
    n = iwm_data_arp_request(g_ad.mac, IWM_XT_IP, IWM_XT_GW, fr,
                             sizeof(g_xt_fr));
    if (n)
        got += xt_run("arp-gateway", fr, n);
    n = iwm_data_dhcp_request_reboot(g_ad.mac, 0x698c0ee6UL, 0x9ea9U,
                                     IWM_XT_IP, g_xt_cid, sizeof(g_xt_cid), fr,
                                     sizeof(g_xt_fr));
    if (n)
        got += xt_run("dhcp-reboot-linux", fr, n);
    return got;
}

#if IWM_XT_ADDBA
/* An ADDBA Request for TID 0 (the Block Ack action frame Linux answers).  The
 * AP's Response, or a Deauthentication (reason 7: class 3 frame from a station
 * that is not associated) or a Disassociation, tells how it sees this station;
 * the frame itself is logged with mgmtrx at the end of the run. */
static void addba_probe(void)
{
    static uint8_t f[33];   /* static: see W112 note */
    ULONG a0 = xt_mgmt_us(13), d0 = xt_mgmt_us(12), o0 = xt_mgmt_us(10);
    ULONG us = 0;
    unsigned ssc = ((unsigned)g_data.seq & 0x0fffU) << 4;
    unsigned sq = ((unsigned)g_as.seq & 0x0fffU) << 4;
    int rc;
    memset(f, 0, sizeof(f));
    f[0] = 0xd0;                                       /* action */
    memcpy(f + 4, g_as_bss.bssid, 6);
    memcpy(f + 10, g_ad.mac, 6);
    memcpy(f + 16, g_as_bss.bssid, 6);
    f[22] = (uint8_t)sq;
    f[23] = (uint8_t)(sq >> 8);
    g_as.seq = (uint16_t)((g_as.seq + 1U) & 0x0fffU);
    f[24] = 3;                                         /* Block Ack */
    f[25] = 0;                                         /* ADDBA Request */
    f[26] = 0x31;                                      /* dialog token */
    f[27] = 0x02;                                      /* immediate policy, TID 0 */
    f[28] = 0x10;                                      /* 64 buffers */
    f[29] = 0;
    f[30] = 0;                                         /* no timeout */
    f[31] = (uint8_t)ssc;
    f[32] = (uint8_t)(ssc >> 8);
    rc = iwm_sta_tx_mgmt(&g_sta, f, sizeof(f));
    for (; rc == IWM_OK && us < 500000UL &&
           xt_mgmt_us(13) == a0 && xt_mgmt_us(12) == d0 &&
           xt_mgmt_us(10) == o0; us += 100UL) {
        (void)iwm_rx_drain(&g_rxq);
        d_delay(0, 100U);
    }
    dprintf(0,
        "iwm: xtest addba-req tx rc %d ssn %u waited %lu ms action-to-us +%lu deauth +%lu disassoc +%lu\n",
        rc, ssc >> 4, us / 1000UL, xt_mgmt_us(13) - a0, xt_mgmt_us(12) - d0,
        xt_mgmt_us(10) - o0);
    /* The newest Block Ack action frame from the AP: category 3, action 1 is
     * the ADDBA Response (token, status le16, parameter set le16: A-MSDU bit 0,
     * policy bit 1, TID bits 2-5, buffer size bits 6-15).  w18: token 31,
     * status 0, parameter set 1003 = accepted, TID 0, 64 buffers. */
    {
        unsigned i, found = 0;
        for (i = g_mgmtrx_n; i; --i) {
            const struct iwm_mgmtrx *m = &g_mgmtrx[i - 1U];
            if (m->fc0 == 0xd0U && m->body[0] == 3U) {
                unsigned ps = (unsigned)m->body[5] | ((unsigned)m->body[6] << 8);
                dprintf(0,
                    "iwm: xtest addba-resp action %u token %02x status %u params %04x amsdu %u policy %u tid %u buf %u\n",
                    (unsigned)m->body[1], (unsigned)m->body[2],
                    (unsigned)m->body[3] | ((unsigned)m->body[4] << 8), ps,
                    ps & 1U, (ps >> 1) & 1U, (ps >> 2) & 15U, ps >> 6);
                found = 1;
                break;
            }
        }
        if (!found)
            dprintf(0, "iwm: xtest addba-resp none received\n");
    }
}
#endif

/* w22: the AP lists this station as connected and shows no traffic from it, and
 * every frame sent so far is acknowledged at the radio level, yet nothing comes
 * back.  The 11 data frames of a run are too few for an access point's byte
 * counters to show (many display kilobytes).  The burst sends IWM_XT_BURST
 * frames, alternating the gateway ARP request and the Linux DHCPREQUEST, one
 * every IWM_XT_BURST_GAP_US, about 25 KB of 802.11 data at the default.  While
 * the station is still connected, the AP's client entry then shows whether its
 * receive counter moves: a counter that stays at 0 means the AP drops the frames
 * in software, a counter that moves means it accepts them and the missing
 * replies are the network's.  IWM_XT_BURST=0 drops the stage.  It runs only
 * when no earlier stage was answered. */
#ifndef IWM_XT_BURST
#define IWM_XT_BURST 120U
#endif
#ifndef IWM_XT_BURST_GAP_US
#define IWM_XT_BURST_GAP_US 20000UL
#endif
#if IWM_XT_BURST
static void xt_burst(void)
{
    uint8_t *const fr = g_xt_fr;
    ULONG d0 = xt_data_to_us(), ok0 = g_data.rx_ok, rep0 = g_dhcp_replies;
    ULONG pk0 = g_rxq.packets, acked0 = g_dq_ok, sent = 0, failed = 0, us;
    uint16_t n;
    unsigned i;
    for (i = 0; i < IWM_XT_BURST; ++i) {
        int rc;
        n = (i & 1U) ?
            iwm_data_dhcp_request_reboot(g_ad.mac, 0x698c0ee6UL, 0x9ea9U,
                                         IWM_XT_IP, g_xt_cid, sizeof(g_xt_cid),
                                         fr, sizeof(g_xt_fr)) :
            iwm_data_arp_request(g_ad.mac, IWM_XT_IP, IWM_XT_GW, fr,
                                 sizeof(g_xt_fr));
        rc = n ? iwm_data_tx(&g_data, fr, n) : IWM_EINVAL;
        if (rc == IWM_OK)
            ++sent;
        else
            ++failed;
        for (us = 0; us < IWM_XT_BURST_GAP_US; us += 100UL) {
            (void)iwm_rx_drain(&g_rxq);
            d_delay(0, 100U);
        }
    }
    for (us = 0; us < 500000UL; us += 100UL) {         /* let the last ones end */
        (void)iwm_rx_drain(&g_rxq);
        d_delay(0, 100U);
    }
    dprintf(0,
        "iwm: xtest burst queued %lu failed %lu (arp %u dhcp %u, %lu bytes of data frames) acked-by-ap +%lu | data-to-us +%lu rx-ok +%lu dhcp-replies +%lu rxq-pkts +%lu\n",
        sent, failed, (IWM_XT_BURST + 1U) / 2U, IWM_XT_BURST / 2U,
        (ULONG)(((IWM_XT_BURST + 1U) / 2U) * (26U + 8U + 28U) +
                (IWM_XT_BURST / 2U) * (26U + 8U + 342U - 14U)),
        (ULONG)(g_dq_ok - acked0), xt_data_to_us() - d0,
        (ULONG)(g_data.rx_ok - ok0), (ULONG)(g_dhcp_replies - rep0),
        (ULONG)(g_rxq.packets - pk0));
}
#endif

static void xtest_suite(void)
{
    uint8_t *const fr = g_xt_fr;
    ULONG start = g_sta.rate_base, got = 0, g1 = 0, ga = 0, g2 = 0, g3 = 0;
    ULONG nul0 = xt_null_to_us();
    uint16_t n;
#if IWM_XT_SWEEP || IWM_XT_PROMISC || IWM_XT_TAIL
    int rc;
#endif
#if IWM_XT_SWEEP
    static const ULONG sweep[3] = {
        IWM_RATE_CCK | IWM_RATE_PLCP_CCK_1M,     /* 1 Mbit/s CCK  */
        IWM_RATE_PLCP_6M,                        /* 6 Mbit/s OFDM */
        IWM_RATE_PLCP_9M                         /* 9 Mbit/s OFDM */
    };
    unsigned i;
#endif
    dprintf(0, "iwm: xtest start rate base %08lx mac %02x:%02x:%02x:%02x:%02x:%02x\n",
            start, g_ad.mac[0], g_ad.mac[1], g_ad.mac[2], g_ad.mac[3],
            g_ad.mac[4], g_ad.mac[5]);
#if IWM_XT_ADDBA && IWM_XT_ADDBA_FIRST
    addba_probe();
#endif
    n = iwm_data_dhcp_request_reboot(g_ad.mac, 0x698c0ee6UL, 0x9ea9U,
                                     IWM_XT_IP, g_xt_cid, sizeof(g_xt_cid), fr,
                                     sizeof(g_xt_fr));
    if (n)
        got += xt_run("dhcp-reboot-linux", fr, n);
    n = iwm_data_arp_request(g_ad.mac, IWM_XT_IP, IWM_XT_GW, fr, sizeof(g_xt_fr));
    if (n)
        got += xt_run("arp-gateway", fr, n);
    n = iwm_data_dhcp_discover_cid(g_ad.mac, 0x49570201UL, 0x0201U, 0, g_xt_cid,
                                   sizeof(g_xt_cid), fr, sizeof(g_xt_fr));
    if (n)
        got += xt_run("dhcp-discover-cid", fr, n);
    g1 = got;
#if IWM_XT_ADDBA && !IWM_XT_ADDBA_FIRST
    if (got == 0) {
        addba_probe();
        ga = xt_frames();
        got += ga;
    }
#endif
#if IWM_XT_SWEEP
    for (i = 0; got == 0 && i < 3U; ++i) {
        if (sweep[i] == start)
            continue;
        rc = iwm_sta_set_lq_rate(&g_sta, sweep[i]);
        dprintf(0, "iwm: xtest sweep rate base %08lx lq rc %d\n", sweep[i], rc);
        if (rc != IWM_OK)
            continue;
        got += xt_frames();
    }
    if (got == 0 && g_sta.rate_base != start) {
        rc = iwm_sta_set_lq_rate(&g_sta, start);
        dprintf(0, "iwm: xtest sweep over, rate base %08lx restored rc %d\n",
                start, rc);
    }
#endif
#if IWM_XT_PROMISC
    if (got == 0) {
        ULONG all0, us0, f0 = g_sta.filter_or;
        rc = iwm_sta_set_filter(&g_sta, f0 | IWM_MAC_FILTER_IN_PROMISC);
        dprintf(0, "iwm: xtest promisc on rc %d\n", rc);
        all0 = xt_data_all();
        us0 = xt_data_to_us();
        dirrate_reset();
        g_dr_on = 1;
        if (rc == IWM_OK)
            g2 = xt_frames();
        g_dr_on = 0;
        got += g2;
        dirrate_log();
        rc = iwm_sta_set_filter(&g_sta, f0);
        dprintf(0,
            "iwm: xtest promisc off rc %d data frames seen +%lu of them own-bss to-us +%lu\n",
            rc, xt_data_all() - all0, xt_data_to_us() - us0);
    }
#endif
#if IWM_XT_BURST
    /* w23: the burst ran after the tail stage, with power management on and no
     * PM bit in the frames (the firmware reported 4.47 s of sleep), and four QoS
     * Nulls from the AP arrived during it, the first time more than one did.  It
     * now runs before the tail stage, in the state of every earlier run. */
    if (got == 0)
        xt_burst();
#endif
#if IWM_XT_TAIL
    if (got == 0) {
        rc = iwm_sta_send_tail(&g_sta);
        dprintf(0, "iwm: xtest tail (Linux #96-#99: power mgmt on, mcast x3) rc %d\n",
                rc);
        if (rc == IWM_OK)
            g3 = xt_frames();
        got += g3;
        /* power management stays on after the tail commands; the DHCP probes
         * that follow the suite ran with it on since d39.  Put it back. */
        rc = iwm_sta_power_off(&g_sta);
        dprintf(0, "iwm: xtest power management off again rc %d\n", rc);
    }
#endif
    dprintf(0,
        "iwm: xtest summary answered %lu (base %lu addba %lu promisc %lu tail %lu) null frames to us +%lu\n",
        got, g1, ga, g2, g3, xt_null_to_us() - nul0);
}
#endif
#endif

/* d83: the driver's own DHCP/data probe after every association.  It was a
 * diagnostic for the data path (d24-d77); since d82 the OS/2 stack's DHCP
 * works, and the probe only delays the association IOCTL, sends DISCOVERs
 * with a fixed client id on open networks and fails (rc -7, port closed) on
 * WPA2.  -dIWM_DHCP_PROBE=1 brings it back. */
#ifndef IWM_DHCP_PROBE
#define IWM_DHCP_PROBE 0
#endif

static void run_dhcp_probe(void)
{
    g_rxlog_n = 0;
    g_dhcp_replies = 0;
    g_dhcp_stray = 0;
    g_sta.txresp_n = 0;     /* the four slots were full of auth/assoc */
#if IWM_DIAG
    rxregs_log("pre-probe");
    fwstat_take(0);
    probe_delay();
    probereq_test();
#if IWM_XTEST
    xtest_suite();
#endif
#endif
    dhcp_probe_one(0, 0);
    dhcp_probe_one(1, IWM_DHCP_BROADCAST);
#if IWM_DIAG
    fwstat_take(1);
#endif
    dprintf(0, "iwm: dhcp probe result unicast-reply %lu broadcast-reply %lu stray %lu\n",
            g_probe_rep[0], g_probe_rep[1], g_dhcp_stray);
    log_txresp();
    log_data("probe");
#if IWM_DIAG
    fwstat_log();
    rxdesc_log();
    rxregs_log("probe");
#endif
}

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
/* Management sequence numbers restart at 0 with every attempt; Linux's keep
 * counting for the life of the interface.  Kept here across attempts. */
static uint16_t g_as_seq_keep;

/* OID_802_11_SSID SET (or DISASSOCIATE) recorded an association request. */
static void run_associate(void)
{
    static char name[33];   /* static: see W112 note */
    ULONG us;
    unsigned k, attempt;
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
    for (attempt = 0; ; ++attempt) {
        iwm_assoc_init(&g_as, &g_ad, &g_as_ops, 0);
        g_as.seq = g_as_seq_keep;
        g_as.ht = IWM_HT;
        wpa_prepare();
        g_sta.filter_or = IWM_RXPROMISC ? (IWM_MAC_FILTER_IN_PROMISC |
                                           IWM_MAC_FILTER_IN_CONTROL_AND_MGMT) : 0UL;
        g_as_ms = 0;
        g_as_resp_len = 0;
        cmdx_epoch();
        rxdiag_reset();
#if IWM_DIAG
        g_rxdesc_n = 0;
        g_rxdesc_more = 0;
#endif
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
        log_txresp();
        if (g_as_resp_len)
            log_frame("assocresp", g_as_resp, g_as_resp_len);
#if IWM_DIAG
        assocresp_log();
#endif
        g_as_seq_keep = g_as.seq;
        if (g_as.state == IWM_AS_UP) {
            cmdx_epoch_end();
            break;
        }
        {
            unsigned first = g_sta.log_n;
            iwm_sta_teardown(&g_sta);
            log_sta_cmds(first);
            dprintf(0, "iwm: sta torn down after failed attempt\n");
        }
        cmdx_epoch_end();
        assoc_fail_report();
        if (attempt + 1U > IWM_ASSOC_RETRIES ||
            (g_as.fail != IWM_AF_AUTH_TIMEOUT && g_as.fail != IWM_AF_ASSOC_TIMEOUT))
            return;
        for (us = 0; us < IWM_ASSOC_PAUSE_MS * 1000UL; us += 100UL) {
            (void)iwm_rx_drain(&g_rxq);
            d_delay(0, 100U);
        }
        dprintf(0, "iwm: assoc retry %u of %u after fail %u\n", attempt + 1U,
                (unsigned)IWM_ASSOC_RETRIES, (unsigned)g_as.fail);
    }
#if IWM_DHCP_PROBE
    run_dhcp_probe();
#endif
}

static int run_scan_probe(void)
{
    unsigned i, j;
    unsigned first = g_rt.cmd_count;
    int rc;
    (void)iwm_d32_msi_rearm("probe");
    rc = iwm_rt_fw_scan_probe(&g_rt);
    log_rt_cmds(first);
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
    iwm_rt_fw_init(&g_rt, &g_ad, &g_rxq, &g_tx, &g_init);
    iwm_rt_fw_set_mgmt_cb(&g_rt, as_mgmt_rx, 0);
    iwm_sta_init(&g_sta, &g_rt, &g_tx);
#if IWM_DIAG
    iwm_sta_set_cmd_hook(&g_sta, cmdx_hook, 0);
#endif
    iwm_data_init(&g_data, &g_tx);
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

static void run_init_sequence(void)
{
    struct iwm_tx_debug txd;
    unsigned i;
    int rc;
    iwm_init_fw_init(&g_init, &g_ad, &g_rxq, &g_tx);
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
        *rc = iwm_d32_data_tx(d, (unsigned short)room);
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

void iwm_d32_ioctl(REQPACKET *prp)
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

    iwm_d32_lock();
    g_task_time = 1;            /* RX now drained by this thread only */
    iwm_d32_unlock();
    g_wait_us = 0;
    g_ioctl_wait_us = 0;
    handle_deauth();
    if (cat != GENMAC_CATEGORY || !wrapper_oid(&req, &rc))
        rc = iwm_os2_ioctl_dispatch(&g_ad, &req);
    if (cat == GENMAC_CATEGORY && rc == IWM_OK &&
        req.function == GENMAC_WRAPPER_OID_SET &&
        req.parameters[0] == OID_802_11_BSSID_LIST_SCAN)
        run_xwlan_scan();
    if (cat == GENMAC_CATEGORY && rc == IWM_OK && g_ad.assoc_request) {
        dprintf(0, "iwm: assoc request %u from oid %08lx\n",
                (unsigned)g_ad.assoc_request, (ULONG)req.parameters[0]);
        run_associate();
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
    iwm_d32_lock();
    g_task_time = 0;
    iwm_d32_unlock();
    /* Frames that arrived while this IOCTL ran and were not drained by it
     * would otherwise wait for the next interrupt. */
    isr_drain();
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


