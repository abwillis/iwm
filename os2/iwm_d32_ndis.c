/* SPDX-License-Identifier: GPL-2.0-only */
/* OS/2 NDIS 2.0.1 MAC front-end for the Drv32 Intel 9560 driver.
 *
 * Drv32.lib owns the 16-bit FAR PASCAL entry stubs, characteristics tables,
 * PROTMAN registration and bind plumbing.  This file supplies the documented
 * 32-bit driver callbacks and connects them to the hardware-independent IWM
 * Ethernet data path.
 */
#include "Dev32lib.h"
#include "Dev32ndis.h"
#include "iwm_ndis.h"
#include "iwm_d32.h"

#define IWM_NDIS_FRAME_MAX 1514U
#define IWM_NDIS_TX_DEPTH  64U

extern char cDevName[];
extern struct CommChar AdapterCC;
extern struct MACSpecChar AdapterSC;
extern struct MACSpecStat AdapterSS;
extern struct MCastBuf AdapterMCB;

static struct iwm_adapter *g_adapter;
static SpinLock_t g_tx_lock;
static int g_lock_ready;
static int g_registered;
static UCHAR g_tx_frame[IWM_NDIS_FRAME_MAX];
static UCHAR g_rx_frame[IWM_NDIS_FRAME_MAX];
static USHORT g_rx_len;
static UCHAR g_rx_active;
static char g_adapter_descr[] = "Intel Wireless-AC 9560 WLAN (OS/2 native)";

/* d17 diagnostics: the log showed only 1-3 data frames sent in hours and no
 * received data, without saying whether the protocol ever opened the MAC,
 * transmitted through it or was offered a frame.  Counted here, logged by
 * iwm_d32_ndis_log(). */
static ULONG g_nd_open;
static ULONG g_nd_xmit;
static ULONG g_nd_xmit_ok;
static ULONG g_nd_xmit_unassoc;
static ULONG g_nd_xmit_err;
/* d135: OUT_OF_RESOURCE because the window and the software queue were both
 * full.  Normal NDIS back-pressure (the protocol retries), not a hardware
 * send failure: kept out of g_nd_xmit_err and MssSFHW.  check.log: "err
 * 5812455" was exactly "swq ... full 5812455". */
static ULONG g_nd_xmit_bp;
/* d101: backpressure telemetry.  return OUT_OF_RESOURCE 
 * when their TX resource is unavailable, so measure
 * d100's pressure before changing that contract. */
static ULONG g_nd_xmit_busy;
static ULONG g_nd_xmit_nomem;
static ULONG g_nd_xmit_inval;
static ULONG g_nd_xmit_overflow;
static ULONG g_nd_xmit_other;
static ULONG g_nd_fq_highwater;
/* Pre-send occupancy, all attempts and EBUSY only: 0-31, 32-63, 64-95,
 * 96-111, 112-119, 120-123, 124-125, 126, 127+. */
static ULONG g_nd_try_hist[9];
static ULONG g_nd_busy_hist[9];
/* Consecutive EBUSY runs: 1, 2, 3-4, 5-8, 9-16, 17-32, 33-64, 65+. */
static ULONG g_nd_busy_run_hist[8];
static ULONG g_nd_busy_runs;
static ULONG g_nd_busy_run;
static ULONG g_nd_busy_max_run;
static UCHAR g_nd_busy_prev;
static ULONG g_nd_busy_next_ok;
static ULONG g_nd_next_ok_hist[9];       /* pre-send occupancy of next OK */
/* d138: the same pre-send occupancy in the range the A-MPDUs live in
 * (check.log: 251205 of 260k sends in the 0-31 bucket, about 7 MPDUs per
 * aggregate): 0, 1, 2-3, 4-7, 8-15, 16-31, 32+. */
static ULONG g_nd_occ_fine[7];
static int g_nd_xmit_rc;
static USHORT g_nd_xmit_type;
static USHORT g_nd_xmit_len;
static UCHAR g_nd_xmit_dst[6];
static ULONG g_nd_ind;
static ULONG g_nd_ind_busy;
static ULONG g_nd_ind_rc;
/* d24 log: "ind 2 ... fail 2" counted every non-SUCCESS return of
 * NdisRcvLkAhead.  FRAME_NOT_RECOGNIZED (3) and FRAME_REJECTED (4) are the
 * protocol declining a frame, not a MAC fault; keep them apart and keep the
 * last code. */
static ULONG g_nd_ind_ok;
static ULONG g_nd_ind_declined;
/* d99: O3d - "fail 66": the protocol refused 66 of 1445 IP frames with a
 * code other than SUCCESS / FRAME_NOT_RECOGNIZED / FRAME_REJECTED; lastrc
 * showed only the last indication.  The first four distinct codes and how
 * often each came, and the class and length of the first refused frame. */
#define IWM_NDFAIL_CODES 4U
static USHORT g_nd_fail_code[IWM_NDFAIL_CODES];
static ULONG g_nd_fail_count[IWM_NDFAIL_CODES];
static ULONG g_nd_fail_other;
static USHORT g_nd_fail_first_len;
static UCHAR g_nd_fail_first_cls = 0xffU;
static USHORT g_nd_ind_lastrc;
static USHORT g_nd_ind_type;
/* d138: check.log "fail 499" were all OUT_OF_RESOURCE (6) from the
 * protocol, IP class, 0.4 % of indications.  Whether they come in runs and
 * how close they follow the previous indication separates a protocol buffer
 * pool drained by back-to-back indications from isolated refusals.  Runs of
 * consecutive refusals: 1, 2, 3-4, 5-8, 9+.  TSC cycles since the previous
 * indication (convert with "isr time ... cycles/ms"): < 2^14, < 2^17,
 * < 2^20, larger; for refused and for accepted frames. */
static ULONG g_nd_fail_run;
static ULONG g_nd_fail_run_hist[5];
static ULONG g_nd_fail_run_max;
static ULONG g_nd_fail_gap[4];
static ULONG g_nd_ok_gap[4];
static ULONG g_nd_ind_tsc;
static UCHAR g_nd_ind_tsc_valid;
static char g_message_file[] = "IWM32.MSG";
/* %1 of lantran.log message 1  */
static char g_log_banner[] = "IWM32 d127 " __DATE__ " " __TIME__;
static int g_cfg_lan = -1;      /* PROTOCOL.INI LANNUMBER; -1 = not set */

/* d50: receive-indication contract diagnostics.
 *
 * The d49/w25 log showed two Ethernet IPv4 frames offered to the protocol and
 * both answered FRAME_REJECTED (4).  Those two frames were IGMP general
 * queries (IP protocol 2, source 0.0.0.0, destination 224.0.0.1), which a
 * protocol with no IP address may decline on its own.  The log cannot
 * separate "protocol declined this frame" from "MAC broke the lookahead
 * contract", so each indication is now classified and the protocol's
 * observable behaviour is recorded: indication state around the upcall, the
 * Indicate byte on exit, and every TransferData request made during the
 * upcall.
 *
 * IWM_NDIS_RX_MODE (build with -dIWM_NDIS_RX_MODE=n) selects the indication
 * sequence for A/B runs:
 *   0  d49 sequence: IndicationsOff, NdisRcvLkAhead(indicate=0xff),
 *      IndicationsOn only if the Indicate byte is still non-zero,
 *      IndicationsComplete.
 *   1  no explicit IndicationsOff before NdisRcvLkAhead; otherwise as 0.
 *   2  as 0, but IndicationsOn is issued whenever Drv32 still reports
 *      indications disabled after the upcall, independent of the byte.
 */
#ifndef IWM_NDIS_RX_MODE
#define IWM_NDIS_RX_MODE 0
#endif

#define IWM_NDRX_LOG 12U

enum {
    NDRX_OTHER, NDRX_ARP, NDRX_IGMP, NDRX_DHCP, NDRX_ICMP, NDRX_IPOTHER,
    NDRX_EAPOL, NDRX_CLASSES
};

struct iwm_ndrx {
    ULONG  ind_pre;         /* NdisGetInfo(NDISINFO_Indications) on entry */
    ULONG  ind_off;         /* ... after the Off step, before the upcall */
    ULONG  ind_la;          /* ... straight after NdisRcvLkAhead returns */
    ULONG  ind_end;         /* ... after IndicationsOn/Complete */
    USHORT rc;              /* NdisRcvLkAhead return code */
    USHORT len;             /* frame length offered */
    USHORT type;            /* Ethernet type */
    USHORT sport;           /* UDP source port, else 0 */
    USHORT dport;           /* UDP destination port, else 0 */
    USHORT xfers;           /* NdisDriverXferRx calls during the upcall */
    USHORT x_off;           /* first TransferData frame offset */
    USHORT x_req;           /* bytes requested by the first TransferData */
    USHORT x_got;           /* bytes copied by the first TransferData */
    UCHAR  proto;           /* IP protocol, else 0 */
    UCHAR  dip[4];          /* IP destination, else 0 */
    UCHAR  flag_out;        /* Indicate byte on return */
    UCHAR  cls;
};

static struct iwm_ndrx g_ndrx[IWM_NDRX_LOG];
static ULONG g_ndrx_n;                      /* records stored */
static ULONG g_ndrx_cls_offered[NDRX_CLASSES];
static ULONG g_ndrx_cls_ok[NDRX_CLASSES];
static ULONG g_ndrx_xfer_calls;
static ULONG g_ndrx_xfer_bytes;
static ULONG g_ndrx_xfer_bad;
static ULONG g_ndrx_xfer_outside;           /* TransferData with no upcall */
static USHORT g_cur_xfers;
static USHORT g_cur_xoff;
static USHORT g_cur_xreq;
static USHORT g_cur_xgot;

static const char *const g_ndrx_cls_name[NDRX_CLASSES] = {
    "other", "arp", "igmp", "dhcp", "icmp", "ip", "eapol"
};

static void copy_bytes(void *dst, const void *src, USHORT len)
{
    UCHAR *d = (UCHAR *)dst;
    const UCHAR *s = (const UCHAR *)src;

    while (len--)
        *d++ = *s++;
}

static int name_equal(const char *a, const char *b)
{
    UCHAR ca;
    UCHAR cb;

    if (!a || !b)
        return 0;
    do {
        ca = (UCHAR)*a++;
        cb = (UCHAR)*b++;
        if (ca >= 'a' && ca <= 'z')
            ca = (UCHAR)(ca - ('a' - 'A'));
        if (cb >= 'a' && cb <= 'z')
            cb = (UCHAR)(cb - ('a' - 'A'));
        if (ca != cb)
            return 0;
    } while (ca != 0);
    return 1;
}

static int is_broadcast(const UCHAR *p)
{
    unsigned i;

    for (i = 0; i < 6U; ++i)
        if (p[i] != 0xffU)
            return 0;
    return 1;
}

static void set_mac_tables(void)
{
    unsigned i;

    if (!g_adapter)
        return;
    AdapterSC.MscStnAdrSz = 6;
    for (i = 0; i < 6U; ++i) {
        AdapterSC.MscPermStnAdr[i] = g_adapter->mac[i];
        AdapterSC.MscCurrStnAdr[i] = g_adapter->mac[i];
    }
    AdapterSC.MscInterrupt = (USHORT)g_adapter->irq;
    AdapterSC.MscVenAdaptDesc = g_adapter_descr;
    AdapterSC.MscLinkSpd = 54000000UL;
    AdapterSC.MscService = BROADCAST_SUPP | MULTICAST_SUPP |
                           STAT_ALWAYS_CURR | GDT_ADDRESS_SUPP;
    AdapterSC.MscMaxFrame = IWM_NDIS_FRAME_MAX;
    AdapterSC.MscTBufCap = IWM_NDIS_FRAME_MAX * IWM_NDIS_TX_DEPTH;
    AdapterSC.MscTBlkSz = 1;
    AdapterSC.MscRBufCap = IWM_NDIS_FRAME_MAX;
    AdapterSC.MscRBlkSz = 1;
    AdapterSC.MscTxQDepth = IWM_NDIS_TX_DEPTH;
    AdapterSC.MscMaxDataBlocks = MAX_TX_DATABLK;
    AdapterMCB.McbMax = NUM_MCADDRS;
    AdapterSS.MssStatus |= HW_OK;
}

/* Return a flat address for an NDIS data block.  The MiniDDK NDIS 2.0.1
 * declaration defines type 0 as physical and type 1 as GDT virtual.  Some
 * later IBM code uses 2 for a virtual block, so both 1 and 2 are
 * accepted here. */
static void *data_pointer(UCHAR type, UCHAR FAR16DATA *pointer, USHORT len)
{
    void *linear;
    ULONG physical;

    if (!pointer || !len)
        return 0;
    if (type == 1U || type == 2U)
        return Far16ToFlat((void FAR16DATA *)pointer);
    if (type != 0U)
        return 0;
    physical = CastFar16ToULONG((void FAR16DATA *)pointer);
    if (Dev32Help_PhysToLin(physical, len, &linear))
        return 0;
    return linear;
}

static int append_bytes(UCHAR *frame, USHORT *used, const void *src, USHORT len)
{
    if (!src || (ULONG)*used + len > IWM_NDIS_FRAME_MAX)
        return 0;
    copy_bytes(frame + *used, src, len);
    *used = (USHORT)(*used + len);
    return 1;
}

/* d103: driver-owned transmit burst queue.  d101 (t.log, 3 GB upload at
 * 49.96 MB/s): all 151520 refused sends were IWM_EBUSY with queue 10 at
 * its 127-frame limit, in runs of mostly 17-64 calls, while the block-ack
 * notifications freed 17-63 frames at a time.  NDIS backpressure
 * (OUT_OF_RESOURCE) , and so
 * is copying the TxBufDesc data before SUCCESS: a frame the hardware window
 * cannot take is copied here and accepted; nothing the protocol owns is
 * kept.  Frames leave in order: a new frame goes to the hardware only while
 * this queue is empty.  The queue drains at the next transmit and after
 * each interrupt-time RX drain (iwm_d32_ndis_tx_kick(), called with the BA
 * notifications that freed the window already processed).  A frame the
 * hardware rejects for any reason other than a full window (not
 * associated, for one) is dropped, as a radio loss would be.
 * IWM_NDIS_SWQ: slots, 0 = d101 behaviour.  Storage is one D32AllocMem()
 * block (not DGROUP): 2-byte length and frame per IWM_SWQ_STRIDE bytes. */
#ifndef IWM_NDIS_SWQ
#define IWM_NDIS_SWQ   128U
#endif
#define IWM_SWQ_STRIDE ((IWM_NDIS_FRAME_MAX + 2U + 3U) & ~3U)
#ifndef IWM_NDIS_RXHOLD
#define IWM_NDIS_RXHOLD     32U
#endif
#ifndef IWM_NDIS_RXHOLD_MS
#define IWM_NDIS_RXHOLD_MS  200UL
#endif
#define IWM_RXH_TRIES_NOTSC 64U   /* retry limit if the TSC rate is unknown */
#define IWM_RXH_STRIDE ((IWM_NDIS_FRAME_MAX + 6U + 3U) & ~3U)
static UCHAR *g_rxh_mem;
static unsigned g_rxh_cap;
static unsigned g_rxh_head;
static unsigned g_rxh_n;
static unsigned g_rxh_tries;          /* re-offers of the head frame */
static unsigned g_rxh_high;
static ULONG g_rxh_held;              /* refused frames kept */
static ULONG g_rxh_ok;                /* accepted (or declined) when re-offered */
static ULONG g_rxh_refused;           /* re-offers refused again */
static ULONG g_rxh_expired;           /* dropped after IWM_NDIS_RXHOLD_MS */
static ULONG g_rxh_full;              /* dropped: queue full */
static ULONG g_rxh_other;             /* re-offer failed another way: dropped */
static ULONG g_rxh_behind;            /* new frames queued behind held ones */
static ULONG g_rxh_wait_max;          /* longest hold until accepted, cycles */
/* (d140 receive hold queue: see indicate_receive()) */
static UCHAR *g_swq_mem;
static unsigned g_swq_cap;
static unsigned g_swq_head;
static volatile unsigned g_swq_n;
static volatile int g_tx_owned;       /* g_tx_lock held: no nested drain */
static ULONG g_tx_reent;              /* d104: StartXmit entered while owned */
static ULONG g_tx_wait_max;           /* d106: longest spin for g_tx_lock */
static ULONG g_tx_hold_max;           /* d106: longest hold, StartXmit/kick */
static ULONG g_swq_queued;            /* accepted into the queue */
static ULONG g_swq_behind;            /* ... because older frames waited */
static ULONG g_swq_sent;              /* handed to the hardware later */
static ULONG g_swq_drop;              /* refused by it other than EBUSY */
static ULONG g_swq_full;              /* queue full: OUT_OF_RESOURCE */
static ULONG g_swq_kicks;
static ULONG g_swq_kick_skip;
static ULONG g_swq_max_drain;
static unsigned g_swq_high;
/* d116: lost-wakeup fix for the transmit kick.  d109-d115 skipped the kick
 * when another processor owned g_tx_lock (g_swq_kick_skip), on the theory
 * that "this transmit drains on its own".  The owner drains the queue only
 * at the start of NdisDriverStartXmit(); a block-ack notification that
 * frees the window after that point was lost, and with nothing left in
 * flight no further interrupt came to kick again (upload stall until TCP
 * retransmits).  The kicker now leaves a request, and every owner checks
 * it while giving up the lock.  Store-then-load on both sides, so each
 * side needs a full barrier (x86 may reorder a store with a later load). */
static volatile int g_kick_req;
static ULONG g_swq_kick_late;          /* drains done for a skipped kick */
void iwm_ndis_mb(void);
#pragma aux iwm_ndis_mb = 0xf0 0x83 0x04 0x24 0x00 modify exact [];

/* Give up g_tx_lock (held, g_tx_owned set).  A kick that arrived while it
 * was held is served first. */
static void swq_drain(void);
static void tx_release(void)
{
    for (;;) {
        g_tx_owned = 0;
        iwm_ndis_mb();                 /* g_tx_owned store before req load */
        if (!g_kick_req || !g_swq_n)
            break;
        g_kick_req = 0;
        g_tx_owned = 1;
        ++g_swq_kick_late;
        swq_drain();
    }
    KernReleaseSpinLock(&g_tx_lock);
}

static int register_mac(void *context, struct iwm_adapter *adapter)
{
    int rc;

    (void)context;
    if (g_registered)
        return IWM_OK;
    if (!adapter)
        return IWM_EINVAL;
    g_adapter = adapter;
    if (!g_lock_ready) {
        KernAllocSpinLock(&g_tx_lock);
        g_lock_ready = 1;
    }
    /* d110: always say which transmit-queue build is running, with the
     * build time of this file, so a stale or mis-copied IWM32.OS2 shows. */
    dprintf(0, "iwm: ndis build swq %u (%s %s)\n", (unsigned)IWM_NDIS_SWQ,
            __DATE__, __TIME__);
    if (IWM_NDIS_SWQ && !g_swq_mem) {
        ULONG phys;
        g_swq_mem = (UCHAR *)D32AllocMem((ULONG)IWM_NDIS_SWQ * IWM_SWQ_STRIDE,
                                         &phys, 0);
        g_swq_cap = g_swq_mem ? IWM_NDIS_SWQ : 0U;
        dprintf(0, "iwm: ndis swq %u slots %s\n", (unsigned)IWM_NDIS_SWQ,
                g_swq_mem ? "allocated" : "alloc failed, disabled");
    }
    if (IWM_NDIS_RXHOLD && !g_rxh_mem) {  /* d140 */
        ULONG phys;
        g_rxh_mem = (UCHAR *)D32AllocMem((ULONG)IWM_NDIS_RXHOLD *
                                         IWM_RXH_STRIDE, &phys, 0);
        g_rxh_cap = g_rxh_mem ? IWM_NDIS_RXHOLD : 0U;
        dprintf(0, "iwm: ndis rxhold %u slots %lu ms %s\n",
                (unsigned)IWM_NDIS_RXHOLD, (ULONG)IWM_NDIS_RXHOLD_MS,
                g_rxh_mem ? "allocated" : "alloc failed, disabled");
    }

    rc = NdisInit(g_message_file); /* also opens LANTRAN.LOG, even on rc != 0 */
    /* 1 = driver/build banner (%1), 2 = Protocol Manager error,
     * 4 = no supported hardware, 5 = invalid PROTOCOL.INI parameter.
     * Requires IWM32.MSG next to IWM32.OS2 */
    NdisLogMsg(1, 1, 1, g_log_banner);
    if (rc < 0) {
        dprintf(0, "iwm: NDIS PROTMAN initialization failed %d\n", rc);
        NdisLogMsg(2, 1, 0, NULL);
        return IWM_ENODEV;
    }
    if (rc != 0) {
        dprintf(0, "iwm: NDIS PROTOCOL.INI rejected %d\n", rc);
        NdisLogMsg(5, 1, 0, NULL);
        return IWM_EINVAL;
    }
    set_mac_tables();
    rc = NdisRegisterDriver();
    if (rc != 0) {
        dprintf(0, "iwm: NDIS MAC registration failed %d\n", rc);
        NdisLogMsg(17, 1, 0, NULL);
        return IWM_EIO;
    }
    g_registered = 1;
    dprintf(0, "iwm: NDIS MAC registered as %.16s\n", AdapterCC.CcName);
    return IWM_OK;
}

/* Fill the protocol/addressing fields of a record from an Ethernet II frame
 * and return its class.  Bounds are checked against the frame length. */
static UCHAR ndrx_classify(struct iwm_ndrx *r, const UCHAR *f, USHORT len)
{
    USHORT ihl;

    r->proto = 0;
    r->dip[0] = r->dip[1] = r->dip[2] = r->dip[3] = 0;
    r->sport = 0;
    r->dport = 0;
    if (len < ETH_HLEN)
        return NDRX_OTHER;
    if (r->type == 0x0806U)
        return NDRX_ARP;
    if (r->type == 0x888eU)
        return NDRX_EAPOL;
    if (r->type != 0x0800U || len < ETH_HLEN + 20U)
        return NDRX_OTHER;
    ihl = (USHORT)((f[ETH_HLEN] & 0x0fU) * 4U);
    r->proto = f[ETH_HLEN + 9];
    r->dip[0] = f[ETH_HLEN + 16];
    r->dip[1] = f[ETH_HLEN + 17];
    r->dip[2] = f[ETH_HLEN + 18];
    r->dip[3] = f[ETH_HLEN + 19];
    if (r->proto == 17U && ihl >= 20U && len >= ETH_HLEN + ihl + 4U) {
        r->sport = (USHORT)((f[ETH_HLEN + ihl] << 8) | f[ETH_HLEN + ihl + 1]);
        r->dport = (USHORT)((f[ETH_HLEN + ihl + 2] << 8) |
                            f[ETH_HLEN + ihl + 3]);
        if (r->sport == 67U || r->sport == 68U ||
            r->dport == 67U || r->dport == 68U)
            return NDRX_DHCP;
    }
    if (r->proto == 2U)
        return NDRX_IGMP;
    if (r->proto == 1U)
        return NDRX_ICMP;
    return NDRX_IPOTHER;
}

static int indicate_one(const void *frame, uint16_t length)
{
    UCHAR indicate;
    ULONG rc;
    struct iwm_ndrx rec;
    UCHAR *zp;
    USHORT zi;

    if (!g_registered || !frame || length < ETH_HLEN ||
        length > IWM_NDIS_FRAME_MAX)
        return IWM_EINVAL;
    if (NdisGetInfo(NDISINFO_Indications) || g_rx_active) {
        ++AdapterSS.MssRFLack;
        ++g_nd_ind_busy;
        return IWM_EBUSY;
    }
    ++g_nd_ind;
    g_nd_ind_type = (USHORT)((((const UCHAR *)frame)[12] << 8) |
                             ((const UCHAR *)frame)[13]);

    g_rx_active = 1;
    g_rx_len = length;
    copy_bytes(g_rx_frame, frame, length);
    zp = (UCHAR *)&rec;
    for (zi = 0; zi < (USHORT)sizeof(rec); ++zi)
        zp[zi] = 0;
    rec.type = g_nd_ind_type;
    rec.len = length;
    rec.cls = ndrx_classify(&rec, g_rx_frame, length);
    rec.ind_pre = NdisGetInfo(NDISINFO_Indications);
    g_cur_xfers = 0;
    g_cur_xoff = 0;
    g_cur_xreq = 0;
    g_cur_xgot = 0;
    ++AdapterSS.MssFR;
    AdapterSS.MssFRByt += length;
    if (g_rx_frame[0] & 1U) {
        if (is_broadcast(g_rx_frame)) {
            ++AdapterSS.MssFRBC;
            AdapterSS.MssFRBCByt += length;
        } else {
            ++AdapterSS.MssFRMC;
            AdapterSS.MssFRMCByt += length;
        }
    }

    indicate = 0xffU;
#if IWM_NDIS_RX_MODE != 1
    NdisIndicationsOff();
#endif
    rec.ind_off = NdisGetInfo(NDISINFO_Indications);
    rc = NdisRcvLkAhead(&indicate, g_rx_frame, length, length);
    rec.ind_la = NdisGetInfo(NDISINFO_Indications);
    rec.flag_out = indicate;
#if IWM_NDIS_RX_MODE == 2
    if (NdisGetInfo(NDISINFO_Indications))
        NdisIndicationsOn();
#else
    if (indicate)
        NdisIndicationsOn();
#endif
    NdisIndicationsComplete();
    rec.ind_end = NdisGetInfo(NDISINFO_Indications);
    rec.rc = (USHORT)rc;
    rec.xfers = g_cur_xfers;
    rec.x_off = g_cur_xoff;
    rec.x_req = g_cur_xreq;
    rec.x_got = g_cur_xgot;

    ++g_ndrx_cls_offered[rec.cls];
    if (rc == SUCCESS)
        ++g_ndrx_cls_ok[rec.cls];
    if (g_ndrx_n < IWM_NDRX_LOG)
        g_ndrx[g_ndrx_n++] = rec;

    g_nd_ind_lastrc = (USHORT)rc;
    {   /* d138 */
        ULONG now = iwm_d32_tsc(), gap = now - g_nd_ind_tsc;
        unsigned gb = gap < 0x4000UL ? 0U : gap < 0x20000UL ? 1U :
                      gap < 0x100000UL ? 2U : 3U;
        int refused = rc != SUCCESS && rc != FRAME_NOT_RECOGNIZED &&
                      rc != FRAME_REJECTED;
        if (!g_nd_ind_tsc_valid)
            gb = 3U;
        if (refused) {
            ++g_nd_fail_gap[gb];
            if (++g_nd_fail_run > g_nd_fail_run_max)
                g_nd_fail_run_max = g_nd_fail_run;
        } else {
            ++g_nd_ok_gap[gb];
            if (g_nd_fail_run)
                ++g_nd_fail_run_hist[g_nd_fail_run <= 1UL ? 0U :
                                     g_nd_fail_run <= 2UL ? 1U :
                                     g_nd_fail_run <= 4UL ? 2U :
                                     g_nd_fail_run <= 8UL ? 3U : 4U];
            g_nd_fail_run = 0;
        }
        g_nd_ind_tsc = now;
        g_nd_ind_tsc_valid = 1;
    }
    if (rc == SUCCESS)
        ++g_nd_ind_ok;
    else if (rc == FRAME_NOT_RECOGNIZED || rc == FRAME_REJECTED)
        ++g_nd_ind_declined;
    else {
        USHORT k;
        ++g_nd_ind_rc;
        if (g_nd_fail_first_cls == 0xffU) {
            g_nd_fail_first_cls = rec.cls;
            g_nd_fail_first_len = length;
        }
        for (k = 0; k < IWM_NDFAIL_CODES; ++k)
            if (!g_nd_fail_count[k] || g_nd_fail_code[k] == (USHORT)rc)
                break;
        if (k < IWM_NDFAIL_CODES) {
            g_nd_fail_code[k] = (USHORT)rc;
            ++g_nd_fail_count[k];
        } else {
            ++g_nd_fail_other;
        }
    }
    g_rx_active = 0;
    g_rx_len = 0;
    /* A protocol declining a frame is its decision, not a MAC failure. */
    if (rc == SUCCESS || rc == FRAME_NOT_RECOGNIZED || rc == FRAME_REJECTED)
        return IWM_OK;
    return IWM_EIO;
}

/* d140: receive hold queue.  check1.log (iperf3 -R, -P 4): the protocol
 * refused 908 of 152503 indications with OUT_OF_RESOURCE (6), 6 runs of 9
 * or more (longest 292), 542 of them more than 240 us after the previous
 * indication: its receive buffers stayed exhausted, and every refused
 * frame was a lost TCP segment the sender had to time out on (the 0-byte
 * intervals).  A refused frame is now copied here and offered again,
 * oldest first, before any newer frame (order is kept), at the next
 * indication and from each interrupt-time RX drain; isr_drain_n() arms the
 * ~8 ms periodic interrupt while frames wait.  A frame still refused after
 * IWM_NDIS_RXHOLD_MS is dropped, as before.  A full queue drops the new
 * frame.  IWM_NDIS_RXHOLD: slots, 0 = d139 behaviour.  Storage is one
 * D32AllocMem() block (not DGROUP): 2-byte length, 4-byte TSC of the first
 * refusal, frame. */
static int rxhold_put(const void *frame, uint16_t length, ULONG t)
{
    UCHAR *slot;
    if (!g_rxh_cap || length > IWM_NDIS_FRAME_MAX)
        return 0;
    if (g_rxh_n >= g_rxh_cap) {
        ++g_rxh_full;
        return 0;
    }
    slot = g_rxh_mem + (ULONG)((g_rxh_head + g_rxh_n) % g_rxh_cap) *
                       IWM_RXH_STRIDE;
    slot[0] = (UCHAR)length;
    slot[1] = (UCHAR)(length >> 8);
    slot[2] = (UCHAR)t;
    slot[3] = (UCHAR)(t >> 8);
    slot[4] = (UCHAR)(t >> 16);
    slot[5] = (UCHAR)(t >> 24);
    copy_bytes(slot + 6, frame, length);
    if (++g_rxh_n > g_rxh_high)
        g_rxh_high = g_rxh_n;
    return 1;
}

static void rxhold_pop(void)
{
    g_rxh_head = (g_rxh_head + 1U) % g_rxh_cap;
    --g_rxh_n;
    g_rxh_tries = 0;
}

static void rxhold_flush(void)
{
    ULONG per_ms = iwm_d32_tsc_ms();
    while (g_rxh_n) {
        UCHAR *slot = g_rxh_mem + (ULONG)g_rxh_head * IWM_RXH_STRIDE;
        USHORT len = (USHORT)(slot[0] | (slot[1] << 8));
        ULONG t = (ULONG)slot[2] | ((ULONG)slot[3] << 8) |
                  ((ULONG)slot[4] << 16) | ((ULONG)slot[5] << 24);
        ULONG age;
        int rc = indicate_one(slot + 6, len);
        if (rc == IWM_EBUSY)
            return;                       /* an indication is in progress */
        age = iwm_d32_tsc() - t;
        if (rc == IWM_EIO && g_nd_ind_lastrc == OUT_OF_RESOURCE) {
            ++g_rxh_refused;
            ++g_rxh_tries;
            if (per_ms ? age < per_ms * IWM_NDIS_RXHOLD_MS :
                         g_rxh_tries < IWM_RXH_TRIES_NOTSC)
                return;                   /* keep it; try again later */
            ++g_rxh_expired;
        } else if (rc == IWM_OK) {
            ++g_rxh_ok;
            if (age > g_rxh_wait_max)
                g_rxh_wait_max = age;
        } else {
            ++g_rxh_other;
        }
        rxhold_pop();
    }
}

static int indicate_receive(void *context, const void *frame, uint16_t length)
{
    int rc;

    (void)context;
    if (!g_rxh_cap)
        return indicate_one(frame, length);
    if (!g_registered || !frame || length < ETH_HLEN ||
        length > IWM_NDIS_FRAME_MAX)
        return IWM_EINVAL;
    if (g_rxh_n) {
        rxhold_flush();
        if (g_rxh_n) {                    /* keep order: behind them */
            if (rxhold_put(frame, length, iwm_d32_tsc()))
                ++g_rxh_behind;
            return IWM_OK;
        }
    }
    rc = indicate_one(frame, length);
    if (rc == IWM_EIO && g_nd_ind_lastrc == OUT_OF_RESOURCE &&
        rxhold_put(frame, length, iwm_d32_tsc()))
        ++g_rxh_held;
    return rc;
}

int iwm_d32_ndis_rx_held(void)
{
    return g_rxh_n != 0;
}

void iwm_d32_ndis_rx_service(void)
{
    if (g_rxh_n)
        rxhold_flush();
}

void iwm_d32_ndis_log_rx(const char *why)
{
    unsigned i;

    dprintf(0,
        "iwm: ndis rx %s ind %lu ok %lu declined %lu busy %lu fail %lu lastrc %04x type %04x\n",
        why, g_nd_ind, g_nd_ind_ok, g_nd_ind_declined, g_nd_ind_busy,
        g_nd_ind_rc, (unsigned)g_nd_ind_lastrc, (unsigned)g_nd_ind_type);
    if (g_nd_ind_rc)
        dprintf(0,
            "iwm: ndis rx %s fail codes %04x:%lu %04x:%lu %04x:%lu %04x:%lu other %lu | first cls %s len %u\n",
            why, (unsigned)g_nd_fail_code[0], g_nd_fail_count[0],
            (unsigned)g_nd_fail_code[1], g_nd_fail_count[1],
            (unsigned)g_nd_fail_code[2], g_nd_fail_count[2],
            (unsigned)g_nd_fail_code[3], g_nd_fail_count[3],
            g_nd_fail_other,
            g_nd_fail_first_cls < NDRX_CLASSES ?
                g_ndrx_cls_name[g_nd_fail_first_cls] : "-",
            (unsigned)g_nd_fail_first_len);
    if (g_nd_ind_rc)                     /* d138 */
        dprintf(0,
            "iwm: ndis rx %s fail runs 1 %lu 2 %lu 3-4 %lu 5-8 %lu 9+ %lu open %lu max %lu | gap fail %lu %lu %lu %lu ok %lu %lu %lu %lu\n",
            why, g_nd_fail_run_hist[0], g_nd_fail_run_hist[1],
            g_nd_fail_run_hist[2], g_nd_fail_run_hist[3],
            g_nd_fail_run_hist[4], g_nd_fail_run, g_nd_fail_run_max,
            g_nd_fail_gap[0], g_nd_fail_gap[1], g_nd_fail_gap[2],
            g_nd_fail_gap[3], g_nd_ok_gap[0], g_nd_ok_gap[1],
            g_nd_ok_gap[2], g_nd_ok_gap[3]);
    dprintf(0,
        "iwm: ndis rxhold %s cap %u held %lu behind %lu ok %lu refused %lu expired %lu full %lu other %lu high %u cur %u | wait max %lu cycles\n",
        why, g_rxh_cap, g_rxh_held, g_rxh_behind, g_rxh_ok, g_rxh_refused,
        g_rxh_expired, g_rxh_full, g_rxh_other, g_rxh_high, g_rxh_n,
        g_rxh_wait_max);                                   /* d140 */
    dprintf(0,
        "iwm: ndrx %s mode %d xfer calls %lu bytes %lu bad %lu outside %lu\n",
        why, (int)IWM_NDIS_RX_MODE, g_ndrx_xfer_calls, g_ndrx_xfer_bytes,
        g_ndrx_xfer_bad, g_ndrx_xfer_outside);
    for (i = 0; i < NDRX_CLASSES; ++i)
        if (g_ndrx_cls_offered[i])
            dprintf(0, "iwm: ndrx cls %s offered %lu accepted %lu\n",
                    g_ndrx_cls_name[i], g_ndrx_cls_offered[i],
                    g_ndrx_cls_ok[i]);
    for (i = 0; i < g_ndrx_n; ++i) {
        const struct iwm_ndrx *r = &g_ndrx[i];

        dprintf(0,
            "iwm: ndrx %u cls %s rc %u len %u type %04x ip %u dst %u.%u.%u.%u udp %u>%u ind pre/off/la/end %lu/%lu/%lu/%lu flag-out %02x xfer n %u off %u req %u got %u\n",
            i, g_ndrx_cls_name[r->cls], (unsigned)r->rc, (unsigned)r->len,
            (unsigned)r->type, (unsigned)r->proto, (unsigned)r->dip[0],
            (unsigned)r->dip[1], (unsigned)r->dip[2], (unsigned)r->dip[3],
            (unsigned)r->sport, (unsigned)r->dport, r->ind_pre, r->ind_off,
            r->ind_la, r->ind_end, (unsigned)r->flag_out,
            (unsigned)r->xfers, (unsigned)r->x_off, (unsigned)r->x_req,
            (unsigned)r->x_got);
    }
}

static void transmit_complete(void *context, void *packet, int status)
{
    (void)context;
    (void)packet;
    (void)status;
}

static void status_change(void *context, uint32_t generation)
{
    (void)context;
    (void)generation;
    if (g_adapter)
        AdapterSS.MssStatus |= HW_OK;
}

static const struct iwm_ndis_callbacks g_callbacks = {
    register_mac, indicate_receive, transmit_complete, status_change
};

void iwm_d32_ndis_bind(struct iwm_ndis_context *ndis,
                       struct iwm_adapter *adapter)
{
    if (!ndis)
        return;
    ndis->callbacks = &g_callbacks;
    ndis->callback_context = 0;
    ndis->adapter = adapter;
    g_adapter = adapter;
    if (g_cfg_lan >= 0)
        adapter->lan_number = (uint8_t)g_cfg_lan;
}

int __syscall NdisDriverInitAdapter(void)
{
    set_mac_tables();
    return g_adapter ? 0 : 1;
}

int __syscall NdisDriverStartIrq(void)
{
    /* iwm_d32_m1() has already allocated MSI and installed the Drv32 ISR. */
    return g_adapter ? 0 : 1;
}

int __syscall NdisDriverOpen(void)
{
    ++g_nd_open;
    AdapterSS.MssStatus |= HW_OK | MS_OPEN;
    return g_adapter ? 0 : 1;
}

/* d52: OID_PRIVATE_WRAPPER_LANNUMBER.  XWLAN reads it (DimQueryIpInterface) and
 * starts WPA_SUPPLICANT.EXE as "-i lan<N>", and uses it for DHCP; it was never
 * set and always read 0.  The adapter cannot learn its TCP/IP interface number
 * itself (it is the position of the NIF in the TCPIP_NIF Bindings list), so
 * it is configured, in the adapter's own section of PROTOCOL.INI:
 *
 *     [IWM32_NIF]
 *        DriverName = WRND32$
 *        LANNUMBER = 1
 *
 * Not set: 0, as before.  (g_cfg_lan is declared with the other globals.) */

/* Decimal 0..99; anything else (including no value) is rejected. */
static int parse_lan(const char *s)
{
    int n = 0;
    unsigned digits = 0;

    if (!s)
        return -1;
    while (*s == ' ' || *s == '\t')
        ++s;
    while (*s >= '0' && *s <= '9' && digits < 3U) {
        n = n * 10 + (*s - '0');
        ++s;
        ++digits;
    }
    while (*s == ' ' || *s == '\t')
        ++s;
    if (!digits || *s || n > 99)
        return -1;
    return n;
}

/* d136: LANNUMBER = 0 in PROTOCOL.INI was logged as "not set".  PROTMAN
 * stores a value made of digits as a NUMERIC parameter (NDIS 2.0.1: type 0,
 * a 32-bit integer); only quoted or non-numeric values are STRING (type 1).
 * GetConfigString() returned no string for it, so every unquoted LANNUMBER
 * was dropped.  The keyword entry is read here as the NDIS 2.0.1 spec lays it
 * out, byte by byte (no dependence on the Drv32 structure names):
 *   +0  next, +4 previous (far pointers)
 *   +8  keyword, 16 bytes
 *   +24 NumParams (USHORT)
 *   +26 first parameter: ParamType (USHORT), +28 ParamLen (USHORT),
 *   +30 value (numeric: 4 bytes little endian; string: ParamLen bytes).
 * Returns 0..99, -1 when the entry has no usable value, -2 when the value is
 * out of range or malformed; *kind says what was found, for the log. */
#define IWM_KW_NUMPARAMS 24U
#define IWM_KW_PTYPE     26U
#define IWM_KW_PLEN      28U
#define IWM_KW_PVALUE    30U
static int keyword_lan(const void *entry, const char **kind)
{
    const unsigned char *k = (const unsigned char *)entry;
    unsigned nparams, type, len;
    ULONG v;

    *kind = "not set";
    if (!k)
        return -1;
    nparams = (unsigned)k[IWM_KW_NUMPARAMS] |
              ((unsigned)k[IWM_KW_NUMPARAMS + 1U] << 8);
    if (!nparams) {
        *kind = "no value";
        return -1;
    }
    type = (unsigned)k[IWM_KW_PTYPE] | ((unsigned)k[IWM_KW_PTYPE + 1U] << 8);
    len = (unsigned)k[IWM_KW_PLEN] | ((unsigned)k[IWM_KW_PLEN + 1U] << 8);
    if (type == 0U) {                               /* NUMERIC */
        *kind = "numeric";
        if (len < 4U)
            return -2;
        v = (ULONG)k[IWM_KW_PVALUE] | ((ULONG)k[IWM_KW_PVALUE + 1U] << 8) |
            ((ULONG)k[IWM_KW_PVALUE + 2U] << 16) |
            ((ULONG)k[IWM_KW_PVALUE + 3U] << 24);
        return v <= 99UL ? (int)v : -2;
    }
    if (type == 1U) {                               /* STRING */
        static char str[8];
        unsigned i;
        *kind = "string";
        for (i = 0; i < len && i < sizeof(str) - 1U &&
                    k[IWM_KW_PVALUE + i]; ++i)
            str[i] = (char)k[IWM_KW_PVALUE + i];
        str[i] = 0;
        if (i < len && k[IWM_KW_PVALUE + i])
            return -2;                              /* longer than 7 */
        i = (unsigned)(parse_lan(str) + 1);         /* 0 = invalid */
        return i ? (int)i - 1 : -2;
    }
    *kind = "unknown type";
    return -2;
}

int __syscall NdisDriverProcessParms(struct ModCfg *config)
{
    struct KeywordEntry *entry;
    char *driver_name;
    const char *kind;
    unsigned i;

    if (!config)
        return -4;
    entry = FindKey(config, "DRIVERNAME");
    driver_name = entry ? GetConfigString(entry) : 0;
    if (!name_equal(driver_name, cDevName))
        return -4;
    for (i = 0; i < NAME_LEN; ++i)
        AdapterCC.CcName[i] = config->ModName[i];
    entry = FindKey(config, "LANNUMBER");
    g_cfg_lan = keyword_lan(entry, &kind);
    dprintf(0, "iwm: NDIS LANNUMBER %d (%s%s)\n", g_cfg_lan, kind,
            g_cfg_lan >= 0 ? ", PROTOCOL.INI" :
            g_cfg_lan == -2 ? ", invalid, using 0" : ", using 0");
    if (g_cfg_lan < 0)
        g_cfg_lan = -1;
    if (g_adapter && g_cfg_lan >= 0)
        g_adapter->lan_number = (uint8_t)g_cfg_lan;
    return 0;
}

void __syscall NdisDriverSetMcast(ULONG flags)
{
    (void)flags;
    /* The associated station receives directed, group and broadcast frames;
     * the NDIS packet filter is maintained by Drv32.lib. */
}

void __syscall NdisDriverGetHwStats(void)
{
    /* Counters are updated synchronously in the transmit/receive callbacks. */
}

void __syscall NdisDriverSetMac(UCHAR *mac, ULONG length)
{
    unsigned i;

    if (!g_adapter || !mac || length != 6UL || (mac[0] & 1U))
        return;
    for (i = 0; i < 6U; ++i) {
        g_adapter->mac[i] = mac[i];
        AdapterSC.MscCurrStnAdr[i] = mac[i];
    }
}

static void swq_put(const UCHAR *frame, USHORT len)
{
    UCHAR *slot = g_swq_mem +
                  (ULONG)((g_swq_head + g_swq_n) % g_swq_cap) * IWM_SWQ_STRIDE;
    slot[0] = (UCHAR)len;
    slot[1] = (UCHAR)(len >> 8);
    copy_bytes(slot + 2, frame, len);
    ++g_swq_n;
    ++g_swq_queued;
    if (g_swq_n > g_swq_high)
        g_swq_high = g_swq_n;
}

/* Hand queued frames to the hardware, oldest first, until the window is
 * full again.  g_tx_lock held. */
static void swq_drain(void)
{
    ULONG moved = 0;
    while (g_swq_n) {
        UCHAR *slot = g_swq_mem + (ULONG)g_swq_head * IWM_SWQ_STRIDE;
        USHORT len = (USHORT)(slot[0] | (slot[1] << 8));
        int rc = iwm_d32_data_tx(slot + 2, len);
        if (rc == IWM_EBUSY)
            break;
        if (rc == IWM_OK)
            ++g_swq_sent;
        else
            ++g_swq_drop;
        g_swq_head = (g_swq_head + 1U) % g_swq_cap;
        --g_swq_n;
        ++moved;
    }
    if (moved > g_swq_max_drain)
        g_swq_max_drain = moved;
}

void iwm_d32_ndis_tx_kick(void)
{
    ULONG t0, t1, t2;

    if (!g_swq_n || !g_lock_ready)
        return;
    g_kick_req = 1;                 /* d116: request first, then look */
    iwm_ndis_mb();
    if (g_tx_owned) {               /* the owner serves it in tx_release() */
        ++g_swq_kick_skip;
        return;
    }
    t0 = iwm_d32_tsc();
    KernAcquireSpinLock(&g_tx_lock);
    t1 = iwm_d32_tsc();
    g_tx_owned = 1;
    g_kick_req = 0;
    ++g_swq_kicks;
    swq_drain();
    t2 = iwm_d32_tsc();
    tx_release();
    if (t1 - t0 > g_tx_wait_max)
        g_tx_wait_max = t1 - t0;
    if (t2 - t1 > g_tx_hold_max)
        g_tx_hold_max = t2 - t1;
}

int iwm_d32_ndis_tx_busy(void)
{
    return g_tx_owned;
}

/* d106: nonzero while frames wait in the NDIS software transmit queue.
 * g_swq_n is private to this file; isr_drain() reads it through here to
 * decide whether to arm the task-time transmit kick. */
int iwm_d32_ndis_tx_pending(void)
{
    return g_swq_n != 0;
}

/* d109: transmit from outside NDIS (EAPOL from the IOCTL path).  It used to
 * call iwm_d32_data_tx() with no lock, so a rekey during an upload put two
 * processors in the same data queue at once: q->write, the TFD and byte-count
 * entries, g_data.seq, the PN and the shared TX command buffer.  Serialise it
 * with NdisDriverStartXmit() and the kick under g_tx_lock. */
int iwm_d32_ndis_tx_locked(const void *eth, unsigned short len)
{
    int rc;

    if (!g_lock_ready)
        return iwm_d32_data_tx(eth, len);
    KernAcquireSpinLock(&g_tx_lock);
    g_tx_owned = 1;
    rc = iwm_d32_data_tx(eth, len);
    tx_release();                   /* d116 */
    return rc;
}

/* d111: run fn under g_tx_lock for the in-driver supplicant (its encrypted
 * EAPOL frames and the switch of the data-path PTK).  Never spins on a lock
 * this processor may already hold: while any context owns it the caller
 * gets IWM_EBUSY and retries at its next service call. */
int iwm_d32_ndis_try_locked(int (*fn)(void *), void *ctx)
{
    int rc;

    if (!g_lock_ready)
        return fn(ctx);
    if (g_tx_owned)
        return IWM_EBUSY;
    KernAcquireSpinLock(&g_tx_lock);
    g_tx_owned = 1;
    rc = fn(ctx);
    tx_release();                   /* d116 */
    return rc;
}

int __syscall NdisDriverStartXmit(struct TxBufDesc *descriptor,
                                  ULONG protocol_request)
{
    USHORT used;
    USHORT i;
    void *source;
    int rc;
    ULONG t0, t1, t2;

    (void)protocol_request;
    if (!descriptor || descriptor->TxDataCount > MAX_TX_DATABLK ||
        descriptor->TxImmedLen > MAX_IMMED_LEN)
        return INVALID_PARAMETER;

    /* d104: g_tx_lock is not recursive (SpinLock_t: "nesting not allowed").
     * g_tx_owned is set only while this lock is held; while it is held
     * nothing else runs on this processor, so seeing it set here means this
     * very context re-entered: a firmware-command wait that drains RX
     * inside data_tx() indicated a frame, and the protocol transmitted from
     * its receive upcall.  Taking the lock again would spin forever.  Refuse
     * with NDIS back-pressure,  On SMP thesame test also turns a wait for 
     * another processor's transmit into a retry, which TCP/IP handles. */
    if (g_tx_owned) {
        ++g_tx_reent;
        return OUT_OF_RESOURCE;
    }
    t0 = iwm_d32_tsc();
    KernAcquireSpinLock(&g_tx_lock);
    t1 = iwm_d32_tsc();
    g_tx_owned = 1;
    used = 0;
    if (descriptor->TxImmedLen) {
        source = Far16ToFlat((void FAR16DATA *)descriptor->TxImmedPtr);
        if (!append_bytes(g_tx_frame, &used, source,
                          descriptor->TxImmedLen)) {
            tx_release();           /* d116 */
            return INVALID_PARAMETER;
        }
    }
    for (i = 0; i < descriptor->TxDataCount; ++i) {
        if (!descriptor->TxDataBlk[i].TxDataLen)
            continue;
        source = data_pointer(descriptor->TxDataBlk[i].TxPtrType,
                              descriptor->TxDataBlk[i].TxDataPtr,
                              descriptor->TxDataBlk[i].TxDataLen);
        if (!append_bytes(g_tx_frame, &used, source,
                          descriptor->TxDataBlk[i].TxDataLen)) {
            tx_release();           /* d116 */
            return INVALID_PARAMETER;
        }
    }
    if (used < ETH_HLEN) {
        tx_release();               /* d116 */
        return INVALID_PARAMETER;
    }

    /* d103: older queued frames first; a new frame may go straight to the
     * hardware only when none is waiting. */
    if (g_swq_n)
        swq_drain();
    if (g_swq_n) {
        if (g_swq_n < g_swq_cap) {
            swq_put(g_tx_frame, used);
            ++g_swq_behind;
            rc = IWM_OK;
        } else {
            ++g_swq_full;
            rc = IWM_EBUSY;
        }
    } else {
        unsigned pre = iwm_d32_data_inflight();
        unsigned tb = pre < 32U ? 0U : pre < 64U ? 1U : pre < 96U ? 2U :
                      pre < 112U ? 3U : pre < 120U ? 4U : pre < 124U ? 5U :
                      pre < 126U ? 6U : pre < 127U ? 7U : 8U;
        unsigned post;
        ++g_nd_try_hist[tb];
        ++g_nd_occ_fine[pre == 0U ? 0U : pre == 1U ? 1U : pre < 4U ? 2U :
                        pre < 8U ? 3U : pre < 16U ? 4U : pre < 32U ? 5U : 6U];
        if ((ULONG)pre > g_nd_fq_highwater)
            g_nd_fq_highwater = pre;
        rc = iwm_d32_data_tx(g_tx_frame, used);
        post = iwm_d32_data_inflight();
        if ((ULONG)post > g_nd_fq_highwater)
            g_nd_fq_highwater = post;
        if (rc == IWM_EBUSY) {
            ++g_nd_xmit_busy;
            ++g_nd_busy_hist[tb];
            if (!g_nd_busy_prev) {
                ++g_nd_busy_runs;
                g_nd_busy_run = 0;
            }
            g_nd_busy_prev = 1;
            if (++g_nd_busy_run > g_nd_busy_max_run)
                g_nd_busy_max_run = g_nd_busy_run;
        } else {
            if (g_nd_busy_prev) {
                unsigned rb = g_nd_busy_run <= 1UL ? 0U :
                              g_nd_busy_run <= 2UL ? 1U :
                              g_nd_busy_run <= 4UL ? 2U :
                              g_nd_busy_run <= 8UL ? 3U :
                              g_nd_busy_run <= 16UL ? 4U :
                              g_nd_busy_run <= 32UL ? 5U :
                              g_nd_busy_run <= 64UL ? 6U : 7U;
                ++g_nd_busy_run_hist[rb];
                if (rc == IWM_OK) {
                    ++g_nd_busy_next_ok;
                    ++g_nd_next_ok_hist[tb];
                }
            }
            g_nd_busy_prev = 0;
            g_nd_busy_run = 0;
        }
        if (rc == IWM_ENOMEM) ++g_nd_xmit_nomem;
        else if (rc == IWM_EINVAL) ++g_nd_xmit_inval;
        else if (rc == IWM_EOVERFLOW) ++g_nd_xmit_overflow;
        else if (rc != IWM_OK && rc != IWM_ESTATE && rc != IWM_EBUSY)
            ++g_nd_xmit_other;
        if (rc == IWM_EBUSY && g_swq_cap) {
            swq_put(g_tx_frame, used);  /* window full: keep a copy */
            rc = IWM_OK;
        }
    }
    ++g_nd_xmit;
    g_nd_xmit_rc = rc;
    g_nd_xmit_len = used;
    g_nd_xmit_type = (USHORT)((g_tx_frame[12] << 8) | g_tx_frame[13]);
    copy_bytes(g_nd_xmit_dst, g_tx_frame, 6);
    if (rc == IWM_OK)
        ++g_nd_xmit_ok;
    else if (rc == IWM_ESTATE)
        ++g_nd_xmit_unassoc;
    else if (rc == IWM_EBUSY)
        ++g_nd_xmit_bp;
    else
        ++g_nd_xmit_err;
    if (rc == IWM_OK) {
        ++AdapterSS.MssFS;
        AdapterSS.MssFSByt += used;
        if (g_tx_frame[0] & 1U) {
            if (is_broadcast(g_tx_frame)) {
                ++AdapterSS.MssFSBC;
                AdapterSS.MssFSBCByt += used;
            } else {
                ++AdapterSS.MssFSMC;
                AdapterSS.MssFSMCByt += used;
            }
        }
    } else if (rc != IWM_EBUSY && rc != IWM_ESTATE) {
        ++AdapterSS.MssSFHW;            /* d135: not back-pressure */
    }
    t2 = iwm_d32_tsc();
    tx_release();                   /* d116 */
    if (t1 - t0 > g_tx_wait_max)
        g_tx_wait_max = t1 - t0;
    if (t2 - t1 > g_tx_hold_max)
        g_tx_hold_max = t2 - t1;

    if (rc == IWM_OK || rc == IWM_ESTATE)
        return SUCCESS;
    if (rc == IWM_EBUSY || rc == IWM_ENOMEM)
        return OUT_OF_RESOURCE;
    if (rc == IWM_EINVAL || rc == IWM_EOVERFLOW)
        return INVALID_PARAMETER;
    return TRANSMIT_ERROR;
}

int __syscall NdisDriverXferRx(USHORT *copied, USHORT frame_offset,
                               struct TDBufDesc *descriptor)
{
    USHORT available;
    USHORT total;
    USHORT i;
    USHORT amount;
    void *destination;
    USHORT requested;

    if (copied)
        *copied = 0;
    ++g_ndrx_xfer_calls;
    if (!g_rx_active)
        ++g_ndrx_xfer_outside;
    if (!copied || !descriptor || !g_rx_active || frame_offset > g_rx_len ||
        descriptor->TDDataCount > MAX_TD_DATABLK) {
        ++g_ndrx_xfer_bad;
        return INVALID_PARAMETER;
    }

    requested = 0;
    for (i = 0; i < descriptor->TDDataCount; ++i)
        requested = (USHORT)(requested + descriptor->TDDataBlk[i].TDDataLen);
    if (!g_cur_xfers) {
        g_cur_xoff = frame_offset;
        g_cur_xreq = requested;
    }
    ++g_cur_xfers;

    available = (USHORT)(g_rx_len - frame_offset);
    total = 0;
    for (i = 0; i < descriptor->TDDataCount && available; ++i) {
        amount = descriptor->TDDataBlk[i].TDDataLen;
        if (!amount)
            continue;
        if (amount > available)
            amount = available;
        destination = data_pointer(descriptor->TDDataBlk[i].TDPtrType,
                                   descriptor->TDDataBlk[i].TDDataPtr,
                                   amount);
        if (!destination) {
            ++g_ndrx_xfer_bad;
            return INVALID_PARAMETER;
        }
        copy_bytes(destination, g_rx_frame + frame_offset + total, amount);
        total = (USHORT)(total + amount);
        available = (USHORT)(available - amount);
    }
    *copied = total;
    g_ndrx_xfer_bytes += total;
    if (g_cur_xfers == 1U)
        g_cur_xgot = total;
    return SUCCESS;
}

int __syscall NdisDriverReleaseRx(USHORT receive_handle)
{
    (void)receive_handle;
    /* ReceiveLookahead is synchronous; no receive buffer is retained. */
    return INVALID_FUNCTION;
}

void iwm_d32_log_msg(unsigned num, const char *ins)
{
    NdisLogMsg((USHORT)num, 1, (USHORT)(ins ? 1 : 0), (char *)ins);
}

void iwm_d32_ndis_log(const char *why)
{
    dprintf(0,
        "iwm: ndis %s reg %d open %lu xmit %lu ok %lu unassoc %lu err %lu backpressure %lu rc %d last %02x:%02x:%02x:%02x:%02x:%02x type %04x len %u ind %lu busy %lu fail %lu type %04x\n",
        why, g_registered, g_nd_open, g_nd_xmit, g_nd_xmit_ok,
        g_nd_xmit_unassoc, g_nd_xmit_err, g_nd_xmit_bp, g_nd_xmit_rc,
        g_nd_xmit_dst[0],
        g_nd_xmit_dst[1], g_nd_xmit_dst[2], g_nd_xmit_dst[3], g_nd_xmit_dst[4],
        g_nd_xmit_dst[5], (unsigned)g_nd_xmit_type, (unsigned)g_nd_xmit_len,
        g_nd_ind, g_nd_ind_busy, g_nd_ind_rc, (unsigned)g_nd_ind_type);
    dprintf(0,
        "iwm: ndis txpressure %s busy %lu nomem %lu inval %lu overflow %lu other %lu high %lu | runs %lu max %lu next-ok %lu\n",
        why, g_nd_xmit_busy, g_nd_xmit_nomem, g_nd_xmit_inval,
        g_nd_xmit_overflow, g_nd_xmit_other, g_nd_fq_highwater,
        g_nd_busy_runs, g_nd_busy_max_run, g_nd_busy_next_ok);
    dprintf(0,
        "iwm: ndis txocc try %lu %lu %lu %lu %lu %lu %lu %lu %lu | busy %lu %lu %lu %lu %lu %lu %lu %lu %lu\n",
        g_nd_try_hist[0], g_nd_try_hist[1], g_nd_try_hist[2],
        g_nd_try_hist[3], g_nd_try_hist[4], g_nd_try_hist[5],
        g_nd_try_hist[6], g_nd_try_hist[7], g_nd_try_hist[8],
        g_nd_busy_hist[0], g_nd_busy_hist[1], g_nd_busy_hist[2],
        g_nd_busy_hist[3], g_nd_busy_hist[4], g_nd_busy_hist[5],
        g_nd_busy_hist[6], g_nd_busy_hist[7], g_nd_busy_hist[8]);
    dprintf(0,
        "iwm: ndis txocc-fine %s 0 %lu 1 %lu 2-3 %lu 4-7 %lu 8-15 %lu 16-31 %lu 32+ %lu\n",
        why, g_nd_occ_fine[0], g_nd_occ_fine[1], g_nd_occ_fine[2],
        g_nd_occ_fine[3], g_nd_occ_fine[4], g_nd_occ_fine[5],
        g_nd_occ_fine[6]);                                 /* d138 */
    dprintf(0,
        "iwm: ndis txruns 1 %lu 2 %lu 3-4 %lu 5-8 %lu 9-16 %lu 17-32 %lu 33-64 %lu 65+ %lu | next-occ %lu %lu %lu %lu %lu %lu %lu %lu %lu\n",
        g_nd_busy_run_hist[0], g_nd_busy_run_hist[1],
        g_nd_busy_run_hist[2], g_nd_busy_run_hist[3],
        g_nd_busy_run_hist[4], g_nd_busy_run_hist[5],
        g_nd_busy_run_hist[6], g_nd_busy_run_hist[7],
        g_nd_next_ok_hist[0], g_nd_next_ok_hist[1], g_nd_next_ok_hist[2],
        g_nd_next_ok_hist[3], g_nd_next_ok_hist[4], g_nd_next_ok_hist[5],
        g_nd_next_ok_hist[6], g_nd_next_ok_hist[7], g_nd_next_ok_hist[8]);
    dprintf(0,
        "iwm: ndis swq %s cap %u queued %lu behind %lu sent %lu drop %lu full %lu high %u cur %u | kicks %lu skip %lu late %lu maxdrain %lu reent %lu txwait %lu txhold %lu\n",
        why, g_swq_cap, g_swq_queued, g_swq_behind, g_swq_sent, g_swq_drop,
        g_swq_full, g_swq_high, (unsigned)g_swq_n, g_swq_kicks,
        g_swq_kick_skip, g_swq_kick_late, g_swq_max_drain, g_tx_reent,
        g_tx_wait_max, g_tx_hold_max);
}

