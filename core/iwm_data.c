/* SPDX-License-Identifier: GPL-2.0-only */
/* Milestone F: 802.3 <-> 802.11 data path on queue 4. */
#if !defined(IWM_RING0)
#include <string.h>
#endif
#include "iwm_data.h"

/* Captured Linux data TX command (queue 4, TID 0): tx_flags 0x818,
 * rate_n_flags 0 (firmware LQ table), sta 0, life_time 0xffffffff,
 * rts retry 60, data retry 15. */
const uint8_t iwm_data_txcmd[IWM_TX_TXCMD_SIZE] = {
    0x00,0x00,0x00,0x00,0x18,0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,
    0x00,0x3c,0x0f,IWM_DATA_TID,0x00,0x00,0x00,0x00,   /* tid_tspec */
};

static uint8_t g_data_frame[IWM_DATA_FRAME_MAX];
static uint8_t g_data_txcmd[IWM_TX_TXCMD_SIZE];

static const uint8_t g_bcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

static uint16_t seq_inc(uint16_t s)
{
    return (uint16_t)((s + 1U) & 0x0fffU);
}

static uint8_t *reorder_data(struct iwm_data *d, unsigned si, unsigned slot)
{
    uint32_t index = (uint32_t)si * IWM_DATA_BA_WINDOW_MAX + slot;
    return d->reorder_mem + index * IWM_DATA_ETH_MAX;
}

static uint8_t *reorder_spare(struct iwm_data *d)
{
    return d->reorder_mem + (uint32_t)d->reorder_n * IWM_DATA_BA_WINDOW_MAX *
                            IWM_DATA_ETH_MAX;
}

static void reorder_clear(struct iwm_data *d)
{
    unsigned i, k;
    for (i = 0; i < IWM_DATA_BA_SESSIONS; ++i) {
        d->reorder[i].active = 0;
        d->reorder[i].head = 0;
        d->reorder[i].window = 0;
        for (k = 0; k < IWM_DATA_BA_WINDOW_MAX; ++k)
            d->reorder[i].slot[k].state = IWM_REORDER_EMPTY;
    }
}

static int mac_eq(const uint8_t *a, const uint8_t *b)
{
    return memcmp(a, b, 6) == 0;
}

uint8_t iwm_data_eapol_class(const uint8_t *eth, uint16_t len,
                             uint16_t *key_info)
{
    unsigned ki;
    int pairwise, ack, mic, install, secure;
    if (key_info)
        *key_info = 0;
    if (!eth || len < IWM_DATA_ETH_HDR + 4U || eth[12] != 0x88 || eth[13] != 0x8e)
        return 0;
    if (eth[15] != 3U)                    /* EAPOL packet type: not a Key frame */
        return 7;
    if (len < IWM_DATA_ETH_HDR + 4U + 5U)
        return 7;
    ki = ((unsigned)eth[19] << 8) | eth[20];
    if (key_info)
        *key_info = (uint16_t)ki;
    pairwise = (ki & 0x0008U) != 0;
    install = (ki & 0x0040U) != 0;
    ack = (ki & 0x0080U) != 0;
    mic = (ki & 0x0100U) != 0;
    secure = (ki & 0x0200U) != 0;
    if (pairwise) {
        if (ack && !mic)
            return 1;
        if (ack && mic && install)
            return 3;
        if (!ack && mic && secure)
            return 4;
        if (!ack && mic)
            return 2;
        return 7;
    }
    if (ack && mic && secure)
        return 5;
    if (!ack && mic && secure)
        return 6;
    return 7;
}

void iwm_data_init(struct iwm_data *d, struct iwm_tx_transport *tx)
{
    if (!d)
        return;
    memset(d, 0, sizeof(*d));
    d->tx = tx;
}

void iwm_data_link(struct iwm_data *d, const uint8_t own[6],
                   const uint8_t bssid[6])
{
    if (!d || !own || !bssid)
        return;
    memcpy(d->own, own, 6);
    memcpy(d->bssid, bssid, 6);
    d->seq = 0;
    d->rx_last_valid = 0;
    memset(&d->rx_rates, 0, sizeof(d->rx_rates));   /* d137 */
    reorder_clear(d);
    iwm_data_clear_ptk(d);
    d->secure = 0;
    d->up = 1;
}

void iwm_data_unlink(struct iwm_data *d)
{
    if (d) {
        d->up = 0;
        iwm_data_clear_ptk(d);
        d->secure = 0;
        reorder_clear(d);
    }
}

void iwm_data_set_secure(struct iwm_data *d, int secure)
{
    if (d)
        d->secure = secure ? 1U : 0U;
}

void iwm_data_set_band(struct iwm_data *d, int band5)
{
    if (d)
        d->band5 = band5 ? 1U : 0U;
}

int iwm_data_set_ptk(struct iwm_data *d, const uint8_t key[16], uint8_t keyid)
{
    if (!d || !key || keyid > 3U)
        return IWM_EINVAL;
    d->ptk_valid = 0;
    memcpy(d->ptk, key, 16);
    d->ptk_id = keyid;
    d->ptk_pn_lo = 0;
    d->ptk_pn_hi = 0;
    ++d->ptk_installs;
    d->ptk_valid = 1;
    return IWM_OK;
}

int iwm_data_reserve_pn(struct iwm_data *d, uint32_t n, uint8_t first[6])
{
    uint32_t lo;
    uint16_t hi;
    if (!d || !first || !n || !d->ptk_valid)
        return IWM_EINVAL;
    lo = d->ptk_pn_lo + 1U;
    hi = (uint16_t)(d->ptk_pn_hi + (lo == 0U ? 1U : 0U));
    if (hi == 0xffffU && lo > 0xffffffffUL - n)
        return IWM_ERANGE;                 /* 48-bit space exhausted */
    first[0] = (uint8_t)lo;
    first[1] = (uint8_t)(lo >> 8);
    first[2] = (uint8_t)(lo >> 16);
    first[3] = (uint8_t)(lo >> 24);
    first[4] = (uint8_t)hi;
    first[5] = (uint8_t)(hi >> 8);
    lo = d->ptk_pn_lo + n;                 /* last PN of the block */
    if (lo < d->ptk_pn_lo)
        ++d->ptk_pn_hi;
    d->ptk_pn_lo = lo;
    return IWM_OK;
}

void iwm_data_clear_ptk(struct iwm_data *d)
{
    if (!d)
        return;
    d->ptk_valid = 0;
    memset(d->ptk, 0, sizeof(d->ptk));
    d->ptk_pn_lo = 0;
    d->ptk_pn_hi = 0;
}

int iwm_data_reorder_bind(struct iwm_data *d, void *memory, uint32_t size)
{
    uint32_t n;
    if (!d || !memory || size < IWM_DATA_REORDER_BYTES_N(1U))
        return IWM_EINVAL;
    /* d140: as many sessions as the storage holds, at most the compiled
     * number (the OS layer may bind a smaller fallback block) */
    n = (size / IWM_DATA_ETH_MAX - 1UL) / IWM_DATA_BA_WINDOW_MAX;
    if (n > IWM_DATA_BA_SESSIONS)
        n = IWM_DATA_BA_SESSIONS;
    reorder_clear(d);
    d->reorder_mem = (uint8_t *)memory;
    d->reorder_size = size;
    d->reorder_n = (unsigned)n;
    return IWM_OK;
}

int iwm_data_ba_start(struct iwm_data *d, uint8_t tid, uint16_t ssn,
                      uint16_t window)
{
    struct iwm_reorder_session *s = NULL;
    unsigned i, k;
    if (!d || !d->reorder_mem || !d->reorder_n)
        return IWM_ENOMEM;
    if (tid >= 8U || !window || window > IWM_DATA_BA_WINDOW_MAX)
        return IWM_ERANGE;
    for (i = 0; i < d->reorder_n; ++i)
        if (d->reorder[i].active && d->reorder[i].tid == tid) {
            s = &d->reorder[i];
            break;
        }
    if (!s)
        for (i = 0; i < d->reorder_n; ++i)
            if (!d->reorder[i].active) {
                s = &d->reorder[i];
                break;
            }
    if (!s)
        return IWM_EBUSY;
    for (k = 0; k < IWM_DATA_BA_WINDOW_MAX; ++k)
        s->slot[k].state = IWM_REORDER_EMPTY;
    s->tid = tid;
    s->head = (uint16_t)(ssn & 0x0fffU);
    s->window = window;
    s->amsdu_open = 0;
    s->last = d->rx_now;                  /* d140: idle from now */
    s->frames = 0;
    s->active = 1;
    return IWM_OK;
}

int iwm_data_ba_idlest(const struct iwm_data *d, uint32_t min_idle_us,
                       uint8_t *tid)
{
    const struct iwm_reorder_session *best = NULL;
    uint32_t best_idle = 0;
    unsigned i;
    if (!d || !tid || !d->reorder_n)
        return IWM_EINVAL;
    for (i = 0; i < d->reorder_n; ++i) {
        const struct iwm_reorder_session *s = &d->reorder[i];
        uint32_t idle;
        if (!s->active)
            return IWM_ENODEV;
        idle = (uint32_t)(d->rx_now - s->last);
        if (idle >= 0x80000000UL)         /* clock went back: not idle */
            idle = 0;
        if (!best || idle > best_idle) {
            best = s;
            best_idle = idle;
        }
    }
    if (!best || best_idle < min_idle_us)
        return IWM_EBUSY;
    *tid = best->tid;
    return IWM_OK;
}

void iwm_data_ba_stop(struct iwm_data *d, uint8_t tid)
{
    unsigned i, k;
    if (!d)
        return;
    for (i = 0; i < IWM_DATA_BA_SESSIONS; ++i)
        if (d->reorder[i].active && d->reorder[i].tid == tid) {
            d->reorder[i].active = 0;
            for (k = 0; k < IWM_DATA_BA_WINDOW_MAX; ++k)
                if (d->reorder[i].slot[k].state == IWM_REORDER_BUFFERED)
                    d->reorder[i].slot[k].state = IWM_REORDER_EMPTY;
        }
}

static void reorder_ready(struct iwm_data *d, struct iwm_reorder_session *s,
                          uint16_t stop)
{
    while (s->head != stop) {
        struct iwm_reorder_slot *x = &s->slot[s->head & 63U];
        if (x->state == IWM_REORDER_BUFFERED && x->seq == s->head) {
            x->state = IWM_REORDER_READY;
            if (++d->reorder_ready_order == 0)
                ++d->reorder_ready_order;
            x->ready_order = d->reorder_ready_order;
            ++d->reorder_released;
        } else if (x->state != IWM_REORDER_READY) {
            x->state = IWM_REORDER_EMPTY;
            ++d->reorder_skipped;
        }
        s->head = seq_inc(s->head);
    }
}

static void reorder_contiguous(struct iwm_data *d,
                               struct iwm_reorder_session *s)
{
    for (;;) {
        struct iwm_reorder_slot *x = &s->slot[s->head & 63U];
        uint16_t next;
        if (x->state != IWM_REORDER_BUFFERED || x->seq != s->head)
            break;
        next = seq_inc(s->head);
        reorder_ready(d, s, next);
    }
}

static void reorder_expire(struct iwm_data *d, uint32_t now)
{
    unsigned i, k;
    for (i = 0; i < IWM_DATA_BA_SESSIONS; ++i) {
        struct iwm_reorder_session *s = &d->reorder[i];
        struct iwm_reorder_slot *oldest = NULL;
        unsigned best = 0x1000U;
        if (!s->active)
            continue;
        for (k = 0; k < IWM_DATA_BA_WINDOW_MAX; ++k) {
            struct iwm_reorder_slot *x = &s->slot[k];
            unsigned dist;
            if (x->state != IWM_REORDER_BUFFERED)
                continue;
            dist = (unsigned)((x->seq - s->head) & 0x0fffU);
            if (dist < best) {
                best = dist;
                oldest = x;
            }
        }
        if (oldest && (uint32_t)(now - oldest->arrival) >=
                      IWM_DATA_REORDER_TIMEOUT_US) {
            reorder_ready(d, s, seq_inc(oldest->seq));
            reorder_contiguous(d, s);
            ++d->reorder_timeout;
        }
    }
}

int iwm_data_reorder_next(struct iwm_data *d, uint8_t *eth, uint16_t cap,
                          uint16_t *eth_len)
{
    struct iwm_reorder_slot *best = NULL;
    unsigned bi = 0, bk = 0, i, k;
    if (!d || !eth || !eth_len)
        return IWM_EINVAL;
    for (i = 0; i < IWM_DATA_BA_SESSIONS; ++i)
        for (k = 0; k < IWM_DATA_BA_WINDOW_MAX; ++k) {
            struct iwm_reorder_slot *x = &d->reorder[i].slot[k];
            if (x->state == IWM_REORDER_READY &&
                (!best || x->ready_order < best->ready_order)) {
                best = x;
                bi = i;
                bk = k;
            }
        }
    if (!best)
        return IWM_ENODEV;
    if (best->length > cap)
        return IWM_EOVERFLOW;
    memcpy(eth, reorder_data(d, bi, bk), best->length);
    *eth_len = best->length;
    best->state = IWM_REORDER_EMPTY;
    return IWM_OK;
}

/* Insert the CCMP header after the 26-byte QoS header and set Protected.  The
 * PN counts up from 1; byte layout as Linux iwl_mvm_set_tx_cmd_pn(). */
static uint16_t ccmp_wrap(struct iwm_data *d, uint8_t *f, uint16_t flen,
                          uint16_t cap, uint16_t hdr)
{
    uint8_t *h;
    uint16_t i;
    if (flen < hdr || (uint32_t)flen + IWM_CCMP_HDR_LEN > cap)
        return 0;
    for (i = flen; i > hdr; --i)                  /* open a gap, back to front */
        f[i - 1U + IWM_CCMP_HDR_LEN] = f[i - 1U];
    f[1] |= 0x40U;
    if (++d->ptk_pn_lo == 0)
        ++d->ptk_pn_hi;
    h = f + hdr;
    h[0] = (uint8_t)d->ptk_pn_lo;
    h[1] = (uint8_t)(d->ptk_pn_lo >> 8);
    h[2] = 0;
    h[3] = (uint8_t)(0x20U | (d->ptk_id << 6));
    h[4] = (uint8_t)(d->ptk_pn_lo >> 16);
    h[5] = (uint8_t)(d->ptk_pn_lo >> 24);
    h[6] = (uint8_t)d->ptk_pn_hi;
    h[7] = (uint8_t)(d->ptk_pn_hi >> 8);
    return (uint16_t)(flen + IWM_CCMP_HDR_LEN);
}

uint16_t iwm_data_eth_to_80211(struct iwm_data *d, const uint8_t *eth,
                               uint16_t len, uint8_t *out, uint16_t cap)
{
    uint16_t type, body, flen;
    if (!d || !eth || !out || len < IWM_DATA_ETH_HDR || len > IWM_DATA_ETH_MAX)
        return 0;
    type = (uint16_t)((eth[12] << 8) | eth[13]);
    if (type < 0x0600U)                   /* 802.3 length field: not handled */
        return 0;
    body = (uint16_t)(len - IWM_DATA_ETH_HDR);
    flen = (uint16_t)(IWM_DATA_QOS_HDR + IWM_DATA_SNAP_LEN + body);
    if (flen > cap)
        return 0;
    out[0] = 0x88;                        /* QoS data */
    out[1] = 0x01;                        /* ToDS */
    out[2] = 0;                           /* duration: set by firmware */
    out[3] = 0;
    memcpy(out + 4, d->bssid, 6);
    memcpy(out + 10, d->own, 6);
    memcpy(out + 16, eth, 6);             /* DA */
    out[22] = (uint8_t)(d->seq << 4);
    out[23] = (uint8_t)(d->seq >> 4);
    out[24] = IWM_DATA_TID;               /* QoS control: TID, normal ack */
    out[25] = 0;
    /* RFC 1042 SNAP; 802.1H bridge tunnel for IPX and AARP. */
    out[26] = 0xaa;
    out[27] = 0xaa;
    out[28] = 0x03;
    out[29] = 0x00;
    out[30] = 0x00;
    out[31] = (uint8_t)((type == 0x8137U || type == 0x80f3U) ? 0xf8 : 0x00);
    out[32] = eth[12];
    out[33] = eth[13];
    memcpy(out + 34, eth + IWM_DATA_ETH_HDR, body);
    return flen;
}

int iwm_data_tx(struct iwm_data *d, const uint8_t *eth, uint16_t len)
{
    uint16_t flen, seq = 0, info = 0;
    uint8_t cls;
    int rc, enc;
    if (!d || !d->tx)
        return IWM_EINVAL;
    if (!d->up)
        return IWM_ESTATE;
    cls = iwm_data_eapol_class(eth, len, &info);
    enc = d->ptk_valid;
    if (d->secure && !enc && !cls) {      /* the port is still closed */
        ++d->tx_held;
        return IWM_ESTATE;
    }
    /* d135: refuse a full window before any work.  check.log: 12991805
     * sends were converted, given a CCMP PN (PN 23218709 = 10226904 sent
     * + 12991805 refused) and copied, only for the queue to answer EBUSY;
     * the NDIS software queue then retries the same frame. */
    if (iwm_tx_frame_full(d->tx, IWM_TX_DATA_QUEUE)) {
        ++d->tx_busy;
        return d->tx_last_rc = IWM_EBUSY;
    }
    flen = iwm_data_eth_to_80211(d, eth, len, g_data_frame,
                                 (uint16_t)sizeof(g_data_frame));
    if (!flen) {
        ++d->tx_err;
        return d->tx_last_rc = IWM_EINVAL;
    }
    memcpy(g_data_txcmd, iwm_data_txcmd, IWM_TX_TXCMD_SIZE);
#if !IWM_DATA_5G_BT_PRIO
    if (d->band5)                     /* d141: Linux 5 GHz data: 0x18 */
        g_data_txcmd[IWM_DATA_TXCMD_FLAGS_OFF + 1U] &=
            (uint8_t)~(IWM_DATA_TX_FLG_BT_PRIO >> 8);
#endif
    if (cls) {
        g_data_txcmd[IWM_DATA_TXCMD_PM_OFF] = (uint8_t)IWM_EAPOL_PM;
        g_data_txcmd[IWM_DATA_TXCMD_PM_OFF + 1U] = 0;
#if IWM_EAPOL_LINUX_CMD
        {
            uint32_t rate = d->eapol_rate ? d->eapol_rate
                                          : IWM_DATA_EAPOL_RATE_DEF;
            uint8_t *f = g_data_txcmd + IWM_DATA_TXCMD_FLAGS_OFF;
            uint8_t *r = g_data_txcmd + IWM_DATA_TXCMD_RATE_OFF;
            f[0] = (uint8_t)IWM_DATA_TX_FLG_ACK;
            f[1] = f[2] = f[3] = 0;
            r[0] = (uint8_t)rate;
            r[1] = (uint8_t)(rate >> 8);
            r[2] = (uint8_t)(rate >> 16);
            r[3] = (uint8_t)(rate >> 24);
        }
#endif
    }
    if (enc) {
        flen = ccmp_wrap(d, g_data_frame, flen, (uint16_t)sizeof(g_data_frame),
                         IWM_DATA_QOS_HDR);
        if (!flen) {
            ++d->tx_err;
            return d->tx_last_rc = IWM_EINVAL;
        }
        g_data_txcmd[IWM_DATA_TXCMD_SEC_OFF] = IWM_DATA_SEC_CCM;
        memcpy(g_data_txcmd + IWM_DATA_TXCMD_KEY_OFF, d->ptk, 16);
    }
    /* d73: w43a - the AP relayed our first encrypted DHCP frame with "00 00"
     * in front of the SNAP header: the firmware was told a 26-byte MAC
     * header (offload_assist 0x2d00) and sent the 2-byte pad as data.  Linux
     * gives 0x3100 (MH 26 + 8 CCMP bytes, pad) for the same frame. */
    rc = iwm_tx_send_frame_mh(d->tx, IWM_TX_DATA_QUEUE, g_data_txcmd,
                              g_data_frame, flen, IWM_DATA_QOS_HDR,
                              (uint16_t)(IWM_DATA_QOS_HDR +
                                         (enc ? IWM_CCMP_HDR_LEN : 0U)),
                              &seq);
    if (enc)
        memset(g_data_txcmd + IWM_DATA_TXCMD_KEY_OFF, 0, 16);
    if (rc == IWM_OK) {
        d->seq = (uint16_t)((d->seq + 1U) & 0x0fffU);
        ++d->tx_ok;
        if (enc)
            ++d->tx_enc;
        if (cls) {
            ++d->eapol_tx[cls];
            if (cls != 7)
                d->eapol_tx_info = info;
        }
    } else if (rc == IWM_EBUSY) {
        ++d->tx_busy;
    } else {
        ++d->tx_err;
    }
    return d->tx_last_rc = rc;
}

static int data_rx_convert(struct iwm_data *d, const uint8_t *p, uint32_t len,
                           uint8_t *eth, uint16_t cap, uint16_t *eth_len)
{
    const uint8_t *f, *b;
    uint32_t flen, hdr, blen, crypt = 0;
    uint8_t fc0, fc1, sa[6];
    int rc, amsdu, i;
    if (!d || !p || !eth || !eth_len)
        return IWM_EINVAL;
    if (!d->up)
        return IWM_ENOTSUP;
    rc = iwm_rx_mpdu_frame(p, len, &f, &flen);
    if (rc != IWM_OK) {
        ++d->rx_bad;
        return rc;
    }
    fc0 = f[0];
    fc1 = f[1];
    if ((fc0 & 0x0cU) != 0x08U) {         /* not a data frame */
        ++d->rx_not_data;
        return IWM_ENOTSUP;
    }
    /* FromDS only, sent by our AP, addressed to us or group. */
    if ((fc1 & 0x03U) != 0x02U || !mac_eq(f + 10, d->bssid) ||
        (!mac_eq(f + 4, d->own) && !(f[4] & 0x01U))) {
        ++d->rx_other_bss;
        return IWM_ENOTSUP;
    }
    if (fc1 & 0x40U) {
        /* Protected: usable only when the firmware decrypted it (CCMP, MIC
         * checked); the CCMP header is skipped below. */
        uint16_t st = iwm_get_le16(p + IWM_RX_MPDU_STATUS_OFF);
        if ((st & IWM_RX_MPDU_STATUS_SEC_MASK) != IWM_RX_MPDU_STATUS_SEC_CCM ||
            !(st & IWM_RX_MPDU_STATUS_MIC_OK)) {
            ++d->rx_protected;
            return IWM_ENOTSUP;
        }
        crypt = IWM_CCMP_HDR_LEN;
    }
    if (fc0 & 0x40U) {                    /* null data / QoS null */
        ++d->rx_null;
        return IWM_ENOTSUP;
    }
    /* Hardware-split A-MSDU subframe: addr3 is stored byte-reversed. */
    amsdu = (p[IWM_RX_MPDU_MFLG2_OFF] & IWM_RX_MPDU_MFLG2_AMSDU) != 0;
    for (i = 0; i < 6; ++i)
        sa[i] = f[16 + (amsdu ? 5 - i : i)];
    if (mac_eq(sa, d->own)) {             /* own broadcast relayed back */
        ++d->rx_echo;
        return IWM_ENOTSUP;
    }
    hdr = (fc0 & 0x80U) ? 26U : 24U;
    /* QoS data with the Order bit set carries a 4-byte HT Control field after
     * the QoS control field; an HT AP sends it for link adaptation. */
    if ((fc0 & 0x80U) && (fc1 & 0x80U))
        hdr += 4U;
    if ((fc0 & 0x80U) && (f[24] & 0x80U) && !amsdu) {
        ++d->rx_amsdu;                    /* aggregate that was not split */
        return IWM_ENOTSUP;
    }
    if (p[IWM_RX_MPDU_MFLG2_OFF] & IWM_RX_MPDU_MFLG2_PAD)
        hdr += 2U;
    if (crypt) {
        hdr += crypt;
        if (!(d->rx_pkt_flags & IWM_RX_PKT_RADA)) {
            if (flen < IWM_CCMP_MIC_LEN) {
                ++d->rx_bad;
                return IWM_EFORMAT;
            }
            flen -= IWM_CCMP_MIC_LEN;     /* the MIC is still in the frame */
        }
    }
    if (flen < hdr + IWM_DATA_SNAP_LEN) {
        ++d->rx_bad;
        return IWM_EFORMAT;
    }
    b = f + hdr;
    blen = flen - hdr;
    if (b[0] != 0xaa || b[1] != 0xaa || b[2] != 0x03 || b[3] != 0x00 ||
        b[4] != 0x00 || (b[5] != 0x00 && b[5] != 0xf8)) {
        ++d->rx_bad;
        return IWM_EFORMAT;
    }
    if (IWM_DATA_ETH_HDR + blen - IWM_DATA_SNAP_LEN > cap ||
        IWM_DATA_ETH_HDR + blen - IWM_DATA_SNAP_LEN > IWM_DATA_ETH_MAX) {
        ++d->rx_bad;
        return IWM_EOVERFLOW;
    }
    memcpy(eth, f + 4, 6);                /* DA */
    memcpy(eth + 6, sa, 6);               /* SA */
    eth[12] = b[6];
    eth[13] = b[7];
    memcpy(eth + IWM_DATA_ETH_HDR, b + IWM_DATA_SNAP_LEN,
           blen - IWM_DATA_SNAP_LEN);
    *eth_len = (uint16_t)(IWM_DATA_ETH_HDR + blen - IWM_DATA_SNAP_LEN);
    ++d->rx_ok;
    if (crypt)
        ++d->rx_decrypted;
    {
        uint16_t info;
        uint8_t cls = iwm_data_eapol_class(eth, *eth_len, &info);
        if (cls) {
            ++d->eapol_rx[cls];
            if (cls != 7)
                d->eapol_rx_info = info;
        }
    }
    if (!(eth[0] & 0x01U)) {
        ++d->rx_ucast;
        /* d137: one count per MPDU, not per A-MSDU subframe */
        if (!amsdu || !(p[IWM_RX_MPDU_AMSDU_INFO_OFF] &
                        IWM_RX_MPDU_AMSDU_IDX_MASK))
            iwm_rate_hist_add(&d->rx_rates,
                              iwm_get_le32(p + IWM_RX_MPDU_RATE_OFF), 1U, 1U);
    } else if (mac_eq(eth, g_bcast))
        ++d->rx_bcast;
    else
        ++d->rx_mcast;
    return IWM_OK;
}

int iwm_data_rx(struct iwm_data *d, const uint8_t *p, uint32_t len,
                uint8_t *eth, uint16_t cap, uint16_t *eth_len)
{
    const uint8_t *f;
    uint32_t flen, now = 0;
    struct iwm_reorder_session *s = NULL;
    uint16_t seq = 0, n = 0;
    uint8_t tid = 0;
    unsigned i, dist, slot;
    int qos = 0, unicast = 0, retry = 0, sub = -1, rc;
    if (!d || !p || !eth || !eth_len)
        return IWM_EINVAL;
    if (len >= IWM_RX_MPDU_GP2_OFF + 4U)
        now = iwm_get_le32(p + IWM_RX_MPDU_GP2_OFF);
    d->rx_now = now;                      /* d140 */
    reorder_expire(d, now);
    if (iwm_rx_mpdu_frame(p, len, &f, &flen) == IWM_OK && flen >= 26U &&
        (f[0] & 0x8cU) == 0x88U) {
        qos = 1;
        unicast = !(f[4] & 1U);
        retry = (f[1] & 0x08U) != 0;
        if (p[IWM_RX_MPDU_MFLG2_OFF] & IWM_RX_MPDU_MFLG2_AMSDU)
            sub = (int)(p[IWM_RX_MPDU_AMSDU_INFO_OFF] &
                        IWM_RX_MPDU_AMSDU_IDX_MASK);
        tid = (uint8_t)(f[24] & 0x0fU);
        seq = (uint16_t)((iwm_get_le16(f + 22) >> 4) & 0x0fffU);
        for (i = 0; i < IWM_DATA_BA_SESSIONS; ++i)
            if (d->reorder[i].active && d->reorder[i].tid == tid) {
                s = &d->reorder[i];
                s->last = now;            /* d140: in use */
                ++s->frames;
                break;
            }
    }
    /* d112: IEEE 802.11 duplicate detection (10.3.2.14): a unicast data
     * frame with Retry whose sequence control equals the last one of its
     * TID is a retransmission of a frame already received.  A-MSDU
     * subframes share one header, so they are not checked. */
    if (d->up && iwm_rx_mpdu_frame(p, len, &f, &flen) == IWM_OK &&
        flen >= 24U && (f[0] & 0x0cU) == 0x08U &&
        memcmp(f + 4, d->own, 6) == 0 && memcmp(f + 10, d->bssid, 6) == 0 &&
        !(p[IWM_RX_MPDU_MFLG2_OFF] & IWM_RX_MPDU_MFLG2_AMSDU)) {
        unsigned ti = ((f[0] & 0x80U) && flen >= 26U) ?
                      (unsigned)(f[24] & 0x0fU) : 16U;
        uint16_t sc = iwm_get_le16(f + 22);
        if ((f[1] & 0x08U) && (d->rx_last_valid & (1UL << ti)) &&
            d->rx_last_sc[ti] == sc) {
            ++d->rx_dup;
            return IWM_EBUSY;
        }
        d->rx_last_sc[ti] = sc;
        d->rx_last_valid |= 1UL << ti;
    }
    rc = data_rx_convert(d, p, len, eth, cap, &n);
    if (rc != IWM_OK)
        return rc;
    *eth_len = n;
    if (!qos || !unicast || !s)
        return IWM_OK;
    if (retry)
        ++d->rx_qos_retry;

    /* d98: O1b/O3b - 17615 and 276 "old" drops without Retry, the first
     * ones each at head-1 with the A-MSDU bit: subframes 2..n of an SN whose
     * first subframe had already moved the head.  Each one was a TCP
     * segment.  Linux keeps every subframe of an SN together (its reorder
     * entry holds a list).  A slot here holds one frame, so a later subframe
     * goes up directly: in order when its SN was released, ahead of it when
     * the SN is still held for an earlier hole. */
    if (sub > 0 && s->amsdu_open && seq == s->amsdu_sn &&
        (unsigned)sub > s->amsdu_idx) {
        s->amsdu_idx = (uint8_t)sub;
        ++d->rx_amsdu_sub;
        return IWM_OK;
    }
    s->amsdu_open = 0;

    dist = (unsigned)((seq - s->head) & 0x0fffU);
    if (dist >= 0x0800U) {
        ++d->reorder_old;
        if (retry)
            ++d->reorder_old_retry;
        if (d->reorder_old_n < 8U) {
            d->reorder_old_seq[d->reorder_old_n] = seq;
            d->reorder_old_head[d->reorder_old_n] = s->head;
            d->reorder_old_flag[d->reorder_old_n] =
                (uint8_t)((retry ? 1U : 0U) | ((f[24] & 0x80U) ? 2U : 0U));
            ++d->reorder_old_n;
        }
        return IWM_EBUSY;
    }
    if (dist >= s->window) {
        uint16_t new_head = (uint16_t)((seq - s->window + 1U) & 0x0fffU);
        reorder_ready(d, s, new_head);
        ++d->reorder_jump;
    }
    if (sub >= 0) {                       /* accepted: open the SN */
        s->amsdu_open = 1;
        s->amsdu_sn = seq;
        s->amsdu_idx = (uint8_t)sub;
    }
    slot = seq & (IWM_DATA_BA_WINDOW_MAX - 1U);
    if (s->slot[slot].state != IWM_REORDER_EMPTY) {
        if (s->slot[slot].seq == seq) {
            ++d->reorder_duplicate;
            s->amsdu_open = 0;        /* a resent SN: its subframes too */
            return iwm_data_reorder_next(d, eth, cap, eth_len) == IWM_OK ?
                   IWM_OK : IWM_EBUSY;
        }
        /* A 64-step window jump can reuse the slot of the oldest frame just
         * released.  Preserve the current frame in the pool's spare slot,
         * return the old one now, and install the current one before leaving. */
        if (s->slot[slot].state == IWM_REORDER_READY) {
            uint16_t old_len = s->slot[slot].length;
            memcpy(reorder_spare(d), eth, n);
            memcpy(eth, reorder_data(d, (unsigned)(s - d->reorder), slot),
                   old_len);
            s->slot[slot].state = IWM_REORDER_EMPTY;
            memcpy(reorder_data(d, (unsigned)(s - d->reorder), slot),
                   reorder_spare(d), n);
            s->slot[slot].seq = seq;
            s->slot[slot].length = n;
            s->slot[slot].arrival = now;
            s->slot[slot].state = IWM_REORDER_BUFFERED;
            ++d->reorder_queued;
            reorder_contiguous(d, s);
            *eth_len = old_len;
            return IWM_OK;
        }
        s->slot[slot].state = IWM_REORDER_EMPTY;       /* stale old window */
    }
    memcpy(reorder_data(d, (unsigned)(s - d->reorder), slot), eth, n);
    s->slot[slot].seq = seq;
    s->slot[slot].length = n;
    s->slot[slot].arrival = now;
    s->slot[slot].state = IWM_REORDER_BUFFERED;
    ++d->reorder_queued;
    reorder_contiguous(d, s);
    return iwm_data_reorder_next(d, eth, cap, eth_len) == IWM_OK ?
           IWM_OK : IWM_EBUSY;
}

static void put_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

/* Ethernet 14 + IP 20 + UDP 8 + BOOTP op/htype/hlen/hops 4 + xid 4 + secs 2. */
#define IWM_DHCP_FLAGS_OFF      52U

static uint32_t csum_add(uint32_t sum, const uint8_t *p, unsigned n)
{
    unsigned i;
    for (i = 0; i + 1U < n; i += 2U)
        sum += (uint32_t)((p[i] << 8) | p[i + 1U]);
    if (n & 1U)
        sum += (uint32_t)(p[n - 1U] << 8);
    return sum;
}

static uint16_t csum_fold(uint32_t sum)
{
    while (sum >> 16)
        sum = (sum & 0xffffUL) + (sum >> 16);
    return (uint16_t)~sum;
}

uint16_t iwm_data_dhcp_build(const uint8_t own[6], uint32_t xid,
                             uint16_t ip_id, uint16_t bootp_flags,
                             const uint8_t *opts, uint16_t opts_len,
                             uint8_t *out, uint16_t cap)
{
    uint8_t *ip, *udp, *bp;
    uint32_t sum;
    uint16_t c;
    if (!own || !out || cap < IWM_DATA_DHCP_LEN || (opts_len && !opts) ||
        opts_len > 60U)
        return 0;
    memset(out, 0, IWM_DATA_DHCP_LEN);
    memcpy(out, g_bcast, 6);
    memcpy(out + 6, own, 6);
    out[12] = 0x08;                       /* IPv4 */
    out[13] = 0x00;
    ip = out + 14;
    ip[0] = 0x45;
    put_be16(ip + 2, 328);                /* 20 + 8 + 300 */
    put_be16(ip + 4, ip_id);
    ip[8] = 64;
    ip[9] = 17;                           /* UDP */
    memset(ip + 16, 0xff, 4);             /* 0.0.0.0 -> 255.255.255.255 */
    put_be16(ip + 10, csum_fold(csum_add(0, ip, 20)));
    udp = ip + 20;
    put_be16(udp, 68);
    put_be16(udp + 2, 67);
    put_be16(udp + 4, 308);
    bp = udp + 8;
    bp[0] = 1;                            /* BOOTREQUEST */
    bp[1] = 1;                            /* Ethernet */
    bp[2] = 6;
    bp[4] = (uint8_t)(xid >> 24);
    bp[5] = (uint8_t)(xid >> 16);
    bp[6] = (uint8_t)(xid >> 8);
    bp[7] = (uint8_t)xid;
    bp[10] = (uint8_t)(bootp_flags >> 8); /* BOOTP flags: broadcast bit */
    bp[11] = (uint8_t)bootp_flags;
    memcpy(bp + 28, own, 6);              /* chaddr */
    bp[236] = 99; bp[237] = 130; bp[238] = 83; bp[239] = 99;   /* cookie */
    if (opts_len)
        memcpy(bp + 240, opts, opts_len);
    /* UDP checksum over the pseudo header (0.0.0.0, 255.255.255.255, UDP,
     * length 308), the UDP header with a zero checksum and the 300 bytes. */
    sum = csum_add(0, ip + 12, 8);
    sum += 17U + 308U;
    sum = csum_add(sum, udp, 308);
    c = csum_fold(sum);
    put_be16(udp + 6, c ? c : 0xffffU);
    return IWM_DATA_DHCP_LEN;
}

uint16_t iwm_data_dhcp_discover_full(const uint8_t own[6], uint32_t xid,
                                     uint16_t bootp_flags, uint8_t *out,
                                     uint16_t cap)
{
    uint8_t o[32];
    unsigned n = 0, i;
    static const uint8_t prl[11] = { 1, 121, 3, 6, 12, 15, 26, 28, 33, 54, 119 };
    if (!own)
        return 0;
    o[n++] = 53; o[n++] = 1; o[n++] = 1;                    /* DISCOVER */
    o[n++] = 55; o[n++] = 11;
    for (i = 0; i < sizeof(prl); ++i)
        o[n++] = prl[i];
    o[n++] = 57; o[n++] = 2; o[n++] = 0x05; o[n++] = 0xc0;  /* 1472 */
    o[n++] = 61; o[n++] = 7; o[n++] = 1;                    /* Ethernet MAC */
    for (i = 0; i < 6; ++i)
        o[n++] = own[i];
    o[n++] = 255;
    return iwm_data_dhcp_build(own, xid, (uint16_t)xid, bootp_flags, o,
                               (uint16_t)n, out, cap);
}

/* Option block shared by the two builders: [53 type] [50 ip] 55 57 61 145 255,
 * the order dhcpcd uses.  Returns the length, 0 when the client id is too long
 * for the 60-byte option area. */
static unsigned dhcp_opts(uint8_t *o, uint8_t type, int with_ip, uint32_t ip,
                          const uint8_t *cid, uint8_t cid_len)
{
    static const uint8_t prl[11] = { 1, 121, 3, 6, 12, 15, 26, 28, 33, 54, 119 };
    unsigned n = 0, i;
    o[n++] = 53; o[n++] = 1; o[n++] = type;
    if (with_ip) {
        o[n++] = 50; o[n++] = 4;
        o[n++] = (uint8_t)(ip >> 24); o[n++] = (uint8_t)(ip >> 16);
        o[n++] = (uint8_t)(ip >> 8); o[n++] = (uint8_t)ip;
    }
    o[n++] = 55; o[n++] = 11;
    for (i = 0; i < sizeof(prl); ++i)
        o[n++] = prl[i];
    o[n++] = 57; o[n++] = 2; o[n++] = 0x05; o[n++] = 0xc0;      /* 1472 */
    o[n++] = 61; o[n++] = cid_len;
    for (i = 0; i < cid_len; ++i)
        o[n++] = cid[i];
    o[n++] = 145; o[n++] = 1; o[n++] = 1;       /* forcerenew nonce capable */
    o[n++] = 255;
    return n;
}

uint16_t iwm_data_dhcp_request_reboot(const uint8_t own[6], uint32_t xid,
                                      uint16_t ip_id, uint32_t requested_ip,
                                      const uint8_t *client_id, uint8_t cid_len,
                                      uint8_t *out, uint16_t cap)
{
    uint8_t o[64];
    unsigned n;
    if (!own || !client_id || cid_len == 0 || cid_len > 19U)
        return 0;
    n = dhcp_opts(o, 3, 1, requested_ip, client_id, cid_len);
    return iwm_data_dhcp_build(own, xid, ip_id, 0, o, (uint16_t)n, out, cap);
}

uint16_t iwm_data_dhcp_discover_cid(const uint8_t own[6], uint32_t xid,
                                    uint16_t ip_id, uint16_t bootp_flags,
                                    const uint8_t *client_id, uint8_t cid_len,
                                    uint8_t *out, uint16_t cap)
{
    uint8_t o[64];
    unsigned n;
    if (!own || !client_id || cid_len == 0 || cid_len > 19U)
        return 0;
    n = dhcp_opts(o, 1, 0, 0, client_id, cid_len);
    return iwm_data_dhcp_build(own, xid, ip_id, bootp_flags, o, (uint16_t)n,
                               out, cap);
}

uint16_t iwm_data_arp_request(const uint8_t own[6], uint32_t sender_ip,
                              uint32_t target_ip, uint8_t *out, uint16_t cap)
{
    uint8_t *a;
    if (!own || !out || cap < IWM_DATA_ARP_LEN)
        return 0;
    memset(out, 0, IWM_DATA_ARP_LEN);
    memcpy(out, g_bcast, 6);
    memcpy(out + 6, own, 6);
    out[12] = 0x08;                       /* ARP */
    out[13] = 0x06;
    a = out + 14;
    a[1] = 1;                             /* Ethernet */
    a[2] = 0x08;                          /* IPv4 */
    a[4] = 6;
    a[5] = 4;
    a[7] = 1;                             /* request */
    memcpy(a + 8, own, 6);
    a[14] = (uint8_t)(sender_ip >> 24); a[15] = (uint8_t)(sender_ip >> 16);
    a[16] = (uint8_t)(sender_ip >> 8); a[17] = (uint8_t)sender_ip;
    a[24] = (uint8_t)(target_ip >> 24); a[25] = (uint8_t)(target_ip >> 16);
    a[26] = (uint8_t)(target_ip >> 8); a[27] = (uint8_t)target_ip;
    return IWM_DATA_ARP_LEN;
}

uint16_t iwm_data_dhcp_discover_flags(const uint8_t own[6], uint32_t xid,
                                      uint16_t bootp_flags, uint8_t *out,
                                      uint16_t cap)
{
    uint16_t n = iwm_data_dhcp_discover(own, xid, out, cap);
    if (n) {
        out[IWM_DHCP_FLAGS_OFF] = (uint8_t)(bootp_flags >> 8);
        out[IWM_DHCP_FLAGS_OFF + 1U] = (uint8_t)bootp_flags;
    }
    return n;
}

uint16_t iwm_data_dhcp_discover(const uint8_t own[6], uint32_t xid,
                                uint8_t *out, uint16_t cap)
{
    uint8_t *ip, *udp, *bp, *o;
    uint32_t sum = 0;
    unsigned i;
    if (!own || !out || cap < IWM_DATA_DHCP_LEN)
        return 0;
    memset(out, 0, IWM_DATA_DHCP_LEN);
    memcpy(out, g_bcast, 6);
    memcpy(out + 6, own, 6);
    out[12] = 0x08;                       /* IPv4 */
    out[13] = 0x00;
    ip = out + 14;
    ip[0] = 0x45;
    put_be16(ip + 2, 328);                /* 20 + 8 + 300 */
    put_be16(ip + 4, (uint16_t)xid);
    ip[8] = 64;
    ip[9] = 17;                           /* UDP */
    memset(ip + 16, 0xff, 4);             /* 0.0.0.0 -> 255.255.255.255 */
    for (i = 0; i < 20U; i += 2U)
        sum += (uint32_t)((ip[i] << 8) | ip[i + 1]);
    while (sum >> 16)
        sum = (sum & 0xffffUL) + (sum >> 16);
    put_be16(ip + 10, (uint16_t)~sum);
    udp = ip + 20;
    put_be16(udp, 68);
    put_be16(udp + 2, 67);
    put_be16(udp + 4, 308);               /* checksum 0: none (RFC 768) */
    bp = udp + 8;
    bp[0] = 1;                            /* BOOTREQUEST */
    bp[1] = 1;                            /* Ethernet */
    bp[2] = 6;
    bp[4] = (uint8_t)(xid >> 24);
    bp[5] = (uint8_t)(xid >> 16);
    bp[6] = (uint8_t)(xid >> 8);
    bp[7] = (uint8_t)xid;
    bp[10] = 0x80;                        /* broadcast reply */
    memcpy(bp + 28, own, 6);              /* chaddr */
    o = bp + 236;
    o[0] = 99; o[1] = 130; o[2] = 83; o[3] = 99;     /* magic cookie */
    o[4] = 53; o[5] = 1; o[6] = 1;                   /* DHCPDISCOVER */
    o[7] = 55; o[8] = 3; o[9] = 1; o[10] = 3; o[11] = 6;
    o[12] = 255;
    return IWM_DATA_DHCP_LEN;
}
