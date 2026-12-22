/* SPDX-License-Identifier: GPL-2.0-only */
/* Milestone E2: firmware side of station association, replaying the Linux
 * iwlwifi command sequence captured on this 9560 (core/iwm_sta_seq.c). */
#if !defined(IWM_RING0)
#include <string.h>
#endif
#include "iwm_sta.h"

static uint8_t g_sta_cmd[160];   /* largest entry: MAC_CONTEXT, 148 bytes */
static uint8_t g_sta_tx[IWM_TX_TXCMD_SIZE];

static void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/* d132: the widest channel the build and this card both allow. */
static unsigned width_cap(const struct iwm_sta *sta)
{
    unsigned w = (unsigned)IWM_CHANNEL_WIDTH_MAX;
    if (sta->width_max && (unsigned)sta->width_max < w)
        w = (unsigned)sta->width_max;
    return w;
}

/* d132: antenna bits for the k-th single-antenna entry: the one transmit
 * chain of a card that has only one, else A and B alternating. */
static uint32_t dev_ant(const struct iwm_sta *sta, unsigned k)
{
    if (sta && sta->tx_ant == 1U)
        return IWM_RATE_ANT_A;
    if (sta && sta->tx_ant == 2U)
        return IWM_RATE_ANT_B;
    return (k & 1U) ? IWM_RATE_ANT_B : IWM_RATE_ANT_A;
}

void iwm_sta_init(struct iwm_sta *sta, struct iwm_rt_fw *rt,
                  struct iwm_tx_transport *tx)
{
    if (!sta)
        return;
    memset(sta, 0, sizeof(*sta));
    sta->rt = rt;
    sta->tx = tx;
    sta->phase = IWM_STP_IDLE;
}

void iwm_sta_set_cmd_hook(struct iwm_sta *sta, iwm_sta_cmd_fn fn, void *ctx)
{
    if (!sta)
        return;
    sta->cmd_hook = fn;
    sta->cmd_hook_ctx = ctx;
}

/* Beacon seen while the association runs: remember what Linux puts into the
 * MAC context (see struct iwm_sta).  The device clock sits at offset 36 of the
 * RX descriptor; the AP timestamp is the first fixed field of the beacon. */
void iwm_sta_beacon_sync(struct iwm_sta *sta, const uint8_t *payload,
                         uint32_t len)
{
    const uint8_t *f;
    uint32_t fl;
    struct iwm_tim_info ti;
    if (!sta || !payload)
        return;
    if (sta->phase != IWM_STP_PREPARED && sta->phase != IWM_STP_AUTHED)
        return;
    if (iwm_rx_mpdu_frame(payload, len, &f, &fl) != IWM_OK ||
        fl < IWM_80211_HDR_LEN + IWM_80211_FIXED_LEN)
        return;
    if (f[0] != (uint8_t)(IWM_80211_SUBTYPE_BEACON << 4) ||
        memcmp(f + 16, sta->bssid, 6) != 0)
        return;
    memcpy(sta->sync_tsf, f + IWM_80211_HDR_LEN, 8);
    sta->sync_dev_ts = iwm_get_le32(payload + IWM_RX_MPDU_GP2_OFF);
    sta->dtim_count = 0;
    if (iwm_beacon_tim(f, fl, 0, &ti) == IWM_OK && ti.present) {
        sta->dtim_count = ti.dtim_count;
        if (ti.dtim_period)
            sta->dtim_period = ti.dtim_period;
    }
    sta->sync_valid = 1;
    ++sta->sync_count;
}

/* Lowest rate of the BSS when it offers CCK; see the header. */
uint32_t iwm_sta_rate_from_ies(const uint8_t *ies, unsigned n)
{
    unsigned pos = IWM_80211_FIXED_LEN;
    unsigned lowest = 0, cck = 0, i, r;
    if (!ies)
        return 0;
    while (pos + 2U <= n) {
        unsigned l = ies[pos + 1U];
        if (pos + 2U + l > n)
            break;
        if (ies[pos] == 1U || ies[pos] == 50U) {   /* (extended) rates */
            for (i = 0; i < l; ++i) {
                r = ies[pos + 2U + i] & 0x7fU;     /* 500 kbit/s units */
                if (r == 2U || r == 4U || r == 11U || r == 22U)
                    cck = 1;
                if (r && (!lowest || r < lowest))
                    lowest = r;
            }
        }
        pos += 2U + l;
    }
    if (!cck)
        return 0;
    switch (lowest) {
    case 2U:  return IWM_RATE_CCK | 0x0aUL;        /* 1 Mbit/s */
    case 4U:  return IWM_RATE_CCK | 0x14UL;        /* 2 */
    case 11U: return IWM_RATE_CCK | 0x37UL;        /* 5.5 */
    case 22U: return IWM_RATE_CCK | 0x6eUL;        /* 11 */
    default:  return 0;
    }
}

void iwm_sta_mgmt_txcmd_build(const struct iwm_sta *sta, uint8_t fc0,
                              uint8_t *out)
{
    memcpy(out, iwm_sta_mgmt_txcmd, IWM_TX_TXCMD_SIZE);
    /* Linux pm_frame_timeout: 3 for (re)association requests, 0 for action
     * frames (ADDBA response in the d26 capture), 2 for the rest. */
    put_le16(out + IWM_STA_TX_PM_TIMEOUT_OFF,
             (uint16_t)((fc0 == 0x00 || fc0 == 0x20) ? 3U :
                        (fc0 == 0xd0 ? 0U : 2U)));
    if (sta && sta->rate_base)
        put_le32(out + IWM_STA_TXCMD_RATE_OFF,
                 sta->rate_base | dev_ant(sta, 1U));   /* d132: B unless A only */
}

/* DTIM period from the information elements of a scan result (a beacon has a
 * TIM element, a probe response has none).  ies[] starts with the 12 fixed
 * beacon fields. */
static uint8_t tim_period_from_ies(const uint8_t *ies, unsigned n)
{
    unsigned pos = IWM_80211_FIXED_LEN;
    while (pos + 2U <= n) {
        unsigned l = ies[pos + 1U];
        if (pos + 2U + l > n)
            break;
        if (ies[pos] == 5U && l >= 4U)
            return ies[pos + 3U];
        pos += 2U + l;
    }
    return 0;
}

/* A-MPDU parameters byte of the HT capabilities element (id 45), or -1. */
static int ht_ampdu_from_ies(const uint8_t *ies, unsigned n)
{
    unsigned pos = IWM_80211_FIXED_LEN;
    while (pos + 2U <= n) {
        unsigned l = ies[pos + 1U];
        if (pos + 2U + l > n)
            break;
        if (ies[pos] == 45U && l >= 3U)
            return (int)ies[pos + 2U + 2U];
        pos += 2U + l;
    }
    return -1;
}

/* d99: maximum A-MPDU length exponent from the AP's VHT capabilities
 * element (191): capability bits 23-25.  -1 without the element.  Linux
 * (iwl_mvm_sta_send_to_fw) takes it in place of the HT factor for a VHT
 * peer; its 160 MHz capture sent station_flags 0x1c380000 (size 7) to this
 * AP, d98 sent the HT factor 3 (64 KB): O1d's largest aggregates were 40-42
 * MPDUs of about 1.5 KB. */
static int vht_ampdu_from_ies(const uint8_t *ies, unsigned n)
{
    unsigned pos = IWM_80211_FIXED_LEN;
    while (ies && pos + 2U <= n) {
        unsigned l = ies[pos + 1U];
        if (pos + 2U + l > n)
            break;
        if (ies[pos] == 191U && l >= 4U)
            return (int)((ies[pos + 2U + 2U] >> 7) |
                          ((ies[pos + 2U + 3U] & 3U) << 1));
        pos += 2U + l;
    }
    return -1;
}

/* Select the widest usable channel from the AP's operation elements.  The
 * firmware control-position encoding is distance from the center in 20 MHz
 * steps, plus bit 2 when the control channel is above the center.  Thus the
 * d87 AP's channel 149 in the 80 MHz block centered on 155 is position 1;
 * the Linux capture's channel 161 in that same block is position 5. */
static void channel_width_from_ies(struct iwm_sta *sta, const uint8_t *ies,
                                   unsigned n)
{
    unsigned pos = IWM_80211_FIXED_LEN;
    unsigned wmax = width_cap(sta);
    uint8_t ht_primary = 0, ht_info = 0, vht_width = 0, vht_center = 0;
    uint8_t vht_center1 = 0;
    sta->channel_width = IWM_STA_PHY_WIDTH_20;
    sta->ctrl_pos = 0;
#if defined(IWM_HT) && !IWM_HT
    (void)ies;
    (void)n;
    return;
#endif
    while (ies && pos + 2U <= n) {
        unsigned l = ies[pos + 1U];
        const uint8_t *v = ies + pos + 2U;
        if (pos + 2U + l > n)
            break;
        if (ies[pos] == 61U && l >= 2U) {
            ht_primary = v[0];
            ht_info = v[1];
        } else if (ies[pos] == 192U && l >= 3U) {
            vht_width = v[0];
            vht_center = v[1];
            vht_center1 = v[2];
        }
        pos += 2U + l;
    }
    if (wmax >= 40U && ht_primary == sta->channel &&
        (ht_info & 0x04U) &&
        ((ht_info & 3U) == 1U || (ht_info & 3U) == 3U)) {
        sta->channel_width = IWM_STA_PHY_WIDTH_40;
        sta->ctrl_pos = (uint8_t)((ht_info & 3U) == 3U ? 4U : 0U);
    }
    if (wmax >= 80U && sta->band5 &&
        sta->channel_width == IWM_STA_PHY_WIDTH_40 &&
        vht_width == 1U && vht_center) {
        int d = (int)sta->channel - (int)vht_center;
        unsigned ad = (unsigned)(d < 0 ? -d : d);
        if (ad == 2U || ad == 6U) {
            sta->channel_width = IWM_STA_PHY_WIDTH_80;
            sta->ctrl_pos = (uint8_t)(((ad - 2U) / 4U) |
                                      (d > 0 ? 4U : 0U));
        }
    }
    /* d96: 160 MHz from the VHT operation element: channel width 1 with
     * CCFS1 8 channels from CCFS0 (CCFS1 is the 160 MHz center), or the
     * deprecated width 2 with CCFS0 as the center (that form skips the 80
     * MHz step above, so 40 is accepted as its starting point).  80+80
     * (CCFS1 more than 8 away) stays at 80.  Position: 20 MHz steps from
     * the center, 0-3, plus 4 above it, as at 80 MHz.  The fradypondfarms
     * AP: channel 36, CCFS0 42, CCFS1 50 -> position 3 (Linux sent 3). */
    if (wmax >= 160U && sta->band5 &&
        sta->channel_width >= IWM_STA_PHY_WIDTH_40) {
        uint8_t c160 = 0;
        if (vht_width == 1U && vht_center1 &&
            sta->channel_width == IWM_STA_PHY_WIDTH_80 &&
            (vht_center1 == (uint8_t)(vht_center + 8U) ||
             vht_center == (uint8_t)(vht_center1 + 8U)))
            c160 = vht_center1;
        else if (vht_width == 2U && vht_center)
            c160 = vht_center;
        if (c160) {
            int d = (int)sta->channel - (int)c160;
            unsigned ad = (unsigned)(d < 0 ? -d : d);
            if (ad == 2U || ad == 6U || ad == 10U || ad == 14U) {
                sta->channel_width = IWM_STA_PHY_WIDTH_160;
                sta->ctrl_pos = (uint8_t)(((ad - 2U) / 4U) |
                                          (d > 0 ? 4U : 0U));
            }
        }
    }
}

/* AP timestamp + dtim_offs, 64 bit, from the little-endian field. */
static void tsf_add(uint8_t *out, const uint8_t *tsf, uint32_t offs)
{
    uint32_t lo = iwm_get_le32(tsf);
    uint32_t hi = iwm_get_le32(tsf + 4);
    uint32_t sum = lo + offs;
    if (sum < lo)
        ++hi;
    put_le32(out, sum);
    put_le32(out + 4, hi);
}

uint8_t iwm_sta_channel_24(uint32_t khz)
{
    if (khz == 2484000UL)
        return 14;
    if (khz < 2412000UL || khz > 2472000UL || (khz - 2407000UL) % 5000UL)
        return 0;
    return (uint8_t)((khz - 2407000UL) / 5000UL);
}

uint8_t iwm_sta_ofdm_ack_from_ies(const uint8_t *ies, unsigned n)
{
    unsigned pos = IWM_80211_FIXED_LEN, i;
    unsigned mask = 0;
    if (!ies)
        return 0x15;
    while (pos + 2U <= n) {
        unsigned l = ies[pos + 1U];
        if (pos + 2U + l > n)
            break;
        if (ies[pos] == 1U || ies[pos] == 50U) {
            for (i = 0; i < l; ++i) {
                unsigned r = ies[pos + 2U + i];
                if (!(r & 0x80U))
                    continue;
                switch (r & 0x7fU) {
                case 12U:  mask |= 0x01U; break;
                case 18U:  mask |= 0x02U; break;
                case 24U:  mask |= 0x04U; break;
                case 36U:  mask |= 0x08U; break;
                case 48U:  mask |= 0x10U; break;
                case 72U:  mask |= 0x20U; break;
                case 96U:  mask |= 0x40U; break;
                case 108U: mask |= 0x80U; break;
                default:   break;
                }
            }
        }
        pos += 2U + l;
    }
    return (uint8_t)(mask ? mask : 0x15U);
}

uint8_t iwm_sta_channel_5(uint32_t khz)
{
    uint32_t ch;
    if (khz < 5180000UL || khz > 5885000UL || (khz % 5000UL))
        return 0;
    ch = (khz - 5000000UL) / 5000UL;
    if (ch >= 36U && ch <= 64U && ((ch - 36U) % 4U) == 0)
        return (uint8_t)ch;
    if (ch >= 100U && ch <= 144U && ((ch - 100U) % 4U) == 0)
        return (uint8_t)ch;
    if (ch >= 149U && ch <= 177U && ((ch - 149U) % 4U) == 0)
        return (uint8_t)ch;
    return 0;
}

int iwm_sta_build(const struct iwm_sta *sta, const struct iwm_sta_seq_cmd *c,
                  uint8_t *out)
{
    if (!sta || !c || !out || c->len > sizeof(g_sta_cmd))
        return IWM_EINVAL;
    memset(out, 0, c->len ? c->len : 1U);
    if (c->data && c->len)
        memcpy(out, c->data, c->len);
    if (c->mac_off != IWM_SS_NONE) {
        if ((uint32_t)c->mac_off + 6U > c->len)
            return IWM_EFORMAT;
        memcpy(out + c->mac_off, sta->mac, 6);
    }
    if (c->bssid_off != IWM_SS_NONE) {
        if ((uint32_t)c->bssid_off + 6U > c->len)
            return IWM_EFORMAT;
        memcpy(out + c->bssid_off, sta->bssid, 6);
    }
    if (c->flags & IWM_SS_PHY_CHAN) {
        if (c->len < IWM_STA_PHY_CTRL_OFF + 1U)
            return IWM_EFORMAT;
        put_le32(out + IWM_STA_PHY_CHAN_OFF, sta->channel);
        out[IWM_STA_PHY_BAND_OFF] = sta->band5 ? IWM_STA_PHY_BAND_5
                                                : IWM_STA_PHY_BAND_24;
        out[IWM_STA_PHY_WIDTH_OFF] = sta->channel_width;
        out[IWM_STA_PHY_CTRL_OFF] = sta->ctrl_pos;
        /* d132: the chains of this card instead of the captured two-chain
         * words: txchain_info is the mask, rxchain_info keeps the idle and
         * active counts and takes the valid mask (Linux
         * iwl_mvm_phy_ctxt_set_rxchain()). */
        if (c->len >= IWM_STA_PHY_RXCHAIN_OFF + 4U) {
            if (sta->tx_ant)
                put_le32(out + IWM_STA_PHY_TXCHAIN_OFF, sta->tx_ant);
            if (sta->rx_ant)
                put_le32(out + IWM_STA_PHY_RXCHAIN_OFF,
                         (iwm_get_le32(out + IWM_STA_PHY_RXCHAIN_OFF) &
                          ~(0x7UL << 1)) | ((uint32_t)sta->rx_ant << 1));
        }
    }
    if (c->flags & IWM_SS_MACCTX) {
        if (c->len < IWM_STA_MAC_AID_OFF + 4U)
            return IWM_EFORMAT;
        /* Only words the captured command filled in are replaced. */
        /* d83: 5 GHz.  The Linux WPA2 capture (Link_to_Nowhere, 5805 MHz)
         * sent every MAC context with cck_rates 0x0f and ofdm_rates 0x15
         * (6/12/24 Mb/s): CCK response rates are not cleared on 5 GHz.  Only
         * the OFDM response set is taken from the AP. */
        if (sta->band5 && c->len >= IWM_STA_MAC_OFDM_OFF + 4U) {
            put_le32(out + IWM_STA_MAC_CCK_OFF, 0x0fU);
            put_le32(out + IWM_STA_MAC_OFDM_OFF,
                     sta->ofdm_ack ? sta->ofdm_ack : 0x15U);
        }
        if (iwm_get_le32(out + IWM_STA_MAC_BI_OFF))
            put_le32(out + IWM_STA_MAC_BI_OFF, sta->beacon_int);
        if (iwm_get_le32(out + IWM_STA_MAC_DTIM_OFF))   /* DTIM interval, TU */
            put_le32(out + IWM_STA_MAC_DTIM_OFF,
                     (uint32_t)sta->beacon_int *
                     (sta->dtim_period ? sta->dtim_period : 1U));
        if (iwm_get_le32(out + IWM_STA_MAC_AID_OFF))
            put_le32(out + IWM_STA_MAC_AID_OFF, sta->aid);
        if (sta->filter_or && c->len >= IWM_STA_MAC_FILTER_OFF + 4U)
            put_le32(out + IWM_STA_MAC_FILTER_OFF,
                     iwm_get_le32(out + IWM_STA_MAC_FILTER_OFF) | sta->filter_or);
        /* Associated context: the sync beacon's timing, as Linux does.
         * dtim_offs = DTIM count * beacon interval * 1024 us. */
        if ((c->flags & IWM_SS_TSYNC) && sta->sync_valid &&
            iwm_get_le32(out + IWM_STA_MAC_ASSOC_OFF) &&
            c->len >= IWM_STA_MAC_ARRIVE_OFF + 4U) {
            uint32_t offs = (uint32_t)sta->dtim_count *
                            (uint32_t)sta->beacon_int * 1024UL;
            put_le32(out + IWM_STA_MAC_DTIM_TIME_OFF, sta->sync_dev_ts + offs);
            tsf_add(out + IWM_STA_MAC_DTIM_TSF_OFF, sta->sync_tsf, offs);
            put_le32(out + IWM_STA_MAC_ARRIVE_OFF, sta->sync_dev_ts);
        }
    }
    /* ADD_STA station flags: the AP's aggregation limits, as Linux takes them
     * from the AP's HT capabilities (size bits 19-21, density bits 23-25). */
    if ((c->flags & IWM_SS_STAHT) && sta->ht_ampdu_valid &&
        c->len >= IWM_STA_STAFLAGS_OFF + 4U) {
        uint32_t f = iwm_get_le32(out + IWM_STA_STAFLAGS_OFF);
        unsigned fat = sta->channel_width == IWM_STA_PHY_WIDTH_160 ?
                       IWM_STA_FLG_FAT_160 :
                       sta->channel_width == IWM_STA_PHY_WIDTH_80 ?
                       IWM_STA_FLG_FAT_80 :
                       (sta->channel_width == IWM_STA_PHY_WIDTH_40 ?
                        IWM_STA_FLG_FAT_40 : IWM_STA_FLG_FAT_20);
        unsigned size = sta->vht_ampdu >= 0 ? (unsigned)sta->vht_ampdu & 7U
                                             : (unsigned)(sta->ht_ampdu & 3U);
        f &= ~((7UL << 19) | (7UL << 23) | IWM_STA_FLG_FAT_MASK);
        f |= ((uint32_t)size << 19) |
             ((uint32_t)((sta->ht_ampdu >> 2) & 7U) << 23) |
             ((uint32_t)fat << IWM_STA_FLG_FAT_POS);
        put_le32(out + IWM_STA_STAFLAGS_OFF, f);
    }
    /* Multicast filter: the third address is the solicited-node multicast
     * address of the own MAC (33:33:ff + its last three bytes). */
    if ((c->flags & IWM_SS_MC3) && c->len >= IWM_STA_MC3_OFF + 6U) {
        out[IWM_STA_MC3_OFF] = 0x33;
        out[IWM_STA_MC3_OFF + 1U] = 0x33;
        out[IWM_STA_MC3_OFF + 2U] = 0xff;
        out[IWM_STA_MC3_OFF + 3U] = sta->mac[3];
        out[IWM_STA_MC3_OFF + 4U] = sta->mac[4];
        out[IWM_STA_MC3_OFF + 5U] = sta->mac[5];
    }
    /* Initial rates: Linux's table alternates antenna A and B.  d86: after
     * association, the table built from the AP's rates. */
    if ((c->flags & IWM_SS_LQ) && sta->lq_use && sta->lq_valid &&
        c->len >= IWM_STA_LQ_RATE_OFF + 4U * IWM_STA_LQ_RATES) {
        unsigned k;
        for (k = 0; k < IWM_STA_LQ_RATES; ++k) {
            unsigned p = (unsigned)sta->lq_start + k;
            if (p >= IWM_STA_LQ_RATES)
                p = IWM_STA_LQ_RATES - 1U;
            put_le32(out + IWM_STA_LQ_RATE_OFF + 4U * k, sta->lq[p]);
        }
        out[IWM_STA_LQ_MIMO_OFF] = sta->lq_start < sta->lq_mimo ?
                                   (uint8_t)(sta->lq_mimo - sta->lq_start) : 0;
    } else if ((c->flags & IWM_SS_LQ) && sta->rate_base &&
        c->len >= IWM_STA_LQ_RATE_OFF + 4U * IWM_STA_LQ_RATES) {
        unsigned k;
        for (k = 0; k < IWM_STA_LQ_RATES; ++k)
            put_le32(out + IWM_STA_LQ_RATE_OFF + 4U * k,
                     sta->rate_base | dev_ant(sta, k));
    }
    if (c->flags & IWM_SS_TE_REMOVE) {
        if (c->len < IWM_STA_TE_ID_OFF + 4U)
            return IWM_EFORMAT;
        put_le32(out + IWM_STA_TE_ID_OFF, sta->te_id);
    }
    return IWM_OK;
}

static void log_cmd(struct iwm_sta *sta, uint16_t id, int rc, uint16_t rlen,
                    const uint8_t *resp)
{
    struct iwm_sta_log *l;
    if (sta->log_n >= IWM_STA_LOG)
        return;
    l = &sta->log[sta->log_n++];
    l->id = id;
    l->rc = (int32_t)rc;
    l->resp_len = rlen;
    l->resp0 = iwm_get_le32(resp);
    l->resp1 = iwm_get_le32(resp + 4);
    l->resp2 = iwm_get_le32(resp + 8);
}

static int send_one(struct iwm_sta *sta, const struct iwm_sta_seq_cmd *c)
{
    static uint8_t resp[16];
    uint16_t rlen = 0;
    int rc;
    memset(resp, 0, sizeof(resp));
    rc = iwm_sta_build(sta, c, g_sta_cmd);
    if (rc == IWM_OK && (c->flags & IWM_SS_SET_PTR)) {
        unsigned q = g_sta_cmd[IWM_STA_SCD_QUEUE_OFF];
        rc = iwm_tx_frame_queue_reset(sta->tx, q);
        if (rc == IWM_OK)
            rc = iwm_tx_queue_set_ptr(sta->tx, q, 0);
    }
    if (rc == IWM_OK)
        rc = iwm_rt_fw_send(sta->rt, c->id, g_sta_cmd, c->len, resp,
                            sizeof(resp), &rlen);
    log_cmd(sta, c->id, rc, rlen, resp);
    if (sta->cmd_hook)
        sta->cmd_hook(sta->cmd_hook_ctx, c->id, g_sta_cmd, c->len, rc, rlen,
                      resp);
    if (rc != IWM_OK)
        return rc;
    if ((c->flags & IWM_SS_TE_ADD) && rlen >= 12U) {
        sta->te_id = iwm_get_le32(resp + IWM_STA_TE_ID_OFF);
        sta->te_active = 1;
    }
    if (c->flags & IWM_SS_TE_REMOVE)
        sta->te_active = 0;
    return IWM_OK;
}

/* d20 log: the first disconnect sent TRIGGER_RX_QUEUES_NOTIF (0x502, Linux
 * iwl_mvm_sync_rx_queues_internal) as command 45 of 59; it and all 14 commands
 * after it timed out (15 x 500 ms = the 7501 ms IOCTL) and the firmware never
 * answered anything again.  The command only synchronises several host RX
 * queues and block-ack reorder buffers; this driver has one RX queue and
 * keeps its receive reorder buffers on the host (iwm_data), so there is
 * nothing to synchronise and it is not sent (IWM_SS_SKIP).  A timeout also
 * ends the set at once, whatever the entry's flags: the command queue is
 * stalled and every further command would just wait out its own 500 ms. */
static int run_set(struct iwm_sta *sta, const struct iwm_sta_seq_cmd *t,
                   unsigned n)
{
    unsigned i;
    int rc;
    for (i = 0; i < n; ++i) {
        if (t[i].flags & IWM_SS_SKIP)
            continue;
        rc = send_one(sta, &t[i]);
        if (rc == IWM_OK)
            continue;
        if (rc == IWM_ETIMEDOUT || sta->rt->dead ||
            !(t[i].flags & IWM_SS_NONFATAL)) {
            sta->rc = rc;
            sta->fail_id = t[i].id;
            return rc;
        }
    }
    return IWM_OK;
}

/* d100: VHT/HT data bits per subcarrier and symbol x 6, MCS 0-9, and data
 * subcarriers per width (20/40/80/160 MHz). */
static const uint8_t g_mcs_b6[10] = { 3, 6, 9, 12, 18, 24, 27, 30, 36, 40 };
static const uint16_t g_nsd[4] = { 52, 108, 234, 468 };

uint32_t iwm_rate_kbps(uint32_t r)
{
    unsigned mcs, nss;
    if (r & IWM_RATE_VHT) {
        mcs = (unsigned)(r & 0x0fU);
        nss = (unsigned)((r >> 4) & 3U) + 1U;
    } else if (r & IWM_RATE_HT) {
        mcs = (unsigned)(r & 0x1fU);
        nss = (mcs >> 3) + 1U;
        mcs &= 7U;
    } else if (r & IWM_RATE_CCK) {
        switch (r & 0xffU) {
        case 10U:  return 1000UL;
        case 20U:  return 2000UL;
        case 55U:  return 5500UL;
        case 110U: return 11000UL;
        default:   return 0;
        }
    } else {
        switch (r & 0x0fU) {
        case 0x0dU: return 6000UL;
        case 0x0fU: return 9000UL;
        case 0x05U: return 12000UL;
        case 0x07U: return 18000UL;
        case 0x09U: return 24000UL;
        case 0x0bU: return 36000UL;
        case 0x01U: return 48000UL;
        case 0x03U: return 54000UL;
        default:    return 0;
        }
    }
    if (mcs > 9U)
        return 0;
    /* symbol 4.0 us, 3.6 us with short GI (units of 100 ns) */
    return (uint32_t)g_nsd[(r >> 11) & 3U] * g_mcs_b6[mcs] * nss * 10000UL /
           (6UL * ((r & IWM_RATE_SGI) ? 36UL : 40UL));
}

uint32_t iwm_sta_tx_rate_kbps(const struct iwm_sta *sta)
{
    if (!sta || sta->phase != IWM_STP_UP)
        return 0;
    if (sta->lq_use && sta->lq_valid && sta->lq_start < IWM_STA_LQ_RATES)
        return iwm_rate_kbps(sta->lq[sta->lq_start]);
    if (sta->rate_base)
        return iwm_rate_kbps(sta->rate_base);
    return iwm_rate_kbps(IWM_RATE_PLCP_9M);   /* replayed OFDM 9M table */
}

/* Base-table entry that carries rate r, or IWM_STA_LQ_RATES. */
static unsigned lq_index(const struct iwm_sta *sta, uint32_t r)
{
    unsigned k;
    for (k = 0; k < IWM_STA_LQ_RATES; ++k)
        if (sta->lq[k] == r)
            return k;
    return IWM_STA_LQ_RATES;
}

/* Close entry k's window into lq_sr[k]; returns the ratio (percent). */
static int lq_close(struct iwm_sta *sta, unsigned k)
{
    int sr = sta->lq_att[k] ?
             (int)((uint32_t)sta->lq_succ[k] * 100UL / sta->lq_att[k]) : 0;
    sta->lq_sr[k] = (int8_t)sr;
    sta->lq_age[k] = 0;
    sta->lq_att[k] = 0;
    sta->lq_succ[k] = 0;
    return sr;
}

/* One decision for the entry in use, after Linux rs_get_rate_action().
 * low = the next entry down the table (slower), high = the next one up. */
static void lq_eval(struct iwm_sta *sta)
{
    unsigned cur = sta->lq_start, k;
    int sr = lq_close(sta, cur), action = 0;   /* +1 down, -1 up */
    int has_low = cur + 1U < IWM_STA_LQ_RATES - 1U &&
                  iwm_rate_kbps(sta->lq[cur + 1U]) != 0;
    int has_high = cur > 0U;
    uint32_t cur_tpt = (uint32_t)sr * iwm_rate_kbps(sta->lq[cur]);
    uint32_t low_tpt = 0, high_tpt = 0;
    int low_ok = 0, high_ok = 0, forced = 0, probe;
    unsigned up_stale = sta->lq_up_stale ? sta->lq_up_stale :
                        (unsigned)IWM_LQ_STALE_UP;
    ++sta->lq_decisions;
    for (k = 0; k < IWM_STA_LQ_RATES; ++k)
        if (k != cur && sta->lq_sr[k] >= 0 &&
            ++sta->lq_age[k] > (k < cur ? up_stale : (unsigned)IWM_LQ_STALE))
            sta->lq_sr[k] = -1;
    if (!IWM_LQ_ADAPT || sta->lq_pending)
        return;
    /* d138: first decision on an entry reached by a probe */
    probe = sta->lq_probe && sta->lq_probe == cur + 1U;
    sta->lq_probe = 0;
    if (has_low && sta->lq_sr[cur + 1U] >= 0) {
        low_ok = 1;
        low_tpt = (uint32_t)sta->lq_sr[cur + 1U] *
                  iwm_rate_kbps(sta->lq[cur + 1U]);
    }
    if (has_high && sta->lq_sr[cur - 1U] >= 0) {
        high_ok = 1;
        high_tpt = (uint32_t)sta->lq_sr[cur - 1U] *
                   iwm_rate_kbps(sta->lq[cur - 1U]);
    }
    if (sr <= IWM_LQ_SR_FORCE_DOWN) {
        action = has_low ? 1 : 0;
        forced = 1;
    } else if (has_high && !high_ok && (!low_ok || low_tpt < cur_tpt)) {
        action = -1;                  /* no data above: try it */
    } else if (high_ok && high_tpt > cur_tpt) {
        action = -1;
    } else if (low_ok && high_ok && low_tpt < cur_tpt && high_tpt < cur_tpt) {
        action = 0;
    } else if (low_ok && low_tpt > cur_tpt) {
        action = 1;
    } else if (!low_ok && has_low) {
        action = 1;
    }
    if (action > 0 && !forced &&
        (sr >= IWM_LQ_SR_NO_DOWN ||
         cur_tpt > 100UL * iwm_rate_kbps(sta->lq[cur + 1U])))
        action = 0;
    /* d122: down to the measured best of the entries below, when one of
     * them beats the next lower entry; never below the last entry that can
     * be a table head (IWM_STA_LQ_RATES - 2). */
    if (IWM_LQ_MULTI_DOWN && action > 0) {
        unsigned best = cur + 1U;
        uint32_t best_tpt = low_ok ? low_tpt : 0UL;
        for (k = cur + 2U; k <= IWM_STA_LQ_RATES - 2U; ++k) {
            uint32_t t;
            if (sta->lq_sr[k] < 0 || !iwm_rate_kbps(sta->lq[k]))
                continue;
            t = (uint32_t)sta->lq_sr[k] * iwm_rate_kbps(sta->lq[k]);
            if (t > best_tpt) {
                best_tpt = t;
                best = k;
            }
        }
        action = (int)(best - cur);
    }
    if (probe) {
        if (action > 0) {
            ++sta->lq_probe_fail;
            up_stale *= 2U;
            if (up_stale > (unsigned)IWM_LQ_STALE)
                up_stale = IWM_LQ_STALE;
        } else {
            ++sta->lq_probe_ok;
            up_stale = IWM_LQ_STALE_UP;
        }
        sta->lq_up_stale = (uint16_t)up_stale;
    }
    if (action < 0 && !high_ok)
        sta->lq_probe = (uint8_t)cur;           /* entry cur - 1, plus one */
    if (action)
        sta->lq_pending = (int8_t)action;
    else
        ++sta->lq_hold;
}

/* Count a result against the entry that carried rate r; r = 0 (no A-MPDU
 * TX response seen yet): the entry in use.  A rate that is not in the table
 * (an EAPOL frame at its fixed rate, for one) is only counted as a miss. */
static void lq_account(struct iwm_sta *sta, uint32_t r, unsigned att,
                       unsigned succ)
{
    unsigned k = r ? lq_index(sta, r) : sta->lq_start;
    if (!sta->lq_valid || !sta->lq_use)
        return;
    if (k >= IWM_STA_LQ_RATES) {
        ++sta->lq_attr_miss;
        return;
    }
    sta->lq_att[k] = (uint16_t)IWM_MIN((uint32_t)sta->lq_att[k] + att, 0xffffUL);
    sta->lq_succ[k] = (uint16_t)IWM_MIN((uint32_t)sta->lq_succ[k] + succ,
                                        0xffffUL);
    if (sta->lq_att[k] < IWM_LQ_WINDOW)
        return;
    if (k == sta->lq_start)
        lq_eval(sta);
    else
        (void)lq_close(sta, k);
}

/* d122: one non-aggregated TX response.  Linux fw/api/tx.h: "initial_rate:
 * for non-agg: rate of the successful Tx"; iwl_mvm_rs_tx_status() then
 * walks its LQ table from entry 0 for failure_frame + 1 attempts, each a
 * failure except the last (success if acknowledged).  d100-d121 charged one
 * attempt to the entry of the reported rate and called it a success only
 * with no retry, so a frame that failed at the head and got through further
 * down was a failure at the entry that carried it, and the head never saw
 * the failure (slow.log/naslow.log: every VHT entry at 2-3 %, the table
 * walked to OFDM 24M with the AP at -30 dBm).  Here the walk is done when
 * the reported rate is lq[head + r]; when it is the head's rate with r > 0
 * (the other possible reading) only the head is charged with one failed
 * attempt; anything else is not counted.  The counters show which reading
 * this firmware uses. */
static void lq_single(struct iwm_sta *sta, uint32_t rate, unsigned r, int ok)
{
    unsigned s = sta->lq_start, i, k;
    if (!sta->lq_valid || !sta->lq_use)
        return;
    if (r > 15U)
        r = 15U;                                 /* as Linux: at most 15 */
    sta->lq_sf_retries += r;
    k = s + r;
    if (k > IWM_STA_LQ_RATES - 1U)
        k = IWM_STA_LQ_RATES - 1U;               /* the table repeats it */
    if (r == 0U && rate == sta->lq[s]) {
        ++sta->lq_sf_clean;
        lq_account(sta, rate, 1U, ok ? 1U : 0U);
    } else if (r > 0U && rate == sta->lq[k]) {
        ++sta->lq_sf_final;
        /* last attempt first, so the entries below the head close their
         * windows before the head's decision reads them */
        for (i = r + 1U; i-- > 0U;) {
            unsigned e = s + i;
            if (e > IWM_STA_LQ_RATES - 1U)
                e = IWM_STA_LQ_RATES - 1U;
            lq_account(sta, sta->lq[e], 1U, (i == r && ok) ? 1U : 0U);
        }
    } else if (r > 0U && rate == sta->lq[s]) {
        ++sta->lq_sf_initial;
        lq_account(sta, rate, 1U, 0U);
    } else {
        ++sta->lq_sf_other;
        ++sta->lq_attr_miss;
    }
}

/* d98: BA notification, old TX API (struct iwl_mvm_ba_notif, 28 bytes):
 * +20 le16 scd_flow (queue), +22 le16 scd_ssn (first unresolved frame,
 * a queue index), +24 u8 txed, +25 u8 txed_2_done.  Linux reclaims to
 * scd_ssn here and feeds txed/txed_2_done to rate scaling; the L1b capture
 * showed the next BA starting at the previous scd_ssn in 97.7 % of 17198
 * pairs.  Until d98 only the TX responses reclaimed, one aggregate late. */
static void ba_notif(struct iwm_sta *sta, const uint8_t *payload,
                     uint32_t len)
{
    unsigned flow, txed, done;
    if (len < 26U)
        return;
    flow = iwm_get_le16(payload + 20);
    txed = payload[24];
    done = payload[25];
    if (done > txed)
        done = txed;
    ++sta->ba_notifs;
    sta->ba_mpdus += txed;
    sta->ba_acked += done;
    if (txed && !done)
        ++sta->ba_all_lost;
    else if (done < txed)
        ++sta->ba_partial;
    if (flow == IWM_TX_DATA_QUEUE) {
        unsigned nr = iwm_tx_reclaim_to(sta->tx, flow,
                                        iwm_get_le16(payload + 22));
        unsigned rb = nr <= 1U ? 0U : nr <= 4U ? 1U : nr <= 8U ? 2U :
                      nr <= 16U ? 3U : nr <= 32U ? 4U : nr <= 48U ? 5U :
                      nr <= 63U ? 6U : 7U;
        sta->ba_reclaimed += nr;
        if (nr)
            ++sta->ba_reclaim_hist[rb];
    }
    /* d100: Linux iwl_mvm_rs_tx_status(): "ampdu_ack_len = 0 marks no BA was
     * received. For TLC, treat it as a single frame loss" (rs.c; the first
     * line is in the L1 capture's iwl-src-ba.txt, the rest is from the
     * kernel source).  d99 counted all txed MPDUs of such a BA as lost.
     * The rate is the one the A-MPDU's TX response reported (Linux:
     * tid_data->rate_n_flags). */
    if (txed) {
        lq_account(sta, sta->lq_agg_rate, done ? txed : 1U, done);
        iwm_rate_hist_add(&sta->tx_rates, sta->lq_agg_rate, txed, done);
    }
}

void iwm_sta_notif(void *ctx, uint8_t cmd, uint8_t group, uint16_t seq,
                   const uint8_t *payload, uint32_t len)
{
    struct iwm_sta *sta = (struct iwm_sta *)ctx;
    unsigned q, frames;
    if (!sta)
        return;
    if (group <= 1U && cmd == IWM_STA_CMD_TIME_EVENT_NOTIF) {
        sta->te_started = 1;
        sta->te_notif_len = (uint16_t)IWM_MIN(len, 0xffffUL);
        memcpy(sta->te_notif, payload,
               IWM_MIN(len, (uint32_t)sizeof(sta->te_notif)));
        return;
    }
    if (group == 0U && cmd == 0x18U && sta->ba_pending &&
        seq == sta->ba_seq) {
        iwm_tx_cmd_done(sta->tx, seq);
        sta->ba_status = len >= 4U ? iwm_get_le32(payload) : 0;
        sta->ba_rc = (len >= 4U && (sta->ba_status & 1UL)) ? IWM_OK : IWM_EIO;
        sta->ba_pending = 0;
        sta->ba_done = 1;
        return;
    }
    if (group == 0U && cmd == 0x18U && sta->tx_ba_pending &&
        seq == sta->tx_ba_seq) {
        iwm_tx_cmd_done(sta->tx, seq);
        sta->tx_ba_status = len >= 4U ? iwm_get_le32(payload) : 0;
        sta->tx_ba_rc = (len >= 4U && (sta->tx_ba_status & 1UL)) ?
                        IWM_OK : IWM_EIO;
        sta->tx_ba_pending = 0;
        sta->tx_ba_done = 1;
        if (sta->tx_ba_rc == IWM_OK)
            sta->tx_ba_active = 1;
        return;
    }
    if (group == 0U && cmd == 0x4eU && sta->lq_wait && seq == sta->lq_seq) {
        iwm_tx_cmd_done(sta->tx, seq);       /* d105: async LQ response */
        sta->lq_wait = 0;
        ++sta->lq_acked;
        return;
    }
    if (group == 0U && cmd == IWM_STA_KEY_CMD && sta->key_wait &&
        seq == sta->key_seq) {
        iwm_tx_cmd_done(sta->tx, seq);       /* d111: async ADD_STA_KEY */
        sta->key_wait = 0;
        sta->key_status = len >= 4U ? iwm_get_le32(payload) : 0;
        if (sta->key_status & IWM_STA_KEY_STATUS_OK)
            ++sta->key_acked;
        else
            ++sta->key_rejected;
        return;
    }
    if (group == 0U && cmd == IWM_STA_CMD_BA_NOTIF) {
        ba_notif(sta, payload, len);
        return;
    }
    if (group != 0 || cmd != IWM_TX_CMD_TX)
        return;
    seq &= 0x7fffU;
    q = (seq >> 8) & 0x1fU;
    if (q != IWM_TX_DATA_QUEUE && q != IWM_TX_MGMT_QUEUE)
        return;
    /* In an A-MPDU the response sequence can name the first TFD.  Firmware's
     * SCD SSN names the first unconsumed QoS sequence, so reclaim through
     * SSN-1.  Queue indices and QoS sequence numbers both start at zero for
     * each association and advance once per queued data frame. */
    /* d92: the SSN follows the status array: offset 36 + 4 * frame_count
     * (Linux iwl_mvm_get_scd_ssn()).  It was read at 40, right only for a
     * single-frame response; in an A-MPDU response that is the second
     * frame's status entry, so the reclaim point was wrong for every
     * aggregate (m6: 25 stale data responses). */
    if (q == IWM_TX_DATA_QUEUE && payload[0] &&
        len >= 36U + 4U * (uint32_t)payload[0] + 4U) {
        uint16_t ssn = (uint16_t)(iwm_get_le32(payload + 36U +
                                               4U * (uint32_t)payload[0]) &
                                  0x0fffU);
        seq = (uint16_t)((q << 8) | ((ssn - 1U) & 0xffU));
    }
    iwm_tx_frame_done(sta->tx, seq);
    if (sta->txresp_n < IWM_STA_TXRESP_LOG) {
        sta->txresp_seq[sta->txresp_n] = seq;
        sta->txresp_len[sta->txresp_n] = (uint16_t)IWM_MIN(len, 0xffffUL);
        memcpy(sta->txresp[sta->txresp_n], payload,
               IWM_MIN(len, (uint32_t)IWM_STA_TXRESP_BYTES));
        ++sta->txresp_n;
    }
    ++sta->tx_resp;
    if (q == IWM_TX_MGMT_QUEUE && len >= 38U) {          /* d114 */
        sta->mq_last_status = iwm_get_le16(payload + 36);
        sta->mq_last_retries = payload[3];
        if ((sta->mq_last_status & 0xffU) == 1U)
            ++sta->mq_ok;
        else
            ++sta->mq_fail;
    }
    if (q != IWM_TX_DATA_QUEUE || len < 38U)
        return;
    frames = payload[0] ? payload[0] : 1U;
    if (frames != 1U) {
        /* d92: an A-MPDU response is not a per-frame result.  Its entries
         * mark frames the scheduler postponed or re-queued (they are sent
         * again), not frames the AP missed; Linux takes the aggregate result
         * from the BA notification (0xc5), not from here.  d100: its initial
         * rate is the rate of the aggregate the next BA reports. */
        sta->lq_agg_rate = iwm_get_le32(payload + 4);
        return;
    }
    /* One frame: TX_STATUS in the low byte (1 = success, 0x0201 on every
     * acknowledged frame, aggregation queue included), failure_frame =
     * retries.  Each table entry is tried once, so the initial rate had one
     * attempt, and it succeeded only with no retry (d100). */
    sta->lq_last_rate = iwm_get_le32(payload + 4);
    lq_single(sta, sta->lq_last_rate, payload[3],
              (iwm_get_le16(payload + 36) & 0xffU) == 1U);
    iwm_rate_hist_add(&sta->tx_rates, sta->lq_last_rate, 1U,    /* d137 */
                      (iwm_get_le16(payload + 36) & 0xffU) == 1U ? 1U : 0U);
}

int iwm_sta_rx_ba_start(struct iwm_sta *sta, uint8_t tid, uint16_t ssn,
                        uint16_t window)
{
    static uint8_t cmd[48];
    uint16_t seq = 0;
    int rc;
    if (!sta || !sta->tx)
        return IWM_EINVAL;
    if (sta->phase != IWM_STP_UP)
        return IWM_ESTATE;
    if (sta->ba_pending || sta->ba_done)
        return IWM_EBUSY;
    if (tid >= 16U || window == 0U || window > 64U)
        return IWM_ERANGE;
    memset(cmd, 0, sizeof(cmd));
    cmd[0] = 1;                         /* STA_MODE_MODIFY */
    cmd[16] = 0;                        /* AP station id */
    cmd[17] = 0x08;                     /* STA_MODIFY_ADD_BA_TID */
    cmd[28] = tid;
    put_le16(cmd + 30, (uint16_t)(ssn & 0x0fffU));
    put_le16(cmd + 44, window);
    rc = iwm_tx_send_cmd(sta->tx, 0x18U, 0, cmd, sizeof(cmd), &seq);
    if (rc != IWM_OK)
        return rc;
    sta->ba_tid = tid;
    sta->ba_ssn = (uint16_t)(ssn & 0x0fffU);
    sta->ba_window = window;
    sta->ba_seq = seq;
    sta->ba_status = 0;
    sta->ba_rc = IWM_EBUSY;
    sta->ba_pending = 1;
    return IWM_OK;
}

int iwm_sta_rx_ba_remove(struct iwm_sta *sta, uint8_t tid)
{
    static uint8_t cmd[48];
    uint16_t seq = 0;
    if (!sta || !sta->tx)
        return IWM_EINVAL;
    if (sta->phase != IWM_STP_UP)
        return IWM_ESTATE;
    if (tid >= 16U)
        return IWM_ERANGE;
    memset(cmd, 0, sizeof(cmd));
    cmd[0] = 1;                         /* STA_MODE_MODIFY */
    cmd[16] = 0;                        /* AP station id */
    cmd[17] = 0x10;                     /* STA_MODIFY_REMOVE_BA_TID */
    cmd[29] = tid;                      /* remove_immediate_ba_tid */
    return iwm_tx_send_cmd(sta->tx, 0x18U, 0, cmd, sizeof(cmd), &seq);
}

int iwm_sta_rx_ba_result(struct iwm_sta *sta, uint8_t *tid,
                         uint32_t *status)
{
    int rc;
    if (!sta)
        return IWM_EINVAL;
    if (!sta->ba_done)
        return IWM_EBUSY;
    if (tid)
        *tid = sta->ba_tid;
    if (status)
        *status = sta->ba_status;
    rc = (int)sta->ba_rc;
    sta->ba_done = 0;
    sta->ba_status = 0;
    return rc;
}

int iwm_sta_tx_ba_start(struct iwm_sta *sta, uint8_t tid)
{
    static uint8_t cmd[48];
    uint16_t seq = 0;
    uint16_t tid_disable;
    int rc;
    if (!sta || !sta->tx)
        return IWM_EINVAL;
    if (sta->phase != IWM_STP_UP)
        return IWM_ESTATE;
    if (tid >= 16U)
        return IWM_ERANGE;
    if (sta->tx_ba_pending || sta->tx_ba_done || sta->tx_ba_active)
        return IWM_EBUSY;
    memset(cmd, 0, sizeof(cmd));
    tid_disable = (uint16_t)(0xffffU & ~(1U << tid));
    cmd[0] = 1;                         /* STA_MODE_MODIFY */
    put_le16(cmd + 2, tid_disable);
    cmd[16] = 0;                        /* AP station id */
    cmd[17] = 0x82;                     /* QUEUES | TID_DISABLE_TX */
    put_le32(cmd + 40, IWM_TX_QMASK);
    rc = iwm_tx_send_cmd(sta->tx, 0x18U, 0, cmd, sizeof(cmd), &seq);
    if (rc != IWM_OK)
        return rc;
    sta->tx_ba_tid = tid;
    sta->tx_ba_seq = seq;
    sta->tx_ba_status = 0;
    sta->tx_ba_rc = IWM_EBUSY;
    sta->tx_ba_pending = 1;
    return IWM_OK;
}

int iwm_sta_tx_ba_result(struct iwm_sta *sta, uint8_t *tid,
                          uint32_t *status)
{
    int rc;
    if (!sta)
        return IWM_EINVAL;
    if (!sta->tx_ba_done)
        return IWM_EBUSY;
    if (tid)
        *tid = sta->tx_ba_tid;
    if (status)
        *status = sta->tx_ba_status;
    rc = (int)sta->tx_ba_rc;
    sta->tx_ba_done = 0;
    sta->tx_ba_status = 0;
    return rc;
}

int iwm_sta_prepare(struct iwm_sta *sta, const struct iwm_scan_result *bss,
                    const uint8_t mac[6])
{
    const struct iwm_os_ops *ops;
    uint32_t us;
    int rc;
    if (!sta || !sta->rt || !sta->tx || !bss || !mac || !sta->rt->adapter)
        return IWM_EINVAL;
    ops = sta->rt->adapter->ops;
    if (!ops || !ops->delay_us)
        return IWM_EINVAL;
    if (sta->phase != IWM_STP_IDLE)
        return IWM_ESTATE;
    sta->band5 = 0;
    sta->channel = iwm_sta_channel_24(bss->ds_config_khz);
#if IWM_BAND_5GHZ
    if (!sta->channel) {
        sta->channel = iwm_sta_channel_5(bss->ds_config_khz);
        sta->band5 = (uint8_t)(sta->channel != 0);
    }
#endif
    if (!sta->channel)
        return sta->rc = IWM_ENOTSUP;   /* not a supported 2.4 / 5 GHz channel */
    channel_width_from_ies(sta, bss->ies, bss->ie_length);
    memcpy(sta->mac, mac, 6);
    memcpy(sta->bssid, bss->bssid, 6);
    sta->beacon_int = (uint16_t)(bss->beacon_period ? bss->beacon_period : 100U);
    sta->aid = 0;
    sta->sync_valid = 0;
    sta->dtim_count = 0;
    sta->sync_dev_ts = 0;
    sta->sync_count = 0;
    memset(sta->sync_tsf, 0, sizeof(sta->sync_tsf));
    sta->dtim_period = tim_period_from_ies(bss->ies, bss->ie_length);
    sta->lq_use = 0;                  /* d86: built at association */
    sta->lq_valid = 0;
    sta->lq_vht = 0;
    sta->lq_start = 0;
    sta->lq_pending = 0;
    sta->lq_wait = 0;
    memset(sta->lq_att, 0, sizeof(sta->lq_att));
    memset(sta->lq_succ, 0, sizeof(sta->lq_succ));
    memset(sta->lq_sr, 0xff, sizeof(sta->lq_sr));
    memset(sta->lq_age, 0, sizeof(sta->lq_age));
    sta->lq_up_stale = 0;                        /* d138 */
    sta->lq_probe = 0;
    sta->lq_agg_rate = 0;
    sta->lq_decisions = 0;
    sta->lq_hold = 0;
    sta->lq_attr_miss = 0;
    sta->lq_sf_final = 0;                        /* d122 */
    sta->lq_sf_initial = 0;
    sta->lq_sf_clean = 0;
    sta->lq_sf_other = 0;
    sta->lq_sf_retries = 0;
    sta->lq_jump = 0;
    sta->lq_floor = 0;                           /* d123 */
    sta->lq_probe_ok = 0;                        /* d138 */
    sta->lq_probe_fail = 0;
    sta->ba_notifs = 0;
    sta->ba_mpdus = 0;
    sta->ba_acked = 0;
    sta->ba_reclaimed = 0;
    memset(sta->ba_reclaim_hist, 0, sizeof(sta->ba_reclaim_hist));
    sta->ba_all_lost = 0;
    sta->ba_partial = 0;
    memset(&sta->tx_rates, 0, sizeof(sta->tx_rates));   /* d137 */
    sta->lq_updates = 0;
    sta->lq_down = 0;
    sta->lq_up = 0;
    sta->lq_last_rate = 0;
    sta->rate_base = IWM_RATE_AUTO ?
                     iwm_sta_rate_from_ies(bss->ies, bss->ie_length) : 0UL;
    sta->ofdm_ack = 0;
    if (sta->band5) {                            /* OFDM only on 5 GHz */
        sta->rate_base = IWM_RATE_PLCP_6M;
        sta->ofdm_ack = iwm_sta_ofdm_ack_from_ies(bss->ies, bss->ie_length);
    }
    {
        int ap = ht_ampdu_from_ies(bss->ies, bss->ie_length);
        sta->ht_ampdu_valid = ap >= 0;
        sta->ht_ampdu = (uint8_t)(ap >= 0 ? ap : 0);
    }
    sta->vht_ampdu = (int8_t)(sta->band5 ?
                              vht_ampdu_from_ies(bss->ies, bss->ie_length) :
                              -1);
    sta->te_id = 0;
    sta->te_active = 0;
    sta->te_started = 0;
    sta->te_wait_us = 0;
    sta->te_notif_len = 0;
    sta->rc = IWM_OK;
    sta->fail_id = 0;
    sta->log_n = 0;
    sta->tx_sent = 0;
    sta->tx_resp = 0;
    sta->txresp_n = 0;
    sta->ba_pending = 0;
    sta->ba_done = 0;
    sta->ba_status = 0;
    sta->ba_rc = IWM_OK;
    sta->tx_ba_pending = 0;
    sta->tx_ba_done = 0;
    sta->tx_ba_active = 0;
    sta->tx_ba_status = 0;
    sta->tx_ba_rc = IWM_OK;
    /* From here on a teardown is needed even if a command fails. */
    sta->phase = IWM_STP_PREPARED;
    rc = run_set(sta, iwm_sta_seq_pre, IWM_STA_PRE);
    if (rc != IWM_OK) {
        sta->phase = IWM_STP_FAILED;
        return rc;
    }
    /* Linux protects the session and waits for the time event to start
     * before the first frame; here the wait is bounded and only logged. */
    for (us = 0; !sta->te_started && us < IWM_STA_TE_WAIT_US; us += 100U) {
        (void)iwm_rx_drain(sta->rt->rxq);
        if (!sta->te_started)
            ops->delay_us(sta->rt->adapter->os_context, 100U);
    }
    sta->te_wait_us = us;
    return IWM_OK;
}

int iwm_sta_tx_mgmt(struct iwm_sta *sta, const uint8_t *frame, uint16_t len)
{
    uint16_t seq = 0;
    int rc;
    if (!sta || !frame || len < 24U)
        return IWM_EINVAL;
    if (sta->phase != IWM_STP_PREPARED && sta->phase != IWM_STP_AUTHED &&
        sta->phase != IWM_STP_UP)
        return IWM_ESTATE;
    /* Association request: Linux sends 73-74 between the authentication
     * response and the request. */
    if ((frame[0] == 0x00 || frame[0] == 0x20) &&
        sta->phase == IWM_STP_PREPARED) {
        rc = run_set(sta, iwm_sta_seq_auth, IWM_STA_AUTHED);
        if (rc != IWM_OK) {
            sta->phase = IWM_STP_FAILED;
            return rc;
        }
        sta->phase = IWM_STP_AUTHED;
    }
    iwm_sta_mgmt_txcmd_build(sta, frame[0], g_sta_tx);
    rc = iwm_tx_send_frame(sta->tx, IWM_TX_MGMT_QUEUE, g_sta_tx, frame, len,
                           24U, &seq);
    if (rc == IWM_OK)
        ++sta->tx_sent;
    return rc;
}

int iwm_sta_set_lq_rate(struct iwm_sta *sta, uint32_t rate_base)
{
    const struct iwm_sta_seq_cmd *c = 0;
    unsigned i;
    if (!sta)
        return IWM_EINVAL;
    if (sta->phase != IWM_STP_UP)
        return IWM_ESTATE;
    for (i = 0; i < IWM_STA_UP; ++i)
        if (iwm_sta_seq_up[i].id == 0x04eU) {
            c = &iwm_sta_seq_up[i];
            break;
        }
    if (!c)
        return IWM_ENOTSUP;
    sta->rate_base = rate_base;
    return send_one(sta, c);
}

/* d105: the LQ command is sent without waiting for its response (Linux
 * iwl_mvm_send_lq_cmd(): CMD_ASYNC).  The synchronous send waited up to
 * 5000 x (100 us + one complete RX drain with the protocol upcalls), a count
 * of iterations, not of time, from the interrupt handler with interrupts
 * masked; under bulk receive that is seconds, and it was the only firmware
 * command left in the steady-state data path.  The response is matched in
 * iwm_sta_notif(), which advances the command queue. */
/* d123: the lowest entry the table head may take (see IWM_LQ_LEGACY_HEAD):
 * the last HT/VHT entry on an HT/VHT link, else IWM_STA_LQ_RATES - 2. */
static unsigned lq_head_max(const struct iwm_sta *sta)
{
    unsigned k = IWM_STA_LQ_RATES - 2U;
    if (IWM_LQ_LEGACY_HEAD || !(sta->lq_ht || sta->lq_vht))
        return k;
    while (k > 0U && !(sta->lq[k] & (IWM_RATE_HT | IWM_RATE_VHT)))
        --k;
    return k;
}

int iwm_sta_rate_adapt_poll(struct iwm_sta *sta)
{
    const struct iwm_sta_seq_cmd *c = 0;
    uint8_t old;
    int8_t step;
    uint16_t seq = 0;
    unsigned i;
    int rc;
    if (!sta)
        return IWM_EINVAL;
    if (!sta->lq_pending)
        return IWM_OK;
    if (sta->phase != IWM_STP_UP || !sta->lq_valid || !sta->lq_use)
        return IWM_ESTATE;
    if (sta->lq_wait) {
        if (++sta->lq_wait_polls < IWM_LQ_WAIT_POLLS)
            return IWM_OK;
        sta->lq_wait = 0;                    /* response lost: carry on */
        ++sta->lq_lost;
    }
    if (!sta->tx || (sta->rt && sta->rt->dead)) {
        sta->lq_pending = 0;                 /* one failure per decision */
        return IWM_EIO;
    }
    for (i = 0; i < IWM_STA_UP; ++i)
        if (iwm_sta_seq_up[i].id == 0x04eU) {
            c = &iwm_sta_seq_up[i];
            break;
        }
    if (!c)
        return IWM_ENOTSUP;
    step = sta->lq_pending;
    sta->lq_pending = 0;
    old = sta->lq_start;
    if (step > 0 && sta->lq_start < lq_head_max(sta)) {
        /* d122: a multi-step decision moves by more than one entry */
        unsigned to = (unsigned)sta->lq_start + (unsigned)step;
        if (to > lq_head_max(sta))
            to = lq_head_max(sta);
        sta->lq_jump += to - sta->lq_start - 1U;
        sta->lq_start = (uint8_t)to;
        ++sta->lq_down;
    } else if (step < 0 && sta->lq_start) {
        --sta->lq_start;
        ++sta->lq_up;
    } else {
        if (step > 0)
            ++sta->lq_floor;                     /* d123 */
        return IWM_OK;
    }
    rc = iwm_sta_build(sta, c, g_sta_cmd);
    if (rc == IWM_OK)
        rc = iwm_tx_send_cmd(sta->tx, (uint8_t)c->id, (uint8_t)(c->id >> 8),
                             g_sta_cmd, c->len, &seq);
    if (rc == IWM_OK) {
        sta->lq_seq = seq;
        sta->lq_wait_polls = 0;
        sta->lq_wait = 1;
        ++sta->lq_updates;
    } else {
        sta->lq_start = old;                     /* d122: any step size */
    }
    return rc;
}

int iwm_sta_send_tail(struct iwm_sta *sta)
{
    if (!sta)
        return IWM_EINVAL;
    if (sta->phase != IWM_STP_UP)
        return IWM_ESTATE;
    return run_set(sta, iwm_sta_seq_tail, IWM_STA_TAIL);
}

int iwm_sta_power_off(struct iwm_sta *sta)
{
    unsigned i;
    if (!sta)
        return IWM_EINVAL;
    if (sta->phase != IWM_STP_UP)
        return IWM_ESTATE;
    for (i = 0; i < IWM_STA_UP; ++i)
        if (iwm_sta_seq_up[i].id == 0x0a9U)
            return send_one(sta, &iwm_sta_seq_up[i]);
    return IWM_ENOTSUP;
}

int iwm_sta_set_filter(struct iwm_sta *sta, uint32_t filter_or)
{
    if (!sta)
        return IWM_EINVAL;
    if (sta->phase != IWM_STP_UP)
        return IWM_ESTATE;
    sta->filter_or = filter_or;
    return send_one(sta, &iwm_sta_seq_tail[0]);
}

/* d86: legacy rate (500 kbit/s units) -> rate_n_flags without antenna */
static uint32_t legacy_code(unsigned r)
{
    switch (r) {
    case 2U:   return IWM_RATE_CCK | 0x0aUL;
    case 4U:   return IWM_RATE_CCK | 0x14UL;
    case 11U:  return IWM_RATE_CCK | 0x37UL;
    case 22U:  return IWM_RATE_CCK | 0x6eUL;
    case 12U:  return 0x0dUL;
    case 18U:  return 0x0fUL;
    case 24U:  return 0x05UL;
    case 36U:  return 0x07UL;
    case 48U:  return 0x09UL;
    case 72U:  return 0x0bUL;
    case 96U:  return 0x01UL;
    case 108U: return 0x03UL;
    default:   return 0;
    }
}

int iwm_sta_rates_from_assoc(struct iwm_sta *sta, const uint8_t *ies,
                             unsigned n, int ht_allowed)
{
    static const uint8_t order[12] = { 108, 96, 72, 48, 36, 24, 18, 12,
                                       22, 11, 4, 2 };
    unsigned pos = 0, i, k = 0, have_ht = 0, have_vht = 0;
    unsigned streams = 0, vht_streams = 0, vht_hi = 0, vht_hi1 = 0, hi;
    uint16_t htcap = 0;
    uint8_t ht_mcs1 = 0;      /* d135: AP's RX MCS bitmap, MCS 8-15 */
    uint32_t vcap = 0;
    uint8_t rset[128];
    uint32_t pad, ant;
    if (!sta || (!ies && n))
        return IWM_EINVAL;
    memset(rset, 0, sizeof(rset));
    while (pos + 2U <= n) {
        unsigned l = ies[pos + 1U];
        const uint8_t *v = ies + pos + 2U;
        if (pos + 2U + l > n)
            break;
        if (ies[pos] == 1U || ies[pos] == 50U) {
            for (i = 0; i < l; ++i)
                rset[v[i] & 0x7fU] = 1;
        } else if (ies[pos] == 45U && l >= 26U) {
            have_ht = 1;
            htcap = (uint16_t)(v[0] | (v[1] << 8));
            streams = v[3 + 1] ? 2U : (v[3] ? 1U : 0U);  /* rx MCS bitmap */
            ht_mcs1 = v[3 + 1];
        } else if (ies[pos] == 191U && l >= 12U) {
            uint16_t map = (uint16_t)(v[4] | (v[5] << 8));
            unsigned m0 = map & 3U, m1 = (map >> 2) & 3U;
            have_vht = 1;
            vcap = iwm_get_le32(v);
            if (m0 != 3U) {
                vht_streams = 1;
                vht_hi = m0 == 0U ? 7U : (m0 == 1U ? 8U : 9U);
                vht_hi1 = vht_hi;
            }
            if (m1 != 3U) {
                unsigned h1 = m1 == 0U ? 7U : (m1 == 1U ? 8U : 9U);
                vht_streams = 2;
                if (h1 < vht_hi)
                    vht_hi = h1;
            }
        }
        pos += 2U + l;
    }
    /* d132: this card sends at most nss_max streams, whatever the AP takes;
     * with one stream the top MCS is the AP's one-stream limit. */
    if (sta->nss_max) {
        if (streams > (unsigned)sta->nss_max)
            streams = (unsigned)sta->nss_max;
        if (vht_streams > (unsigned)sta->nss_max) {
            vht_streams = (unsigned)sta->nss_max;
            vht_hi = vht_hi1;
        }
    }
    /* d99: the association response always carries the AP's VHT
     * capabilities; the scan copy of the beacon may be cut before them
     * ("ies 228 of 345"). */
    if (have_vht && sta->band5)
        sta->vht_ampdu = (int8_t)((vcap >> 23) & 7U);
    sta->lq_valid = 0;
    sta->lq_mimo = 0;
    sta->lq_ht = 0;
    sta->lq_vht = 0;
    sta->lq_start = 0;
    sta->lq_pending = 0;
    sta->lq_wait = 0;
    memset(sta->lq_att, 0, sizeof(sta->lq_att));
    memset(sta->lq_succ, 0, sizeof(sta->lq_succ));
    memset(sta->lq_sr, 0xff, sizeof(sta->lq_sr));
    memset(sta->lq_age, 0, sizeof(sta->lq_age));
    sta->lq_up_stale = 0;                        /* d138 */
    sta->lq_probe = 0;
    sta->lq_agg_rate = 0;
    if (have_vht && ht_allowed && vht_streams &&
        sta->channel_width >= IWM_STA_PHY_WIDTH_40) {
        /* d124: rate bandwidth, capped by IWM_LQ_MAX_WIDTH */
        unsigned bw = sta->channel_width == IWM_STA_PHY_WIDTH_160 ? 3U :
                      sta->channel_width == IWM_STA_PHY_WIDTH_80 ? 2U : 1U;
        uint32_t ext;
        unsigned stbc = (htcap >> 8) & 3U;
        if (sta->nss_max == 1U)
            stbc = 0;                     /* d132: STBC needs two chains */
        if (bw > (unsigned)IWM_LQ_MAX_WIDTH && IWM_LQ_MAX_WIDTH >= 1)
            bw = (unsigned)IWM_LQ_MAX_WIDTH;
        ext = IWM_RATE_VHT | IWM_RATE_LINUX_B30 | IWM_RATE_ANT_AB |
              (bw == 3U ? IWM_RATE_WIDTH_160 :
               bw == 2U ? IWM_RATE_WIDTH_80 : IWM_RATE_WIDTH_40) |
              ((IWM_LQ_LDPC && (htcap & 1U)) ? IWM_RATE_LDPC : 0UL);
        if (IWM_VHT_SGI &&
            ((bw == 2U && (vcap & 0x20UL)) || (bw == 3U && (vcap & 0x40UL))))
            ext |= IWM_RATE_SGI;
        if (sta->tx_ant == 1U || sta->tx_ant == 2U)
            ext = (ext & ~IWM_RATE_ANT_AB) | dev_ant(sta, 0U);   /* d132 */
        hi = vht_hi > 9U ? 9U : vht_hi;
        sta->lq_vht = 1;
        sta->lq_ht = (uint8_t)(vht_streams > 1U ? 2U : 1U);
        /* VHT encodes NSS2 in bit 4; unlike HT, the MCS stays 0..9.
         * d100: up to IWM_LQ_MIMO_MAX two-stream MCS, each faster than the
         * one-stream top MCS (2 x bits > bits of hi), then one stream with
         * room left for the two legacy rates below. */
        if (vht_streams > 1U) {
            for (i = hi; k + 1U <= IWM_LQ_MIMO_MAX &&   /* d124: 0 builds */
                         2U * g_mcs_b6[i] > g_mcs_b6[hi]; --i) {
                sta->lq[k++] = ext | IWM_RATE_VHT_NSS2 | i;
                ++sta->lq_mimo;
                if (i == 0U)
                    break;
            }
        }
        for (i = hi; k < IWM_STA_LQ_RATES - 2U; --i) {
            uint32_t siso = (ext & ~(IWM_RATE_VHT_NSS2 | IWM_RATE_STBC));
            if (IWM_LQ_SISO_ANT == 1)                /* d124 */
                siso = (siso & ~IWM_RATE_ANT_AB) | IWM_RATE_ANT_A;
            else if (IWM_LQ_SISO_ANT == 2)
                siso = (siso & ~IWM_RATE_ANT_AB) | IWM_RATE_ANT_B;
            else if (stbc)
                siso |= IWM_RATE_STBC;
            sta->lq[k++] = siso | i;
            if (i == 0U)
                break;
        }
    } else if (have_ht && ht_allowed && streams) {
        uint32_t ext = IWM_RATE_HT | IWM_RATE_LINUX_B30 |
                       ((htcap & 1U) ? IWM_RATE_LDPC : 0UL) |
                       (sta->channel_width == IWM_STA_PHY_WIDTH_40 ?
                        IWM_RATE_WIDTH_40 : 0UL);
        unsigned stbc = (htcap >> 8) & 3U;      /* AP receives STBC */
        if (sta->nss_max == 1U)
            stbc = 0;                           /* d132 */
        if (IWM_HT_SGI &&
            (htcap & (sta->channel_width == IWM_STA_PHY_WIDTH_40 ? 0x40U
                                                                : 0x20U)))
            ext |= IWM_RATE_SGI;               /* d135 */
        hi = IWM_LQ_HT_MAX > 15U ? 15U : IWM_LQ_HT_MAX;
        if (streams < 2U && hi > 7U)
            hi = 7U;
        if (hi > 7U) {                          /* d135: what the AP receives */
            unsigned m = 7U;
            while (m > 0U && !(ht_mcs1 & (1U << m)))
                --m;
            if (8U + m < hi)
                hi = 8U + m;
        }
        sta->lq_ht = (uint8_t)(hi > 7U ? 2U : 1U);
        /* MIMO2 MCS from hi down (8-15): both antennas, no STBC.  d135: as
         * many as are faster than SISO MCS 7 (MCS 15..12; d134 took only
         * two, so MCS 15/14 would have fallen straight to SISO 7), at most
         * IWM_LQ_MIMO_MAX. */
        for (i = hi; i > 7U && k + 1U <= IWM_LQ_MIMO_MAX &&
                     2U * g_mcs_b6[i - 8U] > g_mcs_b6[7]; --i) {
            sta->lq[k++] = ext | IWM_RATE_ANT_AB | i;
            ++sta->lq_mimo;
        }
        /* SISO MCS 7..0 (or hi..0): STBC on both antennas when the AP takes
         * it, else alternating single antennas */
        for (i = hi > 7U ? 7U : hi; k < IWM_STA_LQ_RATES; --i) {
            ant = stbc ? (IWM_RATE_ANT_AB | IWM_RATE_STBC) : dev_ant(sta, k);
            sta->lq[k++] = ext | ant | i;
            if (i == 0U)
                break;
        }
    }
    /* legacy rates the AP lists, top down (no CCK on 5 GHz), two of them
     * after HT, all of them otherwise */
    for (i = 0; i < sizeof(order) && k < IWM_STA_LQ_RATES; ++i) {
        uint32_t code = legacy_code(order[i]);
        if (!rset[order[i]] || !code || (sta->band5 && (code & IWM_RATE_CCK)))
            continue;
        if ((sta->lq_ht || sta->lq_vht) && order[i] != 48U && order[i] != 24U)
            continue;
        sta->lq[k] = code | dev_ant(sta, k);
        ++k;
    }
    i = k;
    pad = sta->rate_base ? sta->rate_base :
          (sta->band5 ? IWM_RATE_PLCP_6M : IWM_RATE_PLCP_9M);
    for (; k < IWM_STA_LQ_RATES; ++k)
        sta->lq[k] = pad | dev_ant(sta, k);
    sta->lq_valid = 1;
    return (int)i;
}

int iwm_sta_up(struct iwm_sta *sta, uint16_t aid)
{
    int rc;
    if (!sta)
        return IWM_EINVAL;
    if (sta->phase != IWM_STP_AUTHED && sta->phase != IWM_STP_PREPARED)
        return IWM_ESTATE;
    sta->aid = aid;
    rc = run_set(sta, iwm_sta_seq_up, IWM_STA_UP);
    if (rc != IWM_OK) {
        sta->phase = IWM_STP_FAILED;
        return rc;
    }
    sta->phase = IWM_STP_UP;
    /* d86: Linux sends the full rate table only after the association
     * commands (its first LQ commands carry the basic rate); so does this. */
    if (sta->lq_valid) {
        unsigned i;
        sta->lq_use = 1;
        for (i = 0; i < IWM_STA_UP; ++i)
            if (iwm_sta_seq_up[i].id == 0x04eU) {
                (void)send_one(sta, &iwm_sta_seq_up[i]);
                break;
            }
    }
    if (sta->te_active)
        (void)run_set(sta, iwm_sta_seq_te, IWM_STA_TE_DONE);
    return IWM_OK;
}

int iwm_sta_key_build(const struct iwm_sta_key *k, int remove, uint8_t *out)
{
    uint16_t flags = IWM_STA_KEY_FLG_KEY_MAP;
    if (!k || !out || (!remove && k->keylen != 16U))
        return IWM_EINVAL;
    memset(out, 0, IWM_STA_KEY_LEN);
    if (!k->pairwise)
        flags |= IWM_STA_KEY_FLG_MCAST;
    if (remove) {
        flags |= IWM_STA_KEY_FLG_NOT_VALID;
    } else {
        flags |= (uint16_t)((k->cipher == IWM_STA_KEY_CIPHER_CMAC ?
                             IWM_STA_KEY_FLG_CMAC : IWM_STA_KEY_FLG_CCM) |
                            ((uint16_t)(k->keyid & 3U) <<
                             IWM_STA_KEY_FLG_KEYID_POS));
        if (k->mfp)
            flags |= IWM_STA_KEY_FLG_MFP;            /* d120 */
        memcpy(out + 4, k->key, 16);
        if (k->rx_seq_valid)
            memcpy(out + 36, k->rx_seq, 6);
    }
    out[0] = IWM_STA_KEY_STA_ID;
    out[1] = k->pairwise ? (uint8_t)IWM_STA_KEY_OFF_PAIRWISE :
             (uint8_t)((k->keyid & 3U) ? (k->keyid & 3U) :
                       IWM_STA_KEY_OFF_GROUP0);
    put_le16(out + 2, flags);
    return IWM_OK;
}

int iwm_sta_set_key(struct iwm_sta *sta, const struct iwm_sta_key *k,
                    int remove, uint32_t *status)
{
    static uint8_t cmd[IWM_STA_KEY_LEN];
    static uint8_t shown[IWM_STA_KEY_LEN];
    static uint8_t resp[16];
    uint16_t rlen = 0;
    uint32_t st = 0;
    int rc;
    if (status)
        *status = 0;
    if (!sta || !k)
        return IWM_EINVAL;
    if (sta->phase != IWM_STP_UP)
        return IWM_ESTATE;
    rc = iwm_sta_key_build(k, remove, cmd);
    if (rc != IWM_OK)
        return rc;
    memset(resp, 0, sizeof(resp));
    rc = iwm_rt_fw_send(sta->rt, IWM_STA_KEY_CMD, cmd, IWM_STA_KEY_LEN, resp,
                        sizeof(resp), &rlen);
    log_cmd(sta, IWM_STA_KEY_CMD, rc, rlen, resp);
    if (sta->cmd_hook) {
        memcpy(shown, cmd, sizeof(shown));
        memset(shown + 4, 0, 32);         /* key material stays out of the log */
        sta->cmd_hook(sta->cmd_hook_ctx, IWM_STA_KEY_CMD, shown,
                      IWM_STA_KEY_LEN, rc, rlen, resp);
    }
    memset(cmd, 0, sizeof(cmd));
    if (rc != IWM_OK)
        return rc;
    if (rlen >= 4U)
        st = iwm_get_le32(resp);
    if (status)
        *status = st;
    if (!remove && rlen >= 4U && !(st & IWM_STA_KEY_STATUS_OK))
        return IWM_EIO;
    return IWM_OK;
}

int iwm_sta_set_key_async(struct iwm_sta *sta, const struct iwm_sta_key *k,
                          int remove)
{
    static uint8_t cmd[IWM_STA_KEY_LEN];
    uint16_t seq = 0;
    int rc;
    if (!sta || !k || !sta->tx)
        return IWM_EINVAL;
    if (sta->phase != IWM_STP_UP)
        return IWM_ESTATE;
    if (sta->key_wait)
        return IWM_EBUSY;
    rc = iwm_sta_key_build(k, remove, cmd);
    if (rc == IWM_OK)
        rc = iwm_tx_send_cmd(sta->tx, (uint8_t)IWM_STA_KEY_CMD, 0, cmd,
                             IWM_STA_KEY_LEN, &seq);
    if (rc == IWM_OK) {
        sta->key_seq = seq;
        sta->key_wait_polls = 0;
        sta->key_wait = 1;
    }
    /* No cmd_hook here: it logs, and this runs inside the RX drain.  The
     * OS layer logs the key id and result (never the key). */
    memset(cmd, 0, sizeof(cmd));
    return rc;
}

void iwm_sta_teardown(struct iwm_sta *sta)
{
    if (!sta || sta->phase == IWM_STP_IDLE)
        return;
    sta->key_wait = 0;
    sta->lq_use = 0;                  /* d86: basic rate for the teardown */
    sta->ba_pending = 0;
    sta->ba_done = 0;
    sta->tx_ba_pending = 0;
    sta->tx_ba_done = 0;
    sta->tx_ba_active = 0;
    if (sta->phase == IWM_STP_UP) {
        (void)run_set(sta, iwm_sta_seq_down, IWM_STA_DOWN);
    } else {
        if (sta->te_active)
            (void)run_set(sta, iwm_sta_seq_te, IWM_STA_TE_DONE);
        (void)run_set(sta, iwm_sta_seq_fail, IWM_STA_ABORT);
    }
    (void)iwm_tx_frame_queue_reset(sta->tx, IWM_TX_DATA_QUEUE);
    (void)iwm_tx_frame_queue_reset(sta->tx, IWM_TX_MGMT_QUEUE);
    sta->te_active = 0;
    sta->aid = 0;
    sta->lq_use = 0;
    sta->lq_valid = 0;
    sta->lq_vht = 0;
    sta->lq_start = 0;
    sta->lq_pending = 0;
    sta->lq_wait = 0;
    sta->phase = IWM_STP_IDLE;
}

