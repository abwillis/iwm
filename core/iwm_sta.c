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
                 sta->rate_base | (uint32_t)IWM_RATE_ANT_B);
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
        if (c->len < IWM_STA_PHY_BAND_OFF + 1U)
            return IWM_EFORMAT;
        put_le32(out + IWM_STA_PHY_CHAN_OFF, sta->channel);
        out[IWM_STA_PHY_BAND_OFF] = sta->band5 ? IWM_STA_PHY_BAND_5
                                                : IWM_STA_PHY_BAND_24;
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
        f &= ~((7UL << 19) | (7UL << 23));
        f |= ((uint32_t)(sta->ht_ampdu & 3U) << 19) |
             ((uint32_t)((sta->ht_ampdu >> 2) & 7U) << 23);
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
    /* Initial rates: Linux's table alternates antenna A and B. */
    if ((c->flags & IWM_SS_LQ) && sta->rate_base &&
        c->len >= IWM_STA_LQ_RATE_OFF + 4U * IWM_STA_LQ_RATES) {
        unsigned k;
        for (k = 0; k < IWM_STA_LQ_RATES; ++k)
            put_le32(out + IWM_STA_LQ_RATE_OFF + 4U * k,
                     sta->rate_base |
                     (uint32_t)((k & 1U) ? IWM_RATE_ANT_B : IWM_RATE_ANT_A));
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
 * queues and block-ack reorder buffers; this driver has one queue and no
 * block-ack sessions, so it is not sent (IWM_SS_SKIP).  A timeout also ends
 * the set at once, whatever the entry's flags: the command queue is stalled
 * and every further command would just wait out its own 500 ms. */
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

void iwm_sta_notif(void *ctx, uint8_t cmd, uint8_t group, uint16_t seq,
                   const uint8_t *payload, uint32_t len)
{
    struct iwm_sta *sta = (struct iwm_sta *)ctx;
    unsigned q;
    if (!sta)
        return;
    if (group <= 1U && cmd == IWM_STA_CMD_TIME_EVENT_NOTIF) {
        sta->te_started = 1;
        sta->te_notif_len = (uint16_t)IWM_MIN(len, 0xffffUL);
        memcpy(sta->te_notif, payload,
               IWM_MIN(len, (uint32_t)sizeof(sta->te_notif)));
        return;
    }
    if (group != 0 || cmd != IWM_TX_CMD_TX)
        return;
    seq &= 0x7fffU;
    q = (seq >> 8) & 0x1fU;
    if (q != IWM_TX_DATA_QUEUE && q != IWM_TX_MGMT_QUEUE)
        return;
    iwm_tx_frame_done(sta->tx, seq);
    if (sta->txresp_n < IWM_STA_TXRESP_LOG) {
        sta->txresp_seq[sta->txresp_n] = seq;
        sta->txresp_len[sta->txresp_n] = (uint16_t)IWM_MIN(len, 0xffffUL);
        memcpy(sta->txresp[sta->txresp_n], payload,
               IWM_MIN(len, (uint32_t)IWM_STA_TXRESP_BYTES));
        ++sta->txresp_n;
    }
    ++sta->tx_resp;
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
        flags |= (uint16_t)(IWM_STA_KEY_FLG_CCM |
                            ((uint16_t)(k->keyid & 3U) <<
                             IWM_STA_KEY_FLG_KEYID_POS));
        memcpy(out + 4, k->key, 16);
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

void iwm_sta_teardown(struct iwm_sta *sta)
{
    if (!sta || sta->phase == IWM_STP_IDLE)
        return;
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
    sta->phase = IWM_STP_IDLE;
}
