/* SPDX-License-Identifier: GPL-2.0-only */
/* Device HT/VHT capabilities from the firmware PHY_SKU TLV and the NVM. */
#include "iwm_caps.h"

/* IEEE 802.11 HT capability info bits (Linux IEEE80211_HT_CAP_*). */
#define HT_CAP_LDPC          0x0001U
#define HT_CAP_WIDTH_20_40   0x0002U
#define HT_CAP_SMPS_SHIFT    2U
#define HT_CAP_SGI_20        0x0020U
#define HT_CAP_SGI_40        0x0040U
#define HT_CAP_TX_STBC       0x0080U
#define HT_CAP_RX_STBC_1     0x0100U
#define HT_CAP_MAX_AMSDU     0x0800U
#define HT_CAP_DSSSCCK40     0x1000U
/* SM power save field values. */
#define HT_SMPS_DYNAMIC      1U
#define HT_SMPS_DISABLED     3U
/* Linux IEEE80211_HT_MAX_AMPDU_64K and IEEE80211_HT_MPDU_DENSITY_4. */
#define HT_AMPDU_FACTOR_64K  3U
#define HT_AMPDU_DENSITY_4   5U
/* Linux MAX_BIT_RATE_40_MHZ, Mb/s per stream. */
#define HT_RATE_40_PER_NSS   150U

/* IEEE 802.11 VHT capability info bits (Linux IEEE80211_VHT_CAP_*). */
#define VHT_CAP_MPDU_3895    0x00000000UL
#define VHT_CAP_MPDU_11454   0x00000002UL
#define VHT_CAP_160MHZ       0x00000004UL
#define VHT_CAP_RXLDPC       0x00000010UL
#define VHT_CAP_SGI_80       0x00000020UL
#define VHT_CAP_SGI_160      0x00000040UL
#define VHT_CAP_TXSTBC       0x00000080UL
#define VHT_CAP_RXSTBC_1     0x00000100UL
#define VHT_CAP_SU_BFEE      0x00001000UL
#define VHT_CAP_BFEE_STS_3   0x00006000UL
#define VHT_CAP_MU_BFEE      0x00100000UL
#define VHT_CAP_AMPDU_1024K  0x03800000UL
#define VHT_CAP_RX_ANT_PAT   0x10000000UL
#define VHT_CAP_TX_ANT_PAT   0x20000000UL
/* MCS maps: two spatial streams MCS 0-9, the rest not supported, and the
 * one-stream variant (stream 2 not supported). */
#define VHT_MCS_MAP_2SS      0xfffaU
#define VHT_MCS_MAP_1SS      0xfffeU
/* IEEE80211_VHT_EXT_NSS_BW_CAPABLE: bit 13 of tx_highest. */
#define VHT_EXT_NSS_BW       0x2000U

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

unsigned iwm_caps_chain_count(uint8_t mask)
{
    unsigned n = 0;
    while (mask) {
        n += (unsigned)(mask & 1U);
        mask = (uint8_t)(mask >> 1);
    }
    return n;
}

int iwm_caps_derive(struct iwm_caps *c, uint8_t mq_rx, uint32_t fw_phy_config,
                    const uint8_t *phy_sku, uint16_t phy_sku_len,
                    const uint8_t *regulatory, uint16_t regulatory_len)
{
    uint8_t tx, rx, nvm_tx = 0, nvm_rx = 0;
    unsigned i;
    if (!c)
        return IWM_EINVAL;
    c->valid = 0;
    c->mq_rx = (uint8_t)(mq_rx ? 1U : 0U);
    c->tx_chains = 0;
    c->rx_chains = 0;
    c->ht = 0;
    c->vht = 0;
    c->vht160 = 0;
    c->mimo_off = 0;
    c->nvm_phy = 0;
    c->nvm_reg = 0;
    c->fw_phy = fw_phy_config;
    c->radio_cfg = 0;
    c->sku = 0;

    /* Linux starts from the firmware chains (fw->valid_tx_ant, bits 19:16 of
     * the PHY_SKU TLV; RX bits 23:20) and masks them with the NVM ones when
     * the NVM states any. */
    tx = (uint8_t)((fw_phy_config >> 16) & 0xfUL);
    rx = (uint8_t)((fw_phy_config >> 20) & 0xfUL);

    if (phy_sku && phy_sku_len >= IWM_CAPS_PHY_SKU_MIN) {
        c->radio_cfg = iwm_get_le32(phy_sku);
        c->sku = iwm_get_le32(phy_sku + 4);
        nvm_tx = (uint8_t)((c->radio_cfg >> IWM_CAPS_RADIO_TX_SHIFT) & 0xfUL);
        nvm_rx = (uint8_t)((c->radio_cfg >> IWM_CAPS_RADIO_RX_SHIFT) & 0xfUL);
        c->nvm_phy = 1;
        c->ht = (uint8_t)((c->sku & IWM_CAPS_SKU_11N) ? 1U : 0U);
        c->mimo_off = (uint8_t)((c->sku & IWM_CAPS_SKU_MIMO_OFF) ? 1U : 0U);
        /* Linux: VHT needs both the 11n and 11ac SKU bits and the band. */
        c->vht = (uint8_t)((c->ht && (c->sku & IWM_CAPS_SKU_11AC) &&
                            (c->sku & IWM_CAPS_SKU_BAND_52)) ? 1U : 0U);
    }
    if (nvm_tx)
        tx = (uint8_t)(tx & nvm_tx);
    if (nvm_rx)
        rx = (uint8_t)(rx & nvm_rx);
    c->tx_chains = tx;
    c->rx_chains = rx;

    /* Linux iwl_init_channel_map(): vht160_supported is set when any 5 GHz
     * channel flag carries NVM_CHANNEL_160MHZ. */
    if (regulatory && regulatory_len >= 2U * IWM_CAPS_NCH_TOTAL) {
        c->nvm_reg = 1;
        for (i = IWM_CAPS_NCH_24; i < IWM_CAPS_NCH_TOTAL; ++i)
            if (iwm_get_le16(regulatory + 2U * i) & IWM_CAPS_CH_160MHZ)
                c->vht160 = 1;
    }

    if (!c->nvm_phy || !c->nvm_reg || !c->tx_chains || !c->rx_chains)
        return IWM_EFORMAT;
    c->valid = 1;
    return IWM_OK;
}

unsigned iwm_caps_build_ht(const struct iwm_caps *c, uint8_t *out)
{
    unsigned tx, rx, i;
    uint16_t cap;
    uint16_t rate;
    uint8_t tx_params;
    if (!c || !out || !c->valid || !c->ht)
        return 0;
    tx = iwm_caps_chain_count(c->tx_chains);
    rx = iwm_caps_chain_count(c->rx_chains);
    if (c->mimo_off)
        rx = 1;                 /* Linux: rx_chains = 1, tx_chains unchanged */

    cap = (uint16_t)(HT_CAP_DSSSCCK40 | HT_CAP_RX_STBC_1 | HT_CAP_LDPC |
                     HT_CAP_SGI_20 | HT_CAP_WIDTH_20_40 | HT_CAP_SGI_40);
    if (tx > 1U)
        cap = (uint16_t)(cap | HT_CAP_TX_STBC);
    if (c->mq_rx)
        cap = (uint16_t)(cap | HT_CAP_MAX_AMSDU);
    /* SM power save is mac80211 policy.  The capture shows dynamic on this
     * two-chain card; with one receive chain the field has nothing to
     * save, so it is announced as disabled. */
    cap = (uint16_t)(cap | ((rx > 1U ? HT_SMPS_DYNAMIC : HT_SMPS_DISABLED)
                            << HT_CAP_SMPS_SHIFT));

    for (i = 0; i < IWM_CAPS_HT_LEN; ++i)
        out[i] = 0;
    out[0] = 45;
    out[1] = 26;
    put16(out + 2, cap);
    out[4] = (uint8_t)(HT_AMPDU_FACTOR_64K | (HT_AMPDU_DENSITY_4 << 2));
    out[5] = 0xff;                          /* RX MCS 0-7 */
    if (rx >= 2U)
        out[6] = 0xff;                      /* MCS 8-15 */
    if (rx >= 3U)
        out[7] = 0xff;                      /* MCS 16-23 */
    rate = (uint16_t)(HT_RATE_40_PER_NSS * rx);
    put16(out + 15, rate);                  /* highest RX rate */
    tx_params = 0x01;                       /* TX MCS set defined */
    if (tx != rx)
        tx_params = (uint8_t)(tx_params | 0x02U | ((tx - 1U) << 2));
    out[17] = tx_params;
    return IWM_CAPS_HT_LEN;
}

unsigned iwm_caps_build_vht(const struct iwm_caps *c, uint8_t *out)
{
    unsigned tx, rx, i;
    uint32_t cap;
    uint16_t map;
    if (!c || !out || !c->valid || !c->vht)
        return 0;
    tx = iwm_caps_chain_count(c->tx_chains);
    rx = iwm_caps_chain_count(c->rx_chains);
    if (c->mimo_off) {                      /* Linux: both counts become 1 */
        tx = 1;
        rx = 1;
    }

    cap = VHT_CAP_SGI_80 | VHT_CAP_RXSTBC_1 | VHT_CAP_SU_BFEE |
          VHT_CAP_BFEE_STS_3 | VHT_CAP_AMPDU_1024K | VHT_CAP_MU_BFEE |
          VHT_CAP_RXLDPC;
    if (c->vht160)
        cap |= VHT_CAP_160MHZ | VHT_CAP_SGI_160;
    cap |= c->mq_rx ? VHT_CAP_MPDU_11454 : VHT_CAP_MPDU_3895;
    if (tx > 1U)
        cap |= VHT_CAP_TXSTBC;
    else
        cap |= VHT_CAP_TX_ANT_PAT;
    map = VHT_MCS_MAP_2SS;
    if (rx == 1U) {
        cap |= VHT_CAP_RX_ANT_PAT;
        map = VHT_MCS_MAP_1SS;
    }

    for (i = 0; i < IWM_CAPS_VHT_LEN; ++i)
        out[i] = 0;
    out[0] = 191;
    out[1] = 12;
    put32(out + 2, cap);
    put16(out + 6, map);                    /* RX MCS map */
    put16(out + 8, 0);                      /* RX highest rate: not stated */
    put16(out + 10, map);                   /* TX MCS map equals RX */
    put16(out + 12, VHT_EXT_NSS_BW);        /* TX highest: ext NSS BW capable */
    return IWM_CAPS_VHT_LEN;
}

unsigned iwm_caps_max_width(const struct iwm_caps *c)
{
    if (!c || !c->valid)
        return 0;
    if (!c->ht)
        return 20U;
    if (!c->vht)
        return 40U;
    return c->vht160 ? 160U : 80U;
}

unsigned iwm_caps_tx_streams(const struct iwm_caps *c)
{
    unsigned n;
    if (!c || !c->valid)
        return 0;
    n = c->mimo_off ? 1U : iwm_caps_chain_count(c->tx_chains);
    if (n > 2U)
        n = 2U;
    return n ? n : 1U;
}

/* Appends s to the buffer at *o (which has room: the longest name is 31). */
static char *put_str(char *o, const char *s)
{
    while (*s)
        *o++ = *s++;
    return o;
}

unsigned iwm_silicon_decode(struct iwm_silicon *s, uint32_t hw_rev,
                            uint32_t rf_id, uint16_t subsystem)
{
    unsigned w = 0;
    const char *mac = 0;
    char step = 'a';
    int jf;
    char *o;
    if (!s)
        return 0;
    s->hw_rev = hw_rev;
    s->rf_id = rf_id;
    s->subsystem = subsystem;
    s->mac_type = (uint16_t)((hw_rev >> 4) & 0xfffUL);
    s->mac_step = (uint8_t)(hw_rev & 0xfUL);
    s->rf_type = (uint16_t)((rf_id >> 12) & 0xfffUL);
    s->rf_step = (uint8_t)((rf_id >> 8) & 0xfUL);
    s->rf_dash = (uint8_t)((rf_id >> 4) & 0xfUL);
    s->rf_flavor = (uint8_t)(rf_id & 0xfUL);
    s->cdb = (uint8_t)((rf_id >> 28) & 1UL);
    s->sub_rf_id = (uint8_t)((subsystem >> 4) & 0xfU);
    s->bw_limited = (uint8_t)((subsystem >> 9) & 1U);
    s->model = "unknown";
    s->fw_pre[0] = 0;

    /* Linux iwl_drv_get_fwname_pre() for the 9000-family MACs. */
    switch (s->mac_type) {
    case IWM_MAC_TYPE_PU:  mac = "9000-pu"; step = 'b'; break;
    case IWM_MAC_TYPE_TH:  mac = "9260-th"; step = 'b'; break;
    case IWM_MAC_TYPE_QU:  mac = "Qu";      step = (char)('a' + (s->mac_step & 0xfU)); break;
    case IWM_MAC_TYPE_QUZ: mac = "QuZ";     step = 'a'; break;
    default: break;
    }
    jf = s->rf_type == IWM_RF_TYPE_JF1 || s->rf_type == IWM_RF_TYPE_JF2;
    if (mac && jf) {
        o = s->fw_pre;
        o = put_str(o, "iwlwifi-");
        o = put_str(o, mac);
        *o++ = '-';
        *o++ = step;
        o = put_str(o, "0-jf");
        if (s->cdb)
            *o++ = '4';
        o = put_str(o, "-b0");
        *o = 0;
    }
    /* Linux iwl_dev_info_table, JF1 and JF2 entries (the table is scanned
     * from its end, so the entries that name a subsystem RF ID win). */
    if (s->rf_type == IWM_RF_TYPE_JF1)
        s->model = s->sub_rf_id == IWM_SUBSYS_RF_ID_JF1_DIV ? "9462" : "9461";
    else if (s->rf_type == IWM_RF_TYPE_JF2)
        s->model = s->sub_rf_id == IWM_SUBSYS_RF_ID_JF ? "9560" : "9260";

    /* Linux iwl_request_firmware(): 9000-family steps B and C only. */
    if (s->mac_step != 1U && s->mac_step != 2U)
        w |= IWM_SIL_W_STEP;
    if (s->mac_type != IWM_MAC_TYPE_PU)
        w |= IWM_SIL_W_MAC;
    if (!jf)
        w |= IWM_SIL_W_RF;
    if (s->cdb)
        w |= IWM_SIL_W_CDB;
    return w;
}
