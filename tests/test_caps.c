/* SPDX-License-Identifier: GPL-2.0-only */
/* d130: HT/VHT capabilities computed from the firmware PHY_SKU TLV and the
 * NVM, checked byte for byte against the elements the driver used to replay
 * from one Linux association capture on the 9560 (device 8086:a370).
 *
 * The NVM sections below are synthetic: the capture does not contain NVM
 * bytes.  They carry the values the computation reads (chain masks 3/3, SKU
 * bits, a 160 MHz channel flag); the chain masks agree with the captured
 * firmware PHY_SKU TLV 0x00330018 (TX 3, RX 3).  The 1x1 expectations are
 * derived from the Linux source, not from a capture. */
#include "assert.h"
#include "stdio.h"
#include "string.h"
#include "iwm_assoc.h"
#include "iwm_caps.h"

#define FW_PHY_9560   0x00330018UL

/* Linux association request on the 9560 (d38 / d87 captures). */
static const uint8_t GOLD_HT[IWM_CAPS_HT_LEN] = {
    45, 26,
    0xe7, 0x19, 0x17,
    0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x2c, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00
};
static const uint8_t GOLD_VHT[IWM_CAPS_VHT_LEN] = {
    191, 12, 0xf6, 0x71, 0x90, 0x03, 0xfa, 0xff, 0x00, 0x00,
    0xfa, 0xff, 0x00, 0x20
};

static const uint8_t OWN[6] = { 0xd4, 0x3b, 0x04, 0xc3, 0x04, 0x74 };
static const uint8_t AP1[6] = { 0xf0, 0x1d, 0x2d, 0x92, 0x32, 0xe5 };

/* NVM PHY_SKU section: radio config, SKU, then padding like the real one. */
static void make_phy(uint8_t *p, uint8_t tx, uint8_t rx, uint32_t sku)
{
    uint32_t radio = ((uint32_t)tx << 24) | ((uint32_t)rx << 28) | 0x00001230UL;
    memset(p, 0, 64);
    p[0] = (uint8_t)radio;
    p[1] = (uint8_t)(radio >> 8);
    p[2] = (uint8_t)(radio >> 16);
    p[3] = (uint8_t)(radio >> 24);
    p[4] = (uint8_t)sku;
    p[5] = (uint8_t)(sku >> 8);
    p[6] = (uint8_t)(sku >> 16);
    p[7] = (uint8_t)(sku >> 24);
}

/* NVM regulatory section: 51 le16 channel flags.  2.4 GHz channels valid
 * with 40 MHz; 5 GHz channels valid, 40 and 80 MHz, and with wide160 the
 * 160 MHz flag (bit 11) on a few of them. */
static void make_reg(uint8_t *p, int wide160)
{
    unsigned i;
    memset(p, 0, 128);
    for (i = 0; i < IWM_CAPS_NCH_TOTAL; ++i) {
        uint16_t f = (uint16_t)0x0001U;
        if (i >= IWM_CAPS_NCH_24) {
            f = (uint16_t)(f | 0x0600U);                 /* 40 and 80 MHz */
            if (wide160 && (i % 4U) == 0U)
                f = (uint16_t)(f | 0x0800U);             /* 160 MHz */
        }
        p[2U * i] = (uint8_t)f;
        p[2U * i + 1U] = (uint8_t)(f >> 8);
    }
}

#define SKU_ALL  0x0000000fUL        /* 2.4 GHz, 5 GHz, 11n, 11ac */

static struct iwm_caps derive9560(uint8_t mq, uint32_t sku, uint8_t tx,
                                  uint8_t rx, int wide160, int *rc)
{
    struct iwm_caps c;
    uint8_t phy[64], reg[128];
    make_phy(phy, tx, rx, sku);
    make_reg(reg, wide160);
    *rc = iwm_caps_derive(&c, mq, FW_PHY_9560, phy, sizeof(phy), reg,
                          sizeof(reg));
    return c;
}

/* ---- d132: widths and streams the capabilities allow ---- */
static void test_limits(void)
{
    struct iwm_caps c;
    int rc;
    assert(iwm_caps_max_width(NULL) == 0 && iwm_caps_tx_streams(NULL) == 0);
    memset(&c, 0, sizeof(c));
    assert(iwm_caps_max_width(&c) == 0 && iwm_caps_tx_streams(&c) == 0);
    c = derive9560(1, SKU_ALL, 3, 3, 1, &rc);
    assert(rc == IWM_OK && iwm_caps_max_width(&c) == 160U &&
           iwm_caps_tx_streams(&c) == 2U);
    c = derive9560(1, SKU_ALL, 3, 3, 0, &rc);
    assert(iwm_caps_max_width(&c) == 80U && iwm_caps_tx_streams(&c) == 2U);
    c = derive9560(1, SKU_ALL & ~IWM_CAPS_SKU_11AC, 3, 3, 1, &rc);
    assert(iwm_caps_max_width(&c) == 40U);
    c = derive9560(1, SKU_ALL & ~IWM_CAPS_SKU_11N, 3, 3, 1, &rc);
    assert(iwm_caps_max_width(&c) == 20U);
    c = derive9560(1, SKU_ALL, 1, 1, 1, &rc);
    assert(c.tx_chains == 1 && iwm_caps_tx_streams(&c) == 1U);
    c = derive9560(1, SKU_ALL, 2, 2, 1, &rc);
    assert(c.tx_chains == 2 && iwm_caps_tx_streams(&c) == 1U);
    c = derive9560(1, SKU_ALL | IWM_CAPS_SKU_MIMO_OFF, 3, 3, 1, &rc);
    assert(c.tx_chains == 3 && iwm_caps_tx_streams(&c) == 1U);
    /* more chains than the rate table has streams for */
    c = derive9560(1, SKU_ALL, 3, 3, 1, &rc);
    c.tx_chains = 7;
    assert(iwm_caps_tx_streams(&c) == 2U);
}

/* ---- d132: silicon identification ---- */
static void test_silicon(void)
{
    struct iwm_silicon s;
    unsigned w;

    /* the a370: HW_REV 0x312 (PU MAC, step 2 = C), JF2 RF, subsystem 0x0030:
     * RF ID bits 7:4 = 3 (JF), no bandwidth limit -> Linux "9560 160MHz" with
     * the 9000-pu image.  The RF_ID value is the JF2 type (0x105) in bits
     * 23:12; its other fields are not from a capture. */
    w = iwm_silicon_decode(&s, 0x00000312UL, 0x00105000UL, 0x0030U);
    assert(w == 0 && s.mac_type == 0x31U && s.mac_step == 2U);
    assert(s.rf_type == IWM_RF_TYPE_JF2 && s.cdb == 0 && !s.bw_limited);
    assert(s.sub_rf_id == IWM_SUBSYS_RF_ID_JF);
    assert(strcmp(s.model, "9560") == 0);
    assert(strcmp(s.fw_pre, "iwlwifi-9000-pu-b0-jf-b0") == 0);

    /* JF2 RF without the JF subsystem RF ID: 9260 */
    w = iwm_silicon_decode(&s, 0x00000312UL, 0x00105000UL, 0x0010U);
    assert(w == 0 && strcmp(s.model, "9260") == 0);
    /* JF1 RF: 9461, and 9462 with the JF1_DIV subsystem RF ID (the 1x1 part) */
    w = iwm_silicon_decode(&s, 0x00000312UL, 0x00108000UL, 0x0010U);
    assert(w == 0 && strcmp(s.model, "9461") == 0);
    w = iwm_silicon_decode(&s, 0x00000312UL, 0x00108000UL, 0x00a0U);
    assert(w == 0 && strcmp(s.model, "9462") == 0 && !s.bw_limited);
    /* bandwidth-limited subsystem (bit 9) */
    w = iwm_silicon_decode(&s, 0x00000312UL, 0x00108000UL, 0x02a0U);
    assert(strcmp(s.model, "9462") == 0 && s.bw_limited);
    /* the TH MAC of the discrete 9260 */
    w = iwm_silicon_decode(&s, 0x00000321UL, 0x00105000UL, 0x0010U);
    assert(w == IWM_SIL_W_MAC && strcmp(s.fw_pre, "iwlwifi-9260-th-b0-jf-b0") == 0);

    /* steps: A and anything above C are refused by Linux */
    w = iwm_silicon_decode(&s, 0x00000310UL, 0x00105000UL, 0x0030U);
    assert(w == IWM_SIL_W_STEP && s.mac_step == 0);
    w = iwm_silicon_decode(&s, 0x00000311UL, 0x00105000UL, 0x0030U);
    assert(w == 0);                                  /* B */
    w = iwm_silicon_decode(&s, 0x00000313UL, 0x00105000UL, 0x0030U);
    assert(w == IWM_SIL_W_STEP);

    /* a Qu MAC with a JF RF takes the Qu image, step from CSR_HW_REV */
    w = iwm_silicon_decode(&s, 0x00000331UL, 0x00105000UL, 0x0030U);
    assert(w == IWM_SIL_W_MAC && strcmp(s.fw_pre, "iwlwifi-Qu-b0-jf-b0") == 0);
    w = iwm_silicon_decode(&s, 0x00000332UL, 0x00105000UL, 0x0030U);
    assert(strcmp(s.fw_pre, "iwlwifi-Qu-c0-jf-b0") == 0);
    w = iwm_silicon_decode(&s, 0x00000351UL, 0x00105000UL, 0x0030U);
    assert(strcmp(s.fw_pre, "iwlwifi-QuZ-a0-jf-b0") == 0);

    /* blank OTP (RF ID zero), an unknown RF, an unknown MAC, CDB */
    w = iwm_silicon_decode(&s, 0x00000312UL, 0, 0x0030U);
    assert(w == IWM_SIL_W_RF && s.rf_type == 0 && s.fw_pre[0] == 0 &&
           strcmp(s.model, "unknown") == 0);
    w = iwm_silicon_decode(&s, 0x00000312UL, 0x0010a000UL, 0x0030U);
    assert(w == IWM_SIL_W_RF);
    w = iwm_silicon_decode(&s, 0x00000512UL, 0x00105000UL, 0x0030U);
    assert((w & IWM_SIL_W_MAC) && s.fw_pre[0] == 0);
    w = iwm_silicon_decode(&s, 0x00000312UL, 0x10105000UL, 0x0030U);
    assert((w & IWM_SIL_W_CDB) && s.cdb == 1 &&
           strcmp(s.fw_pre, "iwlwifi-9000-pu-b0-jf4-b0") == 0);
    /* fields */
    w = iwm_silicon_decode(&s, 0x00000312UL, 0x00105a37UL, 0x0030U);
    assert(s.rf_step == 0xaU && s.rf_dash == 3U && s.rf_flavor == 7U);
    assert(iwm_silicon_decode(NULL, 0, 0, 0) == 0);
    assert(IWM_CSR_HW_RF_ID == 0x9cUL);
}

/* ---- the 9560: the computed elements equal the captured ones ---- */
static void test_9560(void)
{
    struct iwm_caps c;
    uint8_t ht[IWM_CAPS_HT_LEN], vht[IWM_CAPS_VHT_LEN];
    int rc;
    c = derive9560(1, SKU_ALL, 3, 3, 1, &rc);
    assert(rc == IWM_OK && c.valid && c.nvm_phy && c.nvm_reg);
    assert(c.tx_chains == 3 && c.rx_chains == 3);
    assert(c.ht && c.vht && c.vht160 && !c.mimo_off && c.mq_rx);
    assert(iwm_caps_build_ht(&c, ht) == IWM_CAPS_HT_LEN);
    assert(memcmp(ht, GOLD_HT, IWM_CAPS_HT_LEN) == 0);
    assert(iwm_caps_build_vht(&c, vht) == IWM_CAPS_VHT_LEN);
    assert(memcmp(vht, GOLD_VHT, IWM_CAPS_VHT_LEN) == 0);
    /* the fixed elements the driver falls back to are the same bytes */
#if IWM_ASSOC_HT_LINUX
    assert(memcmp(iwm_assoc_fixed_ht(), GOLD_HT, IWM_CAPS_HT_LEN) == 0);
#endif
    assert(memcmp(iwm_assoc_fixed_vht(), GOLD_VHT, IWM_CAPS_VHT_LEN) == 0);
    /* the words Linux logged */
    assert(iwm_get_le16(ht + 2) == 0x19e7U);
    assert(iwm_get_le32(vht + 2) == 0x039071f6UL);
    /* NVM chain masks are ANDed with the firmware ones: a card whose NVM
     * allows only A and B keeps both even if a fourth bit is stated. */
    c = derive9560(1, SKU_ALL, 7, 7, 1, &rc);
    assert(rc == IWM_OK && c.tx_chains == 3 && c.rx_chains == 3);
    assert(iwm_caps_build_ht(&c, ht) == IWM_CAPS_HT_LEN &&
           memcmp(ht, GOLD_HT, IWM_CAPS_HT_LEN) == 0);
    /* an NVM that states no chains leaves the firmware's */
    c = derive9560(1, SKU_ALL, 0, 0, 1, &rc);
    assert(rc == IWM_OK && c.tx_chains == 3 && c.rx_chains == 3);
}

/* ---- inputs that change the output ---- */
static void test_variants(void)
{
    struct iwm_caps c;
    uint8_t ht[IWM_CAPS_HT_LEN], vht[IWM_CAPS_VHT_LEN];
    int rc;

    /* no 160 MHz channel flag: both 160 MHz bits clear, nothing else moves */
    c = derive9560(1, SKU_ALL, 3, 3, 0, &rc);
    assert(rc == IWM_OK && !c.vht160);
    assert(iwm_caps_build_vht(&c, vht) == IWM_CAPS_VHT_LEN);
    assert(iwm_get_le32(vht + 2) == (0x039071f6UL & ~0x44UL));
    assert(memcmp(vht + 6, GOLD_VHT + 6, 8) == 0);

    /* firmware chains differ per direction: TX bits 19:16, RX bits 23:20 */
    {
        uint8_t phy[64], reg[128];
        make_phy(phy, 3, 3, SKU_ALL);
        make_reg(reg, 1);
        rc = iwm_caps_derive(&c, 1, 0x00130018UL, phy, sizeof(phy), reg,
                             sizeof(reg));
        assert(rc == IWM_OK && c.tx_chains == 3 && c.rx_chains == 1);
        assert(iwm_caps_build_ht(&c, ht) == IWM_CAPS_HT_LEN);
        assert(iwm_get_le16(ht + 2) == 0x19efU);    /* TX STBC, SMPS off */
        assert(ht[6] == 0x00 && iwm_get_le16(ht + 15) == 150U);
        assert(ht[17] == (0x01 | 0x02 | (1 << 2)));
        rc = iwm_caps_derive(&c, 1, 0x00310018UL, phy, sizeof(phy), reg,
                             sizeof(reg));
        assert(rc == IWM_OK && c.tx_chains == 1 && c.rx_chains == 3);
        assert(iwm_caps_build_ht(&c, ht) == IWM_CAPS_HT_LEN);
        assert(iwm_get_le16(ht + 2) == 0x1963U + 4U);   /* no TX STBC */
        assert(ht[6] == 0xff && iwm_get_le16(ht + 15) == 300U);
        assert(ht[17] == (0x01 | 0x02));
    }

    /* a 160 MHz flag on a 2.4 GHz channel entry does not count */
    {
        uint8_t phy[64], reg[128];
        make_phy(phy, 3, 3, SKU_ALL);
        make_reg(reg, 0);
        reg[2 * 3 + 1] = (uint8_t)(reg[2 * 3 + 1] | 0x08U);
        rc = iwm_caps_derive(&c, 1, FW_PHY_9560, phy, sizeof(phy), reg,
                             sizeof(reg));
        assert(rc == IWM_OK && !c.vht160);
        /* the last 5 GHz entry (index 50) does */
        make_reg(reg, 0);
        reg[2 * 50 + 1] = (uint8_t)(reg[2 * 50 + 1] | 0x08U);
        rc = iwm_caps_derive(&c, 1, FW_PHY_9560, phy, sizeof(phy), reg,
                             sizeof(reg));
        assert(rc == IWM_OK && c.vht160);
    }

    /* no multi-queue RX: MPDU 3895 and no A-MSDU 7935 */
    c = derive9560(0, SKU_ALL, 3, 3, 1, &rc);
    assert(rc == IWM_OK && !c.mq_rx);
    assert(iwm_caps_build_vht(&c, vht) == IWM_CAPS_VHT_LEN);
    assert(iwm_get_le32(vht + 2) == (0x039071f6UL & ~0x2UL));
    assert(iwm_caps_build_ht(&c, ht) == IWM_CAPS_HT_LEN);
    assert(iwm_get_le16(ht + 2) == (0x19e7U & ~0x0800U));

    /* 1x1 (NVM masks A only): Linux sets both antenna-pattern bits instead of
     * TX STBC, marks stream 2 unsupported, keeps 150 Mb/s and MCS 0-7 */
    c = derive9560(1, SKU_ALL, 1, 1, 1, &rc);
    assert(rc == IWM_OK && c.tx_chains == 1 && c.rx_chains == 1);
    assert(iwm_caps_build_vht(&c, vht) == IWM_CAPS_VHT_LEN);
    assert(iwm_get_le32(vht + 2) == 0x33907176UL);
    assert(iwm_get_le16(vht + 6) == 0xfffeU && iwm_get_le16(vht + 10) == 0xfffeU);
    assert(iwm_get_le16(vht + 8) == 0 && iwm_get_le16(vht + 12) == 0x2000U);
    assert(iwm_caps_build_ht(&c, ht) == IWM_CAPS_HT_LEN);
    assert(iwm_get_le16(ht + 2) == 0x196fU);        /* no TX STBC, SMPS off */
    assert(ht[4] == 0x17 && ht[5] == 0xff && ht[6] == 0x00);
    assert(iwm_get_le16(ht + 15) == 150U && ht[17] == 0x01);

    /* SKU with MIMO disabled on a two-chain card: VHT counts both as 1; HT
     * keeps tx 2 (TX STBC, TX/RX streams differ) with one RX stream */
    c = derive9560(1, SKU_ALL | IWM_CAPS_SKU_MIMO_OFF, 3, 3, 1, &rc);
    assert(rc == IWM_OK && c.mimo_off);
    assert(iwm_caps_build_vht(&c, vht) == IWM_CAPS_VHT_LEN);
    assert(iwm_get_le32(vht + 2) == 0x33907176UL);
    assert(iwm_caps_build_ht(&c, ht) == IWM_CAPS_HT_LEN);
    assert(iwm_get_le16(ht + 2) == (0x196fU | 0x0080U));
    assert(ht[6] == 0x00 && iwm_get_le16(ht + 15) == 150U);
    assert(ht[17] == (0x01 | 0x02 | (1 << 2)));

    /* 3 receive chains: third MCS byte and 450 Mb/s */
    c = derive9560(1, SKU_ALL, 7, 7, 1, &rc);
    {
        struct iwm_caps d = c;
        d.tx_chains = 7;
        d.rx_chains = 7;
        assert(iwm_caps_build_ht(&d, ht) == IWM_CAPS_HT_LEN);
        assert(ht[5] == 0xff && ht[6] == 0xff && ht[7] == 0xff);
        assert(iwm_get_le16(ht + 15) == 450U && ht[17] == 0x01);
    }
}

/* ---- SKU bits and unusable inputs ---- */
static void test_sku_and_failures(void)
{
    struct iwm_caps c;
    uint8_t phy[64], reg[128], ht[IWM_CAPS_HT_LEN], vht[IWM_CAPS_VHT_LEN];
    int rc;

    c = derive9560(1, SKU_ALL & ~IWM_CAPS_SKU_11AC, 3, 3, 1, &rc);
    assert(rc == IWM_OK && c.ht && !c.vht);
    assert(iwm_caps_build_ht(&c, ht) == IWM_CAPS_HT_LEN);
    assert(iwm_caps_build_vht(&c, vht) == 0);

    c = derive9560(1, SKU_ALL & ~IWM_CAPS_SKU_11N, 3, 3, 1, &rc);
    assert(rc == IWM_OK && !c.ht && !c.vht);          /* ac needs n */
    assert(iwm_caps_build_ht(&c, ht) == 0 && iwm_caps_build_vht(&c, vht) == 0);

    c = derive9560(1, SKU_ALL & ~IWM_CAPS_SKU_BAND_52, 3, 3, 1, &rc);
    assert(rc == IWM_OK && c.ht && !c.vht);           /* ac needs 5 GHz */

    make_phy(phy, 3, 3, SKU_ALL);
    make_reg(reg, 1);
    /* PHY_SKU section absent or short: not valid, builders write nothing */
    rc = iwm_caps_derive(&c, 1, FW_PHY_9560, NULL, 0, reg, sizeof(reg));
    assert(rc == IWM_EFORMAT && !c.valid && !c.nvm_phy && c.nvm_reg);
    assert(iwm_caps_build_ht(&c, ht) == 0 && iwm_caps_build_vht(&c, vht) == 0);
    rc = iwm_caps_derive(&c, 1, FW_PHY_9560, phy, 7, reg, sizeof(reg));
    assert(rc == IWM_EFORMAT && !c.valid);
    /* regulatory section absent or shorter than 51 channels */
    rc = iwm_caps_derive(&c, 1, FW_PHY_9560, phy, sizeof(phy), NULL, 0);
    assert(rc == IWM_EFORMAT && !c.valid && c.nvm_phy && !c.nvm_reg);
    rc = iwm_caps_derive(&c, 1, FW_PHY_9560, phy, sizeof(phy), reg, 101);
    assert(rc == IWM_EFORMAT && !c.valid);
    rc = iwm_caps_derive(&c, 1, FW_PHY_9560, phy, sizeof(phy), reg, 102);
    assert(rc == IWM_OK && c.valid);
    /* no firmware PHY_SKU TLV: no chain left */
    rc = iwm_caps_derive(&c, 1, 0, phy, sizeof(phy), reg, sizeof(reg));
    assert(rc == IWM_EFORMAT && !c.valid && c.tx_chains == 0);
    /* NVM and firmware share no chain */
    make_phy(phy, 4, 4, SKU_ALL);
    rc = iwm_caps_derive(&c, 1, FW_PHY_9560, phy, sizeof(phy), reg, sizeof(reg));
    assert(rc == IWM_EFORMAT && !c.valid);
    assert(iwm_caps_derive(NULL, 1, FW_PHY_9560, phy, sizeof(phy), reg,
                           sizeof(reg)) == IWM_EINVAL);
    assert(iwm_caps_build_ht(NULL, ht) == 0 && iwm_caps_build_vht(&c, NULL) == 0);
    assert(iwm_caps_chain_count(0) == 0 && iwm_caps_chain_count(3) == 2 &&
           iwm_caps_chain_count(7) == 3 && iwm_caps_chain_count(0xf) == 4);
}

/* ---- the association request ---- */
struct mock { int unused; };
static int m_tx(void *c, const uint8_t *f, uint16_t n)
{
    (void)c; (void)f; (void)n;
    return IWM_OK;
}
static const struct iwm_assoc_ops ops = { 0, m_tx, 0, 0 };

static struct iwm_scan_result make_bss(int five, int ht, int vht)
{
    struct iwm_scan_result r;
    memset(&r, 0, sizeof(r));
    memcpy(r.bssid, AP1, 6);
    r.ssid_length = 3;
    memcpy(r.ssid, "lab", 3);
    r.rssi_dbm = -50;
    r.infrastructure_mode = IWM_INFRASTRUCTURE_BSS;
    r.network_type = (uint8_t)(five ? IWM_NETWORK_TYPE_OFDM5 :
                                      IWM_NETWORK_TYPE_OFDM24);
    r.ds_config_khz = five ? 5180000UL : 2412000UL;
    r.ie_length = 12;
    r.ies[10] = 0x21;
    r.ies[11] = 0x04;
    r.ht = (uint8_t)ht;
    r.vht = (uint8_t)vht;
    return r;
}

/* Builds the association request; returns its length, frame copied to out. */
static uint16_t request(const struct iwm_caps *caps, const struct iwm_scan_result *bss,
                        int beacon_prot, uint8_t *out)
{
    struct iwm_adapter a;
    struct iwm_assoc as;
    struct mock m;
    uint16_t n;
    iwm_adapter_init(&a, NULL, NULL);
    assert(iwm_adapter_set_mac(&a, OWN) == IWM_OK);
    iwm_assoc_init(&as, &a, &ops, &m);
    as.ht = 1;
    as.beacon_prot = (uint8_t)beacon_prot;
    as.caps = caps;
    assert(iwm_assoc_start(&as, bss, (const uint8_t *)"lab", 3, 0) == IWM_OK);
    n = iwm_assoc_build_assoc_req(&as);
    memcpy(out, as.frame, n);
    return n;
}

static void test_assoc_request(void)
{
    struct iwm_caps c9560, c1x1, no11ac, no11n, bad;
    struct iwm_scan_result b5 = make_bss(1, 1, 1);
    struct iwm_scan_result b24 = make_bss(0, 1, 0);
    uint8_t legacy[IWM_ASSOC_FRAME_MAX], comp[IWM_ASSOC_FRAME_MAX];
    uint16_t nl, nc;
    int rc, prot;
    c9560 = derive9560(1, SKU_ALL, 3, 3, 1, &rc);
    assert(rc == IWM_OK);
    c1x1 = derive9560(1, SKU_ALL, 1, 1, 1, &rc);
    assert(rc == IWM_OK);
    no11ac = derive9560(1, SKU_ALL & ~IWM_CAPS_SKU_11AC, 3, 3, 1, &rc);
    no11n = derive9560(1, SKU_ALL & ~IWM_CAPS_SKU_11N, 3, 3, 1, &rc);
    bad = derive9560(1, SKU_ALL, 3, 3, 1, &rc);
    bad.valid = 0;

    for (prot = 0; prot <= 1; ++prot) {
        /* The 9560: the request is identical byte for byte, on 5 GHz with the
         * VHT element and on 2.4 GHz without it, with and without beacon
         * protection. */
        nl = request(NULL, &b5, prot, legacy);
        nc = request(&c9560, &b5, prot, comp);
        assert(nl == nc && memcmp(legacy, comp, nl) == 0);
        assert(nl > 24U + IWM_CAPS_HT_LEN + IWM_CAPS_VHT_LEN);
        nl = request(NULL, &b24, prot, legacy);
        nc = request(&c9560, &b24, prot, comp);
        assert(nl == nc && memcmp(legacy, comp, nl) == 0);
        /* a computation that is not valid leaves the fixed elements */
        nl = request(NULL, &b5, prot, legacy);
        nc = request(&bad, &b5, prot, comp);
        assert(nl == nc && memcmp(legacy, comp, nl) == 0);

        /* 1x1: same length, only the capability bytes differ */
        nl = request(NULL, &b5, prot, legacy);
        nc = request(&c1x1, &b5, prot, comp);
        assert(nl == nc && memcmp(legacy, comp, nl) != 0);
        {
            unsigned i, diff = 0;
            for (i = 0; i < nl; ++i)
                if (legacy[i] != comp[i])
                    ++diff;
            assert(diff > 0U && diff < 20U);
        }

        /* SKU without 11ac: the VHT element is dropped, HT stays */
        nl = request(NULL, &b5, prot, legacy);
        nc = request(&no11ac, &b5, prot, comp);
        assert(nc + IWM_CAPS_VHT_LEN == nl);
        assert(memcmp(legacy, comp, nc) == 0);
        /* SKU without 11n: neither element (the extended capabilities
         * element of the beacon-protection case stays) */
        nc = request(&no11n, &b5, prot, comp);
        assert(nc < nl - IWM_CAPS_VHT_LEN);
    }
}

int main(void)
{
    test_limits();
    test_silicon();
    test_9560();
    test_variants();
    test_sku_and_failures();
    test_assoc_request();
    puts("test_caps: all tests passed");
    return 0;
}
