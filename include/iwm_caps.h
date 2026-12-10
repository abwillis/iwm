/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef IWM_CAPS_H
#define IWM_CAPS_H
#include "iwm_types.h"

/* Device HT and VHT capabilities computed from the firmware PHY_SKU TLV and
 * the NVM sections read by the INIT image, instead of replaying the bytes of
 * one Linux association capture.
 *
 * Reference: Linux iwl_parse_nvm_data() / iwl_init_ht_hw_capab() /
 * iwl_init_vht_hw_capab() (iwl-nvm-parse.c, iwl-nvm-utils.c) with the
 * cfg/rf-jf.c constants (STBC, LDPC, MU-MIMO beamformee, HT40 in both bands)
 * and the 9000-family extended NVM layout (nvm_type IWL_NVM_EXT).
 *
 * Only the device part is computed.  What mac80211 adds per association
 * (SM power-save mode, restricting beamformee bits to what the AP offers,
 * limiting 160 MHz by the connection bandwidth) is not modelled; the element
 * built here is what the Linux capture contains for this card. */

/* NVM section numbers (Linux enum iwl_nvm_section_type). */
#define IWM_NVM_SEC_REGULATORY   10U
#define IWM_NVM_SEC_PHY_SKU      12U

/* Bytes written by the builders: the complete element, header included. */
#define IWM_CAPS_HT_LEN          28U
#define IWM_CAPS_VHT_LEN         14U

/* PHY_SKU section: le32 radio config at byte 0, le32 SKU at byte 4. */
#define IWM_CAPS_PHY_SKU_MIN     8U
/* Radio config, extended NVM: TX chain mask bits 27:24, RX bits 31:28. */
#define IWM_CAPS_RADIO_TX_SHIFT  24U
#define IWM_CAPS_RADIO_RX_SHIFT  28U
/* SKU bits (Linux enum nvm_sku_bits). */
#define IWM_CAPS_SKU_BAND_24     0x00000001UL
#define IWM_CAPS_SKU_BAND_52     0x00000002UL
#define IWM_CAPS_SKU_11N         0x00000004UL
#define IWM_CAPS_SKU_11AC        0x00000008UL
#define IWM_CAPS_SKU_MIMO_OFF    0x00000020UL
/* Regulatory section: le16 channel flags from byte 0, 14 channels of
 * 2.4 GHz followed by 37 of 5 GHz (Linux IWL_NVM_NUM_CHANNELS_EXT = 51). */
#define IWM_CAPS_NCH_24          14U
#define IWM_CAPS_NCH_TOTAL       51U
#define IWM_CAPS_CH_160MHZ       0x0800U

struct iwm_caps {
    /* 1: derived from firmware and NVM; 0: the caller keeps its fixed
     * elements. */
    uint8_t valid;
    uint8_t mq_rx;          /* multi-queue RX: A-MSDU 7935 / MPDU 11454 */
    uint8_t tx_chains;      /* bit mask, A = 1, B = 2 */
    uint8_t rx_chains;
    uint8_t ht;             /* SKU enables 802.11n */
    uint8_t vht;            /* SKU enables 802.11ac and the 5 GHz band */
    uint8_t vht160;         /* a 5 GHz channel flag allows 160 MHz */
    uint8_t mimo_off;       /* SKU disables MIMO */
    uint8_t nvm_phy;        /* PHY_SKU section was usable */
    uint8_t nvm_reg;        /* regulatory section was usable */
    uint32_t fw_phy;        /* firmware PHY_SKU TLV */
    uint32_t radio_cfg;     /* NVM PHY_SKU, 0 when absent */
    uint32_t sku;           /* NVM PHY_SKU, 0 when absent */
};

/* Number of bits set in a chain mask. */
unsigned iwm_caps_chain_count(uint8_t mask);

/* Fills *c.  phy_sku and regulatory are NVM sections 12 and 10 (NULL or short
 * when absent).  Returns IWM_OK with c->valid = 1, or IWM_EFORMAT with
 * c->valid = 0 when a section is unusable or no chain remains; the other
 * fields still report what was read so the caller can log them. */
int iwm_caps_derive(struct iwm_caps *c, uint8_t mq_rx, uint32_t fw_phy_config,
                    const uint8_t *phy_sku, uint16_t phy_sku_len,
                    const uint8_t *regulatory, uint16_t regulatory_len);

/* Writes the HT capabilities element (id 45, 26 bytes of body) to out and
 * returns IWM_CAPS_HT_LEN, or 0 when c is not valid or HT is disabled. */
unsigned iwm_caps_build_ht(const struct iwm_caps *c, uint8_t *out);

/* Writes the VHT capabilities element (id 191, 12 bytes of body) to out and
 * returns IWM_CAPS_VHT_LEN, or 0 when c is not valid or VHT is disabled. */
unsigned iwm_caps_build_vht(const struct iwm_caps *c, uint8_t *out);

/* d132: widest channel (20, 40, 80, 160 MHz) the card's own capabilities
 * allow: 160 with a 160 MHz channel flag, 80 with 802.11ac, 40 with 802.11n,
 * 20 otherwise.  0 when c is not valid (no limit from the capabilities). */
unsigned iwm_caps_max_width(const struct iwm_caps *c);

/* d132: spatial streams the transmitter can send: the number of transmit
 * chains, 1 when the SKU disables MIMO, at most 2 (the rate table has no
 * three-stream entries).  0 when c is not valid (no limit). */
unsigned iwm_caps_tx_streams(const struct iwm_caps *c);

/* ---- d132: silicon identification ----------------------------------------
 * Linux iwlwifi chooses the firmware file and the device configuration from
 * CSR_HW_REV (MAC type, step), CSR_HW_RF_ID (RF type, step, CDB) and the PCI
 * subsystem ID (RF ID bits 7:4, bandwidth-limit bit 9): pcie/drv.c
 * iwl_pci_find_dev_info() and drv.c iwl_drv_get_fwname_pre().  This decodes
 * the same fields for the log and names what Linux would pick; nothing here
 * changes how the driver behaves. */
#define IWM_CSR_HW_RF_ID         0x09cUL

#define IWM_MAC_TYPE_PU          0x31U
#define IWM_MAC_TYPE_TH          0x32U
#define IWM_MAC_TYPE_QU          0x33U
#define IWM_MAC_TYPE_QUZ         0x35U
#define IWM_RF_TYPE_JF2          0x105U
#define IWM_RF_TYPE_JF1          0x108U
#define IWM_SUBSYS_RF_ID_JF      0x3U
#define IWM_SUBSYS_RF_ID_JF1_DIV 0xaU

/* Warning bits returned by iwm_silicon_decode(). */
#define IWM_SIL_W_STEP           0x01U  /* MAC step is not B or C: Linux refuses */
#define IWM_SIL_W_MAC            0x02U  /* not the PU MAC the driver's image fits */
#define IWM_SIL_W_RF             0x04U  /* RF type is not JF1/JF2 (0: blank OTP) */
#define IWM_SIL_W_CDB            0x08U  /* CDB RF: not a 9000-family JF part */

struct iwm_silicon {
    uint32_t hw_rev;
    uint32_t rf_id;
    uint16_t subsystem;
    uint16_t mac_type;      /* CSR_HW_REV_TYPE: bits 15:4 */
    uint8_t mac_step;       /* CSR_HW_REV bits 3:0 (0 = A, 1 = B, 2 = C) */
    uint16_t rf_type;       /* CSR_HW_RFID_TYPE: bits 23:12 */
    uint8_t rf_step;        /* bits 11:8 */
    uint8_t rf_dash;        /* bits 7:4 */
    uint8_t rf_flavor;      /* bits 3:0 */
    uint8_t cdb;            /* bit 28 */
    uint8_t sub_rf_id;      /* subsystem bits 7:4 */
    uint8_t bw_limited;     /* subsystem bit 9 */
    const char *model;      /* "9461" "9462" "9260" "9560" or "unknown" */
    char fw_pre[40];        /* Linux firmware name up to the API number, or "" */
};

/* Fills *s and returns the IWM_SIL_W_* bits that apply. */
unsigned iwm_silicon_decode(struct iwm_silicon *s, uint32_t hw_rev,
                            uint32_t rf_id, uint16_t subsystem);

#endif

