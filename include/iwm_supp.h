/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef IWM_SUPP_H
#define IWM_SUPP_H

/* d111: the driver's own WPA2-PSK supplicant (the "internal WPA" option).
 *
 * The alternative to WPA_SUPPLICANT.EXE for the common case: RSN (WPA2),
 * AKM PSK (00-0f-ac:2), CCMP pairwise and CCMP group, EAPOL-Key descriptor
 * version 2 (HMAC-SHA1-128 MIC, AES key wrap).  d115: also AKM SAE
 * (00-0f-ac:8, WPA3-Personal; the PMK comes from iwm_sae.c): descriptor
 * version 0, PTK by KDF-SHA-256, MIC AES-128-CMAC, key data AES key wrap, and
 * the IGTK key data element of a management-frame-protection association is
 * parsed (not installed here).  This is what the firmware
 * key path supports (ADD_STA_KEY with CCM only, iwm_sta_key_build()); WPA1,
 * TKIP, 802.1X/EAP, SHA-256 AKMs, SAE and management frame protection stay
 * with WPA_SUPPLICANT.EXE (or are not supported by the driver at all).
 *
 * The PMK is computed in ring 3 (SSIDCONNECT runs PBKDF2-SHA1, 4096
 * iterations) and handed over bound to its SSID; the driver never sees the
 * passphrase.  Handles the 4-way handshake (messages 1-4), retransmitted
 * message 3 (answered, keys not installed again), PTK rekeying and the group
 * key handshake (GTK rekeying).  OS independent: the OS layer feeds received
 * EAPOL bodies to iwm_supp_rx() and carries out the actions it returns. */

#include "iwm_types.h"

#define IWM_SUPP_IE_MAX       64U     /* our RSN element (assoc request) */
#define IWM_SUPP_EAPOL_HDR    99U     /* EAPOL header + key descriptor */
#define IWM_SUPP_TX_MAX       (IWM_SUPP_EAPOL_HDR + IWM_SUPP_IE_MAX)
#define IWM_SUPP_KD_MAX       256U    /* encrypted key data accepted */
#define IWM_SUPP_CM_MAX       (IWM_SUPP_EAPOL_HDR + IWM_SUPP_KD_MAX + 8U)
#define IWM_SUPP_EAPOL_VERSION 1U     /* as wpa_supplicant's default */

/* states */
#define IWM_SUPP_OFF          0U      /* not on this association */
#define IWM_SUPP_WAIT_M1      1U
#define IWM_SUPP_WAIT_M3      2U
#define IWM_SUPP_DONE         3U      /* PTK and GTK delivered */
#define IWM_SUPP_FAILED       4U

/* iwm_supp_rx() action bits */
#define IWM_SUPP_ACT_TX       0x01U   /* send tx[0..tx_len) as EAPOL (888e) */
#define IWM_SUPP_ACT_PTK      0x02U   /* install tk[] as the pairwise key */
#define IWM_SUPP_ACT_GTK      0x04U   /* install gtk[] with gtk_idx */
#define IWM_SUPP_ACT_FAIL     0x08U   /* handshake failed: see last_err */
#define IWM_SUPP_ACT_IGTK     0x10U   /* d115: igtk[], igtk_id, igtk_ipn[] */
#define IWM_SUPP_ACT_BIGTK    0x20U   /* beacon protection key, id 6/7 */

/* last_err values (also reported through the status OID) */
#define IWM_SUPP_E_NONE        0U
#define IWM_SUPP_E_NOPMK       1U     /* no PMK for this SSID */
#define IWM_SUPP_E_FORMAT      2U     /* malformed EAPOL-Key frame */
#define IWM_SUPP_E_VERSION     3U     /* descriptor type/version not supported */
#define IWM_SUPP_E_REPLAY      4U     /* replay counter did not increase */
#define IWM_SUPP_E_MIC         5U     /* MIC check failed (wrong passphrase?) */
#define IWM_SUPP_E_ANONCE      6U     /* message 3 ANonce differs from 1 */
#define IWM_SUPP_E_UNWRAP      7U     /* key data did not unwrap */
#define IWM_SUPP_E_NOGTK       8U     /* no GTK KDE in the key data */
#define IWM_SUPP_E_IE          9U     /* RSN element in message 3 differs */
#define IWM_SUPP_E_CIPHER     10U     /* GTK length is not CCMP's 16 bytes */
#define IWM_SUPP_E_STATE      11U     /* message out of order */

struct iwm_supp {
    /* configuration (SET OID) */
    uint8_t enabled;
    uint8_t pmk_valid;
    uint8_t ssid_len;
    uint8_t ssid[32];
    uint8_t pmk[32];
    uint8_t akm_sae;                  /* d115: AKM 8: CMAC/KDF-SHA-256 */
    /* association */
    uint8_t state;
    uint8_t last_err;
    uint8_t own[6];
    uint8_t aa[6];
    uint8_t ie[IWM_SUPP_IE_MAX];      /* sent in message 2 */
    uint8_t ie_len;
    uint8_t ap_ie[IWM_SUPP_IE_MAX];   /* the AP's beacon/probe RSN element */
    uint8_t ap_ie_len;
    /* handshake */
    uint8_t replay[8];                /* last MIC-verified replay counter */
    uint8_t replay_valid;
    uint8_t anonce[32];
    uint8_t snonce[32];
    uint8_t tptk[48];                 /* KCK 0-15, KEK 16-31, TK 32-47 */
    uint8_t tptk_valid;
    uint8_t ptk[48];
    uint8_t ptk_valid;
    uint8_t gtk_set;                  /* gtk_cur/gtk_cur_idx are installed */
    uint8_t gtk_idx;                  /* key id of gtk[] (action output) */
    uint8_t gtk_cur_idx;
    uint8_t gtk_cur[16];              /* the installed GTK, for rekey checks */
    /* action outputs (valid after iwm_supp_rx() set the matching bit) */
    uint8_t tk[16];
    uint8_t gtk[16];
    uint8_t igtk[16];
    uint8_t igtk_ipn[6];
    uint16_t igtk_id;
    uint8_t igtk_found;
    uint8_t bigtk[16];
    uint8_t bigtk_ipn[6];
    uint16_t bigtk_id;
    uint8_t bigtk_found;
    uint8_t kd_rsnxe_h2e;
    uint16_t tx_len;
    uint8_t tx[IWM_SUPP_TX_MAX];
    /* nonce generator: SHA-1 pool, stirred by iwm_supp_mix() */
    uint8_t pool[20];
    uint32_t pool_ctr;
    /* work space (static here, not on the interrupt stack) */
    uint8_t kd[IWM_SUPP_KD_MAX];
    uint8_t mic[20];
    uint8_t cm[IWM_SUPP_CM_MAX];      /* d115: frame copy for the CMAC */
    /* counters */
    uint32_t rx_m1, rx_m3, rx_g1, tx_m2, tx_m4, tx_g2;
    uint32_t ptk_installs, gtk_installs, m3_retrans, drops, failures;
    uint32_t igtk_seen, bigtk_seen;
};

void iwm_supp_init(struct iwm_supp *s);
/* PMK for one SSID.  pmk NULL clears it and disables the supplicant. */
int iwm_supp_configure(struct iwm_supp *s, const uint8_t *ssid,
                       unsigned ssid_len, const uint8_t pmk[32]);
/* d115: WPA3-Personal (SAE) for this SSID: the PMK is set per association with
 * iwm_supp_set_pmk() from the SAE exchange.  pmk NULL: clear it again. */
int iwm_supp_configure_sae(struct iwm_supp *s, const uint8_t *ssid,
                           unsigned ssid_len);
void iwm_supp_set_pmk(struct iwm_supp *s, const uint8_t pmk[32]);
/* Stir entropy into the nonce pool (timestamps, seeds). */
void iwm_supp_mix(struct iwm_supp *s, const void *data, unsigned len);
/* Nonzero when the supplicant should run an association to this SSID. */
int iwm_supp_wants(const struct iwm_supp *s, const uint8_t *ssid,
                   unsigned ssid_len);
/* Association up: own and AP addresses, the RSN element of the association
 * request (ie) and the AP's RSN element from its beacon or probe response
 * (ap_ie, may be NULL).  Arms the handshake: state WAIT_M1. */
int iwm_supp_start(struct iwm_supp *s, const uint8_t own[6],
                   const uint8_t aa[6], const uint8_t *ie, unsigned ie_len,
                   const uint8_t *ap_ie, unsigned ap_ie_len);
/* Association down: wipes PTK/GTK/nonces, keeps the PMK. */
void iwm_supp_stop(struct iwm_supp *s);
/* One received EAPOL frame from the AP, starting at the EAPOL version byte.
 * Returns IWM_SUPP_ACT_* bits. */
unsigned iwm_supp_rx(struct iwm_supp *s, const uint8_t *eapol, unsigned len);
/* Wipe the action outputs once the OS layer has used them. */
void iwm_supp_wipe_keys(struct iwm_supp *s);

#endif
