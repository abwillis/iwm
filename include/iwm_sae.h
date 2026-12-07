/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef IWM_SAE_H
#define IWM_SAE_H

/* d115: WPA3-Personal authentication (SAE, IEEE 802.11-2020 12.4), the
 * station side, finite cyclic group 19 (NIST P-256) only, password element
 * by hunting-and-pecking (12.4.4.2.2) or hash-to-element (12.4.4.2.3).
 *
 * OS independent.  The caller sends the frame body in tx[0..tx_len) as an
 * Authentication frame (algorithm 3 is already in it) and feeds every
 * Authentication frame body received from the AP to iwm_sae_rx().  The
 * result is the PMK and PMKID for the association and the 4-way handshake
 * (AKM 00-0f-ac:8).  The password reaches the driver, unlike the WPA2-PSK
 * case: the password element depends on both MAC addresses, so no PMK can
 * be computed in advance by SSIDCONNECT. */

#include "iwm_types.h"

#define IWM_SAE_ALG           3U      /* authentication algorithm: SAE */
#define IWM_SAE_GROUP         19U
#define IWM_SAE_PWD_MAX       128U
#define IWM_SAE_TOKEN_MAX     48U
#define IWM_SAE_BODY_MAX      (6U + 2U + 3U + IWM_SAE_TOKEN_MAX + 96U)
#define IWM_SAE_STATUS_TOKEN  76U     /* anti-clogging token required */
#define IWM_SAE_STATUS_GROUP  77U     /* finite cyclic group not supported */
#define IWM_SAE_STATUS_H2E    126U    /* SAE hash-to-element */
#define IWM_SAE_EXT_TOKEN     93U     /* Anti-Clogging Token Container */

#define IWM_SAE_IDLE          0U
#define IWM_SAE_COMMITTED     1U      /* commit sent */
#define IWM_SAE_CONFIRMED     2U      /* peer commit processed, confirm sent */
#define IWM_SAE_ACCEPTED      3U      /* peer confirm verified */
#define IWM_SAE_FAILED        4U

#define IWM_SAE_ACT_TX        0x01U   /* send tx[0..tx_len) */
#define IWM_SAE_ACT_DONE      0x02U   /* authenticated: pmk, pmkid valid */
#define IWM_SAE_ACT_FAIL      0x04U   /* failed: last_err, status */

#define IWM_SAE_E_NONE        0U
#define IWM_SAE_E_NOPWD       1U      /* no password for this SSID */
#define IWM_SAE_E_PWE         2U      /* no password element found */
#define IWM_SAE_E_FORMAT      3U
#define IWM_SAE_E_GROUP       4U      /* the AP wants another group */
#define IWM_SAE_E_SCALAR      5U      /* peer commit scalar out of range */
#define IWM_SAE_E_ELEMENT     6U      /* peer commit element invalid */
#define IWM_SAE_E_REFLECT     7U      /* our own commit reflected */
#define IWM_SAE_E_CONFIRM     8U      /* confirm mismatch: wrong password? */
#define IWM_SAE_E_STATUS      9U      /* the AP refused: see status */
#define IWM_SAE_E_H2E         10U     /* the AP requires hash-to-element */
#define IWM_SAE_E_TOKEN       11U     /* too many anti-clogging tokens */
#define IWM_SAE_E_STATE       12U

struct iwm_sae {
    /* configuration (SET OID) */
    uint8_t enabled;
    uint8_t h2e;                    /* use H2E/PT and status code 126 */
    uint8_t ssid_len;
    uint8_t ssid[32];
    uint8_t pwd_len;
    uint8_t pwd[IWM_SAE_PWD_MAX];
    /* exchange */
    uint8_t state;
    uint8_t last_err;
    uint8_t token_len;
    uint8_t tokens;               /* anti-clogging tokens taken */
    uint16_t status;              /* AP status code when last_err = STATUS */
    uint16_t send_confirm;
    uint8_t own[6];
    uint8_t peer[6];
    uint8_t pwe[64];              /* x || y */
    uint8_t rnd[32];
    uint8_t scalar[32];           /* our commit */
    uint8_t elem[64];
    uint8_t pscalar[32];          /* the AP's commit */
    uint8_t pelem[64];
    uint8_t kck[32];
    uint8_t pmk[32];
    uint8_t pmkid[16];
    uint8_t token[IWM_SAE_TOKEN_MAX];
    uint16_t tx_len;
    uint8_t tx[IWM_SAE_BODY_MAX];
    /* random pool (SHA-256, stirred by iwm_sae_mix()) */
    uint8_t pool[32];
    uint32_t pool_ctr;
    /* counters */
    uint32_t tx_commit, tx_confirm, rx_commit, rx_confirm, drops, hnp_iter;
    uint32_t h2e_runs;
};

void iwm_sae_init(struct iwm_sae *s);
/* Password for one SSID.  pwd NULL clears it (and wipes the exchange). */
int iwm_sae_configure(struct iwm_sae *s, const uint8_t *ssid, unsigned ssid_len,
                      const uint8_t *pwd, unsigned pwd_len);
int iwm_sae_wants(const struct iwm_sae *s, const uint8_t *ssid,
                  unsigned ssid_len);
void iwm_sae_set_h2e(struct iwm_sae *s, int enabled);
void iwm_sae_mix(struct iwm_sae *s, const void *data, unsigned len);
/* Password element and our commit for an association between own (this
 * station) and peer (the AP).  IWM_OK: tx holds the commit frame body,
 * state COMMITTED. */
int iwm_sae_start(struct iwm_sae *s, const uint8_t own[6],
                  const uint8_t peer[6]);
/* As iwm_sae_start() with rand and mask given (known-answer tests). */
int iwm_sae_start_fixed(struct iwm_sae *s, const uint8_t own[6],
                        const uint8_t peer[6], const uint8_t rnd[32],
                        const uint8_t mask[32]);
/* One Authentication frame body (from the algorithm field) from the AP.
 * Returns IWM_SAE_ACT_* bits (0: ignored). */
unsigned iwm_sae_rx(struct iwm_sae *s, const uint8_t *body, unsigned len);
/* Wipe the exchange (PMK included), keep the configuration. */
void iwm_sae_stop(struct iwm_sae *s);
/* Wipe the secrets only; state, last_err and the counters stay readable
 * (diagnostics after a failed attempt). */
void iwm_sae_wipe(struct iwm_sae *s);

#endif
