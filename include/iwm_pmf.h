/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef IWM_PMF_H
#define IWM_PMF_H

#include "iwm_types.h"

/* BIP-CMAC-128 for group-addressed robust management frames and protected
 * beacons.  MMIE is element 76, length 16: key id, IPN and an 8-byte MIC. */
#define IWM_BIP_MMIE_ID       76U
#define IWM_BIP_MMIE_LEN      18U
#define IWM_BIP_MAX_FRAME     2304U

struct iwm_bip_key {
    uint8_t key[16];
    uint8_t ipn[6];             /* last accepted IPN, least significant first */
    uint16_t keyid;             /* IGTK 4/5, BIGTK 6/7 */
    uint8_t valid;
    uint8_t ipn_valid;
};

void iwm_bip_init(struct iwm_bip_key *k);
int iwm_bip_install(struct iwm_bip_key *k, uint16_t keyid,
                    const uint8_t key[16], const uint8_t ipn[6]);
void iwm_bip_clear(struct iwm_bip_key *k);
/* Verify the trailing MMIE and advance the replay counter. */
int iwm_bip_verify(struct iwm_bip_key *k, const uint8_t *frame,
                   uint16_t len);
/* Test/transmit helper: append an MMIE using ipn and calculate its MIC. */
uint16_t iwm_bip_protect(const uint8_t key[16], uint16_t keyid,
                         const uint8_t ipn[6], const uint8_t *frame,
                         uint16_t len, uint8_t *out, uint16_t cap);

#endif
