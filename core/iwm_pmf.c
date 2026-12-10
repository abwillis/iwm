/* SPDX-License-Identifier: GPL-2.0-only */
/* IEEE 802.11 BIP-CMAC-128 (IGTK and BIGTK). */
#if !defined(IWM_RING0)
#include <string.h>
#endif
#include "iwm_pmf.h"
#include "iwm_crypto.h"

/* Static because the OS/2 ring-0 stack is small; callers serialize RX. */
static uint8_t bip_msg[20U + IWM_BIP_MAX_FRAME - 24U];

static int ipn_newer(const uint8_t a[6], const uint8_t b[6])
{
    int i;
    for (i = 5; i >= 0; --i) {
        if (a[i] != b[i])
            return a[i] > b[i];
    }
    return 0;
}

static int bip_mic(const uint8_t key[16], const uint8_t *f, uint16_t len,
                   uint8_t out[16])
{
    unsigned body;
    if (!key || !f || len < 24U + IWM_BIP_MMIE_LEN ||
        len > IWM_BIP_MAX_FRAME)
        return IWM_EINVAL;
    /* AAD: FC with Retry/PwrMgt/MoreData masked, A1, A2, A3. */
    bip_msg[0] = f[0];
    bip_msg[1] = (uint8_t)(f[1] & 0xc7U);
    memcpy(bip_msg + 2, f + 4, 18);
    body = len - 24U;
    memcpy(bip_msg + 20, f + 24, body);
    /* d135: a protected beacon is authenticated with its Timestamp masked
     * to zero (IEEE 802.11 BIP for Beacon frames; Linux mac80211
     * ieee80211_aes_cmac() does the same).  The AP fills the timestamp in
     * at transmission time, after the MIC, so the raw value never
     * verifies.  The fixed fields start with the 8-byte Timestamp. */
    if ((f[0] & 0xfcU) == 0x80U && body >= 8U + IWM_BIP_MMIE_LEN)
        memset(bip_msg + 20, 0, 8);
    memset(bip_msg + 20U + body - 8U, 0, 8);       /* MMIE MIC field */
    iwm_aes_cmac(key, bip_msg, 20U + body, out);
    iwm_crypto_wipe(bip_msg, 20U + body);
    return IWM_OK;
}

void iwm_bip_init(struct iwm_bip_key *k)
{
    if (k)
        memset(k, 0, sizeof(*k));
}

int iwm_bip_install(struct iwm_bip_key *k, uint16_t keyid,
                    const uint8_t key[16], const uint8_t ipn[6])
{
    if (!k || !key || !ipn || keyid < 4U || keyid > 7U)
        return IWM_EINVAL;
    iwm_crypto_wipe(k, sizeof(*k));
    memcpy(k->key, key, 16);
    memcpy(k->ipn, ipn, 6);
    k->keyid = keyid;
    k->valid = 1;
    k->ipn_valid = 1;
    return IWM_OK;
}

void iwm_bip_clear(struct iwm_bip_key *k)
{
    if (k)
        iwm_crypto_wipe(k, sizeof(*k));
}

int iwm_bip_verify(struct iwm_bip_key *k, const uint8_t *f, uint16_t len)
{
    uint8_t mic[16];
    const uint8_t *m;
    uint16_t id;
    int rc;
    if (!k || !k->valid || !f || len < 24U + IWM_BIP_MMIE_LEN)
        return IWM_ESTATE;
    m = f + len - IWM_BIP_MMIE_LEN;
    if (m[0] != IWM_BIP_MMIE_ID || m[1] != 16U)
        return IWM_EFORMAT;
    id = (uint16_t)(m[2] | (m[3] << 8));
    if (id != k->keyid)
        return IWM_EFORMAT;
    if (k->ipn_valid && !ipn_newer(m + 4, k->ipn))
        return IWM_ESTATE;
    rc = bip_mic(k->key, f, len, mic);
    if (rc == IWM_OK && iwm_crypto_memcmp(mic, m + 10, 8U) != 0)
        rc = IWM_EFORMAT;
    if (rc == IWM_OK) {
        memcpy(k->ipn, m + 4, 6);
        k->ipn_valid = 1;
    }
    iwm_crypto_wipe(mic, sizeof(mic));
    return rc;
}

uint16_t iwm_bip_protect(const uint8_t key[16], uint16_t keyid,
                         const uint8_t ipn[6], const uint8_t *frame,
                         uint16_t len, uint8_t *out, uint16_t cap)
{
    uint8_t mic[16];
    uint8_t *m;
    if (!key || !ipn || !frame || !out || len < 24U ||
        len > IWM_BIP_MAX_FRAME - IWM_BIP_MMIE_LEN ||
        cap < len + IWM_BIP_MMIE_LEN)
        return 0;
    memcpy(out, frame, len);
    m = out + len;
    m[0] = IWM_BIP_MMIE_ID; m[1] = 16;
    m[2] = (uint8_t)keyid; m[3] = (uint8_t)(keyid >> 8);
    memcpy(m + 4, ipn, 6);
    memset(m + 10, 0, 8);
    len = (uint16_t)(len + IWM_BIP_MMIE_LEN);
    if (bip_mic(key, out, len, mic) != IWM_OK)
        return 0;
    memcpy(out + len - 8U, mic, 8);
    iwm_crypto_wipe(mic, sizeof(mic));
    return len;
}
