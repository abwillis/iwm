/* SPDX-License-Identifier: GPL-2.0-only */
/* d111: in-driver WPA2-PSK supplicant; see iwm_supp.h.  IEEE 802.11-2016
 * 12.7 (4-way and group key handshakes), EAPOL-Key frames per 12.7.2. */
#if !defined(IWM_RING0)
#include <string.h>
#endif
#include "iwm_supp.h"
#include "iwm_crypto.h"
#include "iwm_assoc.h"

/* EAPOL-Key frame offsets, from the EAPOL version byte */
#define EK_VER        0U
#define EK_TYPE       1U      /* 3 = EAPOL-Key */
#define EK_LEN        2U      /* big endian, body length */
#define EK_DESC       4U      /* 2 = RSN key descriptor */
#define EK_INFO       5U
#define EK_KEYLEN     7U
#define EK_REPLAY     9U
#define EK_NONCE      17U
#define EK_IV         49U
#define EK_RSC        65U
#define EK_ID         73U
#define EK_MIC        81U
#define EK_KDLEN      97U
#define EK_KD         99U

#define KI_VER_MASK   0x0007U
#define KI_VER_AES    0x0002U  /* HMAC-SHA1-128 MIC, AES key wrap */
#define KI_VER_AKM    0x0000U  /* d115: defined by the AKM (SAE: CMAC) */
#define KI_PAIRWISE   0x0008U
#define KI_INSTALL    0x0040U
#define KI_ACK        0x0080U
#define KI_MIC        0x0100U
#define KI_SECURE     0x0200U
#define KI_ERROR      0x0400U
#define KI_REQUEST    0x0800U
#define KI_ENC_KD     0x1000U

#define DESC_RSN      2U

/* The descriptor version this association uses (d115: 0 for AKM 8). */
static uint16_t kver(const struct iwm_supp *s)
{
    return s->akm_sae ? KI_VER_AKM : KI_VER_AES;
}

static uint16_t be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void put_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

/* Replay counters are 64-bit big endian: memcmp orders them. */
static int replay_ok(const struct iwm_supp *s, const uint8_t *ctr)
{
    return !s->replay_valid || memcmp(ctr, s->replay, 8) > 0;
}

void iwm_supp_init(struct iwm_supp *s)
{
    memset(s, 0, sizeof(*s));
}

void iwm_supp_mix(struct iwm_supp *s, const void *data, unsigned len)
{
    struct iwm_sha1 c;
    iwm_sha1_init(&c);
    iwm_sha1_update(&c, s->pool, sizeof(s->pool));
    iwm_sha1_update(&c, &s->pool_ctr, sizeof(s->pool_ctr));
    if (data && len)
        iwm_sha1_update(&c, data, len);
    iwm_sha1_final(&c, s->pool);
    ++s->pool_ctr;
}

static void new_nonce(struct iwm_supp *s, uint8_t out[32])
{
    struct iwm_sha1 c;
    uint8_t h[IWM_SHA1_LEN];
    uint8_t i;
    for (i = 0; i < 2U; ++i) {
        iwm_sha1_init(&c);
        iwm_sha1_update(&c, s->pool, sizeof(s->pool));
        iwm_sha1_update(&c, &s->pool_ctr, sizeof(s->pool_ctr));
        iwm_sha1_update(&c, s->own, 6);
        iwm_sha1_update(&c, s->aa, 6);
        iwm_sha1_update(&c, &i, 1);
        iwm_sha1_final(&c, h);
        memcpy(out + 20U * i, h, i ? 12U : 20U);
    }
    iwm_crypto_wipe(h, sizeof(h));
    iwm_supp_mix(s, "nonce", 5U);     /* forward only: no going back */
}

int iwm_supp_configure(struct iwm_supp *s, const uint8_t *ssid,
                       unsigned ssid_len, const uint8_t pmk[32])
{
    if (!s)
        return IWM_EINVAL;
    iwm_crypto_wipe(s->pmk, sizeof(s->pmk));
    s->pmk_valid = 0;
    s->enabled = 0;
    s->akm_sae = 0;
    s->ssid_len = 0;
    if (!pmk)
        return IWM_OK;
    if (!ssid || !ssid_len || ssid_len > 32U)
        return IWM_EINVAL;
    memcpy(s->ssid, ssid, ssid_len);
    s->ssid_len = (uint8_t)ssid_len;
    memcpy(s->pmk, pmk, 32);
    s->pmk_valid = 1;
    s->enabled = 1;
    return IWM_OK;
}

int iwm_supp_configure_sae(struct iwm_supp *s, const uint8_t *ssid,
                           unsigned ssid_len)
{
    if (!s)
        return IWM_EINVAL;
    (void)iwm_supp_configure(s, 0, 0, 0);
    if (!ssid || !ssid_len || ssid_len > 32U)
        return IWM_EINVAL;
    memcpy(s->ssid, ssid, ssid_len);
    s->ssid_len = (uint8_t)ssid_len;
    s->akm_sae = 1;
    s->enabled = 1;
    return IWM_OK;
}

void iwm_supp_set_pmk(struct iwm_supp *s, const uint8_t pmk[32])
{
    if (!s)
        return;
    if (!pmk) {
        iwm_crypto_wipe(s->pmk, sizeof(s->pmk));
        s->pmk_valid = 0;
        return;
    }
    memcpy(s->pmk, pmk, 32);
    s->pmk_valid = 1;
}

int iwm_supp_wants(const struct iwm_supp *s, const uint8_t *ssid,
                   unsigned ssid_len)
{
    return s && s->enabled && (s->pmk_valid || s->akm_sae) && ssid &&
           ssid_len == s->ssid_len && memcmp(ssid, s->ssid, ssid_len) == 0;
}

int iwm_supp_start(struct iwm_supp *s, const uint8_t own[6],
                   const uint8_t aa[6], const uint8_t *ie, unsigned ie_len,
                   const uint8_t *ap_ie, unsigned ap_ie_len)
{
    if (!s || !own || !aa || !ie || ie_len < 2U || ie_len > IWM_SUPP_IE_MAX ||
        ie[0] != 48U)
        return IWM_EINVAL;
    iwm_supp_stop(s);
    memcpy(s->own, own, 6);
    memcpy(s->aa, aa, 6);
    memcpy(s->ie, ie, ie_len);
    s->ie_len = (uint8_t)ie_len;
    s->ap_ie_len = 0;
    if (ap_ie && ap_ie_len >= 2U && ap_ie_len <= IWM_SUPP_IE_MAX) {
        memcpy(s->ap_ie, ap_ie, ap_ie_len);
        s->ap_ie_len = (uint8_t)ap_ie_len;
    }
    s->last_err = IWM_SUPP_E_NONE;
    s->igtk_found = 0;
    s->bigtk_found = 0;
    if (!s->pmk_valid) {
        s->state = IWM_SUPP_FAILED;
        s->last_err = IWM_SUPP_E_NOPMK;
        return IWM_ESTATE;
    }
    iwm_supp_mix(s, aa, 6);
    new_nonce(s, s->snonce);
    s->state = IWM_SUPP_WAIT_M1;
    return IWM_OK;
}

void iwm_supp_stop(struct iwm_supp *s)
{
    if (!s)
        return;
    s->state = IWM_SUPP_OFF;
    s->replay_valid = 0;
    s->tptk_valid = 0;
    s->ptk_valid = 0;
    s->gtk_set = 0;
    s->tx_len = 0;
    iwm_crypto_wipe(s->replay, sizeof(s->replay));
    iwm_crypto_wipe(s->anonce, sizeof(s->anonce));
    iwm_crypto_wipe(s->snonce, sizeof(s->snonce));
    iwm_crypto_wipe(s->tptk, sizeof(s->tptk));
    iwm_crypto_wipe(s->ptk, sizeof(s->ptk));
    iwm_crypto_wipe(s->kd, sizeof(s->kd));
    iwm_crypto_wipe(s->gtk_cur, sizeof(s->gtk_cur));
    iwm_supp_wipe_keys(s);
}

void iwm_supp_wipe_keys(struct iwm_supp *s)
{
    if (!s)
        return;
    iwm_crypto_wipe(s->tk, sizeof(s->tk));
    iwm_crypto_wipe(s->gtk, sizeof(s->gtk));
    iwm_crypto_wipe(s->igtk, sizeof(s->igtk));
    iwm_crypto_wipe(s->bigtk, sizeof(s->bigtk));
    s->igtk_found = 0;
    s->bigtk_found = 0;
}

/* PTK = PRF-384(PMK, "Pairwise key expansion", Min(AA,SPA) || Max(AA,SPA) ||
 * Min(ANonce,SNonce) || Max(ANonce,SNonce)) */
static void derive_ptk(struct iwm_supp *s, uint8_t out[48])
{
    uint8_t data[76];
    int a_first = memcmp(s->aa, s->own, 6) < 0;
    int an_first = memcmp(s->anonce, s->snonce, 32) < 0;
    memcpy(data, a_first ? s->aa : s->own, 6);
    memcpy(data + 6, a_first ? s->own : s->aa, 6);
    memcpy(data + 12, an_first ? s->anonce : s->snonce, 32);
    memcpy(data + 44, an_first ? s->snonce : s->anonce, 32);
    if (s->akm_sae)                      /* KDF-SHA-256 (AKM 8) */
        iwm_kdf_sha256(s->pmk, 32U, "Pairwise key expansion", data,
                       sizeof(data), out, 384U);
    else
        iwm_prf_sha1(s->pmk, 32U, "Pairwise key expansion", data,
                     sizeof(data), out, 48U);
    iwm_crypto_wipe(data, sizeof(data));
}

/* MIC = HMAC-SHA1(KCK, frame with the MIC field zero), first 16 bytes.
 * The frame's MIC field must already be zero. */
static void calc_mic(struct iwm_supp *s, const uint8_t kck[16],
                     const uint8_t *frame, unsigned len, uint8_t out[16])
{
    if (s->akm_sae) {
        iwm_aes_cmac(kck, frame, len, s->mic);
    } else {
        iwm_hmac_sha1(kck, 16U, frame, len, s->mic);
    }
    memcpy(out, s->mic, 16);
    iwm_crypto_wipe(s->mic, sizeof(s->mic));
}

/* Check the MIC of a received frame without modifying it: the MIC over the
 * frame with its MIC field zeroed is computed in pieces. */
static int check_mic(struct iwm_supp *s, const uint8_t kck[16],
                     const uint8_t *frame, unsigned len)
{
    static const uint8_t zero[16] = { 0 };
    const uint8_t *d[3];
    unsigned l[3];
    int bad;
    if (s->akm_sae) {                     /* CMAC over the frame, MIC zeroed */
        if (len > sizeof(s->cm))
            return 0;
        memcpy(s->cm, frame, len);
        memset(s->cm + EK_MIC, 0, 16);
        iwm_aes_cmac(kck, s->cm, len, s->mic);
        bad = iwm_crypto_memcmp(s->mic, frame + EK_MIC, 16U);
        iwm_crypto_wipe(s->mic, sizeof(s->mic));
        iwm_crypto_wipe(s->cm, len);
        return !bad;
    }
    d[0] = frame;              l[0] = EK_MIC;
    d[1] = zero;               l[1] = 16U;
    d[2] = frame + EK_MIC + 16U; l[2] = len - EK_MIC - 16U;
    iwm_hmac_sha1_vec(kck, 16U, 3U, d, l, s->mic);
    bad = iwm_crypto_memcmp(s->mic, frame + EK_MIC, 16U);
    iwm_crypto_wipe(s->mic, sizeof(s->mic));
    return !bad;
}

/* Build a reply into s->tx: key info, replay counter, nonce (NULL: zero),
 * key data, MIC with kck. */
static void build_reply(struct iwm_supp *s, uint16_t info,
                        const uint8_t *replay, const uint8_t *nonce,
                        const uint8_t *kd, unsigned kd_len,
                        const uint8_t kck[16])
{
    uint8_t *f = s->tx;
    unsigned len = EK_KD + kd_len;
    memset(f, 0, EK_KD);
    f[EK_VER] = IWM_SUPP_EAPOL_VERSION;
    f[EK_TYPE] = 3;
    put_be16(f + EK_LEN, (uint16_t)(len - 4U));
    f[EK_DESC] = DESC_RSN;
    put_be16(f + EK_INFO, info);
    put_be16(f + EK_KEYLEN, 0);           /* RSN: 0 in messages 2 and 4 */
    memcpy(f + EK_REPLAY, replay, 8);
    if (nonce)
        memcpy(f + EK_NONCE, nonce, 32);
    put_be16(f + EK_KDLEN, (uint16_t)kd_len);
    if (kd_len)
        memcpy(f + EK_KD, kd, kd_len);
    calc_mic(s, kck, f, len, f + EK_MIC);
    s->tx_len = (uint16_t)len;
}

/* Key data of message 3 or group message 1: unwrap into s->kd.  Returns the
 * plaintext length or 0 (last_err set). */
static unsigned unwrap_kd(struct iwm_supp *s, const uint8_t kek[16],
                          const uint8_t *kd, unsigned kd_len)
{
    if (kd_len < 24U || (kd_len & 7U) || kd_len > IWM_SUPP_KD_MAX) {
        s->last_err = IWM_SUPP_E_FORMAT;
        return 0;
    }
    if (iwm_aes_unwrap(kek, kd, kd_len, s->kd) != IWM_OK) {
        s->last_err = IWM_SUPP_E_UNWRAP;
        return 0;
    }
    return kd_len - 8U;
}

/* Find the GTK KDE (dd len 00-0f-ac 01 keyid/tx reserved GTK) and, when
 * rsn_ie is not NULL, the first RSN element.  0 when no valid GTK. */
static int parse_kd(struct iwm_supp *s, unsigned n, const uint8_t **rsn_ie,
                    unsigned *rsn_len)
{
    const uint8_t *p = s->kd;
    unsigned pos = 0, len;
    int found = 0;
    s->igtk_found = 0;
    s->bigtk_found = 0;
    s->kd_rsnxe_h2e = 0;
    if (rsn_ie)
        *rsn_ie = 0;
    while (pos + 2U <= n) {
        if (p[pos] == 0xddU && p[pos + 1U] == 0)
            break;                                /* padding */
        len = p[pos + 1U];
        if (pos + 2U + len > n) {
            s->last_err = IWM_SUPP_E_FORMAT;
            return 0;
        }
        if (p[pos] == 48U && rsn_ie && !*rsn_ie) {
            *rsn_ie = p + pos;
            *rsn_len = len + 2U;
        } else if (p[pos] == 244U && len >= 1U && (p[pos + 2U] & 0x20U)) {
            s->kd_rsnxe_h2e = 1;
        } else if (p[pos] == 0xddU && len == 28U && p[pos + 2U] == 0x00 &&
                   p[pos + 3U] == 0x0f && p[pos + 4U] == 0xac &&
                   p[pos + 5U] == 0x09) {
            /* d115: IGTK KDE: key id (2), IPN (6), key (16) */
            s->igtk_id = iwm_get_le16(p + pos + 6U);
            memcpy(s->igtk_ipn, p + pos + 8U, 6);
            memcpy(s->igtk, p + pos + 14U, 16);
            s->igtk_found = 1;
        } else if (p[pos] == 0xddU && len == 28U && p[pos + 2U] == 0x00 &&
                   p[pos + 3U] == 0x0f && p[pos + 4U] == 0xac &&
                   p[pos + 5U] == 0x0a) {
            /* BIGTK KDE for beacon protection: id, BIPN, 16-byte key. */
            s->bigtk_id = iwm_get_le16(p + pos + 6U);
            memcpy(s->bigtk_ipn, p + pos + 8U, 6);
            memcpy(s->bigtk, p + pos + 14U, 16);
            s->bigtk_found = 1;
        } else if (p[pos] == 0xddU && len >= 6U && p[pos + 2U] == 0x00 &&
                   p[pos + 3U] == 0x0f && p[pos + 4U] == 0xac &&
                   p[pos + 5U] == 0x01) {
            if (len - 6U != 16U) {
                s->last_err = IWM_SUPP_E_CIPHER;  /* TKIP group: 32 bytes */
                return 0;
            }
            s->gtk_idx = (uint8_t)(p[pos + 6U] & 3U);
            memcpy(s->gtk, p + pos + 8U, 16);
            found = 1;
        }
        pos += 2U + len;
    }
    if (!found && !s->last_err)
        s->last_err = IWM_SUPP_E_NOGTK;
    return found;
}

/* The RSN element in message 3 must describe the same security as the one
 * the AP advertised (IEEE 802.11 12.7.6.4).  Compared by content: group and
 * pairwise ciphers, AKMs and the protection bits of the capabilities, so
 * harmless encoding differences in the cached beacon copy do not fail it. */
static int ie_matches(const struct iwm_supp *s, const uint8_t *ie,
                      unsigned len)
{
    struct iwm_wpa_info a, b;
    if (!s->ap_ie_len)
        return 1;                       /* nothing cached to compare with */
    if (!ie || iwm_wpa_parse_ie(ie, len, &a) != IWM_OK ||
        iwm_wpa_parse_ie(s->ap_ie, s->ap_ie_len, &b) != IWM_OK)
        return 0;
    if (s->akm_sae)                     /* d115: a transition-mode AP lists
                                           PSK and SAE; both must offer SAE */
        return a.group == b.group && a.pairwise == b.pairwise &&
               (a.akm & IWM_WPA_AKM_SAE) && (b.akm & IWM_WPA_AKM_SAE) &&
               (a.caps & 0x00c0U) == (b.caps & 0x00c0U);
    return a.group == b.group && a.pairwise == b.pairwise && a.akm == b.akm &&
           (a.caps & 0x00c0U) == (b.caps & 0x00c0U);
}

static int own_ie_h2e(const struct iwm_supp *s)
{
    unsigned pos = 0;
    while (pos + 2U <= s->ie_len) {
        unsigned n = s->ie[pos + 1U];
        if (pos + 2U + n > s->ie_len)
            break;
        if (s->ie[pos] == 244U && n >= 1U && (s->ie[pos + 2U] & 0x20U))
            return 1;
        pos += 2U + n;
    }
    return 0;
}

static unsigned rx_m1(struct iwm_supp *s, const uint8_t *f)
{
    int same = s->state == IWM_SUPP_WAIT_M3 &&
               memcmp(s->anonce, f + EK_NONCE, 32) == 0;
    ++s->rx_m1;
    if (s->state == IWM_SUPP_DONE)
        new_nonce(s, s->snonce);        /* PTK rekey: fresh SNonce */
    else if (s->state == IWM_SUPP_WAIT_M3 && !same)
        new_nonce(s, s->snonce);        /* a new handshake attempt */
    memcpy(s->anonce, f + EK_NONCE, 32);
    derive_ptk(s, s->tptk);
    s->tptk_valid = 1;
    build_reply(s, (uint16_t)(kver(s) | KI_PAIRWISE | KI_MIC),
                f + EK_REPLAY, s->snonce, s->ie, s->ie_len, s->tptk);
    ++s->tx_m2;
    s->state = IWM_SUPP_WAIT_M3;        /* on a rekey the old PTK stays */
    return IWM_SUPP_ACT_TX;
}

static unsigned rx_m3(struct iwm_supp *s, const uint8_t *f, unsigned len)
{
    const uint8_t *rsn = 0;
    unsigned rsn_len = 0, n, act;
    uint16_t kd_len = be16(f + EK_KDLEN);
    ++s->rx_m3;
    /* A retransmitted message 3 after completion: message 4 was lost.
     * Answer it again; never install the same keys twice. */
    if (s->state == IWM_SUPP_DONE && s->ptk_valid &&
        memcmp(s->anonce, f + EK_NONCE, 32) == 0) {
        if (!check_mic(s, s->ptk, f, len)) {
            s->last_err = IWM_SUPP_E_MIC;
            ++s->drops;
            return 0;
        }
        memcpy(s->replay, f + EK_REPLAY, 8);
        s->replay_valid = 1;
        build_reply(s, (uint16_t)(kver(s) | KI_PAIRWISE | KI_MIC |
                                  KI_SECURE), f + EK_REPLAY, 0, 0, 0, s->ptk);
        ++s->tx_m4;
        ++s->m3_retrans;
        return IWM_SUPP_ACT_TX;
    }
    if (s->state != IWM_SUPP_WAIT_M3 || !s->tptk_valid) {
        s->last_err = IWM_SUPP_E_STATE;
        ++s->drops;
        return 0;
    }
    if (memcmp(s->anonce, f + EK_NONCE, 32) != 0) {
        s->last_err = IWM_SUPP_E_ANONCE;
        ++s->drops;
        return 0;
    }
    if (!check_mic(s, s->tptk, f, len)) {
        /* Almost always a wrong passphrase.  The AP retries and then
         * deauthenticates; keep waiting, but say why. */
        s->last_err = IWM_SUPP_E_MIC;
        ++s->failures;
        return IWM_SUPP_ACT_FAIL;
    }
    memcpy(s->replay, f + EK_REPLAY, 8);
    s->replay_valid = 1;
    s->last_err = IWM_SUPP_E_NONE;
    n = unwrap_kd(s, s->tptk + 16, f + EK_KD, kd_len);
    if (!n || !parse_kd(s, n, &rsn, &rsn_len)) {
        iwm_crypto_wipe(s->kd, sizeof(s->kd));
        ++s->failures;
        s->state = IWM_SUPP_FAILED;
        return IWM_SUPP_ACT_FAIL;
    }
    if (!ie_matches(s, rsn, rsn_len) ||
        (s->akm_sae && own_ie_h2e(s) && !s->kd_rsnxe_h2e)) {
        iwm_crypto_wipe(s->kd, sizeof(s->kd));
        iwm_crypto_wipe(s->gtk, sizeof(s->gtk));
        s->last_err = IWM_SUPP_E_IE;
        ++s->failures;
        s->state = IWM_SUPP_FAILED;
        return IWM_SUPP_ACT_FAIL;
    }
    iwm_crypto_wipe(s->kd, sizeof(s->kd));
    build_reply(s, (uint16_t)(kver(s) | KI_PAIRWISE | KI_MIC | KI_SECURE),
                f + EK_REPLAY, 0, 0, 0, s->tptk);
    ++s->tx_m4;
    memcpy(s->ptk, s->tptk, 48);
    s->ptk_valid = 1;
    iwm_crypto_wipe(s->tptk, sizeof(s->tptk));
    s->tptk_valid = 0;
    memcpy(s->tk, s->ptk + 32, 16);
    ++s->ptk_installs;
    act = IWM_SUPP_ACT_TX | IWM_SUPP_ACT_PTK;
    if (s->igtk_found) {
        act |= IWM_SUPP_ACT_IGTK;
        ++s->igtk_seen;
    }
    if (s->bigtk_found) {
        act |= IWM_SUPP_ACT_BIGTK;
        ++s->bigtk_seen;
    }
    /* A PTK rekey usually carries the GTK already installed: keep it. */
    if (!s->gtk_set || s->gtk_cur_idx != s->gtk_idx ||
        iwm_crypto_memcmp(s->gtk_cur, s->gtk, 16) != 0) {
        act |= IWM_SUPP_ACT_GTK;
        ++s->gtk_installs;
        memcpy(s->gtk_cur, s->gtk, 16);
        s->gtk_cur_idx = s->gtk_idx;
        s->gtk_set = 1;
    } else {
        iwm_crypto_wipe(s->gtk, sizeof(s->gtk));
    }
    s->state = IWM_SUPP_DONE;
    s->last_err = IWM_SUPP_E_NONE;
    return act;
}

static unsigned rx_g1(struct iwm_supp *s, const uint8_t *f, unsigned len)
{
    unsigned n;
    ++s->rx_g1;
    if (!s->ptk_valid) {
        s->last_err = IWM_SUPP_E_STATE;
        ++s->drops;
        return 0;
    }
    if (!check_mic(s, s->ptk, f, len)) {
        s->last_err = IWM_SUPP_E_MIC;
        ++s->drops;
        return 0;
    }
    memcpy(s->replay, f + EK_REPLAY, 8);
    s->replay_valid = 1;
    s->last_err = IWM_SUPP_E_NONE;
    n = unwrap_kd(s, s->ptk + 16, f + EK_KD, be16(f + EK_KDLEN));
    if (!n || !parse_kd(s, n, 0, 0)) {
        iwm_crypto_wipe(s->kd, sizeof(s->kd));
        ++s->drops;
        return 0;
    }
    iwm_crypto_wipe(s->kd, sizeof(s->kd));
    build_reply(s, (uint16_t)(kver(s) | KI_MIC | KI_SECURE),
                f + EK_REPLAY, 0, 0, 0, s->ptk);
    ++s->tx_g2;
    if (s->igtk_found)
        ++s->igtk_seen;
    if (s->bigtk_found)
        ++s->bigtk_seen;
    /* The installed key in the same slot again (a retransmitted group
     * message 1): reply, never reinstall. */
    if (s->gtk_set && s->gtk_cur_idx == s->gtk_idx &&
        iwm_crypto_memcmp(s->gtk_cur, s->gtk, 16) == 0) {
        iwm_crypto_wipe(s->gtk, sizeof(s->gtk));
        return IWM_SUPP_ACT_TX |
               (s->igtk_found ? IWM_SUPP_ACT_IGTK : 0U) |
               (s->bigtk_found ? IWM_SUPP_ACT_BIGTK : 0U);
    }
    memcpy(s->gtk_cur, s->gtk, 16);
    s->gtk_cur_idx = s->gtk_idx;
    s->gtk_set = 1;
    ++s->gtk_installs;
    return IWM_SUPP_ACT_TX | IWM_SUPP_ACT_GTK |
           (s->igtk_found ? IWM_SUPP_ACT_IGTK : 0U) |
           (s->bigtk_found ? IWM_SUPP_ACT_BIGTK : 0U);
}

unsigned iwm_supp_rx(struct iwm_supp *s, const uint8_t *eapol, unsigned len)
{
    unsigned body;
    uint16_t info;
    if (!s || !eapol || s->state == IWM_SUPP_OFF)
        return 0;
    iwm_supp_mix(s, eapol + (len > 49U ? 17U : 0U), len > 49U ? 32U : 0U);
    if (len < EK_KD || eapol[EK_TYPE] != 3U) {
        ++s->drops;                                /* EAP, start, ... */
        return 0;
    }
    body = be16(eapol + EK_LEN);
    if (body + 4U > len || body + 4U < EK_KD ||
        EK_KD + (unsigned)be16(eapol + EK_KDLEN) > body + 4U) {
        s->last_err = IWM_SUPP_E_FORMAT;
        ++s->drops;
        return 0;
    }
    len = body + 4U;                               /* ignore padding */
    info = be16(eapol + EK_INFO);
    if (eapol[EK_DESC] != DESC_RSN || (info & KI_VER_MASK) != kver(s)) {
        s->last_err = IWM_SUPP_E_VERSION;
        ++s->drops;
        return 0;
    }
    if (!(info & KI_ACK) || (info & (KI_REQUEST | KI_ERROR))) {
        ++s->drops;
        return 0;
    }
    if (!replay_ok(s, eapol + EK_REPLAY)) {
        s->last_err = IWM_SUPP_E_REPLAY;
        ++s->drops;
        return 0;
    }
    if (info & KI_PAIRWISE) {
        if (!(info & KI_MIC))
            return rx_m1(s, eapol);
        if ((info & (KI_INSTALL | KI_ENC_KD)) == (KI_INSTALL | KI_ENC_KD))
            return rx_m3(s, eapol, len);
        s->last_err = IWM_SUPP_E_FORMAT;
        ++s->drops;
        return 0;
    }
    if ((info & (KI_MIC | KI_ENC_KD)) == (KI_MIC | KI_ENC_KD))
        return rx_g1(s, eapol, len);
    s->last_err = IWM_SUPP_E_FORMAT;
    ++s->drops;
    return 0;
}
