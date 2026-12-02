/* SPDX-License-Identifier: GPL-2.0-only */
/* d111: crypto primitives against published vectors, and the in-driver
 * WPA2-PSK supplicant against a simulated authenticator. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "iwm_crypto.h"
#include "iwm_supp.h"

static int hexeq(const uint8_t *p, const char *hex)
{
    unsigned i, v;
    for (i = 0; hex[2U * i]; ++i) {
        if (sscanf(hex + 2U * i, "%2x", &v) != 1 || p[i] != (uint8_t)v)
            return 0;
    }
    return 1;
}

static void test_vectors(void)
{
    uint8_t o[64], k[16], p[16], w[24], u[16];
    struct iwm_sha1 c;
    struct iwm_aes128 a;
    unsigned i;
    static const uint8_t key20[20] = {
        0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,
        0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b };

    iwm_sha1_init(&c);
    iwm_sha1_update(&c, "abc", 3);
    iwm_sha1_final(&c, o);
    assert(hexeq(o, "a9993e364706816aba3e25717850c26c9cd0d89d"));
    /* RFC 2202 test case 1 */
    iwm_hmac_sha1(key20, 20, "Hi There", 8, o);
    assert(hexeq(o, "b617318655057264e28bc0b6fb378c8ef146be00"));
    /* IEEE 802.11 PRF test vector 1 */
    iwm_prf_sha1(key20, 20, "prefix", (const uint8_t *)"Hi There", 8, o, 64);
    assert(hexeq(o, "bcd4c650b30b9684951829e0d75f9d54b862175ed9f00606e17d8da35402ffee75df78c3d31e0f889f012120c0862beb67753e7439ae242edb8373698356cf5a"));
    /* IEEE 802.11 PSK test vector: "password", SSID "IEEE" */
    iwm_pbkdf2_sha1((const uint8_t *)"password", 8, (const uint8_t *)"IEEE",
                    4, 4096, o, 32);
    assert(hexeq(o, "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"));
    /* FIPS 197 C.1 */
    for (i = 0; i < 16U; ++i) {
        k[i] = (uint8_t)i;
        p[i] = (uint8_t)(i * 0x11U);
    }
    iwm_aes128_setkey(&a, k);
    iwm_aes128_encrypt(&a, p, o);
    assert(hexeq(o, "69c4e0d86a7b0430d8cdb78070b4c55a"));
    iwm_aes128_decrypt(&a, o, o + 16);
    assert(memcmp(o + 16, p, 16) == 0);
    /* RFC 3394 4.1 */
    assert(iwm_aes_wrap(k, p, 16, w) == IWM_OK);
    assert(hexeq(w, "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5"));
    assert(iwm_aes_unwrap(k, w, 24, u) == IWM_OK);
    assert(memcmp(u, p, 16) == 0);
    w[3] ^= 1;
    assert(iwm_aes_unwrap(k, w, 24, u) == IWM_EFORMAT);
    assert(iwm_aes_unwrap(k, w, 20, u) == IWM_EINVAL);
}

/* ---- simulated authenticator ---- */

struct auth {
    uint8_t pmk[32], aa[6], spa[6], anonce[32], snonce[32], ptk[48];
    uint8_t gtk[16], gtk_idx;
    uint8_t replay[8];
    uint8_t ie[64];
    uint8_t f[400];
    unsigned len;
};

static const uint8_t psk_ie[22] = {
    48, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4,
    1, 0, 0x00, 0x0f, 0xac, 2, 0, 0 };
/* d115: the association element of a WPA3 (SAE) station: AKM 8, MFPC+MFPR,
 * one PMKID, BIP-CMAC-128 group management cipher */
static const uint8_t sae_ie[44] = {
    48, 42, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4,
    1, 0, 0x00, 0x0f, 0xac, 8, 0xcc, 0, 1, 0,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    0x00, 0x0f, 0xac, 6 };
static int sae_mode;                    /* 1: AKM 8 */
static const uint8_t *rsn_ie = psk_ie;
static unsigned rsn_len = 22;
#define V       (sae_mode ? 0x0000U : 0x0002U)   /* key descriptor version */

static void bump(struct auth *a)
{
    int i;
    for (i = 7; i >= 0; --i)
        if (++a->replay[i])
            break;
}

static void a_frame(struct auth *a, uint16_t info, const uint8_t *nonce,
                    const uint8_t *kd, unsigned kd_len, int mic)
{
    uint8_t *f = a->f;
    uint8_t h[20];
    a->len = 99U + kd_len;
    memset(f, 0, sizeof(a->f));
    f[0] = 2;
    f[1] = 3;
    f[2] = (uint8_t)((a->len - 4U) >> 8);
    f[3] = (uint8_t)(a->len - 4U);
    f[4] = 2;
    f[5] = (uint8_t)(info >> 8);
    f[6] = (uint8_t)info;
    f[8] = 16;
    bump(a);
    memcpy(f + 9, a->replay, 8);
    if (nonce)
        memcpy(f + 17, nonce, 32);
    f[97] = (uint8_t)(kd_len >> 8);
    f[98] = (uint8_t)kd_len;
    memcpy(f + 99, kd, kd_len);
    if (mic) {
        if (sae_mode)
            iwm_aes_cmac(a->ptk, f, a->len, h);
        else
            iwm_hmac_sha1(a->ptk, 16, f, a->len, h);
        memcpy(f + 81, h, 16);
    }
}

static void a_ptk(struct auth *a)
{
    uint8_t d[76];
    int af = memcmp(a->aa, a->spa, 6) < 0;
    int nf = memcmp(a->anonce, a->snonce, 32) < 0;
    memcpy(d, af ? a->aa : a->spa, 6);
    memcpy(d + 6, af ? a->spa : a->aa, 6);
    memcpy(d + 12, nf ? a->anonce : a->snonce, 32);
    memcpy(d + 44, nf ? a->snonce : a->anonce, 32);
    if (sae_mode)
        iwm_kdf_sha256(a->pmk, 32, "Pairwise key expansion", d, 76, a->ptk, 384);
    else
        iwm_prf_sha1(a->pmk, 32, "Pairwise key expansion", d, 76, a->ptk, 48);
}

/* check a supplicant frame's MIC with the authenticator's KCK */
static int a_check(const struct auth *a, const uint8_t *f, unsigned len)
{
    uint8_t c[400], h[20];
    memcpy(c, f, len);
    memset(c + 81, 0, 16);
    if (sae_mode)
        iwm_aes_cmac(a->ptk, c, len, h);
    else
        iwm_hmac_sha1(a->ptk, 16, c, len, h);
    return memcmp(h, f + 81, 16) == 0;
}

static unsigned a_kd(struct auth *a, uint8_t *out, int with_ie)
{
    uint8_t plain[128];
    unsigned n = 0;
    if (with_ie) {
        memcpy(plain, a->ie, rsn_len);
        n = rsn_len;
    }
    plain[n++] = 0xdd;
    plain[n++] = 22;
    plain[n++] = 0x00; plain[n++] = 0x0f; plain[n++] = 0xac; plain[n++] = 1;
    plain[n++] = a->gtk_idx;
    plain[n++] = 0;
    memcpy(plain + n, a->gtk, 16);
    n += 16;
    if (sae_mode && with_ie) {               /* IGTK KDE (PMF) */
        plain[n++] = 0xdd;
        plain[n++] = 28;
        plain[n++] = 0x00; plain[n++] = 0x0f; plain[n++] = 0xac; plain[n++] = 9;
        plain[n++] = 4; plain[n++] = 0;                  /* key id 4 */
        memset(plain + n, 0, 6);                         /* IPN */
        n += 6;
        memset(plain + n, 0xc5, 16);
        n += 16;
    }
    if (n & 7U) {
        plain[n++] = 0xdd;
        while (n & 7U)
            plain[n++] = 0;
    }
    assert(iwm_aes_wrap(a->ptk + 16, plain, n, out) == IWM_OK);
    return n + 8U;
}

static struct iwm_supp s;

/* PMK for the next association: configured (PSK) or set per association
 * (SAE) */
static void cfg(const uint8_t *pmk)
{
    if (sae_mode) {
        assert(iwm_supp_configure_sae(&s, (const uint8_t *)"TestNet", 7) == IWM_OK);
        iwm_supp_set_pmk(&s, pmk);
    } else {
        assert(iwm_supp_configure(&s, (const uint8_t *)"TestNet", 7, pmk) == IWM_OK);
    }
}

static void handshake(struct auth *a)
{
    uint8_t kd[160];
    unsigned act, n;
    /* message 1 */
    memset(a->anonce, 0x5a, 32);
    a->anonce[0] ^= a->replay[7];
    a_frame(a, (uint16_t)(0x0088U | V), a->anonce, 0, 0, 0);
    act = iwm_supp_rx(&s, a->f, a->len);
    assert(act == IWM_SUPP_ACT_TX);
    assert(s.tx_len == 99U + rsn_len);
    assert((unsigned)((s.tx[5] << 8) | s.tx[6]) == (0x0108U | V));
    assert(memcmp(s.tx + 99, rsn_ie, rsn_len) == 0);
    memcpy(a->snonce, s.tx + 17, 32);
    a_ptk(a);
    assert(a_check(a, s.tx, s.tx_len));
    /* message 3 */
    n = a_kd(a, kd, 1);
    a_frame(a, (uint16_t)(0x13c8U | V), a->anonce, kd, n, 1);
    act = iwm_supp_rx(&s, a->f, a->len);
    assert((act & ~IWM_SUPP_ACT_IGTK) ==
               (IWM_SUPP_ACT_TX | IWM_SUPP_ACT_PTK | IWM_SUPP_ACT_GTK) ||
           (act & ~IWM_SUPP_ACT_IGTK) == (IWM_SUPP_ACT_TX | IWM_SUPP_ACT_PTK));
    assert(!!(act & IWM_SUPP_ACT_IGTK) == !!sae_mode);
    if (sae_mode) {                          /* the IGTK of the key data */
        assert(s.igtk_id == 4 && s.igtk[0] == 0xc5 && s.igtk[15] == 0xc5);
    }
    assert((unsigned)((s.tx[5] << 8) | s.tx[6]) == (0x0308U | V));
    assert(a_check(a, s.tx, s.tx_len));
    assert(memcmp(s.tk, a->ptk + 32, 16) == 0);
    if (act & IWM_SUPP_ACT_GTK)
        assert(memcmp(s.gtk, a->gtk, 16) == 0 && s.gtk_idx == a->gtk_idx);
    assert(s.state == IWM_SUPP_DONE);
    if (sae_mode) {
        iwm_supp_wipe_keys(&s);
        assert(s.igtk[0] == 0 && !s.igtk_found && s.tk[0] == 0);
    }
}

static void test_handshake(void)
{
    struct auth a;
    uint8_t kd[160], pmk[32];
    unsigned act, n;
    static const uint8_t own[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    static const uint8_t aa[6] = { 0x48, 0x91, 0xd5, 0x5f, 0x32, 0xa5 };

    memset(&a, 0, sizeof(a));
    iwm_pbkdf2_sha1((const uint8_t *)"correct horse", 13,
                    (const uint8_t *)"TestNet", 7, 4096, a.pmk, 32);
    memcpy(a.aa, aa, 6);
    memcpy(a.spa, own, 6);
    memcpy(a.ie, rsn_ie, rsn_len);
    memset(a.gtk, 0x77, 16);
    a.gtk_idx = 1;

    iwm_supp_init(&s);
    assert(!iwm_supp_wants(&s, (const uint8_t *)"TestNet", 7));
    cfg(a.pmk);
    assert(iwm_supp_wants(&s, (const uint8_t *)"TestNet", 7));
    assert(!iwm_supp_wants(&s, (const uint8_t *)"TestNet2", 8));
    iwm_supp_mix(&s, "seed", 4);
    assert(iwm_supp_start(&s, own, aa, rsn_ie, rsn_len, rsn_ie, rsn_len) == IWM_OK);
    assert(s.state == IWM_SUPP_WAIT_M1);

    handshake(&a);

    /* retransmitted message 3 (message 4 lost): M4 again, no reinstall */
    n = a_kd(&a, kd, 1);
    a_frame(&a, (uint16_t)(0x13c8U | V), a.anonce, kd, n, 1);
    act = iwm_supp_rx(&s, a.f, a.len);
    assert(act == IWM_SUPP_ACT_TX && s.m3_retrans == 1);
    assert(a_check(&a, s.tx, s.tx_len));

    /* replayed frame: dropped */
    a.replay[7]--;
    a_frame(&a, (uint16_t)(0x13c8U | V), a.anonce, kd, n, 1);
    assert(iwm_supp_rx(&s, a.f, a.len) == 0);
    assert(s.last_err == IWM_SUPP_E_REPLAY);

    /* group rekey: new GTK in slot 2 */
    memset(a.gtk, 0x99, 16);
    a.gtk_idx = 2;
    n = a_kd(&a, kd, 0);
    a_frame(&a, (uint16_t)(0x1380U | V), 0, kd, n, 1);
    act = iwm_supp_rx(&s, a.f, a.len);
    assert(act == (IWM_SUPP_ACT_TX | IWM_SUPP_ACT_GTK));
    assert(s.gtk_idx == 2 && memcmp(s.gtk, a.gtk, 16) == 0);
    assert((unsigned)((s.tx[5] << 8) | s.tx[6]) == (0x0300U | V));
    assert(a_check(&a, s.tx, s.tx_len));
    iwm_supp_wipe_keys(&s);
    /* the same group message again: reply only */
    a_frame(&a, (uint16_t)(0x1380U | V), 0, kd, n, 1);
    act = iwm_supp_rx(&s, a.f, a.len);
    assert(act == IWM_SUPP_ACT_TX);

    /* PTK rekey: full 4-way while DONE, same GTK -> no GTK action */
    handshake(&a);
    assert(s.ptk_installs == 2);

    /* group message with a bad MIC: dropped */
    n = a_kd(&a, kd, 0);
    a_frame(&a, (uint16_t)(0x1380U | V), 0, kd, n, 1);
    a.f[90] ^= 1;
    assert(iwm_supp_rx(&s, a.f, a.len) == 0 && s.last_err == IWM_SUPP_E_MIC);

    /* wrong passphrase: MIC failure reported on message 3 */
    iwm_pbkdf2_sha1((const uint8_t *)"wrong pass", 10,
                    (const uint8_t *)"TestNet", 7, 4096, pmk, 32);
    cfg(pmk);
    assert(iwm_supp_start(&s, own, aa, rsn_ie, rsn_len, rsn_ie, rsn_len) == IWM_OK);
    memset(a.replay, 0, 8);
    memset(a.anonce, 0x31, 32);
    a_frame(&a, (uint16_t)(0x0088U | V), a.anonce, 0, 0, 0);
    assert(iwm_supp_rx(&s, a.f, a.len) == IWM_SUPP_ACT_TX);
    memcpy(a.snonce, s.tx + 17, 32);
    a_ptk(&a);                     /* authenticator's PTK from its PMK */
    assert(!a_check(&a, s.tx, s.tx_len));
    n = a_kd(&a, kd, 1);
    a_frame(&a, (uint16_t)(0x13c8U | V), a.anonce, kd, n, 1);
    assert(iwm_supp_rx(&s, a.f, a.len) == IWM_SUPP_ACT_FAIL);
    assert(s.last_err == IWM_SUPP_E_MIC && !s.ptk_valid);

    /* TKIP group (32-byte GTK) is refused */
    cfg(a.pmk);
    assert(iwm_supp_start(&s, own, aa, rsn_ie, rsn_len, rsn_ie, rsn_len) == IWM_OK);
    memset(a.replay, 0, 8);
    a_frame(&a, (uint16_t)(0x0088U | V), a.anonce, 0, 0, 0);
    assert(iwm_supp_rx(&s, a.f, a.len) == IWM_SUPP_ACT_TX);
    memcpy(a.snonce, s.tx + 17, 32);
    a_ptk(&a);
    {
        uint8_t plain[48];
        memset(plain, 0, sizeof(plain));
        plain[0] = 0xdd; plain[1] = 38;
        plain[2] = 0x00; plain[3] = 0x0f; plain[4] = 0xac; plain[5] = 1;
        plain[6] = 1;
        assert(iwm_aes_wrap(a.ptk + 16, plain, 40, kd) == IWM_OK);
        a_frame(&a, (uint16_t)(0x13c8U | V), a.anonce, kd, 48, 1);
    }
    assert(iwm_supp_rx(&s, a.f, a.len) == IWM_SUPP_ACT_FAIL);
    assert(s.last_err == IWM_SUPP_E_CIPHER);

    /* the RSN element in message 3 must match the beacon's */
    assert(iwm_supp_start(&s, own, aa, rsn_ie, rsn_len, rsn_ie, rsn_len) == IWM_OK);
    memset(a.replay, 0, 8);
    a_frame(&a, (uint16_t)(0x0088U | V), a.anonce, 0, 0, 0);
    assert(iwm_supp_rx(&s, a.f, a.len) == IWM_SUPP_ACT_TX);
    memcpy(a.snonce, s.tx + 17, 32);
    a_ptk(&a);
    a.ie[13] = 2;                  /* pairwise TKIP in message 3 */
    n = a_kd(&a, kd, 1);
    a_frame(&a, (uint16_t)(0x13c8U | V), a.anonce, kd, n, 1);
    assert(iwm_supp_rx(&s, a.f, a.len) == IWM_SUPP_ACT_FAIL);
    assert(s.last_err == IWM_SUPP_E_IE);

    /* descriptor version 1 (WPA/TKIP) is not handled; in SAE mode the PSK
     * descriptor version 2 is the wrong one */
    a.ie[13] = 4;
    assert(iwm_supp_start(&s, own, aa, rsn_ie, rsn_len, rsn_ie, rsn_len) == IWM_OK);
    memset(a.replay, 0, 8);
    a_frame(&a, (uint16_t)(0x0088U | (sae_mode ? 2U : 1U)), a.anonce, 0, 0, 0);
    assert(iwm_supp_rx(&s, a.f, a.len) == 0 && s.last_err == IWM_SUPP_E_VERSION);

    /* stop wipes keys; disabled supplicant ignores everything */
    iwm_supp_stop(&s);
    assert(!s.ptk_valid && s.state == IWM_SUPP_OFF);
    assert(iwm_supp_rx(&s, a.f, a.len) == 0);
    assert(iwm_supp_configure(&s, 0, 0, 0) == IWM_OK);
    assert(!s.enabled && !s.pmk_valid);
    assert(iwm_supp_start(&s, own, aa, rsn_ie, rsn_len, 0, 0) == IWM_ESTATE);
    assert(s.last_err == IWM_SUPP_E_NOPMK);
}

int main(void)
{
    test_vectors();
    test_handshake();                        /* WPA2-PSK */
    sae_mode = 1;                            /* d115: AKM 8 */
    rsn_ie = sae_ie;
    rsn_len = sizeof(sae_ie);
    test_handshake();
    puts("test_supp: all tests passed");
    return 0;
}
