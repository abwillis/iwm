/* SPDX-License-Identifier: GPL-2.0-only */
/* d115: SAE (WPA3-Personal), station side; see iwm_sae.h.  IEEE 802.11-2020
 * 12.4 with group 19 and the hunting-and-pecking password element. */
#if !defined(IWM_RING0)
#include <string.h>
#endif
#include "iwm_sae.h"
#include "iwm_crypto.h"
#include "iwm_ecc.h"

/* Loop count of the password-element search.  The standard keeps going to
 * k = 40 iterations whatever it found, to hide the number of iterations
 * from a timing observer.  Default: stop at the first hit. */
#ifndef IWM_SAE_CONST_ITER
#define IWM_SAE_CONST_ITER 0
#endif
#define IWM_SAE_K 40U

static void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

void iwm_sae_init(struct iwm_sae *s)
{
    memset(s, 0, sizeof(*s));
}

void iwm_sae_mix(struct iwm_sae *s, const void *data, unsigned len)
{
    static struct iwm_sha256 c;
    iwm_sha256_init(&c);
    iwm_sha256_update(&c, s->pool, sizeof(s->pool));
    iwm_sha256_update(&c, &s->pool_ctr, sizeof(s->pool_ctr));
    if (data && len)
        iwm_sha256_update(&c, data, len);
    iwm_sha256_final(&c, s->pool);
    ++s->pool_ctr;
}

/* A random value in [2, r-1]. */
static void rand_scalar(struct iwm_sae *s, uint8_t out[32])
{
    static const uint8_t two[32] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                     0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                     0, 0, 0, 0, 0, 0, 0, 2 };
    unsigned tries = 0;
    do {
        iwm_hmac_sha256(s->pool, sizeof(s->pool), "sae-rand", 8U, out);
        iwm_sae_mix(s, out, 32U);                 /* forward only */
    } while ((iwm_p256_cmp(out, iwm_p256_r) >= 0 ||
              iwm_p256_cmp(out, two) < 0) && ++tries < 64U);
}

int iwm_sae_configure(struct iwm_sae *s, const uint8_t *ssid, unsigned ssid_len,
                      const uint8_t *pwd, unsigned pwd_len)
{
    if (!s)
        return IWM_EINVAL;
    iwm_sae_stop(s);
    iwm_crypto_wipe(s->pwd, sizeof(s->pwd));
    s->pwd_len = 0;
    s->enabled = 0;
    s->ssid_len = 0;
    if (!pwd)
        return IWM_OK;
    if (!ssid || !ssid_len || ssid_len > 32U || !pwd_len ||
        pwd_len > IWM_SAE_PWD_MAX)
        return IWM_EINVAL;
    memcpy(s->ssid, ssid, ssid_len);
    s->ssid_len = (uint8_t)ssid_len;
    memcpy(s->pwd, pwd, pwd_len);
    s->pwd_len = (uint8_t)pwd_len;
    s->enabled = 1;
    return IWM_OK;
}

int iwm_sae_wants(const struct iwm_sae *s, const uint8_t *ssid,
                  unsigned ssid_len)
{
    return s && s->enabled && ssid && ssid_len == s->ssid_len &&
           memcmp(ssid, s->ssid, ssid_len) == 0;
}

void iwm_sae_set_h2e(struct iwm_sae *s, int enabled)
{
    if (s)
        s->h2e = (uint8_t)(enabled != 0);
}

void iwm_sae_wipe(struct iwm_sae *s)
{
    if (!s)
        return;
    iwm_crypto_wipe(s->pwe, sizeof(s->pwe));
    iwm_crypto_wipe(s->rnd, sizeof(s->rnd));
    iwm_crypto_wipe(s->scalar, sizeof(s->scalar));
    iwm_crypto_wipe(s->elem, sizeof(s->elem));
    iwm_crypto_wipe(s->pscalar, sizeof(s->pscalar));
    iwm_crypto_wipe(s->pelem, sizeof(s->pelem));
    iwm_crypto_wipe(s->kck, sizeof(s->kck));
    iwm_crypto_wipe(s->pmk, sizeof(s->pmk));
    iwm_crypto_wipe(s->pmkid, sizeof(s->pmkid));
}

void iwm_sae_stop(struct iwm_sae *s)
{
    if (!s)
        return;
    s->state = IWM_SAE_IDLE;
    s->last_err = IWM_SAE_E_NONE;
    s->status = 0;
    s->token_len = 0;
    s->tokens = 0;
    s->send_confirm = 0;
    s->tx_len = 0;
    iwm_sae_wipe(s);
}

/* 12.4.4.2.2: the password element PWE = (x, y). */
static int derive_pwe(struct iwm_sae *s)
{
    uint8_t addrs[12];
    uint8_t seed[32], value[32], y[32], counter;
    const uint8_t *d[2];
    unsigned l[2];
    unsigned n;
    int found = 0;
    if (memcmp(s->own, s->peer, 6) > 0) {
        memcpy(addrs, s->own, 6);
        memcpy(addrs + 6, s->peer, 6);
    } else {
        memcpy(addrs, s->peer, 6);
        memcpy(addrs + 6, s->own, 6);
    }
    for (n = 1; n <= 255U; ++n) {
        counter = (uint8_t)n;
        d[0] = s->pwd;   l[0] = s->pwd_len;
        d[1] = &counter; l[1] = 1U;
        iwm_hmac_sha256_vec(addrs, 12U, 2U, d, l, seed);
        iwm_kdf_sha256(seed, 32U, "SAE Hunting and Pecking", iwm_p256_p, 32U,
                       value, 256U);
        ++s->hnp_iter;
        if (!found && iwm_p256_cmp(value, iwm_p256_p) < 0 &&
            iwm_p256_solve_y(y, value, (unsigned)(seed[31] & 1U))) {
            memcpy(s->pwe, value, 32);
            memcpy(s->pwe + 32, y, 32);
            found = 1;
        }
        if (found && (!IWM_SAE_CONST_ITER || n >= IWM_SAE_K))
            break;
    }
    iwm_crypto_wipe(seed, sizeof(seed));
    return found ? IWM_OK : IWM_ENOTSUP;
}

static void be_sub(uint8_t out[32], const uint8_t a[32], const uint8_t b[32])
{
    int i;
    unsigned borrow = 0;
    for (i = 31; i >= 0; --i) {
        unsigned av = a[i], bv = (unsigned)b[i] + borrow;
        out[i] = (uint8_t)(av - bv);
        borrow = av < bv;
    }
}

/* IEEE 802.11 H2E for group 19, without a password identifier. */
static int derive_pwe_h2e(struct iwm_sae *s)
{
    static const char l1[] = "SAE Hash to Element u1 P1";
    static const char l2[] = "SAE Hash to Element u2 P2";
    static const uint8_t zero[32] = { 0 };
    static const uint8_t rm1[32] = {
        0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,
        0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
        0xbc,0xe6,0xfa,0xad,0xa7,0x17,0x9e,0x84,
        0xf3,0xb9,0xca,0xc2,0xfc,0x63,0x25,0x50
    };
    uint8_t prk[32], wide[48], u[32], p1[64], p2[64], addrs[12], val[32];
    const uint8_t *d[1];
    unsigned l[1];
    int rc;

    d[0] = s->pwd; l[0] = s->pwd_len;
    iwm_hkdf_sha256_extract(s->ssid, s->ssid_len, 1U, d, l, prk);
    rc = iwm_hkdf_sha256_expand(prk, l1, sizeof(l1) - 1U, wide, sizeof(wide));
    if (rc != IWM_OK)
        goto out;
    iwm_p256_reduce48(u, wide);
    rc = iwm_p256_sswu(p1, p1 + 32, u);
    if (rc != IWM_OK)
        goto out;
    rc = iwm_hkdf_sha256_expand(prk, l2, sizeof(l2) - 1U, wide, sizeof(wide));
    if (rc != IWM_OK)
        goto out;
    iwm_p256_reduce48(u, wide);
    rc = iwm_p256_sswu(p2, p2 + 32, u);
    if (rc != IWM_OK)
        goto out;
    rc = iwm_p256_add(p1, p1 + 32, p1, p1 + 32, p2, p2 + 32);
    if (rc != 1) {
        rc = IWM_EFORMAT;
        goto out;
    }

    if (memcmp(s->own, s->peer, 6) > 0) {
        memcpy(addrs, s->own, 6); memcpy(addrs + 6, s->peer, 6);
    } else {
        memcpy(addrs, s->peer, 6); memcpy(addrs + 6, s->own, 6);
    }
    d[0] = addrs; l[0] = sizeof(addrs);
    iwm_hkdf_sha256_extract(zero, sizeof(zero), 1U, d, l, val);
    if (iwm_p256_cmp(val, rm1) >= 0)
        be_sub(val, val, rm1);
    {
        int i;                                  /* (val mod (r-1)) + 1 */
        for (i = 31; i >= 0; --i)
            if (++val[i] != 0)
                break;
    }
    rc = iwm_p256_mul(s->pwe, s->pwe + 32, val, p1, p1 + 32);
    rc = rc == 1 ? IWM_OK : IWM_EFORMAT;
    if (rc == IWM_OK)
        ++s->h2e_runs;
out:
    iwm_crypto_wipe(prk, sizeof(prk));
    iwm_crypto_wipe(wide, sizeof(wide));
    iwm_crypto_wipe(u, sizeof(u));
    iwm_crypto_wipe(p1, sizeof(p1));
    iwm_crypto_wipe(p2, sizeof(p2));
    iwm_crypto_wipe(val, sizeof(val));
    return rc;
}

/* The Authentication frame body of our commit (with the token, if any). */
static void build_commit(struct iwm_sae *s)
{
    uint8_t *p = s->tx;
    put_le16(p, IWM_SAE_ALG);
    put_le16(p + 2, 1U);
    put_le16(p + 4, s->h2e ? IWM_SAE_STATUS_H2E : 0U);
    put_le16(p + 6, IWM_SAE_GROUP);
    p += 8;
    if (s->token_len) {
        if (s->h2e) {
            *p++ = 255U;                       /* Element ID Extension */
            *p++ = (uint8_t)(s->token_len + 1U);
            *p++ = IWM_SAE_EXT_TOKEN;
        }
        memcpy(p, s->token, s->token_len);
        p += s->token_len;
    }
    memcpy(p, s->scalar, 32);
    memcpy(p + 32, s->elem, 64);
    s->tx_len = (uint16_t)(p + 96 - s->tx);
    ++s->tx_commit;
}

static void confirm_mac(struct iwm_sae *s, uint16_t sc, const uint8_t *sa,
                        const uint8_t *ea, const uint8_t *sb,
                        const uint8_t *eb, uint8_t out[32])
{
    uint8_t scb[2];
    const uint8_t *d[5];
    unsigned l[5];
    put_le16(scb, sc);
    d[0] = scb; l[0] = 2U;
    d[1] = sa;  l[1] = 32U;
    d[2] = ea;  l[2] = 64U;
    d[3] = sb;  l[3] = 32U;
    d[4] = eb;  l[4] = 64U;
    iwm_hmac_sha256_vec(s->kck, 32U, 5U, d, l, out);
}

static void build_confirm(struct iwm_sae *s)
{
    uint8_t *p = s->tx;
    if (s->send_confirm < 0xffffU)
        ++s->send_confirm;
    put_le16(p, IWM_SAE_ALG);
    put_le16(p + 2, 2U);
    put_le16(p + 4, 0U);
    put_le16(p + 6, s->send_confirm);
    confirm_mac(s, s->send_confirm, s->scalar, s->elem, s->pscalar, s->pelem,
                p + 8);
    s->tx_len = 40U;
    ++s->tx_confirm;
}

int iwm_sae_start_fixed(struct iwm_sae *s, const uint8_t own[6],
                        const uint8_t peer[6], const uint8_t rnd[32],
                        const uint8_t mask[32])
{
    uint8_t mx[32], my[32], r[32], m[32];
    int rc;
    if (!s || !own || !peer)
        return IWM_EINVAL;
    iwm_sae_stop(s);
    if (!s->enabled) {
        s->last_err = IWM_SAE_E_NOPWD;
        s->state = IWM_SAE_FAILED;
        return IWM_ESTATE;
    }
    memcpy(s->own, own, 6);
    memcpy(s->peer, peer, 6);
    iwm_sae_mix(s, s->own, 6U);                   /* never the same pool twice */
    iwm_sae_mix(s, s->peer, 6U);
    if ((s->h2e ? derive_pwe_h2e(s) : derive_pwe(s)) != IWM_OK) {
        s->last_err = IWM_SAE_E_PWE;
        s->state = IWM_SAE_FAILED;
        return IWM_ENOTSUP;
    }
    for (;;) {
        if (rnd && mask) {
            memcpy(r, rnd, 32);
            memcpy(m, mask, 32);
        } else {
            rand_scalar(s, r);
            rand_scalar(s, m);
        }
        iwm_p256_scalar_add(s->scalar, r, m);
        {
            static const uint8_t two[32] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                             0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                             0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
            if (iwm_p256_cmp(s->scalar, two) >= 0)
                break;
        }
        if (rnd && mask) {
            s->last_err = IWM_SAE_E_SCALAR;
            s->state = IWM_SAE_FAILED;
            return IWM_ERANGE;
        }
    }
    memcpy(s->rnd, r, 32);
    rc = iwm_p256_mul(mx, my, m, s->pwe, s->pwe + 32);
    if (rc != 1) {
        s->last_err = IWM_SAE_E_PWE;
        s->state = IWM_SAE_FAILED;
        return IWM_EINVAL;
    }
    iwm_p256_neg_y(my);                           /* COMMIT-ELEMENT = -(m PWE) */
    memcpy(s->elem, mx, 32);
    memcpy(s->elem + 32, my, 32);
    iwm_crypto_wipe(m, sizeof(m));
    iwm_crypto_wipe(r, sizeof(r));
    build_commit(s);
    s->state = IWM_SAE_COMMITTED;
    return IWM_OK;
}

int iwm_sae_start(struct iwm_sae *s, const uint8_t own[6],
                  const uint8_t peer[6])
{
    return iwm_sae_start_fixed(s, own, peer, NULL, NULL);
}

static unsigned fail(struct iwm_sae *s, uint8_t err, uint16_t status)
{
    s->last_err = err;
    s->status = status;
    s->state = IWM_SAE_FAILED;
    return IWM_SAE_ACT_FAIL;
}

/* 12.4.5.4 on the peer commit, then K, KCK, PMK, PMKID. */
static unsigned process_commit(struct iwm_sae *s, const uint8_t *sc,
                               const uint8_t *el)
{
    static const uint8_t two[32] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                     0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                     0, 0, 0, 2 };
    static const uint8_t zero32[32] = { 0 };
    uint8_t tx[32], ty[32], kx[32], ky[32], val[32], keyseed[32], keys[64];
    if (iwm_p256_cmp(sc, two) < 0 || iwm_p256_cmp(sc, iwm_p256_r) >= 0)
        return fail(s, IWM_SAE_E_SCALAR, 0);
    if (!iwm_p256_on_curve(el, el + 32))
        return fail(s, IWM_SAE_E_ELEMENT, 0);
    if (memcmp(sc, s->scalar, 32) == 0 && memcmp(el, s->elem, 64) == 0)
        return fail(s, IWM_SAE_E_REFLECT, 0);
    memcpy(s->pscalar, sc, 32);
    memcpy(s->pelem, el, 64);
    /* K = rand * (peer-scalar * PWE + PEER-ELEMENT) */
    if (iwm_p256_mul(tx, ty, sc, s->pwe, s->pwe + 32) != 1 ||
        iwm_p256_add(tx, ty, tx, ty, el, el + 32) != 1 ||
        iwm_p256_mul(kx, ky, s->rnd, tx, ty) != 1)
        return fail(s, IWM_SAE_E_ELEMENT, 0);
    iwm_hmac_sha256(zero32, 32U, kx, 32U, keyseed);
    iwm_p256_scalar_add(val, s->scalar, s->pscalar);
    iwm_kdf_sha256(keyseed, 32U, "SAE KCK and PMK", val, 32U, keys, 512U);
    memcpy(s->kck, keys, 32);
    memcpy(s->pmk, keys + 32, 32);
    memcpy(s->pmkid, val, 16);
    iwm_crypto_wipe(keys, sizeof(keys));
    iwm_crypto_wipe(keyseed, sizeof(keyseed));
    iwm_crypto_wipe(kx, sizeof(kx));
    iwm_crypto_wipe(s->rnd, sizeof(s->rnd));
    return 0;
}

unsigned iwm_sae_rx(struct iwm_sae *s, const uint8_t *b, unsigned len)
{
    unsigned seq, status, act;
    if (!s || !b || len < 6U || iwm_get_le16(b) != IWM_SAE_ALG ||
        s->state == IWM_SAE_IDLE || s->state == IWM_SAE_FAILED ||
        s->state == IWM_SAE_ACCEPTED)
        return 0;
    seq = iwm_get_le16(b + 2);
    status = iwm_get_le16(b + 4);
    if (status == IWM_SAE_STATUS_TOKEN && seq == 1U) {
        const uint8_t *tok = b + 8;
        unsigned tok_len = len >= 8U ? len - 8U : 0U;
        if (s->h2e && tok_len >= 3U && tok[0] == 255U &&
            tok[1] >= 1U && tok[2] == IWM_SAE_EXT_TOKEN &&
            (unsigned)tok[1] + 2U == tok_len) {
            tok_len = (unsigned)tok[1] - 1U;
            tok += 3;
        } else if (s->h2e) {
            tok_len = IWM_SAE_TOKEN_MAX + 1U;      /* malformed container */
        }
        if (len < 8U || iwm_get_le16(b + 6) != IWM_SAE_GROUP ||
            tok_len > IWM_SAE_TOKEN_MAX) {
            ++s->drops;
            return 0;
        }
        if (s->state != IWM_SAE_COMMITTED)
            return 0;
        if (s->tokens >= 3U)
            return fail(s, IWM_SAE_E_TOKEN, (uint16_t)status);
        ++s->tokens;
        s->token_len = (uint8_t)tok_len;
        memcpy(s->token, tok, s->token_len);
        build_commit(s);
        return IWM_SAE_ACT_TX;
    }
    if (status == IWM_SAE_STATUS_GROUP)
        return fail(s, IWM_SAE_E_GROUP, (uint16_t)status);
    if (status == IWM_SAE_STATUS_H2E && !s->h2e)
        return fail(s, IWM_SAE_E_H2E, (uint16_t)status);
    if (status != 0U && !(s->h2e && status == IWM_SAE_STATUS_H2E))
        return fail(s, IWM_SAE_E_STATUS, (uint16_t)status);
    if (seq == 1U) {                               /* the AP's commit */
        if (len < 8U + 96U) {
            ++s->drops;
            return 0;
        }
        if (iwm_get_le16(b + 6) != IWM_SAE_GROUP)
            return fail(s, IWM_SAE_E_GROUP, 0);
        ++s->rx_commit;
        if (s->state == IWM_SAE_COMMITTED) {
            act = process_commit(s, b + 8, b + 40);
            if (act)
                return act;
            build_confirm(s);
            s->state = IWM_SAE_CONFIRMED;
            return IWM_SAE_ACT_TX;
        }
        /* a repeated commit after ours was answered: confirm again with the
         * next counter; anything else is not the AP's commit */
        if (memcmp(b + 8, s->pscalar, 32) == 0 &&
            memcmp(b + 40, s->pelem, 64) == 0) {
            build_confirm(s);
            return IWM_SAE_ACT_TX;
        }
        ++s->drops;
        return 0;
    }
    if (seq == 2U) {                               /* the AP's confirm */
        uint8_t mac[32];
        if (len < 6U + 2U + 32U) {
            ++s->drops;
            return 0;
        }
        ++s->rx_confirm;
        if (s->state != IWM_SAE_CONFIRMED) {
            ++s->drops;
            return 0;
        }
        confirm_mac(s, (uint16_t)iwm_get_le16(b + 6), s->pscalar, s->pelem,
                    s->scalar, s->elem, mac);
        if (iwm_crypto_memcmp(mac, b + 8, 32U) != 0)
            return fail(s, IWM_SAE_E_CONFIRM, 0);
        s->state = IWM_SAE_ACCEPTED;
        return IWM_SAE_ACT_DONE;
    }
    ++s->drops;
    return 0;
}
