/* SPDX-License-Identifier: GPL-2.0-only */
/* d111: SHA-1, HMAC-SHA1, IEEE 802.11 PRF, PBKDF2-SHA1, AES-128 and the
 * RFC 3394 key wrap for the in-driver WPA2-PSK supplicant.  See
 * iwm_crypto.h.  Byte-oriented and table-light: speed does not matter here
 * (a 4-way handshake costs a few dozen SHA-1 blocks and a handful of AES
 * blocks), stack depth and code clarity do. */
#if !defined(IWM_RING0)
#include <string.h>
#endif
#include "iwm_crypto.h"

/* ---- SHA-1 (FIPS 180-4) ---- */

#define ROL32(x, n) (((x) << (n)) | ((x) >> (32U - (n))))

static void sha1_block(uint32_t h[5], const uint8_t *p)
{
    uint32_t w[16];
    uint32_t a, b, c, d, e, t, f, k;
    unsigned i;
    for (i = 0; i < 16U; ++i)
        w[i] = ((uint32_t)p[4U * i] << 24) | ((uint32_t)p[4U * i + 1U] << 16) |
               ((uint32_t)p[4U * i + 2U] << 8) | (uint32_t)p[4U * i + 3U];
    a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4];
    for (i = 0; i < 80U; ++i) {
        if (i >= 16U) {
            t = w[(i + 13U) & 15U] ^ w[(i + 8U) & 15U] ^ w[(i + 2U) & 15U] ^
                w[i & 15U];
            w[i & 15U] = ROL32(t, 1U);
        }
        if (i < 20U) {
            f = (b & c) | (~b & d);
            k = 0x5a827999UL;
        } else if (i < 40U) {
            f = b ^ c ^ d;
            k = 0x6ed9eba1UL;
        } else if (i < 60U) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8f1bbcdcUL;
        } else {
            f = b ^ c ^ d;
            k = 0xca62c1d6UL;
        }
        t = ROL32(a, 5U) + f + e + k + w[i & 15U];
        e = d;
        d = c;
        c = ROL32(b, 30U);
        b = a;
        a = t;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
    memset(w, 0, sizeof(w));
}

void iwm_sha1_init(struct iwm_sha1 *c)
{
    c->h[0] = 0x67452301UL;
    c->h[1] = 0xefcdab89UL;
    c->h[2] = 0x98badcfeUL;
    c->h[3] = 0x10325476UL;
    c->h[4] = 0xc3d2e1f0UL;
    c->lo = 0;
    c->hi = 0;
    c->used = 0;
}

void iwm_sha1_update(struct iwm_sha1 *c, const void *data, unsigned len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t old = c->lo;
    c->lo += (uint32_t)len;
    if (c->lo < old)
        ++c->hi;
    while (len) {
        unsigned n = IWM_SHA1_BLOCK - c->used;
        if (n > len)
            n = len;
        memcpy(c->buf + c->used, p, n);
        c->used += n;
        p += n;
        len -= n;
        if (c->used == IWM_SHA1_BLOCK) {
            sha1_block(c->h, c->buf);
            c->used = 0;
        }
    }
}

void iwm_sha1_final(struct iwm_sha1 *c, uint8_t out[IWM_SHA1_LEN])
{
    uint32_t bits_hi = (c->hi << 3) | (c->lo >> 29);
    uint32_t bits_lo = c->lo << 3;
    unsigned i;
    c->buf[c->used++] = 0x80;
    if (c->used > 56U) {
        memset(c->buf + c->used, 0, IWM_SHA1_BLOCK - c->used);
        sha1_block(c->h, c->buf);
        c->used = 0;
    }
    memset(c->buf + c->used, 0, 56U - c->used);
    for (i = 0; i < 4U; ++i) {
        c->buf[56U + i] = (uint8_t)(bits_hi >> (24U - 8U * i));
        c->buf[60U + i] = (uint8_t)(bits_lo >> (24U - 8U * i));
    }
    sha1_block(c->h, c->buf);
    for (i = 0; i < 5U; ++i) {
        out[4U * i] = (uint8_t)(c->h[i] >> 24);
        out[4U * i + 1U] = (uint8_t)(c->h[i] >> 16);
        out[4U * i + 2U] = (uint8_t)(c->h[i] >> 8);
        out[4U * i + 3U] = (uint8_t)c->h[i];
    }
    iwm_crypto_wipe(c, sizeof(*c));
}

/* ---- HMAC-SHA1 (RFC 2104) ---- */

void iwm_hmac_sha1_vec(const uint8_t *key, unsigned key_len, unsigned n,
                       const uint8_t *const *data, const unsigned *len,
                       uint8_t out[IWM_SHA1_LEN])
{
    struct iwm_sha1 c;
    uint8_t pad[IWM_SHA1_BLOCK];
    uint8_t kh[IWM_SHA1_LEN];
    unsigned i;
    if (key_len > IWM_SHA1_BLOCK) {
        iwm_sha1_init(&c);
        iwm_sha1_update(&c, key, key_len);
        iwm_sha1_final(&c, kh);
        key = kh;
        key_len = IWM_SHA1_LEN;
    }
    memset(pad, 0, sizeof(pad));
    memcpy(pad, key, key_len);
    for (i = 0; i < IWM_SHA1_BLOCK; ++i)
        pad[i] ^= 0x36;
    iwm_sha1_init(&c);
    iwm_sha1_update(&c, pad, IWM_SHA1_BLOCK);
    for (i = 0; i < n; ++i)
        iwm_sha1_update(&c, data[i], len[i]);
    iwm_sha1_final(&c, out);
    for (i = 0; i < IWM_SHA1_BLOCK; ++i)
        pad[i] ^= 0x36 ^ 0x5c;
    iwm_sha1_init(&c);
    iwm_sha1_update(&c, pad, IWM_SHA1_BLOCK);
    iwm_sha1_update(&c, out, IWM_SHA1_LEN);
    iwm_sha1_final(&c, out);
    iwm_crypto_wipe(pad, sizeof(pad));
    iwm_crypto_wipe(kh, sizeof(kh));
}

void iwm_hmac_sha1(const uint8_t *key, unsigned key_len, const void *data,
                   unsigned data_len, uint8_t out[IWM_SHA1_LEN])
{
    const uint8_t *d[1];
    unsigned l[1];
    d[0] = (const uint8_t *)data;
    l[0] = data_len;
    iwm_hmac_sha1_vec(key, key_len, 1U, d, l, out);
}

/* ---- IEEE 802.11 PRF ---- */

void iwm_prf_sha1(const uint8_t *key, unsigned key_len, const char *label,
                  const uint8_t *data, unsigned data_len, uint8_t *out,
                  unsigned out_len)
{
    static const uint8_t zero = 0;
    const uint8_t *d[4];
    unsigned l[4];
    uint8_t counter = 0;
    uint8_t h[IWM_SHA1_LEN];
    unsigned label_len = 0, pos = 0, n;
    while (label[label_len])
        ++label_len;
    d[0] = (const uint8_t *)label; l[0] = label_len;
    d[1] = &zero;                  l[1] = 1U;
    d[2] = data;                   l[2] = data_len;
    d[3] = &counter;               l[3] = 1U;
    while (pos < out_len) {
        iwm_hmac_sha1_vec(key, key_len, 4U, d, l, h);
        n = out_len - pos;
        if (n > IWM_SHA1_LEN)
            n = IWM_SHA1_LEN;
        memcpy(out + pos, h, n);
        pos += n;
        ++counter;
    }
    iwm_crypto_wipe(h, sizeof(h));
}

/* ---- PBKDF2-HMAC-SHA1 ---- */

void iwm_pbkdf2_sha1(const uint8_t *pass, unsigned pass_len,
                     const uint8_t *salt, unsigned salt_len,
                     unsigned iterations, uint8_t *out, unsigned out_len)
{
    const uint8_t *d[2];
    unsigned l[2];
    uint8_t cnt[4];
    uint8_t u[IWM_SHA1_LEN], t[IWM_SHA1_LEN];
    uint32_t block = 1;
    unsigned pos = 0, i, j, n;
    while (pos < out_len) {
        cnt[0] = (uint8_t)(block >> 24);
        cnt[1] = (uint8_t)(block >> 16);
        cnt[2] = (uint8_t)(block >> 8);
        cnt[3] = (uint8_t)block;
        d[0] = salt; l[0] = salt_len;
        d[1] = cnt;  l[1] = 4U;
        iwm_hmac_sha1_vec(pass, pass_len, 2U, d, l, u);
        memcpy(t, u, sizeof(t));
        for (i = 1; i < iterations; ++i) {
            iwm_hmac_sha1(pass, pass_len, u, IWM_SHA1_LEN, u);
            for (j = 0; j < IWM_SHA1_LEN; ++j)
                t[j] ^= u[j];
        }
        n = out_len - pos;
        if (n > IWM_SHA1_LEN)
            n = IWM_SHA1_LEN;
        memcpy(out + pos, t, n);
        pos += n;
        ++block;
    }
    iwm_crypto_wipe(u, sizeof(u));
    iwm_crypto_wipe(t, sizeof(t));
}

/* ---- AES-128 (FIPS 197) ---- */

static const uint8_t aes_sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t aes_inv_sbox[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

static uint8_t xtime(uint8_t x)
{
    return (uint8_t)((x << 1) ^ ((x & 0x80U) ? 0x1bU : 0U));
}

static uint8_t gmul(uint8_t a, uint8_t b)
{
    uint8_t r = 0;
    while (b) {
        if (b & 1U)
            r ^= a;
        a = xtime(a);
        b >>= 1;
    }
    return r;
}

void iwm_aes128_setkey(struct iwm_aes128 *c, const uint8_t key[16])
{
    uint8_t rcon = 1, t[4], s;
    unsigned i;
    memcpy(c->rk, key, 16);
    for (i = 16; i < 176U; i += 4U) {
        memcpy(t, c->rk + i - 4U, 4);
        if ((i & 15U) == 0) {
            s = t[0];
            t[0] = (uint8_t)(aes_sbox[t[1]] ^ rcon);
            t[1] = aes_sbox[t[2]];
            t[2] = aes_sbox[t[3]];
            t[3] = aes_sbox[s];
            rcon = xtime(rcon);
        }
        c->rk[i] = (uint8_t)(c->rk[i - 16U] ^ t[0]);
        c->rk[i + 1U] = (uint8_t)(c->rk[i - 15U] ^ t[1]);
        c->rk[i + 2U] = (uint8_t)(c->rk[i - 14U] ^ t[2]);
        c->rk[i + 3U] = (uint8_t)(c->rk[i - 13U] ^ t[3]);
    }
}

/* State is column-major as in FIPS 197: s[r + 4c]. */
static void add_round_key(uint8_t s[16], const uint8_t *rk)
{
    unsigned i;
    for (i = 0; i < 16U; ++i)
        s[i] ^= rk[i];
}

void iwm_aes128_encrypt(const struct iwm_aes128 *c, const uint8_t in[16],
                        uint8_t out[16])
{
    uint8_t s[16], t[16];
    unsigned r, i, col;
    memcpy(s, in, 16);
    add_round_key(s, c->rk);
    for (r = 1; r <= 10U; ++r) {
        for (i = 0; i < 16U; ++i)                 /* SubBytes + ShiftRows */
            t[i] = aes_sbox[s[(i + 4U * (i & 3U)) & 15U]];
        if (r < 10U) {
            for (col = 0; col < 4U; ++col) {      /* MixColumns */
                uint8_t *p = t + 4U * col;
                uint8_t a0 = p[0], a1 = p[1], a2 = p[2], a3 = p[3];
                uint8_t all = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
                p[0] = (uint8_t)(a0 ^ all ^ xtime((uint8_t)(a0 ^ a1)));
                p[1] = (uint8_t)(a1 ^ all ^ xtime((uint8_t)(a1 ^ a2)));
                p[2] = (uint8_t)(a2 ^ all ^ xtime((uint8_t)(a2 ^ a3)));
                p[3] = (uint8_t)(a3 ^ all ^ xtime((uint8_t)(a3 ^ a0)));
            }
        }
        memcpy(s, t, 16);
        add_round_key(s, c->rk + 16U * r);
    }
    memcpy(out, s, 16);
    iwm_crypto_wipe(s, sizeof(s));
    iwm_crypto_wipe(t, sizeof(t));
}

void iwm_aes128_decrypt(const struct iwm_aes128 *c, const uint8_t in[16],
                        uint8_t out[16])
{
    uint8_t s[16], t[16];
    unsigned r, i, col;
    memcpy(s, in, 16);
    add_round_key(s, c->rk + 160);
    for (r = 9; ; --r) {
        for (i = 0; i < 16U; ++i)                 /* InvShiftRows + InvSubBytes */
            t[(i + 4U * (i & 3U)) & 15U] = aes_inv_sbox[s[i]];
        add_round_key(t, c->rk + 16U * r);
        if (r == 0) {
            memcpy(s, t, 16);
            break;
        }
        for (col = 0; col < 4U; ++col) {          /* InvMixColumns */
            const uint8_t *p = t + 4U * col;
            uint8_t *q = s + 4U * col;
            q[0] = (uint8_t)(gmul(p[0], 14) ^ gmul(p[1], 11) ^ gmul(p[2], 13) ^ gmul(p[3], 9));
            q[1] = (uint8_t)(gmul(p[0], 9) ^ gmul(p[1], 14) ^ gmul(p[2], 11) ^ gmul(p[3], 13));
            q[2] = (uint8_t)(gmul(p[0], 13) ^ gmul(p[1], 9) ^ gmul(p[2], 14) ^ gmul(p[3], 11));
            q[3] = (uint8_t)(gmul(p[0], 11) ^ gmul(p[1], 13) ^ gmul(p[2], 9) ^ gmul(p[3], 14));
        }
    }
    memcpy(out, s, 16);
    iwm_crypto_wipe(s, sizeof(s));
    iwm_crypto_wipe(t, sizeof(t));
}

/* ---- RFC 3394 key wrap ---- */

int iwm_aes_unwrap(const uint8_t kek[16], const uint8_t *in, unsigned n_in,
                   uint8_t *out)
{
    struct iwm_aes128 c;
    uint8_t b[16];
    unsigned n, i, j, k;
    uint32_t t;
    if (!kek || !in || !out || n_in < 24U || (n_in & 7U))
        return IWM_EINVAL;
    n = n_in / 8U - 1U;
    iwm_aes128_setkey(&c, kek);
    memcpy(b, in, 8);                              /* A */
    memcpy(out, in + 8, 8U * n);                   /* R[1..n] */
    for (j = 6; j-- > 0; ) {
        for (i = n; i >= 1U; --i) {
            t = (uint32_t)(n * j + i);
            for (k = 0; k < 4U; ++k)
                b[7U - k] ^= (uint8_t)(t >> (8U * k));
            memcpy(b + 8, out + 8U * (i - 1U), 8);
            iwm_aes128_decrypt(&c, b, b);
            memcpy(out + 8U * (i - 1U), b + 8, 8);
        }
    }
    iwm_crypto_wipe(&c, sizeof(c));
    for (k = 0; k < 8U; ++k)
        if (b[k] != 0xa6U) {
            iwm_crypto_wipe(b, sizeof(b));
            iwm_crypto_wipe(out, 8U * n);
            return IWM_EFORMAT;
        }
    iwm_crypto_wipe(b, sizeof(b));
    return IWM_OK;
}

int iwm_aes_wrap(const uint8_t kek[16], const uint8_t *in, unsigned n_in,
                 uint8_t *out)
{
    struct iwm_aes128 c;
    uint8_t b[16];
    unsigned n, i, j, k;
    uint32_t t;
    if (!kek || !in || !out || n_in < 16U || (n_in & 7U))
        return IWM_EINVAL;
    n = n_in / 8U;
    iwm_aes128_setkey(&c, kek);
    memset(b, 0xa6, 8);
    memcpy(out + 8, in, n_in);
    for (j = 0; j < 6U; ++j) {
        for (i = 1; i <= n; ++i) {
            memcpy(b + 8, out + 8U * i, 8);
            iwm_aes128_encrypt(&c, b, b);
            t = (uint32_t)(n * j + i);
            for (k = 0; k < 4U; ++k)
                b[7U - k] ^= (uint8_t)(t >> (8U * k));
            memcpy(out + 8U * i, b + 8, 8);
        }
    }
    memcpy(out, b, 8);
    iwm_crypto_wipe(&c, sizeof(c));
    iwm_crypto_wipe(b, sizeof(b));
    return IWM_OK;
}


/* ---- SHA-256 (FIPS 180-4) ---- */

static const uint32_t sha256_k[64] = {
    0x428a2f98UL, 0x71374491UL, 0xb5c0fbcfUL, 0xe9b5dba5UL,
    0x3956c25bUL, 0x59f111f1UL, 0x923f82a4UL, 0xab1c5ed5UL,
    0xd807aa98UL, 0x12835b01UL, 0x243185beUL, 0x550c7dc3UL,
    0x72be5d74UL, 0x80deb1feUL, 0x9bdc06a7UL, 0xc19bf174UL,
    0xe49b69c1UL, 0xefbe4786UL, 0x0fc19dc6UL, 0x240ca1ccUL,
    0x2de92c6fUL, 0x4a7484aaUL, 0x5cb0a9dcUL, 0x76f988daUL,
    0x983e5152UL, 0xa831c66dUL, 0xb00327c8UL, 0xbf597fc7UL,
    0xc6e00bf3UL, 0xd5a79147UL, 0x06ca6351UL, 0x14292967UL,
    0x27b70a85UL, 0x2e1b2138UL, 0x4d2c6dfcUL, 0x53380d13UL,
    0x650a7354UL, 0x766a0abbUL, 0x81c2c92eUL, 0x92722c85UL,
    0xa2bfe8a1UL, 0xa81a664bUL, 0xc24b8b70UL, 0xc76c51a3UL,
    0xd192e819UL, 0xd6990624UL, 0xf40e3585UL, 0x106aa070UL,
    0x19a4c116UL, 0x1e376c08UL, 0x2748774cUL, 0x34b0bcb5UL,
    0x391c0cb3UL, 0x4ed8aa4aUL, 0x5b9cca4fUL, 0x682e6ff3UL,
    0x748f82eeUL, 0x78a5636fUL, 0x84c87814UL, 0x8cc70208UL,
    0x90befffaUL, 0xa4506cebUL, 0xbef9a3f7UL, 0xc67178f2UL
};
static const uint32_t sha256_h0[8] = {
    0x6a09e667UL, 0xbb67ae85UL, 0x3c6ef372UL, 0xa54ff53aUL, 0x510e527fUL, 0x9b05688cUL, 0x1f83d9abUL, 0x5be0cd19UL
};

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32U - (n))))

static void sha256_block(uint32_t h[8], const uint8_t *p)
{
    uint32_t w[16];
    uint32_t a, b, c, d, e, f, g, hh, t1, t2, s0, s1;
    unsigned i;
    for (i = 0; i < 16U; ++i)
        w[i] = ((uint32_t)p[4U * i] << 24) | ((uint32_t)p[4U * i + 1U] << 16) |
               ((uint32_t)p[4U * i + 2U] << 8) | (uint32_t)p[4U * i + 3U];
    a = h[0]; b = h[1]; c = h[2]; d = h[3];
    e = h[4]; f = h[5]; g = h[6]; hh = h[7];
    for (i = 0; i < 64U; ++i) {
        if (i >= 16U) {
            s0 = w[(i + 1U) & 15U];
            s0 = ROR32(s0, 7U) ^ ROR32(s0, 18U) ^ (s0 >> 3);
            s1 = w[(i + 14U) & 15U];
            s1 = ROR32(s1, 17U) ^ ROR32(s1, 19U) ^ (s1 >> 10);
            w[i & 15U] = w[i & 15U] + s0 + w[(i + 9U) & 15U] + s1;
        }
        s1 = ROR32(e, 6U) ^ ROR32(e, 11U) ^ ROR32(e, 25U);
        t1 = hh + s1 + ((e & f) ^ (~e & g)) + sha256_k[i] + w[i & 15U];
        s0 = ROR32(a, 2U) ^ ROR32(a, 13U) ^ ROR32(a, 22U);
        t2 = s0 + ((a & b) ^ (a & c) ^ (b & c));
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    memset(w, 0, sizeof(w));
}

void iwm_sha256_init(struct iwm_sha256 *c)
{
    unsigned i;
    for (i = 0; i < 8U; ++i)
        c->h[i] = sha256_h0[i];
    c->lo = 0;
    c->hi = 0;
    c->used = 0;
}

void iwm_sha256_update(struct iwm_sha256 *c, const void *data, unsigned len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t old = c->lo;
    c->lo += (uint32_t)len;
    if (c->lo < old)
        ++c->hi;
    while (len) {
        unsigned n = IWM_SHA256_BLOCK - c->used;
        if (n > len)
            n = len;
        memcpy(c->buf + c->used, p, n);
        c->used += n;
        p += n;
        len -= n;
        if (c->used == IWM_SHA256_BLOCK) {
            sha256_block(c->h, c->buf);
            c->used = 0;
        }
    }
}

void iwm_sha256_final(struct iwm_sha256 *c, uint8_t out[IWM_SHA256_LEN])
{
    uint32_t bits_hi = (c->hi << 3) | (c->lo >> 29);
    uint32_t bits_lo = c->lo << 3;
    unsigned i;
    c->buf[c->used++] = 0x80;
    if (c->used > 56U) {
        memset(c->buf + c->used, 0, IWM_SHA256_BLOCK - c->used);
        sha256_block(c->h, c->buf);
        c->used = 0;
    }
    memset(c->buf + c->used, 0, 56U - c->used);
    for (i = 0; i < 4U; ++i) {
        c->buf[56U + i] = (uint8_t)(bits_hi >> (24U - 8U * i));
        c->buf[60U + i] = (uint8_t)(bits_lo >> (24U - 8U * i));
    }
    sha256_block(c->h, c->buf);
    for (i = 0; i < 8U; ++i) {
        out[4U * i] = (uint8_t)(c->h[i] >> 24);
        out[4U * i + 1U] = (uint8_t)(c->h[i] >> 16);
        out[4U * i + 2U] = (uint8_t)(c->h[i] >> 8);
        out[4U * i + 3U] = (uint8_t)c->h[i];
    }
    iwm_crypto_wipe(c, sizeof(*c));
}

void iwm_hmac_sha256_vec(const uint8_t *key, unsigned key_len, unsigned n,
                         const uint8_t *const *data, const unsigned *len,
                         uint8_t out[IWM_SHA256_LEN])
{
    static struct iwm_sha256 c;           /* static: ring-0 stack is small */
    static uint8_t pad[IWM_SHA256_BLOCK];
    static uint8_t kh[IWM_SHA256_LEN];
    unsigned i;
    if (key_len > IWM_SHA256_BLOCK) {
        iwm_sha256_init(&c);
        iwm_sha256_update(&c, key, key_len);
        iwm_sha256_final(&c, kh);
        key = kh;
        key_len = IWM_SHA256_LEN;
    }
    memset(pad, 0, sizeof(pad));
    memcpy(pad, key, key_len);
    for (i = 0; i < IWM_SHA256_BLOCK; ++i)
        pad[i] ^= 0x36;
    iwm_sha256_init(&c);
    iwm_sha256_update(&c, pad, IWM_SHA256_BLOCK);
    for (i = 0; i < n; ++i)
        iwm_sha256_update(&c, data[i], len[i]);
    iwm_sha256_final(&c, out);
    for (i = 0; i < IWM_SHA256_BLOCK; ++i)
        pad[i] ^= 0x36 ^ 0x5c;
    iwm_sha256_init(&c);
    iwm_sha256_update(&c, pad, IWM_SHA256_BLOCK);
    iwm_sha256_update(&c, out, IWM_SHA256_LEN);
    iwm_sha256_final(&c, out);
    iwm_crypto_wipe(pad, sizeof(pad));
    iwm_crypto_wipe(kh, sizeof(kh));
}

void iwm_hmac_sha256(const uint8_t *key, unsigned key_len, const void *data,
                     unsigned data_len, uint8_t out[IWM_SHA256_LEN])
{
    const uint8_t *d[1];
    unsigned l[1];
    d[0] = (const uint8_t *)data;
    l[0] = data_len;
    iwm_hmac_sha256_vec(key, key_len, 1U, d, l, out);
}

void iwm_hkdf_sha256_extract(const uint8_t *salt, unsigned salt_len,
                             unsigned n, const uint8_t *const *data,
                             const unsigned *len, uint8_t prk[32])
{
    static const uint8_t zero[32] = { 0 };
    if (!salt) {
        salt = zero;
        salt_len = sizeof(zero);
    }
    iwm_hmac_sha256_vec(salt, salt_len, n, data, len, prk);
}

int iwm_hkdf_sha256_expand(const uint8_t prk[32], const void *info,
                           unsigned info_len, uint8_t *out, unsigned out_len)
{
    const uint8_t *d[3];
    unsigned l[3];
    uint8_t t[32], ctr = 1;
    unsigned pos = 0, take, have = 0;
    if (!prk || (!out && out_len) || out_len > 255U * 32U)
        return IWM_EINVAL;
    d[0] = t;
    d[1] = (const uint8_t *)info;
    d[2] = &ctr;
    l[1] = info_len;
    l[2] = 1U;
    while (pos < out_len) {
        l[0] = have;
        iwm_hmac_sha256_vec(prk, 32U, 3U, d, l, t);
        have = 32U;
        take = out_len - pos;
        if (take > 32U)
            take = 32U;
        memcpy(out + pos, t, take);
        pos += take;
        ++ctr;
    }
    iwm_crypto_wipe(t, sizeof(t));
    return IWM_OK;
}

void iwm_kdf_sha256(const uint8_t *key, unsigned key_len, const char *label,
                    const uint8_t *context, unsigned context_len,
                    uint8_t *out, unsigned out_bits)
{
    const uint8_t *d[4];
    unsigned l[4];
    uint8_t ctr[2], bits[2];
    uint8_t h[IWM_SHA256_LEN];
    unsigned label_len = 0, pos = 0, n, out_len = out_bits / 8U;
    uint16_t i = 1;
    while (label[label_len])
        ++label_len;
    bits[0] = (uint8_t)out_bits;
    bits[1] = (uint8_t)(out_bits >> 8);
    d[0] = ctr;                          l[0] = 2U;
    d[1] = (const uint8_t *)label;       l[1] = label_len;
    d[2] = context;                      l[2] = context_len;
    d[3] = bits;                         l[3] = 2U;
    while (pos < out_len) {
        ctr[0] = (uint8_t)i;
        ctr[1] = (uint8_t)(i >> 8);
        iwm_hmac_sha256_vec(key, key_len, 4U, d, l, h);
        n = out_len - pos;
        if (n > IWM_SHA256_LEN)
            n = IWM_SHA256_LEN;
        memcpy(out + pos, h, n);
        pos += n;
        ++i;
    }
    iwm_crypto_wipe(h, sizeof(h));
}

/* ---- AES-128-CMAC (RFC 4493) ---- */

static void cmac_dbl(uint8_t b[16])
{
    unsigned i;
    uint8_t carry = (uint8_t)(b[0] >> 7), next;
    for (i = 0; i < 15U; ++i) {
        next = (uint8_t)(b[i + 1U] >> 7);
        b[i] = (uint8_t)((b[i] << 1) | next);
    }
    b[15] = (uint8_t)(b[15] << 1);
    if (carry)
        b[15] ^= 0x87;
}

void iwm_aes_cmac(const uint8_t key[16], const uint8_t *data, unsigned len,
                  uint8_t out[16])
{
    static struct iwm_aes128 c;
    static uint8_t k[16], x[16], y[16];
    unsigned i, blocks, rem, j;
    iwm_aes128_setkey(&c, key);
    memset(k, 0, 16);
    iwm_aes128_encrypt(&c, k, k);
    cmac_dbl(k);                                   /* K1 */
    blocks = (len + 15U) / 16U;
    if (blocks == 0)
        blocks = 1;
    rem = len - (blocks - 1U) * 16U;               /* bytes in the last block */
    if (len == 0)
        rem = 0;
    memset(x, 0, 16);
    for (i = 0; i + 1U < blocks; ++i) {
        for (j = 0; j < 16U; ++j)
            y[j] = (uint8_t)(x[j] ^ data[16U * i + j]);
        iwm_aes128_encrypt(&c, y, x);
    }
    memset(y, 0, 16);
    if (len && rem == 16U) {
        for (j = 0; j < 16U; ++j)
            y[j] = (uint8_t)(x[j] ^ data[16U * (blocks - 1U) + j] ^ k[j]);
    } else {
        cmac_dbl(k);                               /* K2 */
        for (j = 0; j < rem; ++j)
            y[j] = data[16U * (blocks - 1U) + j];
        y[rem] = 0x80;
        for (j = 0; j < 16U; ++j)
            y[j] = (uint8_t)(y[j] ^ x[j] ^ k[j]);
    }
    iwm_aes128_encrypt(&c, y, out);
    iwm_crypto_wipe(&c, sizeof(c));
    iwm_crypto_wipe(k, sizeof(k));
    iwm_crypto_wipe(x, sizeof(x));
    iwm_crypto_wipe(y, sizeof(y));
}

int iwm_crypto_memcmp(const void *a, const void *b, unsigned n)
{
    const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
    uint8_t d = 0;
    unsigned i;
    for (i = 0; i < n; ++i)
        d |= (uint8_t)(x[i] ^ y[i]);
    return d != 0;
}

void iwm_crypto_wipe(void *p, unsigned n)
{
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--)
        *v++ = 0;
}


/* ---- d120: CCMP-128 for individually addressed robust management frames ----
 * IEEE 802.11-2020 12.5.3.3 as Linux net/mac80211/wpa.c ccmp_gcmp_aad() and
 * ccmp_special_blocks() build it for a 24-byte management header: AAD = FC
 * (Retry, PwrMgt and MoreData cleared, Protected set; subtype kept), A1, A2,
 * A3, SC with the sequence number masked (fragment number kept); nonce =
 * flags (priority 0, Management bit 4) | A2 | PN5..PN0.  CCM with M = 8,
 * L = 2 (RFC 3610). */

static void ccmp_mgmt_blocks(const uint8_t *hdr, const uint8_t pn[6],
                             uint8_t nonce[13], uint8_t aad[32])
{
    unsigned i;
    nonce[0] = 0x10;                         /* Management, priority 0 */
    memcpy(nonce + 1, hdr + 10, 6);          /* A2 */
    for (i = 0; i < 6U; ++i)
        nonce[7U + i] = pn[5U - i];          /* PN5 first */
    memset(aad, 0, 32);
    aad[0] = 0;                              /* l(a) = 22, big endian */
    aad[1] = 22;
    aad[2] = hdr[0];
    aad[3] = (uint8_t)((hdr[1] & (uint8_t)~0x38U) | 0x40U);
    memcpy(aad + 4, hdr + 4, 18);            /* A1, A2, A3 */
    aad[22] = (uint8_t)(hdr[22] & 0x0fU);    /* fragment number only */
    aad[23] = 0;
}

/* CBC-MAC tag T (8 bytes, before the counter-0 mask) over B0, the AAD and
 * the plaintext p[0..n). */
static void ccmp_mac(const struct iwm_aes128 *c, const uint8_t nonce[13],
                     const uint8_t aad[32], const uint8_t *p, unsigned n,
                     uint8_t t[16])
{
    uint8_t b[16];
    unsigned i, j, k;
    b[0] = 0x59;                             /* Adata, M = 8, L = 2 */
    memcpy(b + 1, nonce, 13);
    b[14] = (uint8_t)(n >> 8);
    b[15] = (uint8_t)n;
    iwm_aes128_encrypt(c, b, t);
    for (k = 0; k < 2U; ++k) {               /* 2 + 22 AAD bytes, padded */
        for (j = 0; j < 16U; ++j)
            b[j] = (uint8_t)(t[j] ^ aad[16U * k + j]);
        iwm_aes128_encrypt(c, b, t);
    }
    for (i = 0; i < n; i += 16U) {
        for (j = 0; j < 16U; ++j)
            b[j] = (uint8_t)(t[j] ^ (i + j < n ? p[i + j] : 0U));
        iwm_aes128_encrypt(c, b, t);
    }
    iwm_crypto_wipe(b, sizeof(b));
}

/* Counter block i (A_i) encrypted into s. */
static void ccmp_ctr(const struct iwm_aes128 *c, const uint8_t nonce[13],
                     unsigned i, uint8_t s[16])
{
    uint8_t a[16];
    a[0] = 0x01;                             /* L = 2 */
    memcpy(a + 1, nonce, 13);
    a[14] = (uint8_t)(i >> 8);
    a[15] = (uint8_t)i;
    iwm_aes128_encrypt(c, a, s);
}

/* XOR p[0..n) with the key stream from counter 1 into out (may equal p). */
static void ccmp_crypt(const struct iwm_aes128 *c, const uint8_t nonce[13],
                       const uint8_t *p, unsigned n, uint8_t *out)
{
    uint8_t s[16];
    unsigned i, j;
    for (i = 0; i < n; i += 16U) {
        ccmp_ctr(c, nonce, 1U + i / 16U, s);
        for (j = 0; j < 16U && i + j < n; ++j)
            out[i + j] = (uint8_t)(p[i + j] ^ s[j]);
    }
    iwm_crypto_wipe(s, sizeof(s));
}

uint16_t iwm_ccmp_mgmt_encrypt(const uint8_t tk[16], const uint8_t pn[6],
                               uint8_t keyid, const uint8_t *in,
                               uint16_t in_len, uint8_t *out, uint16_t cap)
{
    struct iwm_aes128 c;
    uint8_t nonce[13], aad[32], t[16], s[16];
    unsigned n, i;
    if (!tk || !pn || !in || !out || in_len < IWM_CCMP_MGMT_HDR ||
        (in[0] & 0x0cU) != 0U || keyid > 3U ||
        (uint32_t)in_len + IWM_CCMP_MGMT_OVERHEAD > cap)
        return 0;
    n = (unsigned)in_len - IWM_CCMP_MGMT_HDR;
    ccmp_mgmt_blocks(in, pn, nonce, aad);
    iwm_aes128_setkey(&c, tk);
    ccmp_mac(&c, nonce, aad, in + IWM_CCMP_MGMT_HDR, n, t);
    ccmp_ctr(&c, nonce, 0U, s);
    memcpy(out, in, IWM_CCMP_MGMT_HDR);
    out[1] = (uint8_t)(out[1] | 0x40U);       /* Protected */
    out[24] = pn[0];
    out[25] = pn[1];
    out[26] = 0;
    out[27] = (uint8_t)(0x20U | (keyid << 6)); /* ExtIV, key id */
    out[28] = pn[2];
    out[29] = pn[3];
    out[30] = pn[4];
    out[31] = pn[5];
    ccmp_crypt(&c, nonce, in + IWM_CCMP_MGMT_HDR, n, out + 32);
    for (i = 0; i < 8U; ++i)
        out[32U + n + i] = (uint8_t)(t[i] ^ s[i]);
    iwm_crypto_wipe(&c, sizeof(c));
    iwm_crypto_wipe(t, sizeof(t));
    iwm_crypto_wipe(s, sizeof(s));
    return (uint16_t)(in_len + IWM_CCMP_MGMT_OVERHEAD);
}

int iwm_ccmp_mgmt_decrypt(const uint8_t tk[16], const uint8_t *in,
                          uint16_t in_len, uint8_t *out, uint16_t cap,
                          uint16_t *out_len, uint8_t pn[6])
{
    struct iwm_aes128 c;
    uint8_t nonce[13], aad[32], t[16], s[16], mic[8];
    unsigned n, i;
    int rc;
    if (!tk || !in || !out || !out_len || !pn)
        return IWM_EINVAL;
    *out_len = 0;
    if (in_len < IWM_CCMP_MGMT_HDR + IWM_CCMP_MGMT_OVERHEAD ||
        (in[0] & 0x0cU) != 0U || !(in[1] & 0x40U) || !(in[27] & 0x20U))
        return IWM_EFORMAT;
    n = (unsigned)in_len - IWM_CCMP_MGMT_HDR - IWM_CCMP_MGMT_OVERHEAD;
    if (IWM_CCMP_MGMT_HDR + n > cap)
        return IWM_EOVERFLOW;
    pn[0] = in[24];
    pn[1] = in[25];
    pn[2] = in[28];
    pn[3] = in[29];
    pn[4] = in[30];
    pn[5] = in[31];
    ccmp_mgmt_blocks(in, pn, nonce, aad);
    iwm_aes128_setkey(&c, tk);
    memcpy(out, in, IWM_CCMP_MGMT_HDR);
    ccmp_crypt(&c, nonce, in + 32, n, out + IWM_CCMP_MGMT_HDR);
    ccmp_mac(&c, nonce, aad, out + IWM_CCMP_MGMT_HDR, n, t);
    ccmp_ctr(&c, nonce, 0U, s);
    for (i = 0; i < 8U; ++i)
        mic[i] = (uint8_t)(t[i] ^ s[i]);
    rc = iwm_crypto_memcmp(mic, in + 32U + n, 8U) ? IWM_EFORMAT : IWM_OK;
    if (rc == IWM_OK) {
        out[1] = (uint8_t)(out[1] & (uint8_t)~0x40U);
        *out_len = (uint16_t)(IWM_CCMP_MGMT_HDR + n);
    } else {
        iwm_crypto_wipe(out, IWM_CCMP_MGMT_HDR + n);
    }
    iwm_crypto_wipe(&c, sizeof(c));
    iwm_crypto_wipe(t, sizeof(t));
    iwm_crypto_wipe(s, sizeof(s));
    return rc;
}
