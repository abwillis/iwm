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
