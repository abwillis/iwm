/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef IWM_CRYPTO_H
#define IWM_CRYPTO_H

/* d111: the primitives of the driver's own WPA2-PSK supplicant (iwm_supp.c)
 * and of SSIDCONNECT's PSK-to-PMK step: SHA-1, HMAC-SHA1, the IEEE 802.11
 * PRF, PBKDF2-SHA1, AES-128 and the RFC 3394 key wrap.  Portable C with no
 * library calls other than memcpy/memset, so the same file builds for ring 0,
 * ring 3 and the host tests.  Locals stay small (the largest frame is
 * iwm_hmac_sha1's, about 250 bytes): the driver calls these from the
 * interrupt-time RX drain. */

#include "iwm_types.h"

#define IWM_SHA1_LEN    20U
#define IWM_SHA1_BLOCK  64U

struct iwm_sha1 {
    uint32_t h[5];
    uint32_t lo, hi;          /* message length in bytes */
    uint8_t buf[IWM_SHA1_BLOCK];
    unsigned used;
};

void iwm_sha1_init(struct iwm_sha1 *c);
void iwm_sha1_update(struct iwm_sha1 *c, const void *data, unsigned len);
void iwm_sha1_final(struct iwm_sha1 *c, uint8_t out[IWM_SHA1_LEN]);

/* HMAC-SHA1 over the concatenation of n (pointer, length) pairs. */
void iwm_hmac_sha1_vec(const uint8_t *key, unsigned key_len, unsigned n,
                       const uint8_t *const *data, const unsigned *len,
                       uint8_t out[IWM_SHA1_LEN]);
void iwm_hmac_sha1(const uint8_t *key, unsigned key_len, const void *data,
                   unsigned data_len, uint8_t out[IWM_SHA1_LEN]);

/* IEEE 802.11 PRF-n (12.7.1.2): out_len bytes of
 * HMAC-SHA1(key, label || 0 || data || i) for i = 0, 1, ... */
void iwm_prf_sha1(const uint8_t *key, unsigned key_len, const char *label,
                  const uint8_t *data, unsigned data_len, uint8_t *out,
                  unsigned out_len);

/* PBKDF2-HMAC-SHA1 (RFC 2898).  WPA: iterations 4096, out_len 32. */
void iwm_pbkdf2_sha1(const uint8_t *pass, unsigned pass_len,
                     const uint8_t *salt, unsigned salt_len,
                     unsigned iterations, uint8_t *out, unsigned out_len);

struct iwm_aes128 {
    uint8_t rk[176];          /* expanded key, 11 round keys */
};

void iwm_aes128_setkey(struct iwm_aes128 *c, const uint8_t key[16]);
void iwm_aes128_encrypt(const struct iwm_aes128 *c, const uint8_t in[16],
                        uint8_t out[16]);
void iwm_aes128_decrypt(const struct iwm_aes128 *c, const uint8_t in[16],
                        uint8_t out[16]);

/* RFC 3394 AES key unwrap: in is n_in bytes (a multiple of 8, >= 24), out
 * receives n_in - 8 bytes.  IWM_OK, IWM_EINVAL (length) or IWM_EFORMAT
 * (integrity check failed: wrong KEK or damaged data).  in and out may not
 * overlap. */
int iwm_aes_unwrap(const uint8_t kek[16], const uint8_t *in, unsigned n_in,
                   uint8_t *out);
/* RFC 3394 AES key wrap (tests and the simulated authenticator only). */
int iwm_aes_wrap(const uint8_t kek[16], const uint8_t *in, unsigned n_in,
                 uint8_t *out);

/* Compare without an early exit (MIC checks).  0 when equal. */
int iwm_crypto_memcmp(const void *a, const void *b, unsigned n);
/* Clear key material; not removed by the optimizer. */
void iwm_crypto_wipe(void *p, unsigned n);

#endif
