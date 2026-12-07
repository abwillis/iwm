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

/* ---- d115: WPA3 (SAE) primitives ---- */
#define IWM_SHA256_LEN    32U
#define IWM_SHA256_BLOCK  64U

struct iwm_sha256 {
    uint32_t h[8];
    uint32_t lo, hi;          /* message length in bytes */
    uint8_t buf[IWM_SHA256_BLOCK];
    unsigned used;
};

void iwm_sha256_init(struct iwm_sha256 *c);
void iwm_sha256_update(struct iwm_sha256 *c, const void *data, unsigned len);
void iwm_sha256_final(struct iwm_sha256 *c, uint8_t out[IWM_SHA256_LEN]);

void iwm_hmac_sha256_vec(const uint8_t *key, unsigned key_len, unsigned n,
                         const uint8_t *const *data, const unsigned *len,
                         uint8_t out[IWM_SHA256_LEN]);
void iwm_hmac_sha256(const uint8_t *key, unsigned key_len, const void *data,
                     unsigned data_len, uint8_t out[IWM_SHA256_LEN]);

/* RFC 5869 HKDF with SHA-256. */
void iwm_hkdf_sha256_extract(const uint8_t *salt, unsigned salt_len,
                             unsigned n, const uint8_t *const *data,
                             const unsigned *len,
                             uint8_t prk[IWM_SHA256_LEN]);
int iwm_hkdf_sha256_expand(const uint8_t prk[IWM_SHA256_LEN],
                           const void *info, unsigned info_len,
                           uint8_t *out, unsigned out_len);

/* IEEE 802.11-2020 12.7.1.6.2 KDF-Hash-Length with SHA-256: out_bits bits of
 * HMAC(key, i || label || context || out_bits), i and out_bits 16-bit little
 * endian.  The PTK of AKM 8 (SAE) and the SAE key derivation use it.  A bit
 * count that is no multiple of 8 is not supported (callers use 256/384/512). */
void iwm_kdf_sha256(const uint8_t *key, unsigned key_len, const char *label,
                    const uint8_t *context, unsigned context_len,
                    uint8_t *out, unsigned out_bits);

/* AES-128-CMAC (RFC 4493): the EAPOL-Key MIC of AKM 8. */
void iwm_aes_cmac(const uint8_t key[16], const uint8_t *data, unsigned len,
                  uint8_t out[16]);

/* Compare without an early exit (MIC checks).  0 when equal. */
int iwm_crypto_memcmp(const void *a, const void *b, unsigned n);
/* Clear key material; not removed by the optimizer. */
void iwm_crypto_wipe(void *p, unsigned n);

/* ---- d120: CCMP-128 for individually addressed robust management frames
 * (a block-ack action frame of a management-frame-protection association).
 * Software only: the firmware is not involved, so the result does not depend
 * on how it treats a protected management frame.  Frames have the 24-byte
 * three-address management header.  pn[0] is PN0 (least significant), as in
 * the CCMP header.
 * iwm_ccmp_mgmt_encrypt(): in = header + plaintext body; out (no overlap)
 * gets the header with Protected set, the CCMP header, the encrypted body and
 * the MIC.  Returns in_len + 16, or 0 for bad arguments.
 * iwm_ccmp_mgmt_decrypt(): in = a protected frame including CCMP header and
 * MIC; out (no overlap) gets the header with Protected cleared and the
 * plaintext body.  IWM_OK, IWM_EFORMAT (not CCMP or MIC mismatch),
 * IWM_EOVERFLOW or IWM_EINVAL.  pn receives the received PN (replay check is
 * the caller's). */
#define IWM_CCMP_MGMT_HDR       24U
#define IWM_CCMP_MGMT_OVERHEAD  16U     /* CCMP header 8 + MIC 8 */
uint16_t iwm_ccmp_mgmt_encrypt(const uint8_t tk[16], const uint8_t pn[6],
                               uint8_t keyid, const uint8_t *in,
                               uint16_t in_len, uint8_t *out, uint16_t cap);
int iwm_ccmp_mgmt_decrypt(const uint8_t tk[16], const uint8_t *in,
                          uint16_t in_len, uint8_t *out, uint16_t cap,
                          uint16_t *out_len, uint8_t pn[6]);

#endif
