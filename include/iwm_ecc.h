/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef IWM_ECC_H
#define IWM_ECC_H

/* d115: NIST P-256 (secp256r1, SAE group 19) for the in-driver WPA3 (SAE)
 * supplicant.  Portable C, 16-bit limbs in 32-bit arithmetic (no 64-bit
 * integers: the ring-0 build is Open Watcom 32-bit with uint32_t = unsigned
 * long).  All values cross the interface as 32-byte big-endian strings.
 *
 * Not constant time: the scalar multiplication is a plain double-and-add and
 * the point formulas branch on special cases.  SAE's secrets (rand, mask)
 * and the password-derived point therefore leak through timing to a local
 * observer of this machine; the protocol itself (the exchange on the air) is
 * unaffected.  Working storage is static: not reentrant, one caller at a
 * time (the driver serialises IOCTLs and runs SAE at task time). */

#include "iwm_types.h"

#define IWM_P256_LEN 32U

extern const uint8_t iwm_p256_p[IWM_P256_LEN];   /* field prime */
extern const uint8_t iwm_p256_r[IWM_P256_LEN];   /* group order */

/* 1 when (x, y) is a point of the curve (coordinates below p), else 0. */
int iwm_p256_on_curve(const uint8_t x[32], const uint8_t y[32]);
/* x below p: 1 and the y of a point with that x whose least significant bit
 * is y_lsb, or 0 when no point has that x. */
int iwm_p256_solve_y(uint8_t y[32], const uint8_t x[32], unsigned y_lsb);
/* k * (px, py): 1 and the result, 0 when it is the point at infinity,
 * IWM_EINVAL when (px, py) is not a curve point. */
int iwm_p256_mul(uint8_t rx[32], uint8_t ry[32], const uint8_t k[32],
                 const uint8_t px[32], const uint8_t py[32]);
/* a + b: as iwm_p256_mul (0 for infinity). */
int iwm_p256_add(uint8_t rx[32], uint8_t ry[32], const uint8_t ax[32],
                 const uint8_t ay[32], const uint8_t bx[32],
                 const uint8_t by[32]);
/* y = p - y (the inverse point), y below p and nonzero. */
void iwm_p256_neg_y(uint8_t y[32]);

/* Unsigned big-endian 32-byte comparison: -1, 0, 1. */
int iwm_p256_cmp(const uint8_t a[32], const uint8_t b[32]);
/* out = (a + b) mod r, a and b below r (out may alias a or b). */
void iwm_p256_scalar_add(uint8_t out[32], const uint8_t a[32],
                         const uint8_t b[32]);

/* SAE H2E helpers for group 19. */
void iwm_p256_reduce48(uint8_t out[32], const uint8_t in[48]);
int iwm_p256_sswu(uint8_t x[32], uint8_t y[32], const uint8_t u[32]);

#endif

