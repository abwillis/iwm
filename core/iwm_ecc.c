/* SPDX-License-Identifier: GPL-2.0-only */
/* d115: NIST P-256 for SAE; see iwm_ecc.h. */
#if !defined(IWM_RING0)
#include <string.h>
#endif
#include "iwm_ecc.h"

#define NL 16
typedef uint16_t fe[NL];

static const uint16_t p256_p[16] = {
    0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0x0000, 0x0000,
    0x0000, 0x0000, 0x0000, 0x0000, 0x0001, 0x0000, 0xffff, 0xffff
};
static const uint16_t p256_r[16] = {
    0x2551, 0xfc63, 0xcac2, 0xf3b9, 0x9e84, 0xa717, 0xfaad, 0xbce6,
    0xffff, 0xffff, 0xffff, 0xffff, 0x0000, 0x0000, 0xffff, 0xffff
};
static const uint16_t p256_b[16] = {
    0x604b, 0x27d2, 0x3c3e, 0x3bce, 0xb0f6, 0xcc53, 0x06b0, 0x651d,
    0x86bc, 0x7698, 0xbd55, 0xb3eb, 0x93e7, 0xaa3a, 0x35d8, 0x5ac6
};
static const uint16_t p256_r2[16] = {
    0x0003, 0x0000, 0x0000, 0x0000, 0xffff, 0xffff, 0xfffb, 0xffff,
    0xfffe, 0xffff, 0xffff, 0xffff, 0xfffd, 0xffff, 0x0004, 0x0000
};
static const uint16_t p256_one[16] = {
    0x0001, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0xffff, 0xffff,
    0xffff, 0xffff, 0xffff, 0xffff, 0xfffe, 0xffff, 0x0000, 0x0000
};
static const uint16_t p256_pm2[16] = {
    0xfffd, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0x0000, 0x0000,
    0x0000, 0x0000, 0x0000, 0x0000, 0x0001, 0x0000, 0xffff, 0xffff
};
static const uint16_t p256_sqrt_exp[16] = {
    0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x4000, 0x0000, 0x0000,
    0x0000, 0x0000, 0x0000, 0x4000, 0x0000, 0xc000, 0xffff, 0x3fff
};

const uint8_t iwm_p256_p[32] = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
};
const uint8_t iwm_p256_r[32] = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
    0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51
};

/* -p^-1 mod 2^16: p = 2^256 - ... - 1 is -1 mod 2^16, so the factor is 1. */
#define N0INV 1UL

/* ---- limb helpers (little-endian limbs, value comparisons) ---- */

static void from_bytes(fe r, const uint8_t b[32])
{
    unsigned i;
    for (i = 0; i < NL; ++i)
        r[i] = (uint16_t)(((unsigned)b[31U - 2U * i]) |
                          ((unsigned)b[30U - 2U * i] << 8));
}

static void to_bytes(uint8_t b[32], const fe a)
{
    unsigned i;
    for (i = 0; i < NL; ++i) {
        b[31U - 2U * i] = (uint8_t)a[i];
        b[30U - 2U * i] = (uint8_t)(a[i] >> 8);
    }
}

static int fe_cmp(const fe a, const uint16_t *b)
{
    int i;
    for (i = NL - 1; i >= 0; --i) {
        if (a[i] != b[i])
            return a[i] < b[i] ? -1 : 1;
    }
    return 0;
}

static int fe_zero(const fe a)
{
    unsigned i;
    uint16_t v = 0;
    for (i = 0; i < NL; ++i)
        v |= a[i];
    return v == 0;
}

/* r = a + b, returns the carry */
static uint32_t raw_add(fe r, const uint16_t *a, const uint16_t *b)
{
    uint32_t c = 0, s;
    unsigned i;
    for (i = 0; i < NL; ++i) {
        s = (uint32_t)a[i] + b[i] + c;
        r[i] = (uint16_t)s;
        c = s >> 16;
    }
    return c;
}

/* r = a - b, returns the borrow */
static uint32_t raw_sub(fe r, const uint16_t *a, const uint16_t *b)
{
    uint32_t br = 0, s;
    unsigned i;
    for (i = 0; i < NL; ++i) {
        s = (uint32_t)a[i] - b[i] - br;
        r[i] = (uint16_t)s;
        br = (s >> 16) & 1U;
    }
    return br;
}

/* ---- field arithmetic mod p, Montgomery form (R = 2^256) ---- */

static void fe_add(fe r, const fe a, const fe b)
{
    if (raw_add(r, a, b) || fe_cmp(r, p256_p) >= 0)
        (void)raw_sub(r, r, p256_p);
}

static void fe_sub(fe r, const fe a, const fe b)
{
    if (raw_sub(r, a, b))
        (void)raw_add(r, r, p256_p);
}

static void fe_mul(fe r, const fe a, const fe b)
{
    uint32_t t[NL + 2];
    uint32_t c, s, m;
    unsigned i, j;
    for (i = 0; i < NL + 2U; ++i)
        t[i] = 0;
    for (i = 0; i < NL; ++i) {
        c = 0;
        for (j = 0; j < NL; ++j) {
            s = t[j] + (uint32_t)a[j] * b[i] + c;
            t[j] = s & 0xffffUL;
            c = s >> 16;
        }
        s = t[NL] + c;
        t[NL] = s & 0xffffUL;
        t[NL + 1U] = s >> 16;
        m = (t[0] * N0INV) & 0xffffUL;
        s = t[0] + m * p256_p[0];
        c = s >> 16;
        for (j = 1; j < NL; ++j) {
            s = t[j] + m * p256_p[j] + c;
            t[j - 1U] = s & 0xffffUL;
            c = s >> 16;
        }
        s = t[NL] + c;
        t[NL - 1U] = s & 0xffffUL;
        t[NL] = t[NL + 1U] + (s >> 16);
    }
    for (i = 0; i < NL; ++i)
        r[i] = (uint16_t)t[i];
    if (t[NL] || fe_cmp(r, p256_p) >= 0)
        (void)raw_sub(r, r, p256_p);
}

static void fe_to_mont(fe r, const fe a)
{
    fe_mul(r, a, p256_r2);
}

static void fe_from_mont(fe r, const fe a)
{
    static const fe one = { 1 };
    fe_mul(r, a, one);
}

/* r = a^e mod p, a in Montgomery form, e little-endian limbs (r != a) */
static void fe_pow(fe r, const fe a, const uint16_t *e)
{
    int i, j;
    memcpy(r, p256_one, sizeof(fe));
    for (i = NL - 1; i >= 0; --i) {
        for (j = 15; j >= 0; --j) {
            fe_mul(r, r, r);
            if ((e[i] >> j) & 1U)
                fe_mul(r, r, a);
        }
    }
}

/* ---- Jacobian points (a = -3), Montgomery coordinates ---- */

struct jp {
    fe x, y, z;
};

static int jp_inf(const struct jp *p)
{
    return fe_zero(p->z);
}

static void jp_set_inf(struct jp *p)
{
    memset(p, 0, sizeof(*p));
    memcpy(p->x, p256_one, sizeof(fe));
    memcpy(p->y, p256_one, sizeof(fe));
}

static void jp_dbl(struct jp *r, const struct jp *p)
{
    static fe delta, gamma, beta, alpha, t1, t2;
    if (jp_inf(p) || fe_zero(p->y)) {
        jp_set_inf(r);
        return;
    }
    fe_mul(delta, p->z, p->z);
    fe_mul(gamma, p->y, p->y);
    fe_mul(beta, p->x, gamma);
    fe_sub(t1, p->x, delta);
    fe_add(t2, p->x, delta);
    fe_mul(alpha, t1, t2);
    fe_add(t1, alpha, alpha);
    fe_add(alpha, t1, alpha);                    /* 3 (X - d)(X + d) */
    fe_mul(t1, alpha, alpha);
    fe_add(t2, beta, beta);
    fe_add(t2, t2, t2);
    fe_add(t2, t2, t2);                          /* 8 beta */
    fe_sub(t1, t1, t2);                          /* X3 */
    fe_add(t2, p->y, p->z);
    fe_mul(t2, t2, t2);
    fe_sub(t2, t2, gamma);
    fe_sub(t2, t2, delta);                       /* Z3 */
    {
        static fe x3, z3, y3;
        memcpy(x3, t1, sizeof(fe));
        memcpy(z3, t2, sizeof(fe));
        fe_add(t1, beta, beta);
        fe_add(t1, t1, t1);                      /* 4 beta */
        fe_sub(t1, t1, x3);
        fe_mul(y3, alpha, t1);
        fe_mul(t2, gamma, gamma);
        fe_add(t2, t2, t2);
        fe_add(t2, t2, t2);
        fe_add(t2, t2, t2);                      /* 8 gamma^2 */
        fe_sub(y3, y3, t2);
        memcpy(r->x, x3, sizeof(fe));
        memcpy(r->y, y3, sizeof(fe));
        memcpy(r->z, z3, sizeof(fe));
    }
}

static void jp_add(struct jp *r, const struct jp *p, const struct jp *q)
{
    static fe z1z1, z2z2, u1, u2, s1, s2, h, i2, j, rr, v, t1, x3, y3, z3;
    if (jp_inf(p)) {
        *r = *q;
        return;
    }
    if (jp_inf(q)) {
        *r = *p;
        return;
    }
    fe_mul(z1z1, p->z, p->z);
    fe_mul(z2z2, q->z, q->z);
    fe_mul(u1, p->x, z2z2);
    fe_mul(u2, q->x, z1z1);
    fe_mul(t1, q->z, z2z2);
    fe_mul(s1, p->y, t1);
    fe_mul(t1, p->z, z1z1);
    fe_mul(s2, q->y, t1);
    fe_sub(h, u2, u1);
    fe_sub(rr, s2, s1);
    if (fe_zero(h)) {
        if (fe_zero(rr))
            jp_dbl(r, p);
        else
            jp_set_inf(r);
        return;
    }
    fe_add(rr, rr, rr);                          /* r = 2 (S2 - S1) */
    fe_add(i2, h, h);
    fe_mul(i2, i2, i2);                          /* I = (2H)^2 */
    fe_mul(j, h, i2);
    fe_mul(v, u1, i2);
    fe_mul(x3, rr, rr);
    fe_sub(x3, x3, j);
    fe_sub(x3, x3, v);
    fe_sub(x3, x3, v);
    fe_sub(t1, v, x3);
    fe_mul(y3, rr, t1);
    fe_mul(t1, s1, j);
    fe_add(t1, t1, t1);
    fe_sub(y3, y3, t1);
    fe_add(t1, p->z, q->z);
    fe_mul(t1, t1, t1);
    fe_sub(t1, t1, z1z1);
    fe_sub(t1, t1, z2z2);
    fe_mul(z3, t1, h);
    memcpy(r->x, x3, sizeof(fe));
    memcpy(r->y, y3, sizeof(fe));
    memcpy(r->z, z3, sizeof(fe));
}

/* affine (bytes) -> Jacobian; the point must be on the curve */
static void jp_from_affine(struct jp *r, const uint8_t x[32],
                           const uint8_t y[32])
{
    fe t;
    from_bytes(t, x);
    fe_to_mont(r->x, t);
    from_bytes(t, y);
    fe_to_mont(r->y, t);
    memcpy(r->z, p256_one, sizeof(fe));
}

static int jp_to_affine(uint8_t x[32], uint8_t y[32], const struct jp *p)
{
    static fe zi, z2, t;
    if (jp_inf(p))
        return 0;
    fe_pow(zi, p->z, p256_pm2);
    fe_mul(z2, zi, zi);
    fe_mul(t, p->x, z2);
    fe_from_mont(t, t);
    to_bytes(x, t);
    fe_mul(z2, z2, zi);
    fe_mul(t, p->y, z2);
    fe_from_mont(t, t);
    to_bytes(y, t);
    return 1;
}

/* y^2 == x^3 - 3x + b (Montgomery in, x and y below p checked by callers) */
static void curve_rhs(fe out, const fe xm)
{
    static fe t, x3;
    fe_mul(t, xm, xm);
    fe_mul(x3, t, xm);
    fe_add(t, xm, xm);
    fe_add(t, t, xm);                            /* 3x */
    fe_sub(x3, x3, t);
    fe_to_mont(t, p256_b);
    fe_add(out, x3, t);
}

int iwm_p256_on_curve(const uint8_t x[32], const uint8_t y[32])
{
    static fe xv, yv, xm, ym, rhs;
    from_bytes(xv, x);
    from_bytes(yv, y);
    if (fe_cmp(xv, p256_p) >= 0 || fe_cmp(yv, p256_p) >= 0)
        return 0;
    fe_to_mont(xm, xv);
    fe_to_mont(ym, yv);
    fe_mul(ym, ym, ym);
    curve_rhs(rhs, xm);
    return fe_cmp(ym, rhs) == 0;
}

int iwm_p256_solve_y(uint8_t y[32], const uint8_t x[32], unsigned y_lsb)
{
    static fe xv, xm, rhs, ym, chk;
    from_bytes(xv, x);
    if (fe_cmp(xv, p256_p) >= 0)
        return 0;
    fe_to_mont(xm, xv);
    curve_rhs(rhs, xm);
    fe_pow(ym, rhs, p256_sqrt_exp);              /* p = 3 mod 4 */
    fe_mul(chk, ym, ym);
    if (fe_cmp(chk, rhs) != 0)
        return 0;
    fe_from_mont(ym, ym);
    to_bytes(y, ym);
    if ((unsigned)(y[31] & 1U) != (y_lsb & 1U))
        iwm_p256_neg_y(y);
    return 1;
}

void iwm_p256_reduce48(uint8_t out[32], const uint8_t in[48])
{
    static fe acc, bm, t, bytev;
    static const fe base256 = { 0x0100 };
    unsigned i;
    memset(acc, 0, sizeof(acc));
    fe_to_mont(bm, base256);
    for (i = 0; i < 48U; ++i) {
        fe_mul(acc, acc, bm);
        memset(bytev, 0, sizeof(bytev));
        bytev[0] = in[i];
        fe_to_mont(t, bytev);
        fe_add(acc, acc, t);
    }
    fe_from_mont(t, acc);
    to_bytes(out, t);
}

/* RFC 9380 map_to_curve_simple_swu for y^2 = x^3 - 3x + b, Z = -10. */
int iwm_p256_sswu(uint8_t x[32], uint8_t y[32], const uint8_t u[32])
{
    static fe uv, um, z, tv1, tv2, den, inv, x1, x2, gx1, gx2, ym, chk;
    static fe a, b, inv3, inv30, t, one;
    static const fe three = { 3 };
    static const fe thirty = { 30 };
    static const fe p_minus_10 = {
        0xfff5, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0x0000, 0x0000,
        0x0000, 0x0000, 0x0000, 0x0000, 0x0001, 0x0000, 0xffff, 0xffff
    };
    int use_x1;
    from_bytes(uv, u);
    if (fe_cmp(uv, p256_p) >= 0)
        return IWM_EINVAL;
    fe_to_mont(um, uv);
    fe_to_mont(z, p_minus_10);
    fe_to_mont(a, three);
    fe_to_mont(b, p256_b);
    memcpy(one, p256_one, sizeof(fe));

    fe_mul(tv1, um, um);                 /* u^2 */
    fe_mul(tv1, tv1, z);                 /* Z u^2 */
    fe_mul(tv2, tv1, tv1);               /* Z^2 u^4 */
    fe_add(den, tv1, tv2);
    if (fe_zero(den)) {
        fe_to_mont(t, thirty);           /* B / (Z A) = B / 30 */
        fe_pow(inv30, t, p256_pm2);
        fe_mul(x1, b, inv30);
    } else {
        fe_pow(inv, den, p256_pm2);
        fe_add(inv, inv, one);
        fe_pow(inv3, a, p256_pm2);       /* (-B/A) = B/3 */
        fe_mul(t, b, inv3);
        fe_mul(x1, t, inv);
    }
    curve_rhs(gx1, x1);
    fe_mul(x2, tv1, x1);
    curve_rhs(gx2, x2);

    fe_pow(ym, gx1, p256_sqrt_exp);
    fe_mul(chk, ym, ym);
    use_x1 = fe_cmp(chk, gx1) == 0;
    if (!use_x1) {
        fe_pow(ym, gx2, p256_sqrt_exp);
        fe_mul(chk, ym, ym);
        if (fe_cmp(chk, gx2) != 0)
            return IWM_EFORMAT;
        memcpy(x1, x2, sizeof(fe));
    }
    fe_from_mont(t, x1);
    to_bytes(x, t);
    fe_from_mont(t, ym);
    to_bytes(y, t);
    if ((unsigned)(y[31] & 1U) != (unsigned)(u[31] & 1U))
        iwm_p256_neg_y(y);
    return IWM_OK;
}

void iwm_p256_neg_y(uint8_t y[32])
{
    static fe v;
    from_bytes(v, y);
    if (!fe_zero(v)) {
        (void)raw_sub(v, p256_p, v);
        to_bytes(y, v);
    }
}

int iwm_p256_mul(uint8_t rx[32], uint8_t ry[32], const uint8_t k[32],
                 const uint8_t px[32], const uint8_t py[32])
{
    static struct jp acc, base;
    unsigned i, j;
    if (!iwm_p256_on_curve(px, py))
        return IWM_EINVAL;
    jp_from_affine(&base, px, py);
    jp_set_inf(&acc);
    for (i = 0; i < 32U; ++i) {
        for (j = 0; j < 8U; ++j) {
            jp_dbl(&acc, &acc);
            if ((k[i] >> (7U - j)) & 1U)
                jp_add(&acc, &acc, &base);
        }
    }
    return jp_to_affine(rx, ry, &acc);
}

int iwm_p256_add(uint8_t rx[32], uint8_t ry[32], const uint8_t ax[32],
                 const uint8_t ay[32], const uint8_t bx[32],
                 const uint8_t by[32])
{
    static struct jp a, b;
    if (!iwm_p256_on_curve(ax, ay) || !iwm_p256_on_curve(bx, by))
        return IWM_EINVAL;
    jp_from_affine(&a, ax, ay);
    jp_from_affine(&b, bx, by);
    jp_add(&a, &a, &b);
    return jp_to_affine(rx, ry, &a);
}

int iwm_p256_cmp(const uint8_t a[32], const uint8_t b[32])
{
    unsigned i;
    for (i = 0; i < 32U; ++i) {
        if (a[i] != b[i])
            return a[i] < b[i] ? -1 : 1;
    }
    return 0;
}

void iwm_p256_scalar_add(uint8_t out[32], const uint8_t a[32],
                         const uint8_t b[32])
{
    static fe x, y, s;
    uint32_t carry;
    from_bytes(x, a);
    from_bytes(y, b);
    carry = raw_add(s, x, y);
    if (carry || fe_cmp(s, p256_r) >= 0)
        (void)raw_sub(s, s, p256_r);
    to_bytes(out, s);
}
