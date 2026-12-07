/* SPDX-License-Identifier: GPL-2.0-only */
/* d115: SAE (WPA3-Personal) station side.  Known answers from the independent
 * Python reference (tests/sae_ref.py), then the exchange between two
 * instances, anti-clogging, retransmissions and the failure cases. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "iwm_crypto.h"
#include "iwm_ecc.h"
#include "iwm_sae.h"

static const struct kat {
    const char *pwd, *own, *peer, *rnd, *mask, *pwe, *commit, *peer_commit,
                *pmk, *kck, *pmkid, *sta_confirm, *ap_confirm;
} kats[] = {
    {
        "correct horse",
        "d43b04c30474",
        "1cd1e07a3540",
        "1234567890abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "fedcba0987654321fedcba0987654321fedcba0987654321fedcba0987654321",
        "4b5b8bdbb0e56a2d409abbc10ee163407e9cbb98cea66c2ba2990ae604be6c13ba4a196c71be7aa2a8f6c3b22e9116e9c87dcef86c2e3fca7897bc93188352c8",
        "0300010000001300111110831811110fffffff7111111111431904c369f9728c0c4634ae14adebbf27cae28c1a37f746bbc426c6ba60565484aa500043446a9126ed9bf5e4e070bdf43c0834ad699c762cf8e2a2612b541c3744bc98b0ecdb7636927cd4c1cfe973",
        "030001000000130066666666666666668888888888888888aaaaaaaaaaaaaaaacccccccccccccccc90b9cc3203f99d627b695f792dddcb88ba7955e9a5323b4aac8c15985e5462978399319d6cdec3629f0b906b70e16882661def7f26d8638c80582bfecffe7515",
        "fc79db56a63a7b96faf1a738e76d12d802de42573b0f94b1a36f07a0eeeb31d1",
        "09a066c3c0b7cecdf1174709332462531ab0a6c6df7aa967845febc9737a0928",
        "777776e97e777776888887f999999999",
        "0300020000000100454ef6821fe805d631cf9a87aa0c228e12b33c8d519c0321aee8fc4965372326",
        "0300020000000100af85ac42cf8ed47d29c921c5bd16e7c468824a7fbaa54642caa464821a5a9169"
    },
    {
        "mekmitasdigoat",
        "021122334455",
        "f01d2d9232ef",
        "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5",
        "0523456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "1b2aaf80b00b2d25f1dcec5aa727343abc286037eb6daad341449e0c556a5d3d0b47b2c47c1564c633fde03602919a976f4dc12d96758f32e1c8b2306f5c7bbd",
        "0300010000001300aac8eb0d2f517394a6c8eb0d2f517394a6c8eb0d2f517394a6c8eb0d2f51739425086524a00f8d4df1c7858ba72a6d5388d7cc5445443ef55970be35b0e6ab20046e2cdef2df0933d9fb4ac51334338f7ea473b96fbe3892830bfbc9666ed1fc",
        "03000100000013002e2c2a28262422201e1c1a18161412110efcead8c6b4a2907e6c5a48362412009c6ba8ce13e2a7121fe6ba2525a411e5d7701cd51784ccd0bdf31583eb3b730417d2538cf42b79bbfe2883d7c1fb1dfa02b147c72842d26e48a73a63754ea8d3",
        "f39a46907c8d5984fc6a046b2bfe203060d5a4feb908d0faba55bbad861b3922",
        "eb6139537f0af4248412902b2b706165f64b30c05200b6ce8120516aca0ef917",
        "d8f51535557595b4c4e50525456585a5",
        "03000200000001007096ad952d0f475ef201f85158276d623d1a9acc26e26d2dc2aa5b354a85902e",
        "03000200000001002f36f0552cd1f9f2c34496e17f2518b7aa85b80a8e62bacc4d6bfdbc8d0b470a"
    },
};

static void unhex(uint8_t *out, const char *h)
{
    unsigned i, v;
    for (i = 0; h[2U * i]; ++i) {
        sscanf(h + 2U * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static unsigned hexlen(const char *h)
{
    return (unsigned)strlen(h) / 2U;
}

static struct iwm_sae sta, ap;

static void test_kat(void)
{
    unsigned k;
    for (k = 0; k < sizeof(kats) / sizeof(kats[0]); ++k) {
        uint8_t own[6], peer[6], rnd[32], mask[32], buf[256], exp[256];
        const struct kat *c = &kats[k];
        unsigned act;
        unhex(own, c->own);
        unhex(peer, c->peer);
        unhex(rnd, c->rnd);
        unhex(mask, c->mask);
        iwm_sae_init(&sta);
        assert(iwm_sae_configure(&sta, (const uint8_t *)"LWEmp", 5,
                                 (const uint8_t *)c->pwd,
                                 (unsigned)strlen(c->pwd)) == IWM_OK);
        assert(iwm_sae_start_fixed(&sta, own, peer, rnd, mask) == IWM_OK);
        unhex(exp, c->pwe);
        assert(memcmp(sta.pwe, exp, 64) == 0);
        unhex(exp, c->commit);
        assert(sta.tx_len == hexlen(c->commit) &&
               memcmp(sta.tx, exp, sta.tx_len) == 0);
        /* the AP's commit, then its confirm */
        unhex(buf, c->peer_commit);
        act = iwm_sae_rx(&sta, buf, hexlen(c->peer_commit));
        assert(act == IWM_SAE_ACT_TX && sta.state == IWM_SAE_CONFIRMED);
        unhex(exp, c->pmk);
        assert(memcmp(sta.pmk, exp, 32) == 0);
        unhex(exp, c->kck);
        assert(memcmp(sta.kck, exp, 32) == 0);
        unhex(exp, c->pmkid);
        assert(memcmp(sta.pmkid, exp, 16) == 0);
        unhex(exp, c->sta_confirm);
        assert(sta.tx_len == hexlen(c->sta_confirm) &&
               memcmp(sta.tx, exp, sta.tx_len) == 0);
        unhex(buf, c->ap_confirm);
        act = iwm_sae_rx(&sta, buf, hexlen(c->ap_confirm));
        assert(act == IWM_SAE_ACT_DONE && sta.state == IWM_SAE_ACCEPTED);
        iwm_sae_stop(&sta);
        assert(sta.pmk[0] == 0 && sta.state == IWM_SAE_IDLE && sta.enabled);
    }
}

static const uint8_t MA[6] = { 0xd4, 0x3b, 0x04, 0xc3, 0x04, 0x74 };
static const uint8_t MB[6] = { 0x1c, 0xd1, 0xe0, 0x7a, 0x35, 0x40 };

static void setup(const char *pw_sta, const char *pw_ap)
{
    iwm_sae_init(&sta);
    iwm_sae_init(&ap);
    iwm_sae_mix(&sta, "sta seed", 8);
    iwm_sae_mix(&ap, "ap seed", 7);
    assert(iwm_sae_configure(&sta, (const uint8_t *)"LWEmp", 5,
                             (const uint8_t *)pw_sta,
                             (unsigned)strlen(pw_sta)) == IWM_OK);
    assert(iwm_sae_configure(&ap, (const uint8_t *)"LWEmp", 5,
                             (const uint8_t *)pw_ap,
                             (unsigned)strlen(pw_ap)) == IWM_OK);
}

static void test_exchange(void)
{
    static uint8_t scm[160], acm[160], scf[64], acf[64];
    unsigned act, sl, al;
    setup("pass phrase 123", "pass phrase 123");
    assert(iwm_sae_start(&sta, MA, MB) == IWM_OK);
    assert(iwm_sae_start(&ap, MB, MA) == IWM_OK);
    assert(memcmp(sta.pwe, ap.pwe, 64) == 0);
    assert(sta.tx_len == 104U && ap.tx_len == 104U);
    assert(memcmp(sta.scalar, ap.scalar, 32) != 0);
    memcpy(scm, sta.tx, sta.tx_len);                       /* both commits */
    memcpy(acm, ap.tx, ap.tx_len);
    act = iwm_sae_rx(&sta, acm, 104U);                     /* AP's commit */
    assert(act == IWM_SAE_ACT_TX && sta.tx_len == 40U);
    memcpy(scf, sta.tx, 40);                               /* STA confirm */
    act = iwm_sae_rx(&ap, scm, 104U);
    assert(act == IWM_SAE_ACT_TX && ap.tx_len == 40U);
    memcpy(acf, ap.tx, 40);                                /* AP confirm */
    sl = 40U;
    al = 40U;
    assert(scf[2] == 2 && scf[3] == 0 && scf[6] == 1);
    assert(iwm_sae_rx(&sta, acf, al) == IWM_SAE_ACT_DONE);
    assert(iwm_sae_rx(&ap, scf, sl) == IWM_SAE_ACT_DONE);
    assert(memcmp(sta.pmk, ap.pmk, 32) == 0 &&
           memcmp(sta.pmkid, ap.pmkid, 16) == 0);
    /* a late repeated frame after acceptance is ignored */
    assert(iwm_sae_rx(&sta, acm, 104U) == 0);
}

static void test_retransmit_and_token(void)
{
    static uint8_t apc[160], tokframe[80];
    unsigned apl;
    setup("pw12345678", "pw12345678");
    assert(iwm_sae_start(&sta, MA, MB) == IWM_OK);
    assert(iwm_sae_start(&ap, MB, MA) == IWM_OK);
    memcpy(apc, ap.tx, ap.tx_len);
    apl = ap.tx_len;
    /* anti-clogging: status 76, group 19, token of 32 bytes */
    memset(tokframe, 0, sizeof(tokframe));
    tokframe[0] = 3; tokframe[2] = 1; tokframe[4] = 76; tokframe[6] = 19;
    memset(tokframe + 8, 0xab, 32);
    assert(iwm_sae_rx(&sta, tokframe, 40) == IWM_SAE_ACT_TX);
    assert(sta.tx_len == 104U + 32U && sta.tx[8] == 0xab && sta.tx[39] == 0xab);
    assert(memcmp(sta.tx + 40, sta.scalar, 32) == 0);     /* same commit */
    assert(sta.state == IWM_SAE_COMMITTED);
    assert(iwm_sae_rx(&sta, tokframe, 40) == IWM_SAE_ACT_TX);
    assert(iwm_sae_rx(&sta, tokframe, 40) == IWM_SAE_ACT_TX);
    assert(iwm_sae_rx(&sta, tokframe, 40) == IWM_SAE_ACT_FAIL &&
           sta.last_err == IWM_SAE_E_TOKEN);
    /* restart; commit, then the AP's commit twice: confirm each time with the
     * next counter */
    assert(iwm_sae_start(&sta, MA, MB) == IWM_OK);
    assert(iwm_sae_rx(&sta, apc, apl) == IWM_SAE_ACT_TX);
    assert(sta.tx[6] == 1);
    assert(iwm_sae_rx(&sta, apc, apl) == IWM_SAE_ACT_TX);
    assert(sta.tx[6] == 2 && sta.state == IWM_SAE_CONFIRMED);
    /* a different commit now is dropped */
    apc[40] ^= 1;
    assert(iwm_sae_rx(&sta, apc, apl) == 0 && sta.drops == 1);
}

static void test_h2e(void)
{
    static const char pwe_hex[] =
        "44b1663776ba0c0b0b98975f5fe2be47937e5cfed74eb7557d3eae5a2757aed0"
        "423af67111cc609cc1ea1fe8beafb156a5c400229ccc167775f16c6bdc61deba";
    static const uint8_t own[6] = { 0x02,0x11,0x22,0x33,0x44,0x55 };
    static const uint8_t peer[6] = { 0x48,0x91,0xd5,0x5f,0x32,0xa5 };
    uint8_t rnd[32] = { 0 }, mask[32] = { 0 }, exp[64], sf[160], af[160];
    uint8_t tok[48] = { 3,0,1,0,76,0,19,0,255,17,IWM_SAE_EXT_TOKEN };
    unsigned sl, al;
    rnd[31] = 2; mask[31] = 3;
    iwm_sae_init(&sta);
    assert(iwm_sae_configure(&sta, (const uint8_t *)"TestNet", 7,
                             (const uint8_t *)"correct horse", 13) == IWM_OK);
    iwm_sae_set_h2e(&sta, 1);
    assert(iwm_sae_start_fixed(&sta, own, peer, rnd, mask) == IWM_OK);
    unhex(exp, pwe_hex);
    assert(memcmp(sta.pwe, exp, 64) == 0 && sta.h2e_runs == 1);
    assert(sta.tx[4] == 126 && sta.tx[5] == 0 && sta.hnp_iter == 0);

    memset(tok + 11, 0xa5, 16);
    assert(iwm_sae_rx(&sta, tok, 27) == IWM_SAE_ACT_TX);
    assert(sta.tx[8] == 255 && sta.tx[9] == 17 &&
           sta.tx[10] == IWM_SAE_EXT_TOKEN && sta.tx[11] == 0xa5);

    setup("same h2e password", "same h2e password");
    iwm_sae_set_h2e(&sta, 1); iwm_sae_set_h2e(&ap, 1);
    assert(iwm_sae_start(&sta, MA, MB) == IWM_OK);
    assert(iwm_sae_start(&ap, MB, MA) == IWM_OK);
    assert(memcmp(sta.pwe, ap.pwe, 64) == 0);
    memcpy(sf, sta.tx, sta.tx_len); sl = sta.tx_len;
    memcpy(af, ap.tx, ap.tx_len); al = ap.tx_len;
    assert(iwm_sae_rx(&sta, af, al) == IWM_SAE_ACT_TX);
    memcpy(af, sta.tx, sta.tx_len); al = sta.tx_len;
    assert(iwm_sae_rx(&ap, sf, sl) == IWM_SAE_ACT_TX);
    memcpy(sf, ap.tx, ap.tx_len); sl = ap.tx_len;
    assert(iwm_sae_rx(&sta, sf, sl) == IWM_SAE_ACT_DONE);
    assert(iwm_sae_rx(&ap, af, al) == IWM_SAE_ACT_DONE);
    assert(memcmp(sta.pmk, ap.pmk, 32) == 0);
}

static void test_failures(void)
{
    static uint8_t f[160], sc[64];
    uint8_t ac[160];
    unsigned apl;
    /* wrong password: the confirm does not verify */
    setup("right password", "wrong password");
    assert(iwm_sae_start(&sta, MA, MB) == IWM_OK);
    assert(iwm_sae_start(&ap, MB, MA) == IWM_OK);
    assert(memcmp(sta.pwe, ap.pwe, 64) != 0);
    memcpy(f, sta.tx, 104);                                /* STA commit */
    memcpy(ac, ap.tx, 104);                                /* AP commit */
    assert(iwm_sae_rx(&sta, ac, 104) == IWM_SAE_ACT_TX);
    memcpy(sc, sta.tx, 40);                                /* STA confirm */
    assert(iwm_sae_rx(&ap, f, 104) == IWM_SAE_ACT_TX);
    memcpy(f, ap.tx, 40);                                  /* AP confirm */
    assert(iwm_sae_rx(&sta, f, 40) == IWM_SAE_ACT_FAIL &&
           sta.last_err == IWM_SAE_E_CONFIRM && sta.state == IWM_SAE_FAILED);
    assert(iwm_sae_rx(&ap, sc, 40) == IWM_SAE_ACT_FAIL);
    /* malformed or hostile commits */
    setup("pw12345678", "pw12345678");
    assert(iwm_sae_start(&ap, MB, MA) == IWM_OK);
    memcpy(ac, ap.tx, ap.tx_len);
    apl = ap.tx_len;
    assert(iwm_sae_start(&sta, MA, MB) == IWM_OK);
    assert(iwm_sae_rx(&sta, ac, 90) == 0);                 /* too short */
    memcpy(f, ac, apl);
    f[6] = 20;                                             /* group 20 */
    assert(iwm_sae_rx(&sta, f, apl) == IWM_SAE_ACT_FAIL &&
           sta.last_err == IWM_SAE_E_GROUP);
    assert(iwm_sae_start(&sta, MA, MB) == IWM_OK);
    memcpy(f, ac, apl);
    memset(f + 8, 0, 32);                                  /* scalar 0 */
    assert(iwm_sae_rx(&sta, f, apl) == IWM_SAE_ACT_FAIL &&
           sta.last_err == IWM_SAE_E_SCALAR);
    assert(iwm_sae_start(&sta, MA, MB) == IWM_OK);
    memcpy(f, ac, apl);
    memcpy(f + 8, iwm_p256_r, 32);                         /* scalar = r */
    assert(iwm_sae_rx(&sta, f, apl) == IWM_SAE_ACT_FAIL &&
           sta.last_err == IWM_SAE_E_SCALAR);
    assert(iwm_sae_start(&sta, MA, MB) == IWM_OK);
    memcpy(f, ac, apl);
    f[8 + 32 + 63] ^= 1;                                   /* off the curve */
    assert(iwm_sae_rx(&sta, f, apl) == IWM_SAE_ACT_FAIL &&
           sta.last_err == IWM_SAE_E_ELEMENT);
    assert(iwm_sae_start(&sta, MA, MB) == IWM_OK);
    memcpy(f, sta.tx, sta.tx_len);                         /* reflection */
    assert(iwm_sae_rx(&sta, f, sta.tx_len) == IWM_SAE_ACT_FAIL &&
           sta.last_err == IWM_SAE_E_REFLECT);
    /* AP status codes */
    assert(iwm_sae_start(&sta, MA, MB) == IWM_OK);
    memset(f, 0, 8);
    f[0] = 3; f[2] = 1; f[4] = 77; f[6] = 19;
    assert(iwm_sae_rx(&sta, f, 8) == IWM_SAE_ACT_FAIL &&
           sta.last_err == IWM_SAE_E_GROUP);
    assert(iwm_sae_start(&sta, MA, MB) == IWM_OK);
    f[4] = 126;
    assert(iwm_sae_rx(&sta, f, 8) == IWM_SAE_ACT_FAIL &&
           sta.last_err == IWM_SAE_E_H2E);
    assert(iwm_sae_start(&sta, MA, MB) == IWM_OK);
    f[4] = 1;                                              /* unspecified */
    assert(iwm_sae_rx(&sta, f, 8) == IWM_SAE_ACT_FAIL &&
           sta.last_err == IWM_SAE_E_STATUS && sta.status == 1);
    /* not SAE, not started, no password */
    assert(iwm_sae_rx(&sta, f, 8) == 0);
    f[0] = 0;
    iwm_sae_init(&sta);
    assert(iwm_sae_rx(&sta, f, 8) == 0);
    assert(iwm_sae_start(&sta, MA, MB) == IWM_ESTATE &&
           sta.last_err == IWM_SAE_E_NOPWD);
    assert(iwm_sae_configure(&sta, (const uint8_t *)"x", 1, NULL, 0) == IWM_OK);
    assert(!iwm_sae_wants(&sta, (const uint8_t *)"x", 1));
    assert(iwm_sae_configure(&sta, (const uint8_t *)"x", 1,
                             (const uint8_t *)"pw", 2) == IWM_OK);
    assert(iwm_sae_wants(&sta, (const uint8_t *)"x", 1) &&
           !iwm_sae_wants(&sta, (const uint8_t *)"y", 1));
}

int main(void)
{
    test_kat();
    test_exchange();
    test_retransmit_and_token();
    test_h2e();
    test_failures();
    puts("test_sae: all tests passed");
    return 0;
}
