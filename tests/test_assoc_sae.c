/* SPDX-License-Identifier: GPL-2.0-only */
/* d115: the SAE authentication inside the association state machine
 * (iwm_assoc.c + iwm_sae.c) against a simulated access point, and the
 * WPA3 association element. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "iwm_assoc.h"
#include "iwm_sae.h"

static const uint8_t OWN[6] = { 0xd4, 0x3b, 0x04, 0xc3, 0x04, 0x74 };
static const uint8_t AP1[6] = { 0x1c, 0xd1, 0xe0, 0x7a, 0x35, 0x40 };

struct mock {
    unsigned txs, ups, prepares;
    uint8_t last[IWM_ASSOC_FRAME_MAX];
    uint16_t last_len;
    uint8_t fc0[32];
};

static int m_prepare(void *c, const struct iwm_scan_result *bss)
{
    (void)bss;
    ++((struct mock *)c)->prepares;
    return IWM_OK;
}

static int m_tx(void *c, const uint8_t *f, uint16_t n)
{
    struct mock *m = (struct mock *)c;
    if (m->txs < sizeof(m->fc0))
        m->fc0[m->txs] = f[0];
    ++m->txs;
    memcpy(m->last, f, n);
    m->last_len = n;
    return IWM_OK;
}

static void m_up(void *c, uint16_t aid)
{
    (void)aid;
    ++((struct mock *)c)->ups;
}

static void m_down(void *c)
{
    (void)c;
}

static const struct iwm_assoc_ops ops = { m_prepare, m_tx, m_up, m_down };

/* a BSS whose beacon carries the given RSN element */
static struct iwm_scan_result make_bss(const uint8_t *rsn, unsigned rsn_len)
{
    struct iwm_scan_result r;
    memset(&r, 0, sizeof(r));
    memcpy(r.bssid, AP1, 6);
    r.ssid_length = 5;
    memcpy(r.ssid, "LWEmp", 5);
    r.rssi_dbm = -50;
    r.privacy = 1;
    r.infrastructure_mode = IWM_INFRASTRUCTURE_BSS;
    r.network_type = IWM_NETWORK_TYPE_OFDM24;
    r.ds_config_khz = 2462000UL;
    r.ies[10] = 0x11;
    r.ies[11] = 0x04;
    memcpy(r.ies + 12, rsn, rsn_len);
    r.ie_length = (uint16_t)(12U + rsn_len);
    return r;
}

/* Cisco 9800 WPA2/WPA3 transition beacon: CCMP, AKM PSK + SAE, MFPC, no
 * group management suite given (BIP-CMAC-128 by default) */
static const uint8_t rsn_transition[26] = {
    48, 24, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4,
    2, 0, 0x00, 0x0f, 0xac, 2, 0x00, 0x0f, 0xac, 8, 0x8c, 0x00 };

static void test_ie(void)
{
    static struct iwm_scan_result bss;
    uint8_t ie[64], rsn[40];
    int n;
    static const uint8_t want[28] = {
        48, 26, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4,
        1, 0, 0x00, 0x0f, 0xac, 8, 0xcc, 0x00, 0, 0, 0x00, 0x0f, 0xac, 6 };
    bss = make_bss(rsn_transition, sizeof(rsn_transition));
    n = iwm_wpa_build_sae_ie(&bss, ie, sizeof(ie));
    assert(n == 28 && memcmp(ie, want, 28) == 0);
    /* the same with the management group suite spelled out */
    memcpy(rsn, rsn_transition, 26);
    rsn[1] = 28;
    rsn[26] = 0x00; rsn[27] = 0x0f; rsn[28] = 0xac; rsn[29] = 6;
    /* count of PMKIDs must come first: caps, pmkid count 0, suite */
    memmove(rsn + 28, rsn + 26, 4);
    rsn[26] = 0; rsn[27] = 0;
    rsn[1] = 30;
    bss = make_bss(rsn, 32);
    assert(iwm_wpa_build_sae_ie(&bss, ie, sizeof(ie)) == 28);
    rsn[31] = 12;                                    /* BIP-GMAC-256 */
    bss = make_bss(rsn, 32);
    assert(iwm_wpa_build_sae_ie(&bss, ie, sizeof(ie)) == IWM_ENOTSUP);
    /* a plain WPA2-PSK BSS offers no SAE */
    {
        static const uint8_t psk_only[22] = {
            48, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4,
            1, 0, 0x00, 0x0f, 0xac, 2, 0, 0 };
        bss = make_bss(psk_only, sizeof(psk_only));
        assert(iwm_wpa_build_sae_ie(&bss, ie, sizeof(ie)) == IWM_ENOTSUP);
    }
    /* SAE without management frame protection capability, TKIP group, no RSN */
    {
        uint8_t t[26];
        memcpy(t, rsn_transition, 26);
        t[24] = 0x00;
        bss = make_bss(t, 26);
        assert(iwm_wpa_build_sae_ie(&bss, ie, sizeof(ie)) == IWM_ENOTSUP);
        memcpy(t, rsn_transition, 26);
        t[7] = 2;
        bss = make_bss(t, 26);
        assert(iwm_wpa_build_sae_ie(&bss, ie, sizeof(ie)) == IWM_ENOTSUP);
        bss = make_bss(t, 0);
        assert(iwm_wpa_build_sae_ie(&bss, ie, sizeof(ie)) == IWM_ENOTSUP);
    }
    assert(iwm_wpa_build_sae_ie(&bss, ie, 20) == IWM_EINVAL);
}

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }

/* AP to station Authentication frame carrying an SAE body */
static unsigned auth_frame(uint8_t *f, const uint8_t *body, unsigned n)
{
    memset(f, 0, 24);
    f[0] = 0xb0;
    memcpy(f + 4, OWN, 6);
    memcpy(f + 10, AP1, 6);
    memcpy(f + 16, AP1, 6);
    memcpy(f + 24, body, n);
    return 24U + n;
}

static unsigned assoc_resp(uint8_t *f, unsigned status, const uint8_t *tie)
{
    unsigned n = 30;
    memset(f, 0, 64);
    f[0] = 0x10;
    memcpy(f + 4, OWN, 6);
    memcpy(f + 10, AP1, 6);
    memcpy(f + 16, AP1, 6);
    put16(f + 24, 0x0431);
    put16(f + 26, (uint16_t)status);
    put16(f + 28, 0xc005);
    if (tie) {                                       /* Timeout Interval */
        f[30] = 56; f[31] = 5; f[32] = 3;
        memcpy(f + 33, tie, 4);
        n = 37;
    }
    return n;
}

static struct iwm_adapter ad;
static struct iwm_assoc as;
static struct mock mk;
static struct iwm_sae sta, ap;
static struct iwm_scan_result bss;
static uint8_t fr[256], ie[64];

static void setup(const char *pw_sta, const char *pw_ap)
{
    int n;
    iwm_adapter_init(&ad, NULL, NULL);
    assert(iwm_adapter_set_mac(&ad, OWN) == IWM_OK);
    memset(&mk, 0, sizeof(mk));
    iwm_assoc_init(&as, &ad, &ops, &mk);
    iwm_sae_init(&sta);
    iwm_sae_init(&ap);
    iwm_sae_mix(&sta, "s", 1);
    iwm_sae_mix(&ap, "a", 1);
    assert(iwm_sae_configure(&sta, (const uint8_t *)"LWEmp", 5,
                             (const uint8_t *)pw_sta, (unsigned)strlen(pw_sta)) == IWM_OK);
    assert(iwm_sae_configure(&ap, (const uint8_t *)"LWEmp", 5,
                             (const uint8_t *)pw_ap, (unsigned)strlen(pw_ap)) == IWM_OK);
    bss = make_bss(rsn_transition, sizeof(rsn_transition));
    n = iwm_wpa_build_sae_ie(&bss, ie, sizeof(ie));
    assert(n == 28);
    iwm_assoc_set_security(&as, ie, (unsigned)n);
    as.sae = &sta;
    as.ht = 0;
}

/* run the exchange up to the association request; returns its length */
static void exchange_to_assoc(uint32_t *now)
{
    static uint8_t commit[160], confirm[64];
    unsigned n;
    assert(iwm_assoc_start(&as, &bss, (const uint8_t *)"LWEmp", 5, *now) == IWM_OK);
    assert(as.state == IWM_AS_AUTH && mk.txs == 1 && mk.fc0[0] == 0xb0);
    assert(mk.last_len == 24U + 104U && mk.last[24] == 3 && mk.last[26] == 1);
    /* the AP: commit, then confirm after it has the station's commit */
    assert(iwm_sae_start(&ap, AP1, OWN) == IWM_OK);
    memcpy(commit, ap.tx, ap.tx_len);
    assert(iwm_sae_rx(&ap, mk.last + 24, mk.last_len - 24U) == IWM_SAE_ACT_TX);
    memcpy(confirm, ap.tx, ap.tx_len);               /* AP confirm */
    n = auth_frame(fr, commit, 104U);
    iwm_assoc_rx(&as, fr, (uint16_t)n, *now += 5);
    assert(as.state == IWM_AS_AUTH && mk.txs == 2 && mk.last_len == 24U + 40U &&
           mk.last[26] == 2);                       /* our confirm */
    n = auth_frame(fr, confirm, 40U);
    iwm_assoc_rx(&as, fr, (uint16_t)n, *now += 5);
    assert(as.state == IWM_AS_ASSOC && mk.txs == 3 && mk.fc0[2] == 0x00);
    assert(as.sec_len == 44U && memcmp(as.sec + 24, sta.pmkid, 16) == 0);
}

/* the RSN element in the last association request */
static const uint8_t *req_rsn(void)
{
    unsigned p = 24U + 4U;
    while (p + 2U <= mk.last_len) {
        if (mk.last[p] == 48U)
            return mk.last + p;
        p += 2U + mk.last[p + 1U];
    }
    return NULL;
}

static void test_flow(void)
{
    uint32_t now = 0;
    const uint8_t *rsn;
    unsigned n;
    static const uint8_t tie[4] = { 0xe8, 0x03, 0, 0 };        /* 1000 TU */
    setup("pass phrase", "pass phrase");
    exchange_to_assoc(&now);
    rsn = req_rsn();
    assert(rsn && rsn[1] == 42 && rsn[22] == 1 && memcmp(rsn + 24, sta.pmkid, 16) == 0 &&
           rsn[20] == 0xcc && rsn[19] == 8);
    /* status 30 twice: waited out with the AP's comeback time, then success */
    n = assoc_resp(fr, 30, tie);
    iwm_assoc_rx(&as, fr, (uint16_t)n, now += 5);
    assert(as.state == IWM_AS_ASSOC && as.comebacks == 1 && mk.txs == 3);
    iwm_assoc_tick(&as, now + 500);                          /* too early */
    assert(mk.txs == 3);
    iwm_assoc_tick(&as, now + 1100);                         /* 1000 TU = 1024 ms */
    assert(mk.txs == 4 && mk.last[0] == 0x00);
    now += 1100;
    n = assoc_resp(fr, 30, NULL);                            /* no element: 200 ms */
    iwm_assoc_rx(&as, fr, (uint16_t)n, now += 5);
    assert(as.comebacks == 2);
    iwm_assoc_tick(&as, now + 250);
    assert(mk.txs == 5);
    now += 250;
    n = assoc_resp(fr, 0, NULL);
    iwm_assoc_rx(&as, fr, (uint16_t)n, now += 5);
    assert(as.state == IWM_AS_UP && mk.ups == 1 && as.aid == 5);
    /* the PMK reached both sides */
    assert(iwm_sae_rx(&ap, mk.last, 0) == 0);
    assert(sta.state == IWM_SAE_ACCEPTED);
}

static void test_failures(void)
{
    uint32_t now = 0;
    static uint8_t commit[160], confirm[64], tok[48];
    unsigned n, i;
    /* wrong password: the AP's confirm does not verify */
    setup("right", "wrong password");
    assert(iwm_assoc_start(&as, &bss, (const uint8_t *)"LWEmp", 5, now) == IWM_OK);
    assert(iwm_sae_start(&ap, AP1, OWN) == IWM_OK);
    memcpy(commit, ap.tx, ap.tx_len);
    assert(iwm_sae_rx(&ap, mk.last + 24, mk.last_len - 24U) == IWM_SAE_ACT_TX);
    memcpy(confirm, ap.tx, ap.tx_len);
    n = auth_frame(fr, commit, 104U);
    iwm_assoc_rx(&as, fr, (uint16_t)n, now += 5);
    n = auth_frame(fr, confirm, 40U);
    iwm_assoc_rx(&as, fr, (uint16_t)n, now += 5);
    assert(as.state == IWM_AS_FAILED && as.fail == IWM_AF_SAE &&
           sta.last_err == IWM_SAE_E_CONFIRM && mk.ups == 0);
    /* anti-clogging token: the commit is sent again with it */
    setup("pw12345678", "pw12345678");
    assert(iwm_assoc_start(&as, &bss, (const uint8_t *)"LWEmp", 5, now) == IWM_OK);
    memset(tok, 0, sizeof(tok));
    put16(tok, 3); put16(tok + 2, 1); put16(tok + 4, 76); put16(tok + 6, 19);
    memset(tok + 8, 0x5c, 32);
    n = auth_frame(fr, tok, 40U);
    iwm_assoc_rx(&as, fr, (uint16_t)n, now += 5);
    assert(as.state == IWM_AS_AUTH && mk.txs == 2 && mk.last_len == 24U + 136U &&
           mk.last[24 + 8] == 0x5c);
    /* no answer: the commit is repeated, then the authentication times out */
    setup("pw12345678", "pw12345678");
    now = 0;
    assert(iwm_assoc_start(&as, &bss, (const uint8_t *)"LWEmp", 5, now) == IWM_OK);
    for (i = 0; i < 5U; ++i) {
        now += IWM_ASSOC_AUTH_TIMEOUT_MS;
        iwm_assoc_tick(&as, now);
    }
    assert(as.state == IWM_AS_FAILED && as.fail == IWM_AF_AUTH_TIMEOUT &&
           mk.txs == IWM_ASSOC_MAX_TRIES);
    /* no password: SAE cannot start */
    setup("x", "x");
    assert(iwm_sae_configure(&sta, (const uint8_t *)"LWEmp", 5, NULL, 0) == IWM_OK);
    assert(iwm_assoc_start(&as, &bss, (const uint8_t *)"LWEmp", 5, 0) == IWM_ESTATE);
    assert(as.state == IWM_AS_FAILED && as.fail == IWM_AF_SAE && mk.txs == 0);
    /* the open exchange is untouched without as.sae */
    setup("x", "x");
    as.sae = NULL;
    iwm_assoc_set_security(&as, NULL, 0);
    bss.privacy = 0;
    assert(iwm_assoc_start(&as, &bss, (const uint8_t *)"LWEmp", 5, 0) == IWM_OK);
    assert(mk.last_len == 30 && mk.last[24] == 0 && mk.last[26] == 1);
}

static void test_h2e_request_elements(void)
{
    unsigned p;
    int saw_rsnxe = 0, saw_beacon = 0;
    setup("h2e password", "h2e password");
    as.bss = bss;
    memcpy(as.ssid, "LWEmp", 5);
    as.ssid_length = 5;
    as.sae_h2e = 1;
    as.beacon_prot = 1;
    assert(iwm_assoc_build_assoc_req(&as) > 0);
    for (p = 28U; p + 2U <= as.frame_len; p += 2U + as.frame[p + 1U]) {
        unsigned n = as.frame[p + 1U];
        assert(p + 2U + n <= as.frame_len);
        if (as.frame[p] == 244U)
            saw_rsnxe = n == 1U && (as.frame[p + 2U] & 0x20U);
        if (as.frame[p] == 127U && n >= 11U)
            saw_beacon = !!(as.frame[p + 12U] & 0x10U);
    }
    assert(saw_rsnxe && saw_beacon);
}

/* the association request of a 5 GHz HT+VHT BSS with the 44-byte element
 * fits the frame buffer */
static void test_size(void)
{
    uint16_t n;
    setup("pw12345678", "pw12345678");
    bss.network_type = IWM_NETWORK_TYPE_OFDM5;
    bss.ht = 1;
    bss.vht = 1;
    bss.wmm = 1;
    as.ht = 1;
    assert(iwm_assoc_start(&as, &bss, (const uint8_t *)"LWEmp", 5, 0) == IWM_OK);
    as.state = IWM_AS_ASSOC;
    assert(iwm_assoc_set_pmkid(&as, sta.pmkid) == IWM_OK);
    n = iwm_assoc_build_assoc_req(&as);
    assert(n > 24U + 44U && n <= IWM_ASSOC_FRAME_MAX);
    assert(iwm_assoc_set_pmkid(&as, sta.pmkid) == IWM_ESTATE);   /* only once */
    printf("association request with SAE element: %u of %u bytes\n",
           (unsigned)n, (unsigned)IWM_ASSOC_FRAME_MAX);
}

int main(void)
{
    test_ie();
    test_size();
    test_flow();
    test_failures();
    test_h2e_request_elements();
    puts("test_assoc_sae: all tests passed");
    return 0;
}
