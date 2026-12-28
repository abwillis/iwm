/* SPDX-License-Identifier: GPL-2.0-only */
/* d148: roaming decisions, candidate selection, scan-cache freshness and
 * pruning, and the SAE PMKSA cache (core/iwm_roam.c, core/iwm_genmac.c). */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "iwm_roam.h"
#include "iwm_hw.h"

static const uint8_t SSID[] = "LWEmp";
#define SSID_LEN 5U

static const uint8_t RSN_PSK[22] = {
    0x30, 0x14, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00,
    0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x02,
    0x00, 0x00
};
static const uint8_t RSN_SAE[28] = {
    0x30, 0x1a, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00,
    0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x08,
    0xc0, 0x00, 0x00, 0x00, 0x00, 0x0f, 0xac, 0x06
};

static void mk(struct iwm_scan_result *r, uint8_t last, int32_t dbm,
               uint32_t khz, const uint8_t *ie, unsigned ie_len)
{
    static const uint8_t base[6] = { 0xf0, 0x1d, 0x2d, 0x92, 0x32, 0x00 };
    memset(r, 0, sizeof(*r));
    memcpy(r->bssid, base, 6);
    r->bssid[5] = last;
    memcpy(r->ssid, SSID, SSID_LEN);
    r->ssid_length = SSID_LEN;
    r->infrastructure_mode = (uint8_t)IWM_INFRASTRUCTURE_BSS;
    r->rssi_dbm = dbm;
    r->ds_config_khz = khz;
    r->privacy = ie ? 1U : 0U;
    if (ie) {
        memcpy(r->sec, ie, ie_len);      /* ies[] starts with fixed fields */
        r->sec_len = (uint8_t)ie_len;
        r->sec_flags = IWM_SEC_RSN;
    }
}

static void test_check(void)
{
    struct iwm_roam r;
    struct iwm_roam_cfg c;
    uint32_t t = 1000;
    memset(&r, 0, sizeof(r));
    iwm_roam_cfg_default(&c);
    assert(iwm_roam_check(&r, &c, -90, t) == IWM_ROAM_NONE);   /* down */
    iwm_roam_link_up(&r, &c, t);
    /* settle */
    assert(iwm_roam_check(&r, &c, -90, t + 1000) == IWM_ROAM_NONE);
    t += c.settle_ms;
    assert(iwm_roam_check(&r, &c, -60, t) == IWM_ROAM_NONE);
    assert(iwm_roam_check(&r, &c, -70, t + 100) == IWM_ROAM_NONE); /* weak */
    assert(iwm_roam_check(&r, &c, -72, t + 100 + c.weak_ms - 1) ==
           IWM_ROAM_NONE);
    assert(iwm_roam_check(&r, &c, -72, t + 100 + c.weak_ms) == IWM_ROAM_SCAN);
    assert(r.scans_weak == 1);
    t += 100 + c.weak_ms;
    /* nothing found: interval doubles up to the maximum */
    iwm_roam_scan_done(&r, &c, 0);
    assert(r.interval_ms == 30000UL && r.no_cand == 1);
    assert(iwm_roam_check(&r, &c, -75, t + 29999UL) == IWM_ROAM_NONE);
    assert(iwm_roam_check(&r, &c, -75, t + 30000UL) == IWM_ROAM_SCAN);
    iwm_roam_scan_done(&r, &c, 0);
    iwm_roam_scan_done(&r, &c, 0);
    iwm_roam_scan_done(&r, &c, 0);
    assert(r.interval_ms == c.interval_max_ms);
    /* hysteresis: -68 is above the trigger but not by hyst: still weak */
    assert(iwm_roam_check(&r, &c, -68, t + 40000UL) == IWM_ROAM_NONE);
    assert(r.weak == 1);
    assert(iwm_roam_check(&r, &c, -66, t + 40001UL) == IWM_ROAM_NONE);
    assert(r.weak == 0 && r.interval_ms == c.interval_min_ms);
    /* unknown signal changes nothing */
    assert(iwm_roam_check(&r, &c, 0, t + 50000UL) == IWM_ROAM_NONE);
    assert(r.weak == 0);
    /* no clock */
    assert(iwm_roam_check(&r, &c, -90, 0) == IWM_ROAM_NONE);
    /* clock wrap: differences are modulo 2^32 */
    iwm_roam_link_up(&r, &c, 0xfffff000UL);
    assert(iwm_roam_check(&r, &c, -90, 0xfffff000UL + c.settle_ms) ==
           IWM_ROAM_NONE);
    assert(iwm_roam_check(&r, &c, -90, 0xfffff000UL + c.settle_ms +
                          c.weak_ms) == IWM_ROAM_SCAN);
    iwm_roam_link_down(&r);
    assert(iwm_roam_check(&r, &c, -90, 5000000UL) == IWM_ROAM_NONE);
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static void test_missed(void)
{
    struct iwm_roam r;
    struct iwm_roam_cfg c;
    uint8_t n[20];
    memset(&r, 0, sizeof(r));
    memset(n, 0, sizeof(n));
    iwm_roam_cfg_default(&c);
    iwm_roam_link_up(&r, &c, 1);
    assert(iwm_roam_missed_beacons(&r, &c, n, 12) == 0 && r.mb_short == 1);
    put32(n + 4, 3); put32(n + 8, 3); put32(n + 12, 10); put32(n + 16, 7);
    assert(iwm_roam_missed_beacons(&r, &c, n, 20) == 0);
    assert(r.mb_last_rx == 3 && r.mb_expected == 10 && r.mb_received == 7);
    /* since-rx 9: scan request, after settle */
    put32(n + 4, 9); put32(n + 8, 9);
    assert(iwm_roam_missed_beacons(&r, &c, n, 20) == 1);
    assert(iwm_roam_missed_beacons(&r, &c, n, 20) == 0);   /* already set */
    assert(iwm_roam_check(&r, &c, -50, c.settle_ms) == IWM_ROAM_NONE);
    assert(r.bcn_flag == 0);           /* dropped in the settle period */
    assert(iwm_roam_missed_beacons(&r, &c, n, 20) == 1);
    assert(iwm_roam_check(&r, &c, -50, 2 + c.settle_ms) == IWM_ROAM_SCAN);
    assert(r.scans_bcn == 1);
    /* consecutive 16 with data still arriving (since-rx 2): not lost */
    put32(n + 4, 2); put32(n + 8, 16);
    assert(iwm_roam_missed_beacons(&r, &c, n, 20) == 0);
    assert(!r.lost_flag);
    put32(n + 4, 16);
    assert(iwm_roam_missed_beacons(&r, &c, n, 20) == 1);
    assert(iwm_roam_check(&r, &c, -50, 0) == IWM_ROAM_LOST);  /* any clock */
    assert(r.lost == 1 && r.mb_max == 16 && r.mb_max_rx == 16);
    iwm_roam_link_down(&r);
    assert(iwm_roam_missed_beacons(&r, &c, n, 20) == 0);
}

static void test_pick_and_cache(void)
{
    static struct iwm_scan_cache cache;
    static struct iwm_scan_result r;
    static struct iwm_adapter a;
    uint16_t s1, s2;
    unsigned i;
    int k;
    memset(&a, 0, sizeof(a));
    iwm_genmac_bind_scan_cache(&a, &cache);
    s1 = iwm_genmac_scan_begin(&a);
    assert(s1 == 1);
    mk(&r, 1, -78, 5180000UL, RSN_PSK, sizeof(RSN_PSK));   /* current */
    assert(iwm_genmac_scan_upsert(&a, &r) == IWM_OK);
    mk(&r, 2, -60, 5745000UL, RSN_PSK, sizeof(RSN_PSK));   /* better */
    assert(iwm_genmac_scan_upsert(&a, &r) == IWM_OK);
    mk(&r, 3, -40, 2412000UL, 0, 0);                       /* open */
    assert(iwm_genmac_scan_upsert(&a, &r) == IWM_OK);
    mk(&r, 4, -50, 5200000UL, RSN_SAE, sizeof(RSN_SAE));   /* SAE only */
    assert(iwm_genmac_scan_upsert(&a, &r) == IWM_OK);
    assert(cache.count == 4 && cache.result[0].seen == 1);

    k = iwm_roam_pick(&cache, SSID, SSID_LEN, IWM_ROAM_SEC_RSN,
                      IWM_AUTH_WPA2_PSK, IWM_ENCRYPTION_AES_ENABLED, s1,
                      cache.result[0].bssid, 2400000UL, 5900000UL, -78 + 8);
    assert(k == 1);
    /* delta not met */
    assert(iwm_roam_pick(&cache, SSID, SSID_LEN, IWM_ROAM_SEC_RSN,
                         IWM_AUTH_WPA2_PSK, IWM_ENCRYPTION_AES_ENABLED, s1,
                         cache.result[0].bssid, 2400000UL, 5900000UL,
                         -55) < 0);
    /* band limit */
    assert(iwm_roam_pick(&cache, SSID, SSID_LEN, IWM_ROAM_SEC_RSN,
                         IWM_AUTH_WPA2_PSK, IWM_ENCRYPTION_AES_ENABLED, s1,
                         cache.result[0].bssid, 2400000UL, 5300000UL,
                         -127) < 0);
    /* d148b: max 0 is no upper limit (the default IWM_AS_MAX_KHZ) */
    k = iwm_roam_pick(&cache, SSID, SSID_LEN, IWM_ROAM_SEC_RSN,
                      IWM_AUTH_WPA2_PSK, IWM_ENCRYPTION_AES_ENABLED, s1,
                      cache.result[0].bssid, 0, 0, -78 + 8);
    assert(k == 1);
    /* d148b: max is exclusive, as iwm_assoc_select_range() */
    assert(iwm_roam_pick(&cache, SSID, SSID_LEN, IWM_ROAM_SEC_RSN,
                         IWM_AUTH_WPA2_PSK, IWM_ENCRYPTION_AES_ENABLED, s1,
                         cache.result[0].bssid, 0, 5745000UL, -127) < 0);
    k = iwm_roam_pick(&cache, SSID, SSID_LEN, IWM_ROAM_SEC_OPEN, 0, 0, s1,
                      0, 0, 0xffffffffUL, -127);
    assert(k == 2);
    k = iwm_roam_pick(&cache, SSID, SSID_LEN, IWM_ROAM_SEC_SAE, 0, 0, s1,
                      0, 0, 0xffffffffUL, -127);
    assert(k == 3);
    /* other SSID */
    assert(iwm_roam_pick(&cache, (const uint8_t *)"Other", 5,
                         IWM_ROAM_SEC_OPEN, 0, 0, 0, 0, 0, 0xffffffffUL,
                         -127) < 0);

    /* second scan sees only BSS 1 and 4: 2 and 3 are stale for pick */
    a.connected = 1;
    memcpy(a.bssid, cache.result[0].bssid, 6);
    s2 = iwm_genmac_scan_begin(&a);
    assert(s2 == 2);
    mk(&r, 4, -52, 5200000UL, RSN_SAE, sizeof(RSN_SAE));
    assert(iwm_genmac_scan_upsert(&a, &r) == IWM_OK);
    assert(iwm_roam_pick(&cache, SSID, SSID_LEN, IWM_ROAM_SEC_RSN,
                         IWM_AUTH_WPA2_PSK, IWM_ENCRYPTION_AES_ENABLED, s2,
                         cache.result[0].bssid, 0, 0xffffffffUL, -127) < 0);
    assert(iwm_genmac_scan_prune(&a, 2U) == 0);   /* seen within 2 scans */
    (void)iwm_genmac_scan_begin(&a);               /* scan 3 sees nothing */
    /* 1 is the associated BSS: kept; 2, 3 (scan 1) dropped; 4 kept */
    assert(iwm_genmac_scan_prune(&a, 2U) == 2);
    assert(cache.count == 2);
    assert(cache.result[0].bssid[5] == 1 && cache.result[1].bssid[5] == 4);

    /* full cache: stale entries go before fresh ones, never the
     * associated BSS (stale and weakest here) */
    cache.result[0].rssi_dbm = -95;
    for (i = 0; cache.count < IWM_SCAN_MAX_RESULTS; ++i) {
        mk(&r, (uint8_t)(0x10 + i), -60, 5180000UL, 0, 0);
        assert(iwm_genmac_scan_upsert(&a, &r) == IWM_OK);
    }
    mk(&r, 0x80, -90, 5180000UL, 0, 0);
    assert(iwm_genmac_scan_upsert(&a, &r) == IWM_OK);  /* evicts BSS 4 */
    for (i = 0; i < cache.count; ++i)
        assert(cache.result[i].bssid[5] != 4);
    assert(cache.result[0].bssid[5] == 1);
    mk(&r, 0x81, -99, 5180000UL, 0, 0);
    assert(iwm_genmac_scan_upsert(&a, &r) == IWM_EOVERFLOW);  /* all fresh */
    mk(&r, 0x82, -30, 5180000UL, 0, 0);
    assert(iwm_genmac_scan_upsert(&a, &r) == IWM_OK);  /* the weakest fresh */
    assert(cache.result[0].bssid[5] == 1);              /* not associated */

    /* sequence wrap skips 0 */
    cache.seq = 0xffffU;
    assert(iwm_genmac_scan_begin(&a) == 1);
}

static void test_pmksa(void)
{
    static struct iwm_pmksa p;
    uint8_t bss[6] = { 1, 2, 3, 4, 5, 6 };
    uint8_t pmk[32], pmkid[16];
    const struct iwm_pmksa_entry *e;
    unsigned i;
    memset(&p, 0, sizeof(p));
    memset(pmk, 0x11, sizeof(pmk));
    memset(pmkid, 0x22, sizeof(pmkid));
    assert(iwm_pmksa_add(&p, bss, SSID, SSID_LEN, pmk, pmkid, 0) == IWM_EINVAL);
    assert(iwm_pmksa_add(&p, bss, SSID, SSID_LEN, pmk, pmkid, 100) == IWM_OK);
    e = iwm_pmksa_find(&p, bss, SSID, SSID_LEN, 200);
    assert(e && e->pmk[0] == 0x11 && e->pmkid[15] == 0x22 && p.hits == 1);
    assert(!iwm_pmksa_find(&p, bss, (const uint8_t *)"Other", 5, 200));
    /* replace keeps one entry per BSSID */
    pmk[0] = 0x33;
    assert(iwm_pmksa_add(&p, bss, SSID, SSID_LEN, pmk, pmkid, 300) == IWM_OK);
    for (i = 0; i < IWM_PMKSA_N; ++i)
        assert(i == 0 ? p.e[i].valid : !p.e[i].valid);
    assert(iwm_pmksa_find(&p, bss, SSID, SSID_LEN, 400)->pmk[0] == 0x33);
    /* lifetime */
    assert(!iwm_pmksa_find(&p, bss, SSID, SSID_LEN, 300 + IWM_PMKSA_LIFE_MS));
    assert(!p.e[0].valid && p.removed == 1);
    /* full: the oldest is replaced */
    for (i = 0; i < IWM_PMKSA_N + 1U; ++i) {
        bss[5] = (uint8_t)(0x40 + i);
        assert(iwm_pmksa_add(&p, bss, SSID, SSID_LEN, pmk, pmkid,
                             1000 + i) == IWM_OK);
    }
    bss[5] = 0x40;
    assert(!iwm_pmksa_find(&p, bss, SSID, SSID_LEN, 2000));
    bss[5] = 0x41;
    assert(iwm_pmksa_find(&p, bss, SSID, SSID_LEN, 2000));
    assert(iwm_pmksa_remove(&p, bss) == 1 && iwm_pmksa_remove(&p, bss) == 0);
    iwm_pmksa_flush(&p);
    for (i = 0; i < IWM_PMKSA_N; ++i)
        assert(!p.e[i].valid && p.e[i].pmk[0] == 0);
}

int main(void)
{
    test_check();
    test_missed();
    test_pick_and_cache();
    test_pmksa();
    printf("test_roam: ok\n");
    return 0;
}
