/* SPDX-License-Identifier: GPL-2.0-only */
/* d148: link supervision, roaming decisions and the SAE PMKSA cache
 * (include/iwm_roam.h).
 * Ring 0: Dev32lib.h (forced in with -fi) declares memcpy/memset/memcmp and
 * the miniddk string.h conflicts with it (as core/iwm_genmac.c). */
#if !defined(IWM_RING0)
#include <string.h>
#endif
#include "iwm_roam.h"
#include "iwm_assoc.h"
#include "iwm_crypto.h"

void iwm_roam_cfg_default(struct iwm_roam_cfg *cfg)
{
    if (!cfg)
        return;
    cfg->trigger_dbm = -70;
    cfg->hyst_db = 3;
    cfg->delta_db = 8;
    cfg->weak_ms = 2000UL;
    cfg->interval_min_ms = 15000UL;
    cfg->interval_max_ms = 120000UL;
    cfg->settle_ms = 5000UL;
    cfg->bcn_scan = 9UL;
    cfg->lost_consec = 16UL;
    cfg->lost_since_rx = 9UL;
}

int iwm_roam_missed_beacons(struct iwm_roam *r, const struct iwm_roam_cfg *cfg,
                            const uint8_t *p, uint32_t len)
{
    int raised = 0;
    if (!r || !cfg || !p)
        return 0;
    ++r->mb_notifs;
    if (len < IWM_MISSED_BEACONS_LEN) {
        ++r->mb_short;
        return 0;
    }
    r->mb_last_rx = iwm_get_le32(p + 4);
    r->mb_last = iwm_get_le32(p + 8);
    r->mb_expected = iwm_get_le32(p + 12);
    r->mb_received = iwm_get_le32(p + 16);
    if (r->mb_last_rx > r->mb_max_rx)
        r->mb_max_rx = r->mb_last_rx;
    if (r->mb_last > r->mb_max)
        r->mb_max = r->mb_last;
    if (!r->up)
        return 0;
    if (r->mb_last >= cfg->lost_consec && r->mb_last_rx >= cfg->lost_since_rx) {
        raised = !r->lost_flag;
        r->lost_flag = 1;
    } else if (r->mb_last_rx >= cfg->bcn_scan) {
        raised = !r->bcn_flag;
        r->bcn_flag = 1;
    }
    return raised;
}

void iwm_roam_link_up(struct iwm_roam *r, const struct iwm_roam_cfg *cfg,
                      uint32_t now_ms)
{
    if (!r || !cfg)
        return;
    r->up = 1;
    r->weak = 0;
    r->bcn_flag = 0;
    r->lost_flag = 0;
    r->up_ms = now_ms;
    r->weak_ms = 0;
    r->scan_ms = 0;
    r->interval_ms = cfg->interval_min_ms;
    r->mb_notifs = r->mb_last_rx = r->mb_last = 0;
    r->mb_expected = r->mb_received = 0;
    r->mb_max_rx = r->mb_max = r->mb_short = 0;
}

void iwm_roam_link_down(struct iwm_roam *r)
{
    if (!r)
        return;
    r->up = 0;
    r->weak = 0;
    r->bcn_flag = 0;
    r->lost_flag = 0;
    r->weak_ms = 0;
}

unsigned iwm_roam_check(struct iwm_roam *r, const struct iwm_roam_cfg *cfg,
                        int32_t rssi, uint32_t now)
{
    int want;
    if (!r || !cfg || !r->up)
        return IWM_ROAM_NONE;
    if (r->lost_flag) {
        r->lost_flag = 0;
        ++r->lost;
        return IWM_ROAM_LOST;
    }
    if (!now)
        return IWM_ROAM_NONE;
    if (!r->up_ms)
        r->up_ms = now;                 /* clock came up after the link */
    if ((uint32_t)(now - r->up_ms) < cfg->settle_ms) {
        r->bcn_flag = 0;                /* association traffic, not loss */
        return IWM_ROAM_NONE;
    }
    if (rssi < 0 && rssi >= -127) {
        if (rssi <= cfg->trigger_dbm) {
            if (!r->weak) {
                r->weak = 1;
                r->weak_ms = now;
            }
        } else if (rssi > cfg->trigger_dbm + cfg->hyst_db && r->weak) {
            r->weak = 0;
            r->weak_ms = 0;
            r->interval_ms = cfg->interval_min_ms;
        }
    }
    want = r->bcn_flag ||
           (r->weak && (uint32_t)(now - r->weak_ms) >= cfg->weak_ms);
    if (!want)
        return IWM_ROAM_NONE;
    if (r->scan_ms && (uint32_t)(now - r->scan_ms) < r->interval_ms)
        return IWM_ROAM_NONE;
    r->scan_ms = now;
    if (r->bcn_flag)
        ++r->scans_bcn;
    else
        ++r->scans_weak;
    r->bcn_flag = 0;
    return IWM_ROAM_SCAN;
}

void iwm_roam_scan_done(struct iwm_roam *r, const struct iwm_roam_cfg *cfg,
                        int found)
{
    if (!r || !cfg)
        return;
    if (found) {
        r->interval_ms = cfg->interval_min_ms;
        return;
    }
    ++r->no_cand;
    if (r->interval_ms < cfg->interval_max_ms / 2U)
        r->interval_ms *= 2U;
    else
        r->interval_ms = cfg->interval_max_ms;
    if (r->interval_ms < cfg->interval_min_ms)
        r->interval_ms = cfg->interval_min_ms;
}

static int sec_ok(const struct iwm_scan_result *b, unsigned sec,
                  uint32_t auth_mode, uint32_t enc_status)
{
    static uint8_t ie[48];      /* static: ring-0 stack is small */
    switch (sec) {
    case IWM_ROAM_SEC_OPEN:
        return !b->privacy;
    case IWM_ROAM_SEC_RSN:
        return b->privacy &&
               iwm_wpa_build_ie(b, auth_mode, enc_status, ie, sizeof(ie)) > 0;
    case IWM_ROAM_SEC_SAE:
        return b->privacy &&
               iwm_wpa_build_sae_ie(b, ie, sizeof(ie)) > 0;
    default:
        return 0;
    }
}

int iwm_roam_pick(const struct iwm_scan_cache *c, const uint8_t *ssid,
                  unsigned ssid_len, unsigned sec, uint32_t auth_mode,
                  uint32_t enc_status, uint16_t seq, const uint8_t *exclude,
                  uint32_t min_khz, uint32_t max_khz, int32_t min_dbm)
{
    int best = -1;
    uint16_t i;
    if (!c || !ssid || !ssid_len || ssid_len > 32U)
        return -1;
    for (i = 0; i < c->count; ++i) {
        const struct iwm_scan_result *b = &c->result[i];
        if (b->ssid_length != ssid_len || memcmp(b->ssid, ssid, ssid_len))
            continue;
        if (seq && b->seen != seq)
            continue;
        if (exclude && memcmp(b->bssid, exclude, 6) == 0)
            continue;
        /* d148b: the iwm_assoc_select_range() convention: max_khz is
         * exclusive and 0 means no upper limit.  d148 compared it as an
         * inclusive bound, and the default build passes IWM_AS_MAX_KHZ 0
         * (both bands): every candidate failed (move 1.log: -58 dBm against
         * a -75 dBm link, "no BSS 8 dB above the link"). */
        if (b->ds_config_khz < min_khz ||
            (max_khz && b->ds_config_khz >= max_khz))
            continue;
        if (b->rssi_dbm >= 0 || b->rssi_dbm < min_dbm)
            continue;
        if (b->infrastructure_mode != IWM_INFRASTRUCTURE_BSS)
            continue;
        if (!sec_ok(b, sec, auth_mode, enc_status))
            continue;
        if (best < 0 || b->rssi_dbm > c->result[best].rssi_dbm)
            best = (int)i;
    }
    return best;
}

static void pmksa_clear(struct iwm_pmksa_entry *e)
{
    iwm_crypto_wipe(e, sizeof(*e));
}

void iwm_pmksa_flush(struct iwm_pmksa *p)
{
    unsigned i;
    if (!p)
        return;
    for (i = 0; i < IWM_PMKSA_N; ++i)
        if (p->e[i].valid)
            pmksa_clear(&p->e[i]);
}

int iwm_pmksa_add(struct iwm_pmksa *p, const uint8_t bssid[6],
                  const uint8_t *ssid, unsigned ssid_len, const uint8_t pmk[32],
                  const uint8_t pmkid[16], uint32_t now)
{
    unsigned i, slot = IWM_PMKSA_N;
    struct iwm_pmksa_entry *e;
    if (!p || !bssid || !ssid || !pmk || !pmkid || !ssid_len ||
        ssid_len > 32U || !now)
        return IWM_EINVAL;
    for (i = 0; i < IWM_PMKSA_N; ++i)
        if (p->e[i].valid && memcmp(p->e[i].bssid, bssid, 6) == 0) {
            slot = i;                   /* replace the BSS's entry */
            break;
        }
    if (slot == IWM_PMKSA_N)
        for (i = 0; i < IWM_PMKSA_N; ++i)
            if (!p->e[i].valid) {
                slot = i;
                break;
            }
    if (slot == IWM_PMKSA_N) {          /* full: the oldest goes */
        slot = 0;
        for (i = 1; i < IWM_PMKSA_N; ++i)
            if ((uint32_t)(now - p->e[i].added_ms) >
                (uint32_t)(now - p->e[slot].added_ms))
                slot = i;
    }
    e = &p->e[slot];
    pmksa_clear(e);
    e->valid = 1;
    memcpy(e->bssid, bssid, 6);
    e->ssid_len = (uint8_t)ssid_len;
    memcpy(e->ssid, ssid, ssid_len);
    memcpy(e->pmk, pmk, 32);
    memcpy(e->pmkid, pmkid, 16);
    e->added_ms = now;
    ++p->adds;
    return IWM_OK;
}

const struct iwm_pmksa_entry *iwm_pmksa_find(struct iwm_pmksa *p,
                                             const uint8_t bssid[6],
                                             const uint8_t *ssid,
                                             unsigned ssid_len, uint32_t now)
{
    unsigned i;
    if (!p || !bssid || !ssid)
        return 0;
    for (i = 0; i < IWM_PMKSA_N; ++i) {
        struct iwm_pmksa_entry *e = &p->e[i];
        if (!e->valid || memcmp(e->bssid, bssid, 6) != 0)
            continue;
        if (!now || (uint32_t)(now - e->added_ms) >= IWM_PMKSA_LIFE_MS) {
            pmksa_clear(e);             /* expired, or no clock to tell */
            ++p->removed;
            break;
        }
        if (e->ssid_len != ssid_len || memcmp(e->ssid, ssid, ssid_len) != 0)
            break;
        ++p->hits;
        return e;
    }
    ++p->misses;
    return 0;
}

int iwm_pmksa_remove(struct iwm_pmksa *p, const uint8_t bssid[6])
{
    unsigned i;
    if (!p || !bssid)
        return 0;
    for (i = 0; i < IWM_PMKSA_N; ++i)
        if (p->e[i].valid && memcmp(p->e[i].bssid, bssid, 6) == 0) {
            pmksa_clear(&p->e[i]);
            ++p->removed;
            return 1;
        }
    return 0;
}
