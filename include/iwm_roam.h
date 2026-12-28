/* SPDX-License-Identifier: GPL-2.0-only */
/* d148: link supervision, roaming decisions and the SAE PMKSA cache.
 *
 * OS-independent: no commands are sent here.  The OS layer feeds in the
 * firmware's missed-beacon notifications, the link signal and a millisecond
 * clock, asks iwm_roam_check() what to do, runs the scan and the association
 * itself, and picks the target with iwm_roam_pick().
 *
 * Missed beacons (Linux iwl_mvm_rx_missed_beacons_notif(), struct
 * iwl_missed_beacons_notif_ver_3, legacy ID 0xa2, 20 bytes, little endian):
 *   0  mac_id
 *   4  consec_missed_beacons_since_last_rx
 *   8  consec_missed_beacons
 *  12  num_expected_beacons
 *  16  num_recvd_beacons
 * Linux reports beacon loss to mac80211 when the count since the last frame
 * exceeds 8 and drops the connection after 16 when no data arrives either.
 * Here: since-rx >= bcn_scan asks for a roam scan; consecutive >= lost_consec
 * with since-rx >= lost_since_rx takes the link down (no probe of the AP
 * first). */
#ifndef IWM_ROAM_H
#define IWM_ROAM_H

#include "iwm_types.h"
#include "iwm_genmac.h"

#define IWM_CMD_MISSED_BEACONS   0xa2U
#define IWM_MISSED_BEACONS_LEN   20U

/* iwm_roam_check() */
#define IWM_ROAM_NONE   0U
#define IWM_ROAM_SCAN   1U      /* scan for a better BSS of the SSID */
#define IWM_ROAM_LOST   2U      /* the AP is gone: take the link down */

/* the security a candidate must offer (iwm_roam_pick()) */
#define IWM_ROAM_SEC_OPEN 0U    /* no privacy */
#define IWM_ROAM_SEC_RSN  1U    /* WPA/WPA2 as auth_mode/enc_status ask */
#define IWM_ROAM_SEC_SAE  2U    /* WPA3-Personal */

struct iwm_roam_cfg {
    int32_t trigger_dbm;        /* weak at or below this */
    int32_t hyst_db;            /* strong again above trigger + hyst */
    int32_t delta_db;           /* a candidate must be this much stronger */
    uint32_t weak_ms;           /* weak this long before the first scan */
    uint32_t interval_min_ms;   /* between roam scans, doubled when none */
    uint32_t interval_max_ms;
    uint32_t settle_ms;         /* nothing this long after an association */
    uint32_t bcn_scan;          /* missed since last RX: scan */
    uint32_t lost_consec;       /* consecutive missed ... */
    uint32_t lost_since_rx;     /* ... and since the last RX: link lost */
};

struct iwm_roam {
    uint8_t up;
    uint8_t weak;               /* below the trigger (with hysteresis) */
    uint8_t bcn_flag;           /* missed beacons asked for a scan */
    uint8_t lost_flag;          /* missed beacons say the link is gone */
    uint32_t up_ms;
    uint32_t weak_ms;           /* when weak began (0 not weak) */
    uint32_t scan_ms;           /* last roam scan (0 none) */
    uint32_t interval_ms;
    /* last notification and maxima of this association */
    uint32_t mb_notifs;
    uint32_t mb_last_rx, mb_last, mb_expected, mb_received;
    uint32_t mb_max_rx, mb_max;
    uint32_t mb_short;          /* notifications under 20 bytes */
    /* totals */
    uint32_t scans_weak, scans_bcn, roams, roam_fail, no_cand, lost;
};

#define IWM_PMKSA_N        8U
#define IWM_PMKSA_LIFE_MS  (12UL * 3600UL * 1000UL)

struct iwm_pmksa_entry {
    uint8_t valid;
    uint8_t ssid_len;
    uint8_t bssid[6];
    uint8_t ssid[32];
    uint8_t pmk[32];
    uint8_t pmkid[16];
    uint32_t added_ms;
};

struct iwm_pmksa {
    struct iwm_pmksa_entry e[IWM_PMKSA_N];
    uint32_t adds, hits, misses, removed;
};

void iwm_roam_cfg_default(struct iwm_roam_cfg *cfg);
/* A missed-beacon notification (payload after the command header).
 * Returns 1 when it raised a scan or link-lost request. */
int iwm_roam_missed_beacons(struct iwm_roam *r, const struct iwm_roam_cfg *cfg,
                            const uint8_t *payload, uint32_t len);
void iwm_roam_link_up(struct iwm_roam *r, const struct iwm_roam_cfg *cfg,
                      uint32_t now_ms);
void iwm_roam_link_down(struct iwm_roam *r);
/* rssi_dbm: the link signal (>= 0 or < -127: unknown).  now_ms 0: no clock
 * (then only IWM_ROAM_LOST is returned). */
unsigned iwm_roam_check(struct iwm_roam *r, const struct iwm_roam_cfg *cfg,
                        int32_t rssi_dbm, uint32_t now_ms);
/* After an IWM_ROAM_SCAN: found 0 doubles the interval (up to the maximum),
 * found 1 resets it. */
void iwm_roam_scan_done(struct iwm_roam *r, const struct iwm_roam_cfg *cfg,
                        int found);
/* The strongest entry of the cache with the SSID, the security, seen by scan
 * seq (seq 0: any), not exclude (NULL: none), min_khz <= khz < max_khz
 * (max_khz 0: no upper limit, as iwm_assoc_select_range()), and at least
 * min_dbm.  Index or -1. */
int iwm_roam_pick(const struct iwm_scan_cache *cache, const uint8_t *ssid,
                  unsigned ssid_len, unsigned sec, uint32_t auth_mode,
                  uint32_t enc_status, uint16_t seq, const uint8_t *exclude,
                  uint32_t min_khz, uint32_t max_khz, int32_t min_dbm);

void iwm_pmksa_flush(struct iwm_pmksa *p);
int iwm_pmksa_add(struct iwm_pmksa *p, const uint8_t bssid[6],
                  const uint8_t *ssid, unsigned ssid_len, const uint8_t pmk[32],
                  const uint8_t pmkid[16], uint32_t now_ms);
/* The live entry for the BSSID and SSID or NULL (expired entries go). */
const struct iwm_pmksa_entry *iwm_pmksa_find(struct iwm_pmksa *p,
                                             const uint8_t bssid[6],
                                             const uint8_t *ssid,
                                             unsigned ssid_len,
                                             uint32_t now_ms);
/* 1 when an entry for the BSSID was removed. */
int iwm_pmksa_remove(struct iwm_pmksa *p, const uint8_t bssid[6]);

#endif
