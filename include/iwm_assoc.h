/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef IWM_ASSOC_H
#define IWM_ASSOC_H
#include "iwm_scan.h"
#include "iwm_caps.h"

/* Milestone E1: 802.11 open-system authentication and association.
 *
 * Everything here is the standard IEEE 802.11 management exchange and is
 * independent of the Intel firmware.  The firmware-facing half (MAC context,
 * PHY context, binding, station, TX data queue and TX_CMD) is milestone E2 and
 * is reached only through struct iwm_assoc_ops, so this layer is host-tested
 * against a mock.  Open networks only: a BSS that advertises privacy is
 * refused until the WPA milestone. */

/* Frame-control first byte: version 0, type 0 (management), subtype << 4. */
#define IWM_FC0_ASSOC_REQ     0x00U
#define IWM_FC0_ASSOC_RESP    0x10U
#define IWM_FC0_DISASSOC      0xa0U
#define IWM_FC0_AUTH          0xb0U
#define IWM_FC0_ACTION        0xd0U
#define IWM_80211_CAT_BLOCK_ACK 3U
#define IWM_80211_CAT_SA_QUERY  8U
#define IWM_80211_BA_ADDBA_REQ  0U
#define IWM_80211_BA_ADDBA_RESP 1U
#define IWM_80211_BA_DELBA       2U
#define IWM_80211_SA_QUERY_REQ   0U
#define IWM_80211_SA_QUERY_RESP  1U
#define IWM_FC0_DEAUTH        0xc0U
#define IWM_FC1_PROTECTED     0x40U

#define IWM_80211_STATUS_SUCCESS     0U
#define IWM_80211_STATUS_TEMPORARY   30U   /* d115: association rejected
                                              temporarily (PMF comeback) */
#define IWM_80211_AUTH_ALGO_OPEN     0U
#define IWM_80211_AUTH_ALGO_SAE      3U
#define IWM_80211_IE_TIMEOUT_INT     56U   /* timeout interval */
#define IWM_80211_REASON_LEAVING     3U    /* deauthenticated: STA is leaving */

#define IWM_80211_CAP_SHORT_PREAMBLE 0x0020U
#define IWM_80211_CAP_SHORT_SLOT     0x0400U

#define IWM_80211_IE_SSID            0U
#define IWM_80211_IE_RATES           1U
#define IWM_80211_IE_EXT_RATES       50U

/* Driver policy (not 802.11 requirements). */
#define IWM_ASSOC_LISTEN_INTERVAL    10U   /* power save is off; any value */
#define IWM_ASSOC_AUTH_TIMEOUT_MS    300UL
#define IWM_ASSOC_ASSOC_TIMEOUT_MS   500UL
#define IWM_ASSOC_MAX_TRIES          3U
/* Experiment switch, 0 = off (the request this driver has always sent).  Sets
 * the association request towards what Linux 7.3.8 sent on the same 9560 to
 * the same AP (fradypondfarms, 5 GHz, WPA2-PSK, 262 bytes against 137), one
 * bit per group of differences, so each can be tested alone:
 *   1  capability bits Spectrum Management (0x0100) and Radio Measurement
 *      (0x1000) when the AP's own capability field has them, with their
 *      elements: Power Capability, Supported Channels (5 GHz), RM Enabled
 *      Capabilities, Supported Operating Classes
 *   2  VHT capabilities without any beamforming bit (bits 11-20: the 9560's
 *      Linux driver of today sends 0x038001f6, this driver 0x039071f6)
 *   4  Extended Capabilities as Linux sends them (10 bytes, was 8)
 *   8  the Wi-Fi Alliance vendor element (OUI 50:6f:9a type 0x23) at the end
 * Only 5 GHz requests change.  Build: wmake -f makefile.wat driver
 * IWM_DEFS=-dIWM_ASSOC_LINUX_REQ=15 (all groups). */
#ifndef IWM_ASSOC_LINUX_REQ
#define IWM_ASSOC_LINUX_REQ          0
#endif
#if IWM_ASSOC_LINUX_REQ
#define IWM_ASSOC_FRAME_MAX          320U   /* Linux sent 262; largest possible: 306 */
#else
#define IWM_ASSOC_FRAME_MAX          192U   /* was 160; 5 GHz + RSN + HT: 155 */
#endif
#define IWM_ASSOC_SEC_MAX            48U
#define IWM_ASSOC_COMEBACK_MAX       3U     /* d115: status 30 retries */
#define IWM_ASSOC_COMEBACK_MIN_MS    200UL
#define IWM_ASSOC_COMEBACK_MAX_MS    3000UL
#define IWM_ASSOC_AID_MASK           0x3fffU

/* HT capabilities announced in the association request.  1: exactly what Linux
 * sent to this AP (d38 capture): capability info 0x19e7 (20/40 MHz, SGI-40,
 * 40 MHz DSSS/CCK, A-MSDU 7935 added to the 20 MHz items), highest rate 300,
 * and the Extended Capabilities element (id 127) that follows it.  d87 now
 * programs a matching 40/80 MHz PHY when the AP's operation elements allow
 * it.  0: the 20 MHz-only element used until d44 (capability info 0x01a5,
 * highest rate 144, no Extended Capabilities element). */
#ifndef IWM_ASSOC_HT_LINUX
#define IWM_ASSOC_HT_LINUX           1
#endif
/* Bytes of the HT block (HT capabilities, then Extended Capabilities) added to
 * the request when the HT policy applies. */
#if IWM_ASSOC_HT_LINUX
#define IWM_ASSOC_HT_BLOCK           38U
#else
#define IWM_ASSOC_HT_BLOCK           28U
#endif
/* d87: the 9560 VHT capabilities element from the Linux 80 MHz association
 * request.  It is appended only for a 5 GHz BSS that advertises VHT. */
#define IWM_ASSOC_VHT_BLOCK          14U

enum iwm_assoc_state {
    IWM_AS_IDLE = 0,
    IWM_AS_AUTH,      /* authentication request sent */
    IWM_AS_ASSOC,     /* association request sent */
    IWM_AS_UP,        /* associated */
    IWM_AS_FAILED
};

enum iwm_assoc_fail {
    IWM_AF_NONE = 0,
    IWM_AF_NO_BSS,          /* no matching scan result */
    IWM_AF_PRIVACY,         /* BSS requires privacy: not supported yet */
    IWM_AF_PREPARE,         /* firmware context setup failed */
    IWM_AF_NO_TX,           /* management TX path unavailable (E2) */
    IWM_AF_TX,              /* management TX failed */
    IWM_AF_AUTH_TIMEOUT,
    IWM_AF_AUTH_REFUSED,    /* status in struct iwm_assoc.status */
    IWM_AF_ASSOC_TIMEOUT,
    IWM_AF_ASSOC_REFUSED,   /* status in struct iwm_assoc.status */
    IWM_AF_DEAUTH,          /* AP deauthenticated or disassociated us */
    IWM_AF_SAE              /* d115: SAE failed (iwm_sae.h last_err/status) */
};

struct iwm_assoc_ops {
    /* Create MAC/PHY context, binding and station for the BSS (E2).  NULL:
     * nothing to prepare. */
    int (*prepare)(void *ctx, const struct iwm_scan_result *bss);
    /* Transmit one management frame; IWM_ENOTSUP when no TX path exists. */
    int (*tx_mgmt)(void *ctx, const uint8_t *frame, uint16_t length);
    /* Association completed. */
    void (*up)(void *ctx, uint16_t aid);
    /* Association ended after having been up (E2 tears down the station). */
    void (*down)(void *ctx);
};

struct iwm_sae;

struct iwm_assoc {
    struct iwm_adapter *adapter;
    const struct iwm_assoc_ops *ops;
    void *ctx;
    uint8_t state;
    uint8_t fail;
    uint8_t tries;
    uint8_t ssid_length;
    uint8_t ssid[32];
    /* Policy, set by the OS layer after iwm_assoc_init(): announce HT and,
     * on a 5 GHz VHT BSS, VHT capabilities. */
    uint8_t ht;
    struct iwm_scan_result bss;
    uint16_t status;          /* last status or reason code from the AP */
    uint16_t aid;
    uint16_t seq;             /* management sequence counter (12 bits used) */
    uint32_t deadline_ms;
    uint16_t frame_len;
    uint8_t frame[IWM_ASSOC_FRAME_MAX];   /* last frame built */
    uint32_t tx_auth;
    uint32_t tx_assoc;
    uint32_t rx_ignored;
    /* Security element for the association request (RSN, id 48, or WPA,
     * vendor 00:50:f2:01), built by iwm_wpa_build_ie() and set before
     * iwm_assoc_start().  Empty: an open association; a BSS that advertises
     * privacy is then refused as before. */
    uint8_t sec_len;
    uint8_t sec[IWM_ASSOC_SEC_MAX];
    uint16_t req_cap;         /* capability field of the last association request */
    /* d115: WPA3-Personal.  Set by the OS layer after iwm_assoc_init() when
     * this association authenticates with SAE (the security element is then
     * the one from iwm_wpa_build_sae_ie()): the authentication is the SAE
     * exchange of iwm_sae.c, the PMKID it yields goes into the request. */
    struct iwm_sae *sae;
    uint8_t sae_h2e;          /* add RSNXE SAE-H2E capability */
    uint8_t beacon_prot;      /* add Extended Capabilities bit 84 */
    uint8_t comebacks;        /* status 30 answers waited out */
    /* Device capabilities computed from firmware and NVM (iwm_caps.h), set by
     * the OS layer after iwm_assoc_init().  NULL or not valid: the fixed
     * Linux-capture elements are announced, as before.  Valid: the HT and VHT
     * capabilities elements are built from it, and are left out when the SKU
     * disables 802.11n or 802.11ac. */
    const struct iwm_caps *caps;
};

/* ---- WPA / WPA2 (PSK and 802.1X): the association side only.  The 4-way
 * handshake and the keys are the supplicant's (WPA_SUPPLICANT.EXE through the
 * key OIDs); the driver chooses what the request announces from the BSS's
 * element, OID_802_11_AUTHENTICATION_MODE and OID_802_11_ENCRYPTION_STATUS, as
 * a Windows NDIS 5.1 miniport does, and returns it through
 * OID_802_11_ASSOCIATION_INFORMATION so that message 2 repeats it exactly. */
#define IWM_WPA_CIPHER_WEP40   0x01U
#define IWM_WPA_CIPHER_TKIP    0x02U
#define IWM_WPA_CIPHER_CCMP    0x04U
#define IWM_WPA_CIPHER_WEP104  0x08U
#define IWM_WPA_CIPHER_OTHER   0x80U
#define IWM_WPA_AKM_8021X      0x01U
#define IWM_WPA_AKM_PSK        0x02U
#define IWM_WPA_AKM_SAE        0x04U   /* d115: 00-0f-ac:8 */
#define IWM_WPA_AKM_OTHER      0x80U   /* FT, SHA-256 and the rest */
#define IWM_RSN_CAP_MFPR       0x0040U /* management frame protection required */
#define IWM_RSN_CAP_MFPC       0x0080U /* management frame protection capable */

struct iwm_wpa_info {
    uint8_t rsn;              /* 1: RSN element, 0: WPA vendor element */
    uint8_t group;            /* IWM_WPA_CIPHER_* of the group cipher (one) */
    uint8_t group_suite[4];
    uint8_t pairwise;         /* IWM_WPA_CIPHER_* mask of the pairwise ciphers */
    uint8_t akm;              /* IWM_WPA_AKM_* mask */
    uint16_t caps;            /* RSN capabilities (0 for WPA) */
    uint8_t gmgmt;            /* d115: group management cipher suite type
                                 (6 = BIP-CMAC-128, also when absent) */
};

/* Parse a whole element (id and length included).  IWM_OK, or IWM_EFORMAT. */
int iwm_wpa_parse_ie(const uint8_t *ie, unsigned len, struct iwm_wpa_info *out);
/* The security element of a scan result: the RSN element when rsn is set,
 * else the WPA element, searched in ies[] and then sec[].  Returns a pointer
 * to it (id first) or NULL; *len is its total length. */
const uint8_t *iwm_wpa_find_ie(const struct iwm_scan_result *bss, int rsn,
                               unsigned *len);
/* Build the element for an association: auth_mode and enc_status are the
 * NDIS values (IWM_AUTH_*, IWM_ENCRYPTION_*).  Returns its length (22 for RSN,
 * 24 for WPA), 0 when the modes ask for no security (open, shared, WEP), or
 * IWM_ENOTSUP when the BSS offers nothing that matches (no element of that
 * generation, the chosen cipher or AKM not offered, a group cipher other than
 * TKIP or CCMP, management frame protection required). */
int iwm_wpa_build_ie(const struct iwm_scan_result *bss, uint32_t auth_mode,
                     uint32_t enc_status, uint8_t *out, unsigned cap);
/* Set the element the next iwm_assoc_start() announces (len 0 clears it). */
/* d115: the RSN element of a WPA3-Personal (SAE) association: CCMP, AKM 8,
 * management frame protection capable and required, no PMKID yet (a count of
 * zero, 28 bytes), BIP-CMAC-128.  The BSS must offer SAE, CCMP, and be
 * management frame protection capable with BIP-CMAC-128.  IWM_ENOTSUP
 * otherwise. */
int iwm_wpa_build_sae_ie(const struct iwm_scan_result *bss, uint8_t *out,
                         unsigned cap);
int iwm_wpa_sae_h2e(const struct iwm_scan_result *bss);
int iwm_wpa_beacon_prot(const struct iwm_scan_result *bss);
/* Put the PMKID of the SAE exchange into that element (grows to 44 bytes). */
int iwm_assoc_set_pmkid(struct iwm_assoc *as, const uint8_t pmkid[16]);
void iwm_assoc_set_security(struct iwm_assoc *as, const uint8_t *ie,
                            unsigned len);

/* The fixed Linux-capture HT capabilities (IWM_CAPS_HT_LEN bytes) and VHT
 * capabilities (IWM_CAPS_VHT_LEN bytes) elements announced when no computed
 * capabilities are attached; for comparison with iwm_caps_build_*(). */
const uint8_t *iwm_assoc_fixed_ht(void);
const uint8_t *iwm_assoc_fixed_vht(void);

void iwm_assoc_init(struct iwm_assoc *as, struct iwm_adapter *adapter,
                    const struct iwm_assoc_ops *ops, void *ctx);

/* Best matching infrastructure BSS in the cache: by BSSID when one is given,
 * otherwise by SSID, strongest signal first.  IWM_ENODEV when none matches. */
int iwm_assoc_select(const struct iwm_scan_cache *cache, const uint8_t *ssid,
                     uint8_t ssid_length, const uint8_t *bssid,
                     struct iwm_scan_result *out);
/* Same, restricted to BSSs whose channel is below max_khz (0: no limit). */
int iwm_assoc_select_band(const struct iwm_scan_cache *cache,
                          const uint8_t *ssid, uint8_t ssid_length,
                          const uint8_t *bssid, uint32_t max_khz,
                          struct iwm_scan_result *out);

/* Same with a lower limit as well: BSSs with min_khz <= channel < max_khz (0:
 * no limit on that side).  min_khz 3000000 and max_khz 0 selects 5 GHz only. */
/* d84: selection score = RSSI, + IWM_ASSOC_5GHZ_BOOST dB for a 5 GHz BSS
 * (wpa_supplicant and Linux prefer 5 GHz the same way).  d83: the 2.4 GHz
 * BSS of Link_to_Nowhere (-36 dBm) won over the 5 GHz one (-37 dBm) although
 * the supplicant's network block named the 5 GHz BSSID; the supplicant then
 * dropped every message 1 from the "wrong" AP and the AP gave up (deauth 15).
 * 0 = plain RSSI. */
#ifndef IWM_ASSOC_5GHZ_BOOST
#define IWM_ASSOC_5GHZ_BOOST 10
#endif
/* d135: a 5 GHz BSS at or above this RSSI (dBm) is taken over any 2.4 GHz
 * one, whatever their difference; the strongest such 5 GHz BSS wins.  Below
 * the floor the IWM_ASSOC_5GHZ_BOOST score decides as before.  check.log:
 * Link_to_Nowhere 2.4 GHz at -20 dBm won over its 5 GHz BSS at -36 dBm.
 * 0 = off (d84-d134 behaviour: boost only). */
#ifndef IWM_ASSOC_5GHZ_FLOOR
#define IWM_ASSOC_5GHZ_FLOOR (-70)
#endif
int iwm_assoc_select_range(const struct iwm_scan_cache *cache,
                           const uint8_t *ssid, uint8_t ssid_length,
                           const uint8_t *bssid, uint32_t min_khz,
                           uint32_t max_khz, struct iwm_scan_result *out);

/* Parsed immediate block-ack agreement.  ssn is the 12-bit sequence number,
 * window is the requested receive window (1..1023), and amsdu is parameter
 * bit 0. */
struct iwm_addba {
    uint8_t dialog;
    uint8_t tid;
    uint8_t immediate;
    uint8_t amsdu;
    uint16_t window;
    uint16_t timeout;
    uint16_t ssn;
};

/* Transmit-side block ack.  Build an immediate-BA ADDBA request for the AP;
 * ssn is the next QoS sequence number and window is normally 64.  The parser
 * accepts only an unprotected response from the associated BSS with the
 * expected dialog token and TID. */
uint16_t iwm_assoc_build_addba_request(struct iwm_assoc *as, uint8_t tid,
                                       uint8_t dialog, uint16_t ssn,
                                       uint16_t window, int amsdu,
                                       uint8_t *out, uint16_t cap);
/* d140: DELBA for tid to the AP; initiator 0 = this station is the
 * recipient of the agreement.  Reason e.g. IWM_80211_REASON_QSTA_TIMEOUT.
 * Returns 30 (the frame length) or 0. */
#define IWM_80211_REASON_QSTA_TIMEOUT 39U
uint16_t iwm_assoc_build_delba(struct iwm_assoc *as, uint8_t tid,
                               int initiator, uint16_t reason, uint8_t *out,
                               uint16_t cap);
uint16_t iwm_assoc_build_sa_query(struct iwm_assoc *as, uint8_t action,
                                  const uint8_t trans[2], uint8_t *out,
                                  uint16_t cap);
int iwm_assoc_parse_addba_response(const struct iwm_assoc *as,
                                   const uint8_t *frame, uint16_t length,
                                   uint8_t dialog, uint8_t tid,
                                   uint16_t *status, uint16_t *window,
                                   uint16_t *timeout);

/* Build an ADDBA response after validating that req is an unprotected request
 * from our associated BSS.  status 0 accepts; status 37 declines.  The dialog,
 * BA parameter set and timeout are echoed exactly, as in the Linux capture.
 * ba receives the decoded request.  Returns 33, or 0 when req is not ours.
 * out is separate from as->frame because this runs from the RX callback. */
#define IWM_80211_STATUS_REQUEST_DECLINED 37U
uint16_t iwm_assoc_build_addba_response(struct iwm_assoc *as,
                                        const uint8_t *req, uint16_t req_len,
                                        uint16_t status, uint8_t *out,
                                        uint16_t cap, struct iwm_addba *ba);

/* Frame builders; return the frame length.  The frame is built into
 * as->frame (also returned through as->frame_len). */
uint16_t iwm_assoc_build_auth(struct iwm_assoc *as);
uint16_t iwm_assoc_build_assoc_req(struct iwm_assoc *as);
uint16_t iwm_assoc_build_deauth(struct iwm_assoc *as, uint16_t reason);

/* Start the exchange.  Returns IWM_OK once the authentication request has
 * been sent; otherwise the failure reason is in as->fail and the error is
 * returned.  now_ms is any monotonic millisecond clock. */
int iwm_assoc_start(struct iwm_assoc *as, const struct iwm_scan_result *bss,
                    const uint8_t *ssid, uint8_t ssid_length, uint32_t now_ms);

/* One received 802.11 frame (no RX descriptor). */
void iwm_assoc_rx(struct iwm_assoc *as, const uint8_t *frame, uint16_t length,
                  uint32_t now_ms);

/* Retransmit or give up when a deadline has passed. */
void iwm_assoc_tick(struct iwm_assoc *as, uint32_t now_ms);

/* Leave the BSS: deauthentication (best effort) and teardown. */
void iwm_assoc_stop(struct iwm_assoc *as);
#endif
