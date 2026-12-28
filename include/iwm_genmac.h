/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef IWM_GENMAC_H
#define IWM_GENMAC_H

#include "iwm_hw.h"
/* d127: OID_IWM_RADIO, shared with SSIDCONNECT */
#include "iwm_iwpa_oid.h"

#define GENMAC_CATEGORY              0x99U
#define GENMAC_WRAPPER_OID_GET       0x40U
#define GENMAC_WRAPPER_OID_SET       0x41U

#define OID_GEN_HARDWARE_STATUS             0x00010102UL
#define OID_GEN_LINK_SPEED                  0x00010107UL
#define OID_GEN_MEDIA_CONNECT_STATUS        0x00010114UL
#define OID_802_3_PERMANENT_ADDRESS         0x01010101UL
#define OID_802_3_CURRENT_ADDRESS           0x01010102UL
#define OID_802_11_BSSID                    0x0D010101UL
#define OID_802_11_SSID                     0x0D010102UL
#define OID_802_11_NETWORK_TYPE_IN_USE      0x0D010204UL
#define OID_802_11_RSSI                     0x0D010206UL
#define OID_802_11_INFRASTRUCTURE_MODE      0x0D010108UL
#define OID_802_11_ADD_WEP                  0x0D010113UL
#define OID_802_11_REMOVE_WEP               0x0D010114UL
#define OID_802_11_DISASSOCIATE             0x0D010115UL
#define OID_802_11_POWER_MODE               0x0D010216UL
#define OID_802_11_BSSID_LIST               0x0D010217UL
#define OID_802_11_AUTHENTICATION_MODE      0x0D010118UL
#define OID_802_11_PRIVACY_FILTER           0x0D010119UL
#define OID_802_11_BSSID_LIST_SCAN          0x0D01011AUL
#define OID_802_11_ENCRYPTION_STATUS        0x0D01011BUL
#define OID_802_11_ADD_KEY                  0x0D01011DUL
#define OID_802_11_REMOVE_KEY               0x0D01011EUL
#define OID_802_11_ASSOCIATION_INFORMATION  0x0D01011FUL

#define OID_PRIVATE_WRAPPER_LANNUMBER        0xFFFFFF00UL
#define OID_PRIVATE_WRAPPER_ISWIRELESS       0xFFFFFF01UL
#define OID_PRIVATE_WRAPPER_LINKSTATUS       0xFFFFFF02UL
#define OID_PRIVATE_WRAPPER_STATUSCHANGE     0xFFFFFF03UL
#define OID_PRIVATE_WRAPPER_HALT             0xFFFFFF04UL
#define OID_PRIVATE_WRAPPER_REINIT           0xFFFFFF05UL
#define OID_PRIVATE_WRAPPER_WINDRIVER_NIFNAME 0xFFFFFF08UL
#define OID_PRIVATE_WRAPPER_GENMAC_VERSION   0xFFFFFF09UL

#define IWM_GENMAC_VERSION 0x00030000UL
#define IWM_NDIS_HARDWARE_READY 0UL
#define IWM_MEDIA_CONNECTED 0UL
/* d118: OID_PRIVATE_WRAPPER_LINKSTATUS bits.  XWLAN genmac.dim (_getStatus,
 * DimEnableRadio) tests 0x0002 (its FLAG_NDIS_802_11_CONNECTED); SSIDCONNECT
 * tests 0x0001 (NDIS_LINK_CONNECTED).  Both are set while associated. */
#define IWM_LINKSTATUS_CONNECTED       0x00000001UL
#define IWM_LINKSTATUS_80211_CONNECTED 0x00000002UL
#define IWM_MEDIA_DISCONNECTED 1UL

#define IWM_INFRASTRUCTURE_IBSS 0UL
#define IWM_INFRASTRUCTURE_BSS  1UL
#define IWM_INFRASTRUCTURE_AUTO 2UL

#define IWM_NDIS_STATUS_FAILURE           0xC0000001UL
#define IWM_NDIS_STATUS_NOT_SUPPORTED     0xC00000BBUL
#define IWM_NDIS_STATUS_INVALID_DATA      0xC0010015UL
#define IWM_NDIS_STATUS_ADAPTER_NOT_READY 0xC0010011UL

#define IWM_AUTH_OPEN          0UL
#define IWM_AUTH_SHARED        1UL
#define IWM_AUTH_AUTO          2UL
#define IWM_AUTH_WPA           3UL
#define IWM_AUTH_WPA_PSK       4UL
#define IWM_AUTH_WPA_NONE      5UL
#define IWM_AUTH_WPA2          6UL       /* NDIS 5.1 Ndis802_11AuthModeWPA2 */
#define IWM_AUTH_WPA2_PSK      7UL
#define IWM_AUTH_MAX           8UL

#define IWM_PRIVACY_ACCEPT_ALL 0UL
#define IWM_PRIVACY_8021X_WEP  1UL

#define IWM_ENCRYPTION_WEP_ENABLED       0UL
#define IWM_ENCRYPTION_DISABLED          1UL
#define IWM_ENCRYPTION_WEP_KEY_ABSENT    2UL
#define IWM_ENCRYPTION_NOT_SUPPORTED     3UL
#define IWM_ENCRYPTION_TKIP_ENABLED      4UL
#define IWM_ENCRYPTION_TKIP_KEY_ABSENT   5UL
#define IWM_ENCRYPTION_AES_ENABLED       6UL
#define IWM_ENCRYPTION_AES_KEY_ABSENT    7UL

#define IWM_NETWORK_TYPE_FH      0UL
#define IWM_NETWORK_TYPE_DS      1UL
#define IWM_NETWORK_TYPE_OFDM5   2UL
#define IWM_NETWORK_TYPE_OFDM24  3UL

/* Data size: the scan cache is the largest data item of the driver (the
 * linked data group has to stay under 64 KB, see IWM_TR_ROWS in os2).  28
 * results of 380 bytes (with the security copy below) take 10,640 bytes
 * against 10,632 for the 32 results of 332 bytes before. */
#define IWM_SCAN_MAX_RESULTS 28U
#define IWM_SCAN_MAX_IE      256U
/* d72: + an RSNXE (id 244).  w8/rtl-wpa: Link_to_Nowhere puts "f4 01 20"
 * (SAE hash-to-element) at the end of its beacon, past the copy limit; the
 * supplicant saw no RSNXE in the scan list, found one in message 3 and left
 * with reason 17 (IE_IN_4WAY_DIFFERS).  The scan cache is allocated, not in
 * the linked data group, so the 8 bytes per result cost no DGROUP. */
#define IWM_SCAN_SEC_MAX     54U           /* RSN (22) + WPA (24) + RSNXE (<= 8) */
/* sec_flags */
#define IWM_SEC_RSN          0x01U    /* an RSN element (id 48) is in the frame */
#define IWM_SEC_WPA          0x02U    /* a WPA element (vendor 00:50:f2:01) is in it */
#define IWM_SEC_CUT          0x04U    /* one of them did not fit sec[] and ies[] */

struct IWM_PACKED iwm_ndis_ssid {
    uint32_t length;
    uint8_t ssid[32];
};

/* Portable representation of one firmware scan result.  The GenMAC layer
 * serializes this to NDIS_WLAN_BSSID_EX only at the IOCTL boundary. */
struct iwm_scan_result {
    uint8_t bssid[6];
    uint8_t ssid[32];
    uint8_t ssid_length;
    uint8_t privacy;
    uint8_t infrastructure_mode;
    uint8_t network_type;
    int32_t rssi_dbm;
    uint32_t ds_config_khz;
    uint32_t beacon_period;
    uint8_t rates[16];
    uint16_t ie_length;       /* bytes copied into ies[] (cut at IWM_SCAN_MAX_IE) */
    /* Seen while parsing the whole frame, so a WMM or HT element that lies
     * beyond the IE copy limit is still reported.  w2/w3 log: the beacons of
     * this AP carry 334-367 bytes of IEs, the copy holds 185-250. */
    uint16_t ie_total;        /* IE bytes in the frame, after the fixed fields */
    uint8_t wmm;              /* WMM information or parameter element present */
    uint8_t ht;               /* HT capabilities element present (>= 26 bytes) */
    uint8_t vht;              /* VHT capabilities element present (>= 12 bytes) */
    /* d148: iwm_scan_cache.seq of the scan that last saw this BSS (0 never
     * stamped).  Roaming takes candidates from the latest scan only; scans
     * while associated drop entries no recent scan saw. */
    uint16_t seen;
    uint8_t ies[IWM_SCAN_MAX_IE];
    /* RSN and WPA elements that did not fit into ies[] (a 5 GHz AP's beacon
     * carries 330-370 bytes of elements, the copy 244): kept whole here, in the
     * order seen, so security can be selected and the scan list shown to the
     * supplicant is complete.  Elements that are in ies[] are not repeated. */
    uint8_t sec_flags;
    uint8_t sec_len;
    uint8_t sec[IWM_SCAN_SEC_MAX];
};

struct iwm_scan_cache {
    uint16_t count;
    uint16_t seq;             /* d148: scan sequence, 1..65535 (was reserved) */
    uint32_t generation;
    struct iwm_scan_result result[IWM_SCAN_MAX_RESULTS];
};

struct iwm_oid_request {
    uint32_t oid;
    void *data;
    uint32_t data_length;
    uint32_t bytes_done;
    uint32_t ndis_status;
};

int iwm_genmac_oid_get(struct iwm_adapter *adapter,
                       struct iwm_oid_request *request);
int iwm_genmac_oid_set(struct iwm_adapter *adapter,
                       struct iwm_oid_request *request);
void iwm_genmac_bind_scan_cache(struct iwm_adapter *adapter,
                                struct iwm_scan_cache *cache);
void iwm_genmac_scan_reset(struct iwm_adapter *adapter);
/* Add a result, or replace the cached entry with the same BSSID (a later
 * beacon or probe response of the same BSS). */
int iwm_genmac_scan_upsert(struct iwm_adapter *adapter,
                           const struct iwm_scan_result *result);
int iwm_genmac_scan_add(struct iwm_adapter *adapter,
                        const struct iwm_scan_result *result);
void iwm_genmac_scan_complete(struct iwm_adapter *adapter, int status);
/* d148: a firmware scan starts: the next sequence number (never 0), which
 * every result it adds or refreshes carries in .seen.  0 without a cache. */
uint16_t iwm_genmac_scan_begin(struct iwm_adapter *adapter);
/* d148: drop the entries that none of the last keep scans saw (keep >= 1),
 * never the associated BSS.  Returns the number dropped. */
unsigned iwm_genmac_scan_prune(struct iwm_adapter *adapter, unsigned keep);
/* Association outcome from the OS layer: connected, BSSID and signal for the
 * GET OIDs, and a status-generation bump for XWLAN. */
void iwm_genmac_link_up(struct iwm_adapter *adapter, const uint8_t bssid[6],
                        int32_t rssi_dbm);
void iwm_genmac_link_down(struct iwm_adapter *adapter);
/* d119: OID_802_11_RSSI while associated.  An 802.11 frame received with
 * signal dbm updates the reported value when it was sent by the associated
 * AP (transmitter address = BSSID): average of 3 parts old, 1 part new.
 * Ignored while not associated. */
void iwm_genmac_link_rssi(struct iwm_adapter *adapter, const uint8_t *frame,
                          uint32_t frame_length, int32_t dbm);
/* d119: OID_GEN_LINK_SPEED (kbit/s, 0 = unknown) and
 * OID_802_11_NETWORK_TYPE_IN_USE (IWM_NETWORK_TYPE_*) of the association. */
void iwm_genmac_link_info(struct iwm_adapter *adapter, uint32_t network_type,
                          uint32_t speed_kbps);
/* What OID_802_11_ASSOCIATION_INFORMATION returns after an association: the
 * association request's capability and listen interval, the AP, the request's
 * security element (the supplicant copies it into message 2 of the 4-way
 * handshake, and the AP compares), and the response's capability, status and
 * association id.  ie_len 0 for an open association. */
void iwm_genmac_set_assoc_info(struct iwm_adapter *adapter, uint16_t req_cap,
                               uint16_t listen, const uint8_t ap[6],
                               const uint8_t *ie, uint8_t ie_len,
                               uint16_t resp_cap, uint16_t status, uint16_t aid);

#endif



