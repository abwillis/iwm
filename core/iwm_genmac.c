/* SPDX-License-Identifier: GPL-2.0-only */
/* Ring 0: Dev32lib.h (forced in with -fi) declares memcpy/memset and the
 * miniddk string.h conflicts with it. */
#if !defined(IWM_RING0)
#include <string.h>
#endif
#include "iwm_genmac.h"

static int put(struct iwm_oid_request *r, const void *src, uint32_t length)
{
    if (!r->data || r->data_length < length)
        return IWM_EOVERFLOW;
    memcpy(r->data, src, length);
    r->bytes_done = length;
    r->ndis_status = 0;
    return IWM_OK;
}

static int put_u32(struct iwm_oid_request *r, uint32_t value)
{
    return put(r, &value, sizeof(value));
}

static int get_u32(const struct iwm_oid_request *r, uint32_t *value)
{
    if (!r->data || r->data_length < sizeof(*value))
        return IWM_EINVAL;
    memcpy(value, r->data, sizeof(*value));
    return IWM_OK;
}

static int mac_is_zero(const uint8_t *mac)
{
    unsigned i;
    uint8_t v = 0;
    for (i = 0; i < 6; ++i)
        v |= mac[i];
    return v == 0;
}

/* NDIS_WLAN_BSSID_EX has a fixed 116-byte prefix before its variable IEs.
 * All ULONG fields are naturally four-byte aligned by the explicit two-byte
 * Reserved field following the BSSID. */
#define IWM_BSSID_EX_FIXED 116U

static void store_u32(uint8_t *p, uint32_t value)
{
    memcpy(p, &value, sizeof(value));
}

static uint32_t scan_list_size(const struct iwm_scan_cache *cache)
{
    uint32_t size = 4;
    uint16_t i;
    if (!cache)
        return size;
    for (i = 0; i < cache->count; ++i)
        size += IWM_ALIGN_UP(IWM_BSSID_EX_FIXED + cache->result[i].ie_length +
                             cache->result[i].sec_len, 4U);
    return size;
}

/* NDIS_802_11_ASSOCIATION_INFORMATION, 40 bytes then the request IEs:
 *   0 Length, 4 AvailableRequestFixedIEs (u16), 6 Capabilities, 8 ListenInterval,
 *   10 CurrentAPAddress[6], 16 RequestIELength, 20 OffsetRequestIEs,
 *   24 AvailableResponseFixedIEs (u16), 26 Capabilities, 28 StatusCode,
 *   30 AssociationId, 32 ResponseIELength, 36 OffsetResponseIEs.
 * Available flags: request 1 capabilities, 2 listen interval, 4 AP address;
 * response 1 capabilities, 2 status code, 4 association id. */
#define IWM_AI_FIXED 40U

static void store_u16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
}

static int put_assoc_info(struct iwm_adapter *a, struct iwm_oid_request *r)
{
    uint8_t out[IWM_AI_FIXED + sizeof(a->ai_ie)];
    uint32_t len = IWM_AI_FIXED;
    memset(out, 0, sizeof(out));
    if (a->connected && a->ai_valid) {
        store_u16(out + 4, 7);
        store_u16(out + 6, a->ai_req_cap);
        store_u16(out + 8, a->ai_listen);
        memcpy(out + 10, a->ai_ap, 6);
        store_u32(out + 16, a->ai_ie_len);
        store_u32(out + 20, a->ai_ie_len ? IWM_AI_FIXED : 0);
        store_u16(out + 24, 7);
        store_u16(out + 26, a->ai_resp_cap);
        store_u16(out + 28, a->ai_status);
        store_u16(out + 30, a->ai_aid);
        if (a->ai_ie_len) {
            memcpy(out + IWM_AI_FIXED, a->ai_ie, a->ai_ie_len);
            len += a->ai_ie_len;
        }
    }
    store_u32(out, len);
    if (!r->data || r->data_length < len) {
        r->bytes_done = len;
        return IWM_EOVERFLOW;
    }
    return put(r, out, len);
}

static int put_scan_list(struct iwm_adapter *a, struct iwm_oid_request *r)
{
    const struct iwm_scan_cache *cache = a->scan_cache;
    uint32_t required = scan_list_size(cache);
    uint8_t *out;
    uint32_t off;
    uint16_t i;

    if (!r->data || r->data_length < required) {
        r->bytes_done = required;
        return IWM_EOVERFLOW;
    }
    out = (uint8_t *)r->data;
    memset(out, 0, required);
    store_u32(out, cache ? cache->count : 0);
    off = 4;
    if (cache) {
        for (i = 0; i < cache->count; ++i) {
            const struct iwm_scan_result *s = &cache->result[i];
            uint32_t ielen = (uint32_t)s->ie_length + s->sec_len;
            uint32_t record = IWM_ALIGN_UP(IWM_BSSID_EX_FIXED + ielen, 4U);
            store_u32(out + off, record);
            memcpy(out + off + 4, s->bssid, sizeof(s->bssid));
            store_u32(out + off + 12, s->ssid_length);
            memcpy(out + off + 16, s->ssid, s->ssid_length);
            store_u32(out + off + 48, s->privacy ? 1UL : 0UL);
            memcpy(out + off + 52, &s->rssi_dbm, sizeof(s->rssi_dbm));
            store_u32(out + off + 56, s->network_type);
            store_u32(out + off + 60, 32); /* NDIS_802_11_CONFIGURATION */
            store_u32(out + off + 64, s->beacon_period);
            store_u32(out + off + 72, s->ds_config_khz);
            store_u32(out + off + 76, 16); /* FH configuration length */
            store_u32(out + off + 92, s->infrastructure_mode);
            memcpy(out + off + 96, s->rates, sizeof(s->rates));
            store_u32(out + off + 112, ielen);
            if (s->ie_length)
                memcpy(out + off + IWM_BSSID_EX_FIXED, s->ies, s->ie_length);
            if (s->sec_len)                 /* elements that did not fit ies[] */
                memcpy(out + off + IWM_BSSID_EX_FIXED + s->ie_length, s->sec,
                       s->sec_len);
            off += record;
        }
    }
    r->bytes_done = required;
    r->ndis_status = 0;
    return IWM_OK;
}

int iwm_genmac_oid_get(struct iwm_adapter *a, struct iwm_oid_request *r)
{
    struct iwm_ndis_ssid ssid;
    uint32_t value;
    if (!a || !r)
        return IWM_EINVAL;
    switch (r->oid) {
    case OID_GEN_HARDWARE_STATUS:
        return put_u32(r, IWM_NDIS_HARDWARE_READY);
    case OID_802_3_PERMANENT_ADDRESS:
    case OID_802_3_CURRENT_ADDRESS:
        if (!a->mac_valid || mac_is_zero(a->mac)) {
            r->ndis_status = IWM_NDIS_STATUS_ADAPTER_NOT_READY;
            return IWM_ESTATE;
        }
        return put(r, a->mac, sizeof(a->mac));
    case OID_PRIVATE_WRAPPER_LANNUMBER: return put_u32(r, a->lan_number);
    case OID_PRIVATE_WRAPPER_ISWIRELESS: return put_u32(r, 1);
    case OID_PRIVATE_WRAPPER_LINKSTATUS:
        /* d118: d117 and earlier returned 1 only; XWLAN tests bit 1 and so
         * never saw the link up (status SEARCHING: profile scan, periodic
         * scans and wpa_cli REASSOCIATE continued and DHCP never started). */
        return put_u32(r, a->connected ? (IWM_LINKSTATUS_CONNECTED |
                                          IWM_LINKSTATUS_80211_CONNECTED) : 0UL);
    case OID_PRIVATE_WRAPPER_STATUSCHANGE: return put_u32(r, a->status_generation);
    case OID_PRIVATE_WRAPPER_GENMAC_VERSION: return put_u32(r, IWM_GENMAC_VERSION);
    case OID_PRIVATE_WRAPPER_WINDRIVER_NIFNAME:
        /* XWLAN reads the title of this adapter from <MPTS macs dir>\<this
         * name>; the installed NIF is IWM32.NIF (install/IWM32.NIF). */
        return put(r, "IWM32.NIF", 10);
    case OID_GEN_LINK_SPEED:
        /* NDIS reports units of 100 bits/second. */
        return put_u32(r, a->link_speed_kbps * 10UL);
    case OID_GEN_MEDIA_CONNECT_STATUS:
        return put_u32(r, a->connected ? IWM_MEDIA_CONNECTED :
                                      IWM_MEDIA_DISCONNECTED);
    case OID_802_11_RSSI:
        return put(r, &a->rssi_dbm, sizeof(a->rssi_dbm));
    case OID_802_11_BSSID:
        return put(r, a->bssid, sizeof(a->bssid));
    case OID_802_11_SSID:
        /* The SSID of the BSS the station is associated with; empty while not
         * associated.  XWLAN (scan.c _refreshContainer) marks the scan entry
         * whose SSID equals this value as the current network ("<*>") and
         * does not offer Connect for it, so reporting the requested SSID
         * after a failed attempt greyed out that network.  The requested SSID
         * stays in a->ssid for the association layer. */
        memset(&ssid, 0, sizeof(ssid));
        if (a->connected) {
            ssid.length = a->ssid_length;
            memcpy(ssid.ssid, a->ssid, a->ssid_length);
        }
        return put(r, &ssid, sizeof(ssid));
    case OID_802_11_POWER_MODE:
        return put_u32(r, a->power_mode);
    case OID_802_11_INFRASTRUCTURE_MODE:
        return put_u32(r, a->infrastructure_mode);
    case OID_802_11_NETWORK_TYPE_IN_USE:
        return put_u32(r, a->network_type);
    case OID_802_11_AUTHENTICATION_MODE:
        return put_u32(r, a->authentication_mode);
    case OID_802_11_ENCRYPTION_STATUS:
        /* NDIS 5.1: a cipher that is enabled but has no key installed reads
         * back as "...KeyAbsent", and as "...Enabled" once the key is in.  A
         * supplicant sets Encryption3Enabled and checks for
         * Encryption3KeyAbsent to learn that the adapter does CCMP, and XWLAN
         * treats KeyAbsent as "not connected yet".  Only AES (CCMP) can be
         * keyed here, so TKIP and WEP read back as they were set, which
         * correctly shows them as unsupported. */
        value = a->encryption_status;
        if (value == IWM_ENCRYPTION_AES_ENABLED && !a->pairwise_key)
            value = IWM_ENCRYPTION_AES_KEY_ABSENT;
        return put_u32(r, value);
    case OID_802_11_PRIVACY_FILTER:
        return put_u32(r, a->privacy_filter);
    case OID_802_11_BSSID_LIST:
        return put_scan_list(a, r);
    case OID_802_11_ASSOCIATION_INFORMATION:
        return put_assoc_info(a, r);
    case OID_IWM_RADIO:                   /* d127 */
        return put_u32(r, a->radio_off ? IWM_RADIO_OFF : IWM_RADIO_ON);
    default:
        r->ndis_status = IWM_NDIS_STATUS_NOT_SUPPORTED;
        return IWM_ENOTSUP;
    }
}

/* NDIS_802_11_KEY: Length, KeyIndex, KeyLength (3 x le32), BSSID (6 bytes at
 * offset 12), KeyRSC (le64) and KeyMaterial.  The supplicant's compiler decides
 * the padding before the 64-bit KeyRSC, so KeyMaterial sits at Length -
 * KeyLength (32 with natural alignment, 28 packed) and KeyRSC takes the eight
 * bytes just before it.  NDIS_802_11_REMOVE_KEY: Length, KeyIndex, BSSID. */
#define IWM_KEY_HDR_MIN      18U     /* through the BSSID */
#define IWM_KEY_INDEX_TX     0x80000000UL
#define IWM_KEY_INDEX_PAIR   0x40000000UL
#define IWM_KEY_INDEX_RSC    0x20000000UL
#define IWM_KEY_INDEX_MASK   0x000000ffUL

static int key_oid_set(struct iwm_adapter *a, struct iwm_oid_request *r)
{
    const uint8_t *d = (const uint8_t *)r->data;
    struct iwm_key_req *k = &a->key_req;
    uint32_t length, index, keylen = 0, off;
    int remove = r->oid == OID_802_11_REMOVE_KEY;

    r->ndis_status = IWM_NDIS_STATUS_INVALID_DATA;
    if (!d || r->data_length < 8U + 6U)
        return IWM_EINVAL;
    length = iwm_get_le32(d);
    index = iwm_get_le32(d + 4);
    if (length > r->data_length || length < 8U + 6U)
        return IWM_EINVAL;
    memset(k, 0, sizeof(*k));
    k->remove = (uint8_t)remove;
    k->pairwise = (index & IWM_KEY_INDEX_PAIR) ? 1U : 0U;
    k->tx = (index & IWM_KEY_INDEX_TX) ? 1U : 0U;
    k->index = (uint8_t)(index & IWM_KEY_INDEX_MASK);
    if (remove) {
        memcpy(k->bssid, d + 8, 6);
        k->pending = 1;
        r->bytes_done = length;
        r->ndis_status = 0;
        return IWM_OK;
    }
    if (length < IWM_KEY_HDR_MIN || r->data_length < 12U)
        return IWM_EINVAL;
    keylen = iwm_get_le32(d + 8);
    if (keylen == 0 || keylen > IWM_KEY_MAX || length < keylen ||
        length - keylen < IWM_KEY_HDR_MIN) {
        return IWM_EINVAL;
    }
    off = length - keylen;
    if (keylen != 16U) {                  /* TKIP (32), WEP (5, 13): no */
        r->ndis_status = IWM_NDIS_STATUS_NOT_SUPPORTED;
        return IWM_ENOTSUP;
    }
    memcpy(k->bssid, d + 12, 6);
    k->keylen = (uint8_t)keylen;
    memcpy(k->key, d + off, keylen);
    if ((index & IWM_KEY_INDEX_RSC) && off >= IWM_KEY_HDR_MIN + 8U) {
        k->rsc_valid = 1;
        memcpy(k->rsc, d + off - 8U, 8);
    }
    k->pending = 1;
    r->bytes_done = length;
    r->ndis_status = 0;
    return IWM_OK;
}

static void link_values_clear(struct iwm_adapter *a);

int iwm_genmac_oid_set(struct iwm_adapter *a, struct iwm_oid_request *r)
{
    const struct iwm_ndis_ssid *ssid;
    uint32_t value;
    if (!a || !r)
        return IWM_EINVAL;
    switch (r->oid) {
    case OID_802_11_SSID:
        if (!r->data || r->data_length < sizeof(*ssid)) return IWM_EINVAL;
        ssid = (const struct iwm_ndis_ssid *)r->data;
        if (ssid->length > sizeof(a->ssid)) return IWM_EINVAL;
        /* d56: wpa_supplicant "disconnects" by setting a random 32-byte
         * SSID with control bytes (w30: the driver scanned 4 times for it,
         * blocking the single-threaded supplicant for up to 11 s).  An empty
         * SSID or one with a control byte means: leave, do not search. */
        {
            uint32_t k;
            for (k = 0; k < ssid->length && ssid->ssid[k] >= 0x20U; ++k)
                ;
            if (ssid->length == 0 || k < ssid->length) {
                a->ssid_length = 0;
                if (a->connected || a->assoc_request == 1)
                    a->assoc_request = 2;
                ++a->status_generation;
                r->bytes_done = sizeof(*ssid);
                return IWM_OK;
            }
        }
        /* d127: radio switched off (OID_IWM_RADIO): no association.  The
         * "leave" form above is still accepted. */
        if (a->radio_off) {
            r->ndis_status = IWM_NDIS_STATUS_ADAPTER_NOT_READY;
            return IWM_ESTATE;
        }
        memcpy(a->ssid, ssid->ssid, ssid->length);
        a->ssid_length = (uint8_t)ssid->length;
        /* Policy: a non-empty SSID asks for association once the runtime
         * firmware is up; an empty one only clears the stored name. */
        if (a->ssid_length && a->firmware.state == IWM_FW_RUNNING)
            a->assoc_request = 1;
        ++a->status_generation;
        r->bytes_done = sizeof(*ssid);
        return IWM_OK;
    case OID_802_11_BSSID_LIST_SCAN:
        /* d127: radio off - what a switched-off radio finds: nothing.  The
         * request succeeds (XWLAN keeps polling) and the OS layer starts no
         * firmware scan (run_xwlan_scan).  d135: tested before the firmware
         * state, which is LOADING while /RADIO off has the NIC powered
         * down. */
        if (a->radio_off) {
            iwm_genmac_scan_reset(a);
            ++a->status_generation;
            return IWM_OK;
        }
        if (a->firmware.state != IWM_FW_RUNNING) return IWM_ESTATE;
        /* While associated the OS layer answers from the cache (an off-
         * channel firmware scan would interrupt the data path), so the
         * cache and the ASSOCIATED state are kept. */
        if (a->connected) {
            ++a->status_generation;
            return IWM_OK;
        }
        iwm_genmac_scan_reset(a);
        a->state = IWM_ADAPTER_SCANNING;
        ++a->status_generation;
        return IWM_OK;
    case OID_802_11_BSSID:
        if (!r->data || r->data_length < 6U) return IWM_EINVAL;
        memcpy(a->req_bssid, r->data, 6);
        /* All-ones means "any" (NDIS); all-zero is not a BSSID. */
        a->req_bssid_valid = !(memcmp(a->req_bssid, "\xff\xff\xff\xff\xff\xff", 6) == 0 ||
                               mac_is_zero(a->req_bssid));
        r->bytes_done = 6;
        return IWM_OK;
    case OID_802_11_DISASSOCIATE:
        if (a->connected || a->assoc_request == 1)
            a->assoc_request = 2;
        a->connected = 0;
        link_values_clear(a);             /* d119 */
        a->state = IWM_ADAPTER_READY;
        memset(a->bssid, 0, sizeof(a->bssid));
        ++a->status_generation;
        return IWM_OK;
    case OID_802_11_INFRASTRUCTURE_MODE:
        if (!r->data || r->data_length < sizeof(value)) return IWM_EINVAL;
        memcpy(&value, r->data, sizeof(value));
        if (value > IWM_INFRASTRUCTURE_AUTO) return IWM_EINVAL;
        if (a->infrastructure_mode != value) {
            a->infrastructure_mode = value;
            ++a->status_generation;
        }
        r->bytes_done = sizeof(value);
        return IWM_OK;
    case OID_802_11_NETWORK_TYPE_IN_USE:
        /* d119: XWLAN (genmac.dim DimSetDriverMode WLAN_DRVMODE_NETWORKINUSE,
         * profile activation with network selection tracing on) sets DS,
         * OFDM5 or OFDM24.  The band is chosen by the scan, so the request is
         * accepted; it is reported back only until an association reports
         * the band actually in use. */
        if (get_u32(r, &value) != IWM_OK || value < IWM_NETWORK_TYPE_DS ||
            value > IWM_NETWORK_TYPE_OFDM24)
            return IWM_EINVAL;
        if (!a->connected)
            a->network_type = value;
        r->bytes_done = sizeof(value);
        return IWM_OK;
    case OID_802_11_POWER_MODE:
        if (get_u32(r, &value) != IWM_OK || value > 2UL)
            return IWM_EINVAL;
        a->power_mode = value;
        r->bytes_done = sizeof(value);
        return IWM_OK;
    case OID_802_11_AUTHENTICATION_MODE:
        if (get_u32(r, &value) != IWM_OK || value >= IWM_AUTH_MAX)
            return IWM_EINVAL;
        a->authentication_mode = value;
        r->bytes_done = sizeof(value);
        return IWM_OK;
    case OID_802_11_ENCRYPTION_STATUS:
        if (get_u32(r, &value) != IWM_OK ||
            value > IWM_ENCRYPTION_AES_KEY_ABSENT)
            return IWM_EINVAL;
        a->encryption_status = value;
        r->bytes_done = sizeof(value);
        return IWM_OK;
    case OID_802_11_PRIVACY_FILTER:
        if (get_u32(r, &value) != IWM_OK || value > IWM_PRIVACY_8021X_WEP)
            return IWM_EINVAL;
        a->privacy_filter = value;
        r->bytes_done = sizeof(value);
        return IWM_OK;
    case OID_802_11_REMOVE_WEP:
        /* WRND32$ (d9): after the scan list XWLAN issues SET 0d010118
         * (accepted) and then SET 0d010114 with a 4-byte key index; the driver
         * answered NOT_SUPPORTED (st c00000bb) and no OID_802_11_SSID SET ever
         * followed.  No key is ever installed, so removing one leaves exactly
         * the state the caller asked for: succeed. */
        if (get_u32(r, &value) != IWM_OK)
            return IWM_EINVAL;
        r->bytes_done = sizeof(value);
        return IWM_OK;
    case OID_802_11_ADD_WEP:
        ++a->key_oids;                    /* WEP is not supported */
        r->ndis_status = IWM_NDIS_STATUS_NOT_SUPPORTED;
        return IWM_ENOTSUP;
    case OID_802_11_ADD_KEY:
    case OID_802_11_REMOVE_KEY:
        ++a->key_oids;
        return key_oid_set(a, r);
    case OID_IWM_RADIO:                   /* d127 */
        if (get_u32(r, &value) != IWM_OK ||
            (value != IWM_RADIO_OFF && value != IWM_RADIO_ON)) {
            r->ndis_status = IWM_NDIS_STATUS_INVALID_DATA;
            return IWM_EINVAL;
        }
        if (value == IWM_RADIO_OFF) {
            /* Exactly as OID_802_11_DISASSOCIATE (the path SSIDCONNECT
             * /DISC uses): the OS layer tears the association down
             * (assoc_request 2). */
            if (a->connected || a->assoc_request == 1)
                a->assoc_request = 2;
            a->connected = 0;
            link_values_clear(a);
            if (a->state == IWM_ADAPTER_ASSOCIATED ||
                a->state == IWM_ADAPTER_SCANNING)
                a->state = IWM_ADAPTER_READY;  /* not before the firmware */
            memset(a->bssid, 0, sizeof(a->bssid));
            a->ssid_length = 0;
            iwm_genmac_scan_reset(a);
        }
        if (a->radio_off != (value == IWM_RADIO_OFF)) {
            a->radio_off = (uint8_t)(value == IWM_RADIO_OFF);
            ++a->status_generation;
        }
        r->bytes_done = sizeof(value);
        r->ndis_status = 0;
        return IWM_OK;
    default:
        r->ndis_status = IWM_NDIS_STATUS_NOT_SUPPORTED;
        return IWM_ENOTSUP;
    }
}

void iwm_genmac_bind_scan_cache(struct iwm_adapter *a,
                                struct iwm_scan_cache *cache)
{
    if (!a)
        return;
    a->scan_cache = cache;
    if (cache)
        memset(cache, 0, sizeof(*cache));
}

void iwm_genmac_scan_reset(struct iwm_adapter *a)
{
    if (!a || !a->scan_cache)
        return;
    a->scan_cache->count = 0;
    ++a->scan_cache->generation;
}

/* d148: the associated BSS is never evicted or pruned (roaming compares
 * against it, XWLAN shows it). */
static int is_assoc_bss(const struct iwm_adapter *a,
                        const struct iwm_scan_result *r)
{
    return a->connected && memcmp(r->bssid, a->bssid, 6) == 0;
}

/* d148: scans between the entry's stamp and the current one (0xffff for an
 * unstamped entry, 0 for all before the first iwm_genmac_scan_begin()). */
static uint16_t scan_age(const struct iwm_scan_cache *c,
                         const struct iwm_scan_result *r)
{
    if (!c->seq)
        return 0;                     /* no scan stamped yet: d147 rules */
    if (!r->seen)
        return 0xffffU;
    return (uint16_t)(c->seq - r->seen);
}

int iwm_genmac_scan_add(struct iwm_adapter *a,
                        const struct iwm_scan_result *result)
{
    struct iwm_scan_cache *cache;
    struct iwm_scan_result *dst;
    if (!a || !result || !a->scan_cache)
        return IWM_EINVAL;
    if (result->ssid_length > sizeof(result->ssid) ||
        result->ie_length > sizeof(result->ies))
        return IWM_EINVAL;
    cache = a->scan_cache;
    if (cache->count >= IWM_SCAN_MAX_RESULTS) {
        /* d83: d82 scan - 55 frames, cache full at 28 with 2.4 GHz entries,
         * 11 lost; 5 GHz BSSs come later in the scan and were never kept.
         * A stronger result replaces the weakest entry.
         * d148: an entry an earlier scan saw (the oldest first) goes before
         * any entry of this scan; the associated BSS stays. */
        uint16_t i, w = 0xffffU, old = 0xffffU, age, oldest = 0;
        for (i = 0; i < cache->count; ++i) {
            const struct iwm_scan_result *r = &cache->result[i];
            if (is_assoc_bss(a, r))
                continue;
            age = scan_age(cache, r);
            if (age && (old == 0xffffU || age > oldest)) {
                old = i;
                oldest = age;
            }
            if (w == 0xffffU || r->rssi_dbm < cache->result[w].rssi_dbm)
                w = i;
        }
        if (old != 0xffffU) {
            w = old;
        } else if (w == 0xffffU ||
                   result->rssi_dbm <= cache->result[w].rssi_dbm) {
            return IWM_EOVERFLOW;
        }
        memcpy(&cache->result[w], result, sizeof(cache->result[w]));
        cache->result[w].seen = cache->seq;
        return IWM_OK;
    }
    dst = &cache->result[cache->count++];
    memcpy(dst, result, sizeof(*dst));
    dst->seen = cache->seq;
    return IWM_OK;
}

uint16_t iwm_genmac_scan_begin(struct iwm_adapter *a)
{
    if (!a || !a->scan_cache)
        return 0;
    if (++a->scan_cache->seq == 0)
        a->scan_cache->seq = 1;
    return a->scan_cache->seq;
}

unsigned iwm_genmac_scan_prune(struct iwm_adapter *a, unsigned keep)
{
    struct iwm_scan_cache *cache;
    uint16_t i, n = 0;
    unsigned dropped = 0;
    if (!a || !a->scan_cache || !keep)
        return 0;
    cache = a->scan_cache;
    for (i = 0; i < cache->count; ++i) {
        const struct iwm_scan_result *r = &cache->result[i];
        if (!is_assoc_bss(a, r) && scan_age(cache, r) >= keep) {
            ++dropped;
            continue;
        }
        if (n != i)
            memcpy(&cache->result[n], r, sizeof(*r));
        ++n;
    }
    cache->count = n;
    if (dropped)
        ++cache->generation;
    return dropped;
}

int iwm_genmac_scan_upsert(struct iwm_adapter *a,
                           const struct iwm_scan_result *result)
{
    struct iwm_scan_cache *cache;
    uint16_t i;
    if (!a || !result || !a->scan_cache)
        return IWM_EINVAL;
    if (result->ssid_length > sizeof(result->ssid) ||
        result->ie_length > sizeof(result->ies))
        return IWM_EINVAL;
    cache = a->scan_cache;
    for (i = 0; i < cache->count; ++i) {
        if (memcmp(cache->result[i].bssid, result->bssid, 6) == 0) {
            memcpy(&cache->result[i], result, sizeof(*result));
            cache->result[i].seen = cache->seq;      /* d148 */
            return IWM_OK;
        }
    }
    return iwm_genmac_scan_add(a, result);
}

void iwm_genmac_link_up(struct iwm_adapter *a, const uint8_t bssid[6],
                        int32_t rssi_dbm)
{
    if (!a || !bssid)
        return;
    memcpy(a->bssid, bssid, 6);
    a->rssi_dbm = rssi_dbm;
    a->connected = 1;
    a->state = IWM_ADAPTER_ASSOCIATED;
    ++a->status_generation;
}

void iwm_genmac_set_assoc_info(struct iwm_adapter *a, uint16_t req_cap,
                               uint16_t listen, const uint8_t ap[6],
                               const uint8_t *ie, uint8_t ie_len,
                               uint16_t resp_cap, uint16_t status, uint16_t aid)
{
    if (!a || !ap)
        return;
    a->ai_valid = 1;
    a->ai_req_cap = req_cap;
    a->ai_listen = listen;
    memcpy(a->ai_ap, ap, 6);
    a->ai_ie_len = 0;
    if (ie && ie_len && ie_len <= sizeof(a->ai_ie)) {
        memcpy(a->ai_ie, ie, ie_len);
        a->ai_ie_len = ie_len;
    }
    a->ai_resp_cap = resp_cap;
    a->ai_status = status;
    a->ai_aid = aid;
}

void iwm_genmac_link_rssi(struct iwm_adapter *a, const uint8_t *f,
                          uint32_t n, int32_t dbm)
{
    if (!a || !f || !a->connected || n < 16U || dbm >= 0 || dbm < -127)
        return;
    if (((f[0] >> 2) & 3U) == 1U)         /* control frames: no A2 to trust */
        return;
    if (memcmp(f + 10, a->bssid, 6) != 0)
        return;
    a->rssi_dbm = (a->rssi_dbm * 3 + dbm) / 4;
}

void iwm_genmac_link_info(struct iwm_adapter *a, uint32_t network_type,
                          uint32_t speed_kbps)
{
    if (!a)
        return;
    if (network_type >= IWM_NETWORK_TYPE_DS &&
        network_type <= IWM_NETWORK_TYPE_OFDM24)
        a->network_type = network_type;
    a->link_speed_kbps = speed_kbps;
}

/* d119: what a GenMAC driver reports while not associated: no signal, no
 * speed.  XWLAN computes the signal quality from OID_802_11_RSSI and showed
 * the last association's level (and its "x MBit" tooltip) after a drop. */
static void link_values_clear(struct iwm_adapter *a)
{
    a->rssi_dbm = -200;
    a->link_speed_kbps = 0;
}

void iwm_genmac_link_down(struct iwm_adapter *a)
{
    if (!a)
        return;
    link_values_clear(a);
    a->connected = 0;
    a->ai_valid = 0;
    a->pairwise_key = 0;
    memset(a->bssid, 0, sizeof(a->bssid));
    if (a->state == IWM_ADAPTER_ASSOCIATED || a->state == IWM_ADAPTER_SCANNING)
        a->state = IWM_ADAPTER_READY;
    ++a->status_generation;
}

void iwm_genmac_scan_complete(struct iwm_adapter *a, int status)
{
    if (!a)
        return;
    if (status == IWM_OK) {
        a->state = a->connected ? IWM_ADAPTER_ASSOCIATED : IWM_ADAPTER_READY;
        ++a->status_generation;
    } else if (a->connected) {
        a->state = IWM_ADAPTER_ASSOCIATED;
    } else {
        a->state = IWM_ADAPTER_ERROR;
    }
}
