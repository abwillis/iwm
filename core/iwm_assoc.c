/* SPDX-License-Identifier: GPL-2.0-only */
/* 802.11 open-system authentication and association (milestone E1). */
#if !defined(IWM_RING0)
#include <string.h>
#endif
#include "iwm_assoc.h"
#include "iwm_sae.h"

/* Legacy rates in 500 kb/s units, in the order a station lists them: the
 * 2.4 GHz band carries 1, 2, 5.5, 11 then 6..54 Mb/s; 5 GHz has no CCK. */
static const uint8_t g_rates_24[12] = {
    2, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108
};
static const uint8_t g_rates_5[8] = {
    12, 18, 24, 36, 48, 72, 96, 108
};

static void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static int mac_equal(const uint8_t *a, const uint8_t *b)
{
    return memcmp(a, b, 6) == 0;
}

/* Management header: frame control, duration 0, DA, SA, BSSID, sequence
 * control (fragment 0).  Returns a pointer to the body. */
static uint8_t *put_hdr_to(struct iwm_assoc *as, uint8_t *p, uint8_t fc0)
{
    p[0] = fc0;
    p[1] = 0;
    p[2] = 0;
    p[3] = 0;
    memcpy(p + 4, as->bss.bssid, 6);               /* DA */
    memcpy(p + 10, as->adapter->mac, 6);           /* SA */
    memcpy(p + 16, as->bss.bssid, 6);              /* BSSID */
    put_le16(p + 22, (uint16_t)((as->seq & 0x0fffU) << 4));
    as->seq = (uint16_t)((as->seq + 1U) & 0x0fffU);
    return p + 24;
}

static uint8_t *put_hdr(struct iwm_assoc *as, uint8_t fc0)
{
    return put_hdr_to(as, as->frame, fc0);
}

uint16_t iwm_assoc_build_addba_response(struct iwm_assoc *as,
                                        const uint8_t *req, uint16_t req_len,
                                        uint16_t status, uint8_t *out,
                                        uint16_t cap, struct iwm_addba *ba)
{
    uint8_t *b;
    uint16_t p, start;
    if (!as || !as->adapter || !req || !out || as->state != IWM_AS_UP ||
        !ba || cap < 33U || req_len < 33U)
        return 0;
    if (req[0] != IWM_FC0_ACTION || (req[1] & IWM_FC1_PROTECTED))
        return 0;
    if (!mac_equal(req + 4, as->adapter->mac) ||
        !mac_equal(req + 10, as->bss.bssid) ||
        !mac_equal(req + 16, as->bss.bssid))
        return 0;
    if (req[24] != IWM_80211_CAT_BLOCK_ACK || req[25] != IWM_80211_BA_ADDBA_REQ)
        return 0;
    p = iwm_get_le16(req + 27);
    start = iwm_get_le16(req + 31);
    memset(ba, 0, sizeof(*ba));
    ba->dialog = req[26];
    ba->amsdu = (uint8_t)(p & 1U);
    ba->immediate = (uint8_t)((p >> 1) & 1U);
    ba->tid = (uint8_t)((p >> 2) & 0x0fU);
    ba->window = (uint16_t)((p >> 6) & 0x03ffU);
    ba->timeout = iwm_get_le16(req + 29);
    ba->ssn = (uint16_t)((start >> 4) & 0x0fffU);
    b = put_hdr_to(as, out, IWM_FC0_ACTION);
    b[0] = IWM_80211_CAT_BLOCK_ACK;
    b[1] = IWM_80211_BA_ADDBA_RESP;
    b[2] = req[26];                                  /* dialog token */
    put_le16(b + 3, status);
    b[5] = req[27];                                  /* BA parameter set */
    b[6] = req[28];
    b[7] = req[29];                                  /* BA timeout */
    b[8] = req[30];
    return 33;
}

uint16_t iwm_assoc_build_delba(struct iwm_assoc *as, uint8_t tid,
                               int initiator, uint16_t reason, uint8_t *out,
                               uint16_t cap)
{
    uint8_t *b;
    if (!as || !as->adapter || !out || as->state != IWM_AS_UP || cap < 30U ||
        tid >= 16U)
        return 0;
    memset(out, 0, 30U);
    b = put_hdr_to(as, out, IWM_FC0_ACTION);
    b[0] = IWM_80211_CAT_BLOCK_ACK;
    b[1] = IWM_80211_BA_DELBA;
    /* DELBA parameter set: bit 11 initiator, bits 12-15 TID */
    put_le16(b + 2, (uint16_t)((initiator ? 0x0800U : 0U) |
                               ((uint16_t)tid << 12)));
    put_le16(b + 4, reason);
    return 30U;
}

uint16_t iwm_assoc_build_addba_request(struct iwm_assoc *as, uint8_t tid,
                                       uint8_t dialog, uint16_t ssn,
                                       uint16_t window, int amsdu,
                                       uint8_t *out, uint16_t cap)
{
    uint8_t *b;
    uint16_t p;
    if (!as || !as->adapter || !out || as->state != IWM_AS_UP || cap < 33U ||
        tid >= 16U || !window || window > 1023U)
        return 0;
    memset(out, 0, 33U);
    b = put_hdr_to(as, out, IWM_FC0_ACTION);
    b[0] = IWM_80211_CAT_BLOCK_ACK;
    b[1] = IWM_80211_BA_ADDBA_REQ;
    b[2] = dialog;
    p = (uint16_t)((amsdu ? 1U : 0U) | 2U | ((uint16_t)tid << 2) |
                   (window << 6));
    put_le16(b + 3, p);
    put_le16(b + 5, 0);                         /* no inactivity timeout */
    put_le16(b + 7, (uint16_t)((ssn & 0x0fffU) << 4));
    return 33U;
}

uint16_t iwm_assoc_build_sa_query(struct iwm_assoc *as, uint8_t action,
                                  const uint8_t trans[2], uint8_t *out,
                                  uint16_t cap)
{
    uint8_t *b;
    if (!as || !trans || !out || cap < 28U ||
        (action != IWM_80211_SA_QUERY_REQ &&
         action != IWM_80211_SA_QUERY_RESP))
        return 0;
    b = put_hdr_to(as, out, IWM_FC0_ACTION);
    b[0] = IWM_80211_CAT_SA_QUERY;
    b[1] = action;
    b[2] = trans[0]; b[3] = trans[1];
    return 28U;
}

int iwm_assoc_parse_addba_response(const struct iwm_assoc *as,
                                   const uint8_t *f, uint16_t n,
                                   uint8_t dialog, uint8_t tid,
                                   uint16_t *status, uint16_t *window,
                                   uint16_t *timeout)
{
    uint16_t p, st;
    if (!as || !as->adapter || !f || as->state != IWM_AS_UP || n < 33U ||
        tid >= 16U)
        return IWM_EINVAL;
    if (f[0] != IWM_FC0_ACTION || (f[1] & IWM_FC1_PROTECTED) ||
        !mac_equal(f + 4, as->adapter->mac) ||
        !mac_equal(f + 10, as->bss.bssid) ||
        !mac_equal(f + 16, as->bss.bssid) ||
        f[24] != IWM_80211_CAT_BLOCK_ACK ||
        f[25] != IWM_80211_BA_ADDBA_RESP || f[26] != dialog)
        return IWM_ENODEV;
    st = iwm_get_le16(f + 27);
    p = iwm_get_le16(f + 29);
    if (!st && (((p >> 2) & 0x0fU) != tid || !(p & 2U)))
        return IWM_EFORMAT;
    if (status)
        *status = st;
    if (window)
        *window = (uint16_t)((p >> 6) & 0x03ffU);
    if (timeout)
        *timeout = iwm_get_le16(f + 31);
    return IWM_OK;
}

uint16_t iwm_assoc_build_auth(struct iwm_assoc *as)
{
    uint8_t *b = put_hdr(as, IWM_FC0_AUTH);
    if (as->sae) {                      /* d115: the SAE frame to send now */
        memcpy(b, as->sae->tx, as->sae->tx_len);
        as->frame_len = (uint16_t)(24U + as->sae->tx_len);
        return as->frame_len;
    }
    put_le16(b, IWM_80211_AUTH_ALGO_OPEN);
    put_le16(b + 2, 1);                            /* transaction 1 */
    put_le16(b + 4, IWM_80211_STATUS_SUCCESS);
    as->frame_len = 30;
    return as->frame_len;
}

/* WMM information (00:50:f2 type 2, subtype 0) or parameter (subtype 1)
 * element in the BSS's beacon/probe-response IEs.  mac80211 sets
 * assoc_data->wmm from this and then adds a WMM information element to the
 * association request; a station that did not announce WMM must not send QoS
 * data frames (fc 0x88), which iwm_data_eth_to_80211() always does. */
static int bss_has_wmm(const struct iwm_scan_result *bss)
{
    uint32_t pos = IWM_80211_FIXED_LEN;
    if (bss->wmm)
        return 1;
    while (pos + 2U <= bss->ie_length) {
        uint32_t l = bss->ies[pos + 1U];
        if (pos + 2U + l > bss->ie_length)
            break;
        if (bss->ies[pos] == 221U && l >= 7U && bss->ies[pos + 2U] == 0x00U &&
            bss->ies[pos + 3U] == 0x50U && bss->ies[pos + 4U] == 0xf2U &&
            bss->ies[pos + 5U] == 2U && bss->ies[pos + 6U] <= 1U)
            return 1;
        pos += 2U + l;
    }
    return 0;
}

/* First information element with the given id in the BSS's beacon/probe-
 * response IEs (after the 12 fixed bytes); NULL when absent or truncated. */
static const uint8_t *bss_find_ie(const struct iwm_scan_result *bss, uint8_t id,
                                  unsigned *length)
{
    uint32_t pos = IWM_80211_FIXED_LEN;
    while (pos + 2U <= bss->ie_length) {
        uint32_t l = bss->ies[pos + 1U];
        if (pos + 2U + l > bss->ie_length)
            break;
        if (bss->ies[pos] == id) {
            if (length)
                *length = (unsigned)l;
            return bss->ies + pos + 2U;
        }
        pos += 2U + l;
    }
    return NULL;
}

/* Rates this card transmits, in 500 kb/s units.  CCK (1, 2, 5.5, 11 Mb/s)
 * exists on 2.4 GHz only. */
static int rate_usable(uint8_t code, int five_ghz)
{
    switch (code) {
    case 2: case 4: case 11: case 22:
        return !five_ghz;
    case 12: case 18: case 24: case 36: case 48: case 72: case 96: case 108:
        return 1;
    default:
        return 0;
    }
}

/* The rates the BSS advertises (supported + extended supported, in the
 * BSS's order), with the basic-rate bit removed and anything this card cannot
 * transmit (BSS membership selectors such as 0xff for HT) dropped.  This is
 * what Linux mac80211 and BSD net80211 send: the intersection with the BSS's
 * rate set, not a fixed table.  d27 log: the AP of LWGuest advertises
 * 9 12* 18 24 36 48 54 Mb/s (no CCK, no 6 Mb/s), the driver announced
 * 1 2 5.5 11 6 9 12 18 24 36 48 54, and Linux announced exactly the AP's
 * seven rates (12 18 24 30 48 60 6c). */
static unsigned bss_rates(const struct iwm_scan_result *bss, uint8_t *out)
{
    unsigned i, k, n = 0;
    int five = bss->network_type == IWM_NETWORK_TYPE_OFDM5;
    for (i = 0; i < sizeof(bss->rates); ++i) {
        uint8_t code = (uint8_t)(bss->rates[i] & 0x7fU);
        if (!rate_usable(code, five))
            continue;
        for (k = 0; k < n && out[k] != code; ++k)
            ;
        if (k == n)
            out[n++] = code;
    }
    return n;
}

/* HT capabilities element announced when as->ht is set and the BSS has one.
 * The fallback build has every 40 MHz item removed; IWM_ASSOC_HT_LINUX uses
 * the exact 20/40 MHz element captured from Linux and d87 programs a matching
 * wide PHY context when the AP permits it. */
/* IWM_ASSOC_HT_LINUX: the Linux element on this AP instead (capability info
 * 0x19e7, highest rate 300) followed by Linux's Extended Capabilities element
 * (id 127, 8 bytes: 04 00 00 00 00 00 00 40). */
static const uint8_t g_ht20_ie[IWM_ASSOC_HT_BLOCK] = {
    45, 26,
#if IWM_ASSOC_HT_LINUX
    0xe7, 0x19,                                      /* HT capability info */
#else
    0xa5, 0x01,                                      /* HT capability info */
#endif
    0x17,                                            /* A-MPDU parameters */
    0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,   /* RX MCS */
#if IWM_ASSOC_HT_LINUX
    0x2c, 0x01,                                      /* highest rate 300 */
#else
    0x90, 0x00,                                      /* highest rate 144 */
#endif
    0x01, 0x00, 0x00, 0x00,                          /* TX MCS defined */
    0x00, 0x00,                                      /* HT extended caps */
    0x00, 0x00, 0x00, 0x00,                          /* TxBF */
    0x00                                             /* ASEL */
#if IWM_ASSOC_HT_LINUX
    ,
    127, 8,                                          /* Extended Capabilities */
    0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40
#endif
};

/* Linux association request on this 9560: VHT cap 0x039071f6, RX/TX MCS
 * 0-9 for two streams, and TX extended-NSS-bandwidth capable. */
static const uint8_t g_vht_ie[IWM_ASSOC_VHT_BLOCK] = {
    191, 12, 0xf6, 0x71, 0x90, 0x03, 0xfa, 0xff, 0x00, 0x00,
    0xfa, 0xff, 0x00, 0x20
};

#if IWM_ASSOC_LINUX_REQ
/* The elements below are copied from Linux's own association request on this
 * AP (capture out-assoc, Dec 20 2026): data after the element id and length is
 * exactly what Linux sent. */
#if IWM_ASSOC_LINUX_REQ & 1
static const uint8_t g_lx_power[4] = {
    0x21, 0x02, 0x00, 0x16
};
static const uint8_t g_lx_channels[76] = {
    0x24, 0x4a, 0x24, 0x01, 0x28, 0x01, 0x2c, 0x01, 0x30, 0x01, 0x34, 0x01,
    0x38, 0x01, 0x3c, 0x01, 0x40, 0x01, 0x44, 0x01, 0x48, 0x01, 0x4c, 0x01,
    0x50, 0x01, 0x54, 0x01, 0x58, 0x01, 0x5c, 0x01, 0x60, 0x01, 0x64, 0x01,
    0x68, 0x01, 0x6c, 0x01, 0x70, 0x01, 0x74, 0x01, 0x78, 0x01, 0x7c, 0x01,
    0x80, 0x01, 0x84, 0x01, 0x88, 0x01, 0x8c, 0x01, 0x90, 0x01, 0x95, 0x01,
    0x99, 0x01, 0x9d, 0x01, 0xa1, 0x01, 0xa5, 0x01, 0xa9, 0x01, 0xad, 0x01,
    0xb1, 0x01, 0xb5, 0x01
};
static const uint8_t g_lx_rm[7] = {
    0x46, 0x05, 0x71, 0x00, 0x00, 0x00, 0x00
};
static const uint8_t g_lx_opclasses[24] = {
    0x3b, 0x16, 0x81, 0x51, 0x53, 0x54, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78,
    0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f, 0x80, 0x81, 0x00, 0x82, 0x80
};
#endif
#if IWM_ASSOC_LINUX_REQ & 4
static const uint8_t g_lx_extcap[12] = {
    0x7f, 0x0a, 0x04, 0x00, 0xca, 0x02, 0x01, 0x40, 0x40, 0xc0, 0x01, 0x21
};
#endif
#if IWM_ASSOC_LINUX_REQ & 8
static const uint8_t g_lx_wfa[8] = {
    0xdd, 0x06, 0x50, 0x6f, 0x9a, 0x23, 0x01, 0x04
};
#endif

/* Room for n more bytes in as->frame (the builder does not check elsewhere). */
#define LX_ROOM(as, p, n) \
    ((unsigned)((p) - (as)->frame) + (unsigned)(n) <= IWM_ASSOC_FRAME_MAX)
#endif /* IWM_ASSOC_LINUX_REQ */

const uint8_t *iwm_assoc_fixed_ht(void)
{
    return g_ht20_ie;
}

const uint8_t *iwm_assoc_fixed_vht(void)
{
    return g_vht_ie;
}

/* d130: with the card's computed capabilities (as->caps, iwm_caps.h) the SKU
 * decides whether HT and VHT are announced and the two capabilities elements
 * come from the computation.  Without them (NULL or not valid) the captured
 * elements above are announced unchanged. */
static int caps_known(const struct iwm_assoc *as)
{
    return as->caps != NULL && as->caps->valid;
}

static int caps_allow_ht(const struct iwm_assoc *as)
{
    return !caps_known(as) || as->caps->ht;
}

static int caps_allow_vht(const struct iwm_assoc *as)
{
    return !caps_known(as) || as->caps->vht;
}

/* Replaces the HT capabilities element (the first 28 bytes of the block just
 * copied to dst) by the computed one. */
static void caps_overlay_ht(const struct iwm_assoc *as, uint8_t *dst)
{
#if IWM_ASSOC_HT_LINUX
    if (caps_known(as))
        (void)iwm_caps_build_ht(as->caps, dst);
#else
    (void)as;
    (void)dst;
#endif
}

uint16_t iwm_assoc_build_assoc_req(struct iwm_assoc *as)
{
    static uint8_t bssr[16];   /* static: ring-0 stack is small */
    const uint8_t *rates;
    unsigned nrates, i, first, rest, hl = 0;
    uint16_t cap = 0x0001U;                        /* ESS */
    uint8_t *b = put_hdr(as, IWM_FC0_ASSOC_REQ);
    uint8_t *p;
    if (as->bss.ie_length >= IWM_80211_FIXED_LEN)
        cap |= (uint16_t)(iwm_get_le16(as->bss.ies + 10) &
                          (IWM_80211_CAP_SHORT_PREAMBLE |
                           IWM_80211_CAP_SHORT_SLOT));
    if (as->sec_len)
        cap |= IWM_80211_CAP_PRIVACY;       /* a secured association */
#if IWM_ASSOC_LINUX_REQ & 1
    /* Spectrum Management and Radio Measurement, when the AP has them (as
     * mac80211 does) */
    if (as->bss.network_type == IWM_NETWORK_TYPE_OFDM5 &&
        as->bss.ie_length >= IWM_80211_FIXED_LEN)
        cap |= (uint16_t)(iwm_get_le16(as->bss.ies + 10) &
                          (0x0100U | 0x1000U));
#endif
    as->req_cap = cap;
    put_le16(b, cap);
    put_le16(b + 2, IWM_ASSOC_LISTEN_INTERVAL);
    p = b + 4;
    *p++ = IWM_80211_IE_SSID;
    *p++ = as->ssid_length;
    memcpy(p, as->ssid, as->ssid_length);
    p += as->ssid_length;
    nrates = bss_rates(&as->bss, bssr);
    if (nrates) {
        rates = bssr;
    } else if (as->bss.network_type == IWM_NETWORK_TYPE_OFDM5) {
        rates = g_rates_5;                  /* no rate IEs in the cache entry */
        nrates = sizeof(g_rates_5);
    } else {
        rates = g_rates_24;
        nrates = sizeof(g_rates_24);
    }
    first = nrates > 8U ? 8U : nrates;
    rest = nrates - first;
    *p++ = IWM_80211_IE_RATES;
    *p++ = (uint8_t)first;
    for (i = 0; i < first; ++i)
        *p++ = rates[i];
    if (rest) {
        *p++ = IWM_80211_IE_EXT_RATES;
        *p++ = (uint8_t)rest;
        for (i = 0; i < rest; ++i)
            *p++ = rates[first + i];
    }
#if IWM_ASSOC_LINUX_REQ & 1
    if ((cap & 0x0100U) && LX_ROOM(as, p, sizeof(g_lx_power) +
                                          sizeof(g_lx_channels))) {
        memcpy(p, g_lx_power, sizeof(g_lx_power));
        p += sizeof(g_lx_power);
        memcpy(p, g_lx_channels, sizeof(g_lx_channels));
        p += sizeof(g_lx_channels);
    }
#endif
    if (as->sec_len && as->sec[0] == 48U) {      /* RSN follows the rates */
        memcpy(p, as->sec, as->sec_len);
        p += as->sec_len;
    }
    if (as->sae_h2e) {                           /* RSNXE: SAE H2E bit 5 */
        *p++ = 244; *p++ = 1; *p++ = 0x20;
    }
    if (as->ht && caps_allow_ht(as) &&
        (as->bss.ht ||
         (bss_find_ie(&as->bss, 45, &hl) != NULL && hl >= 26U))) {
#if IWM_ASSOC_LINUX_REQ & 4
        if (LX_ROOM(as, p, 28U + sizeof(g_lx_extcap) + 1U)) {
            memcpy(p, g_ht20_ie, 28);             /* HT element only */
            caps_overlay_ht(as, p);
            p += 28;
            memcpy(p, g_lx_extcap, sizeof(g_lx_extcap));
            if (as->beacon_prot) {                /* bit 84, as below */
                p[1] = (uint8_t)(sizeof(g_lx_extcap) - 2U + 1U);
                p[sizeof(g_lx_extcap)] = 0x10;
                p += sizeof(g_lx_extcap) + 1U;
            } else {
                p += sizeof(g_lx_extcap);
            }
        } else
#endif
#if IWM_ASSOC_HT_LINUX
        if (as->beacon_prot) {
            memcpy(p, g_ht20_ie, 28);             /* HT element only */
            caps_overlay_ht(as, p);
            p += 28;
            *p++ = 127; *p++ = 11;
            memcpy(p, g_ht20_ie + 30, 8);         /* existing Linux bits */
            memset(p + 8, 0, 3); p[10] = 0x10; p += 11;
        } else
#endif
        {
        memcpy(p, g_ht20_ie, sizeof(g_ht20_ie));
        caps_overlay_ht(as, p);
        p += sizeof(g_ht20_ie);
        }
    } else if (as->beacon_prot) {                /* Ext Cap: bit 84 */
        *p++ = 127; *p++ = 11;
        memset(p, 0, 11); p[10] = 0x10; p += 11;
    }
    if (as->ht && caps_allow_ht(as) && caps_allow_vht(as) &&
        as->bss.network_type == IWM_NETWORK_TYPE_OFDM5 &&
        (as->bss.vht ||
         (bss_find_ie(&as->bss, 191, &hl) != NULL && hl >= 12U))) {
        memcpy(p, g_vht_ie, sizeof(g_vht_ie));
        if (caps_known(as))
            (void)iwm_caps_build_vht(as->caps, p);
#if IWM_ASSOC_LINUX_REQ & 2
        /* capability word at p[2..5], little endian: no beamforming, bits
         * 11-20 (SU/MU beamformer and beamformee, STS, sounding dimensions) */
        p[3] &= (uint8_t)~0xf8U;                  /* bits 11-15 */
        p[4] &= (uint8_t)~0x1fU;                  /* bits 16-20 */
#endif
        p += sizeof(g_vht_ie);
    }
#if IWM_ASSOC_LINUX_REQ & 1
    if (as->bss.network_type == IWM_NETWORK_TYPE_OFDM5) {
        if ((cap & 0x1000U) && LX_ROOM(as, p, sizeof(g_lx_rm))) {
            memcpy(p, g_lx_rm, sizeof(g_lx_rm));
            p += sizeof(g_lx_rm);
        }
        if ((cap & (0x0100U | 0x1000U)) &&
            LX_ROOM(as, p, sizeof(g_lx_opclasses))) {
            memcpy(p, g_lx_opclasses, sizeof(g_lx_opclasses));
            p += sizeof(g_lx_opclasses);
        }
    }
#endif
    if (as->sec_len && as->sec[0] == 221U) {     /* WPA vendor element */
        memcpy(p, as->sec, as->sec_len);
        p += as->sec_len;
    }
    if (bss_has_wmm(&as->bss)) {
        *p++ = 221;                                  /* vendor specific */
        *p++ = 7;
        *p++ = 0x00; *p++ = 0x50; *p++ = 0xf2;       /* Microsoft OUI */
        *p++ = 2;                                    /* WMM */
        *p++ = 0;                                    /* information element */
        *p++ = 1;                                    /* version */
        *p++ = 0;                                    /* QoS info: no U-APSD */
    }
#if IWM_ASSOC_LINUX_REQ & 8
    if (as->bss.network_type == IWM_NETWORK_TYPE_OFDM5 &&
        LX_ROOM(as, p, sizeof(g_lx_wfa))) {
        memcpy(p, g_lx_wfa, sizeof(g_lx_wfa));
        p += sizeof(g_lx_wfa);
    }
#endif
    as->frame_len = (uint16_t)(p - as->frame);
    return as->frame_len;
}

uint16_t iwm_assoc_build_deauth(struct iwm_assoc *as, uint16_t reason)
{
    uint8_t *b = put_hdr(as, IWM_FC0_DEAUTH);
    put_le16(b, reason);
    as->frame_len = 26;
    return as->frame_len;
}

/* ---- WPA / WPA2 association element */
static unsigned cipher_code(const uint8_t *s, int rsn)
{
    const uint8_t oui_rsn[3] = { 0x00, 0x0f, 0xac };
    const uint8_t oui_wpa[3] = { 0x00, 0x50, 0xf2 };
    const uint8_t *oui = rsn ? oui_rsn : oui_wpa;
    if (s[0] != oui[0] || s[1] != oui[1] || s[2] != oui[2])
        return IWM_WPA_CIPHER_OTHER;
    switch (s[3]) {
    case 1: return IWM_WPA_CIPHER_WEP40;
    case 2: return IWM_WPA_CIPHER_TKIP;
    case 4: return IWM_WPA_CIPHER_CCMP;
    case 5: return IWM_WPA_CIPHER_WEP104;
    default: return IWM_WPA_CIPHER_OTHER;
    }
}

static unsigned akm_code(const uint8_t *s, int rsn)
{
    const uint8_t oui_rsn[3] = { 0x00, 0x0f, 0xac };
    const uint8_t oui_wpa[3] = { 0x00, 0x50, 0xf2 };
    const uint8_t *oui = rsn ? oui_rsn : oui_wpa;
    if (s[0] != oui[0] || s[1] != oui[1] || s[2] != oui[2])
        return IWM_WPA_AKM_OTHER;
    if (s[3] == 1)
        return IWM_WPA_AKM_8021X;
    if (s[3] == 2)
        return IWM_WPA_AKM_PSK;
    if (rsn && s[3] == 8)
        return IWM_WPA_AKM_SAE;                  /* d115 */
    return IWM_WPA_AKM_OTHER;
}

int iwm_wpa_parse_ie(const uint8_t *ie, unsigned len, struct iwm_wpa_info *out)
{
    unsigned pos, n, i;
    int rsn;
    if (!ie || !out || len < 2U || (unsigned)ie[1] + 2U > len)
        return IWM_EFORMAT;
    len = (unsigned)ie[1] + 2U;
    memset(out, 0, sizeof(*out));
    if (ie[0] == 48U) {
        rsn = 1;
        pos = 2;                                  /* version */
    } else if (ie[0] == 221U && len >= 8U && ie[2] == 0x00 && ie[3] == 0x50 &&
               ie[4] == 0xf2 && ie[5] == 1U) {
        rsn = 0;
        pos = 6;                                  /* version after OUI + type */
    } else {
        return IWM_EFORMAT;
    }
    out->rsn = (uint8_t)rsn;
    if (pos + 2U + 4U > len || iwm_get_le16(ie + pos) != 1U)
        return IWM_EFORMAT;
    pos += 2U;
    memcpy(out->group_suite, ie + pos, 4);
    out->group = (uint8_t)cipher_code(ie + pos, rsn);
    pos += 4U;
    if (pos + 2U > len)
        return IWM_OK;                            /* defaults: CCMP/TKIP + AKM 1 */
    n = iwm_get_le16(ie + pos);
    pos += 2U;
    if (pos + 4U * n > len)
        return IWM_EFORMAT;
    for (i = 0; i < n; ++i)
        out->pairwise |= (uint8_t)cipher_code(ie + pos + 4U * i, rsn);
    pos += 4U * n;
    if (pos + 2U > len)
        return IWM_OK;
    n = iwm_get_le16(ie + pos);
    pos += 2U;
    if (pos + 4U * n > len)
        return IWM_EFORMAT;
    for (i = 0; i < n; ++i)
        out->akm |= (uint8_t)akm_code(ie + pos + 4U * i, rsn);
    pos += 4U * n;
    if (rsn && pos + 2U <= len) {
        out->caps = iwm_get_le16(ie + pos);
        pos += 2U;
        out->gmgmt = 6;                           /* the default, d115 */
        if (pos + 2U <= len) {
            n = iwm_get_le16(ie + pos);
            pos += 2U;
            if (pos + 16U * n <= len) {
                pos += 16U * n;                   /* PMKID list */
                if (pos + 4U <= len)
                    out->gmgmt = (uint8_t)(ie[pos] == 0x00 &&
                                           ie[pos + 1U] == 0x0f &&
                                           ie[pos + 2U] == 0xac ?
                                           ie[pos + 3U] : 0xffU);
            }
        }
    }
    return IWM_OK;
}

static const uint8_t *find_sec(const uint8_t *p, unsigned n, int rsn,
                               unsigned *len)
{
    unsigned pos = 0;
    while (pos + 2U <= n) {
        unsigned l = p[pos + 1U];
        if (pos + 2U + l > n)
            break;
        if (rsn ? (p[pos] == 48U) :
            (p[pos] == 221U && l >= 4U && p[pos + 2U] == 0x00 &&
             p[pos + 3U] == 0x50 && p[pos + 4U] == 0xf2 && p[pos + 5U] == 1U)) {
            *len = 2U + l;
            return p + pos;
        }
        pos += 2U + l;
    }
    return NULL;
}

const uint8_t *iwm_wpa_find_ie(const struct iwm_scan_result *bss, int rsn,
                               unsigned *len)
{
    const uint8_t *p;
    unsigned l = 0;
    if (!bss || !len)
        return NULL;
    if (bss->ie_length > IWM_80211_FIXED_LEN) {
        p = find_sec(bss->ies + IWM_80211_FIXED_LEN,
                     bss->ie_length - IWM_80211_FIXED_LEN, rsn, &l);
        if (p) {
            *len = l;
            return p;
        }
    }
    p = find_sec(bss->sec, bss->sec_len, rsn, &l);
    if (p)
        *len = l;
    return p;
}

static const uint8_t *find_bss_ie(const struct iwm_scan_result *bss, uint8_t id,
                                  unsigned *len)
{
    const uint8_t *sets[2];
    unsigned sizes[2], s;
    sets[0] = bss->ie_length > IWM_80211_FIXED_LEN ?
              bss->ies + IWM_80211_FIXED_LEN : NULL;
    sizes[0] = bss->ie_length > IWM_80211_FIXED_LEN ?
               bss->ie_length - IWM_80211_FIXED_LEN : 0;
    sets[1] = bss->sec; sizes[1] = bss->sec_len;
    for (s = 0; s < 2U; ++s) {
        unsigned pos = 0;
        while (sets[s] && pos + 2U <= sizes[s]) {
            unsigned l = sets[s][pos + 1U];
            if (pos + 2U + l > sizes[s])
                break;
            if (sets[s][pos] == id) {
                *len = l;
                return sets[s] + pos + 2U;
            }
            pos += 2U + l;
        }
    }
    return NULL;
}

int iwm_wpa_sae_h2e(const struct iwm_scan_result *bss)
{
    unsigned len = 0, i;
    const uint8_t *v;
    if (!bss)
        return 0;
    for (i = 0; i < sizeof(bss->rates); ++i)
        if ((bss->rates[i] & 0x7fU) == 123U)       /* H2E-only selector */
            return 1;
    v = find_bss_ie(bss, 244U, &len);
    return v && len >= 1U && (v[0] & 0x20U);
}

int iwm_wpa_beacon_prot(const struct iwm_scan_result *bss)
{
    unsigned len = 0;
    const uint8_t *v;
    if (!bss)
        return 0;
    v = find_bss_ie(bss, 127U, &len);
    return v && len >= 11U && (v[10] & 0x10U);
}

int iwm_wpa_build_ie(const struct iwm_scan_result *bss, uint32_t auth_mode,
                     uint32_t enc_status, uint8_t *out, unsigned cap)
{
    struct iwm_wpa_info info;
    const uint8_t *ie;
    unsigned len = 0;
    int rsn, psk;
    unsigned want;
    uint8_t *p = out;
    uint8_t pair[4];
    uint8_t akm[4];
    if (auth_mode == IWM_AUTH_WPA2 || auth_mode == IWM_AUTH_WPA2_PSK) {
        rsn = 1;
    } else if (auth_mode == IWM_AUTH_WPA || auth_mode == IWM_AUTH_WPA_PSK) {
        rsn = 0;
    } else {
        return 0;                                 /* open, shared, ad hoc WPA */
    }
    psk = (auth_mode == IWM_AUTH_WPA2_PSK || auth_mode == IWM_AUTH_WPA_PSK);
    if (!bss || !out || cap < 24U)
        return IWM_EINVAL;
    if (enc_status == IWM_ENCRYPTION_AES_ENABLED ||
        enc_status == IWM_ENCRYPTION_AES_KEY_ABSENT)
        want = IWM_WPA_CIPHER_CCMP;
    else if (enc_status == IWM_ENCRYPTION_TKIP_ENABLED ||
             enc_status == IWM_ENCRYPTION_TKIP_KEY_ABSENT)
        want = IWM_WPA_CIPHER_TKIP;
    else
        return IWM_ENOTSUP;
    ie = iwm_wpa_find_ie(bss, rsn, &len);
    if (!ie || iwm_wpa_parse_ie(ie, len, &info) != IWM_OK)
        return IWM_ENOTSUP;
    if (info.group != IWM_WPA_CIPHER_TKIP && info.group != IWM_WPA_CIPHER_CCMP)
        return IWM_ENOTSUP;
    if (!(info.pairwise & want))
        return IWM_ENOTSUP;
    if (!(info.akm & (psk ? IWM_WPA_AKM_PSK : IWM_WPA_AKM_8021X)))
        return IWM_ENOTSUP;
    if (rsn && (info.caps & IWM_RSN_CAP_MFPR))
        return IWM_ENOTSUP;                       /* no management protection */
    pair[0] = rsn ? 0x00 : 0x00;
    pair[1] = rsn ? 0x0f : 0x50;
    pair[2] = rsn ? 0xac : 0xf2;
    pair[3] = (uint8_t)(want == IWM_WPA_CIPHER_CCMP ? 4 : 2);
    akm[0] = pair[0]; akm[1] = pair[1]; akm[2] = pair[2];
    akm[3] = (uint8_t)(psk ? 2 : 1);
    if (rsn) {
        *p++ = 48;
        *p++ = 20;
        *p++ = 1; *p++ = 0;                       /* version */
    } else {
        *p++ = 221;
        *p++ = 22;
        *p++ = 0x00; *p++ = 0x50; *p++ = 0xf2; *p++ = 1;
        *p++ = 1; *p++ = 0;                       /* version */
    }
    memcpy(p, info.group_suite, 4); p += 4;
    *p++ = 1; *p++ = 0;                           /* one pairwise cipher */
    memcpy(p, pair, 4); p += 4;
    *p++ = 1; *p++ = 0;                           /* one AKM */
    memcpy(p, akm, 4); p += 4;
    if (rsn) {
        *p++ = 0; *p++ = 0;                       /* capabilities: none */
    }
    return (int)(p - out);
}

int iwm_wpa_build_sae_ie(const struct iwm_scan_result *bss, uint8_t *out,
                         unsigned cap)
{
    struct iwm_wpa_info info;
    const uint8_t *ie;
    unsigned len = 0;
    uint8_t *p = out;
    if (!bss || !out || cap < 28U)
        return IWM_EINVAL;
    ie = iwm_wpa_find_ie(bss, 1, &len);
    if (!ie || iwm_wpa_parse_ie(ie, len, &info) != IWM_OK)
        return IWM_ENOTSUP;
    if (!(info.akm & IWM_WPA_AKM_SAE) || info.group != IWM_WPA_CIPHER_CCMP ||
        !(info.pairwise & IWM_WPA_CIPHER_CCMP) ||
        !(info.caps & IWM_RSN_CAP_MFPC) || info.gmgmt != 6U)
        return IWM_ENOTSUP;
    *p++ = 48;
    *p++ = 26;
    *p++ = 1; *p++ = 0;                           /* version */
    memcpy(p, info.group_suite, 4); p += 4;
    *p++ = 1; *p++ = 0;                           /* one pairwise cipher */
    *p++ = 0x00; *p++ = 0x0f; *p++ = 0xac; *p++ = 4;
    *p++ = 1; *p++ = 0;                           /* one AKM: SAE */
    *p++ = 0x00; *p++ = 0x0f; *p++ = 0xac; *p++ = 8;
    *p++ = 0xcc; *p++ = 0x00;     /* MFPC | MFPR | 16 PTKSA replay counters */
    *p++ = 0; *p++ = 0;                           /* no PMKID yet */
    *p++ = 0x00; *p++ = 0x0f; *p++ = 0xac; *p++ = 6;   /* BIP-CMAC-128 */
    return (int)(p - out);
}

int iwm_assoc_set_pmkid(struct iwm_assoc *as, const uint8_t pmkid[16])
{
    if (!as || !pmkid)
        return IWM_EINVAL;
    if (as->sec_len != 28U || as->sec[0] != 48U || as->sec[1] != 26U)
        return IWM_ESTATE;
    memmove(as->sec + 40, as->sec + 24, 4);       /* group management suite */
    as->sec[22] = 1;
    as->sec[23] = 0;
    memcpy(as->sec + 24, pmkid, 16);
    as->sec[1] = 42;
    as->sec_len = 44U;
    return IWM_OK;
}

void iwm_assoc_set_security(struct iwm_assoc *as, const uint8_t *ie,
                            unsigned len)
{
    if (!as)
        return;
    as->sec_len = 0;
    if (ie && len && len <= IWM_ASSOC_SEC_MAX) {
        memcpy(as->sec, ie, len);
        as->sec_len = (uint8_t)len;
    }
}

void iwm_assoc_init(struct iwm_assoc *as, struct iwm_adapter *adapter,
                    const struct iwm_assoc_ops *ops, void *ctx)
{
    if (!as)
        return;
    memset(as, 0, sizeof(*as));
    as->adapter = adapter;
    as->ops = ops;
    as->ctx = ctx;
    as->state = IWM_AS_IDLE;
}

int iwm_assoc_select(const struct iwm_scan_cache *cache, const uint8_t *ssid,
                     uint8_t ssid_length, const uint8_t *bssid,
                     struct iwm_scan_result *out)
{
    return iwm_assoc_select_band(cache, ssid, ssid_length, bssid, 0, out);
}

int iwm_assoc_select_band(const struct iwm_scan_cache *cache,
                          const uint8_t *ssid, uint8_t ssid_length,
                          const uint8_t *bssid, uint32_t max_khz,
                          struct iwm_scan_result *out)
{
    return iwm_assoc_select_range(cache, ssid, ssid_length, bssid, 0, max_khz,
                                  out);
}

static int32_t band_score(const struct iwm_scan_result *r)
{
    return r->rssi_dbm +
           (r->ds_config_khz >= 3000000UL ? (int32_t)IWM_ASSOC_5GHZ_BOOST : 0);
}

/* d135: 5 GHz and at least IWM_ASSOC_5GHZ_FLOOR dBm. */
static int good_5ghz(const struct iwm_scan_result *r)
{
#if IWM_ASSOC_5GHZ_FLOOR
    return r->ds_config_khz >= 3000000UL &&
           r->rssi_dbm >= (int32_t)IWM_ASSOC_5GHZ_FLOOR;
#else
    (void)r;
    return 0;
#endif
}

/* Nonzero when a is the better choice than b. */
static int bss_better(const struct iwm_scan_result *a,
                      const struct iwm_scan_result *b)
{
    int ga = good_5ghz(a), gb = good_5ghz(b);
    if (ga != gb)
        return ga;
    return band_score(a) > band_score(b);
}

int iwm_assoc_select_range(const struct iwm_scan_cache *cache,
                           const uint8_t *ssid, uint8_t ssid_length,
                           const uint8_t *bssid, uint32_t min_khz,
                           uint32_t max_khz, struct iwm_scan_result *out)
{
    int best = -1;
    uint16_t i;
    if (!cache || !out || (!bssid && (!ssid || ssid_length == 0)))
        return IWM_EINVAL;
    for (i = 0; i < cache->count; ++i) {
        const struct iwm_scan_result *r = &cache->result[i];
        if (r->infrastructure_mode != IWM_INFRASTRUCTURE_BSS)
            continue;
        if (max_khz && r->ds_config_khz >= max_khz)
            continue;
        if (r->ds_config_khz < min_khz)
            continue;
        if (bssid) {
            if (!mac_equal(r->bssid, bssid))
                continue;
        } else if (r->ssid_length != ssid_length ||
                   memcmp(r->ssid, ssid, ssid_length) != 0) {
            continue;
        }
        if (best < 0 || bss_better(r, &cache->result[best]))
            best = (int)i;
    }
    if (best < 0)
        return IWM_ENODEV;
    memcpy(out, &cache->result[best], sizeof(*out));
    return IWM_OK;
}

static int fail(struct iwm_assoc *as, uint8_t reason, int rc)
{
    as->state = IWM_AS_FAILED;
    as->fail = reason;
    return rc;
}

static int send_frame(struct iwm_assoc *as)
{
    if (!as->ops || !as->ops->tx_mgmt)
        return IWM_ENOTSUP;
    return as->ops->tx_mgmt(as->ctx, as->frame, as->frame_len);
}

static int send_auth(struct iwm_assoc *as, uint32_t now_ms)
{
    int rc;
    iwm_assoc_build_auth(as);
    rc = send_frame(as);
    if (rc != IWM_OK)
        return fail(as, rc == IWM_ENOTSUP ? IWM_AF_NO_TX : IWM_AF_TX, rc);
    ++as->tries;
    ++as->tx_auth;
    as->deadline_ms = now_ms + IWM_ASSOC_AUTH_TIMEOUT_MS;
    return IWM_OK;
}

static int send_assoc(struct iwm_assoc *as, uint32_t now_ms)
{
    int rc;
    iwm_assoc_build_assoc_req(as);
    rc = send_frame(as);
    if (rc != IWM_OK)
        return fail(as, rc == IWM_ENOTSUP ? IWM_AF_NO_TX : IWM_AF_TX, rc);
    ++as->tries;
    ++as->tx_assoc;
    as->deadline_ms = now_ms + IWM_ASSOC_ASSOC_TIMEOUT_MS;
    return IWM_OK;
}

int iwm_assoc_start(struct iwm_assoc *as, const struct iwm_scan_result *bss,
                    const uint8_t *ssid, uint8_t ssid_length, uint32_t now_ms)
{
    int rc;
    if (!as || !as->adapter || !bss || !ssid || ssid_length == 0 ||
        ssid_length > sizeof(as->ssid))
        return IWM_EINVAL;
    if (!as->adapter->mac_valid)
        return IWM_ESTATE;
    memcpy(&as->bss, bss, sizeof(as->bss));
    memcpy(as->ssid, ssid, ssid_length);
    as->ssid_length = ssid_length;
    as->fail = IWM_AF_NONE;
    as->tries = 0;
    as->status = 0;
    as->aid = 0;
    if (bss->privacy && !as->sec_len)
        return fail(as, IWM_AF_PRIVACY, IWM_ENOTSUP);
    as->state = IWM_AS_AUTH;
    as->comebacks = 0;
    if (as->ops && as->ops->prepare) {
        rc = as->ops->prepare(as->ctx, &as->bss);
        if (rc != IWM_OK)
            return fail(as, IWM_AF_PREPARE, rc);
    }
    if (as->sae) {                      /* d115: password element and commit */
        rc = iwm_sae_start(as->sae, as->adapter->mac, as->bss.bssid);
        if (rc != IWM_OK)
            return fail(as, IWM_AF_SAE, rc);
    }
    return send_auth(as, now_ms);
}

/* Addressed to this station (or broadcast) and sent by the BSS. */
static int frame_ok(const struct iwm_assoc *as, const uint8_t *f)
{
    static const uint8_t bcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    return (mac_equal(f + 4, as->adapter->mac) || mac_equal(f + 4, bcast)) &&
           mac_equal(f + 10, as->bss.bssid) &&
           mac_equal(f + 16, as->bss.bssid);
}

void iwm_assoc_rx(struct iwm_assoc *as, const uint8_t *f, uint16_t len,
                  uint32_t now_ms)
{
    const uint8_t *b;
    if (!as || !f || len < 24U || as->state == IWM_AS_IDLE ||
        as->state == IWM_AS_FAILED) {
        if (as)
            ++as->rx_ignored;
        return;
    }
    if ((f[1] & IWM_FC1_PROTECTED) || !frame_ok(as, f)) {
        ++as->rx_ignored;
        return;
    }
    b = f + 24;
    if (f[0] == IWM_FC0_DEAUTH || f[0] == IWM_FC0_DISASSOC) {
        if (len < 26U) {
            ++as->rx_ignored;
            return;
        }
        as->status = iwm_get_le16(b);
        if (as->state == IWM_AS_UP && as->ops && as->ops->down)
            as->ops->down(as->ctx);
        (void)fail(as, IWM_AF_DEAUTH, IWM_OK);
        return;
    }
    if (f[0] == IWM_FC0_AUTH && as->state == IWM_AS_AUTH && as->sae) {
        unsigned act = iwm_sae_rx(as->sae, b, (unsigned)len - 24U);
        if (!act) {
            ++as->rx_ignored;
            return;
        }
        as->tries = 0;                            /* the AP is answering */
        if (act & IWM_SAE_ACT_FAIL) {
            as->status = as->sae->status;
            (void)fail(as, IWM_AF_SAE, IWM_OK);
            return;
        }
        if (act & IWM_SAE_ACT_TX)
            (void)send_auth(as, now_ms);
        if ((act & IWM_SAE_ACT_DONE) && as->state == IWM_AS_AUTH) {
            if (iwm_assoc_set_pmkid(as, as->sae->pmkid) != IWM_OK) {
                (void)fail(as, IWM_AF_SAE, IWM_OK);
                return;
            }
            as->state = IWM_AS_ASSOC;
            as->tries = 0;
            (void)send_assoc(as, now_ms);
        }
        return;
    }
    if (f[0] == IWM_FC0_AUTH && as->state == IWM_AS_AUTH) {
        if (len < 30U || iwm_get_le16(b) != IWM_80211_AUTH_ALGO_OPEN ||
            iwm_get_le16(b + 2) != 2U) {
            ++as->rx_ignored;
            return;
        }
        as->status = iwm_get_le16(b + 4);
        if (as->status != IWM_80211_STATUS_SUCCESS) {
            (void)fail(as, IWM_AF_AUTH_REFUSED, IWM_OK);
            return;
        }
        as->state = IWM_AS_ASSOC;
        as->tries = 0;
        (void)send_assoc(as, now_ms);
        return;
    }
    if (f[0] == IWM_FC0_ASSOC_RESP && as->state == IWM_AS_ASSOC) {
        if (len < 30U) {
            ++as->rx_ignored;
            return;
        }
        as->status = iwm_get_le16(b + 2);
        if (as->status == IWM_80211_STATUS_TEMPORARY &&
            as->comebacks < IWM_ASSOC_COMEBACK_MAX) {
            /* d115: the AP still holds the previous association (a PMF AP
             * ignores our unprotected deauthentication) and runs its SA Query;
             * ask again after the comeback time in the Timeout Interval
             * element (type 3, time units of 1024 us). */
            uint32_t wait = IWM_ASSOC_COMEBACK_MIN_MS;
            unsigned pos = 6U;
            while (pos + 2U <= (unsigned)len - 24U) {
                unsigned el = b[pos + 1U];
                if (pos + 2U + el > (unsigned)len - 24U)
                    break;
                if (b[pos] == IWM_80211_IE_TIMEOUT_INT && el >= 5U &&
                    b[pos + 2U] == 3U)
                    wait = (iwm_get_le32(b + pos + 3U) * 1024UL) / 1000UL;
                pos += 2U + el;
            }
            if (wait < IWM_ASSOC_COMEBACK_MIN_MS)
                wait = IWM_ASSOC_COMEBACK_MIN_MS;
            if (wait > IWM_ASSOC_COMEBACK_MAX_MS)
                wait = IWM_ASSOC_COMEBACK_MAX_MS;
            ++as->comebacks;
            as->tries = 0;
            as->deadline_ms = now_ms + wait;
            return;
        }
        if (as->status != IWM_80211_STATUS_SUCCESS) {
            (void)fail(as, IWM_AF_ASSOC_REFUSED, IWM_OK);
            return;
        }
        as->aid = (uint16_t)(iwm_get_le16(b + 4) & IWM_ASSOC_AID_MASK);
        as->state = IWM_AS_UP;
        if (as->ops && as->ops->up)
            as->ops->up(as->ctx, as->aid);
        return;
    }
    ++as->rx_ignored;
}

void iwm_assoc_tick(struct iwm_assoc *as, uint32_t now_ms)
{
    if (!as || (as->state != IWM_AS_AUTH && as->state != IWM_AS_ASSOC))
        return;
    if ((int32_t)(now_ms - as->deadline_ms) < 0)
        return;
    if (as->tries >= IWM_ASSOC_MAX_TRIES) {
        (void)fail(as, as->state == IWM_AS_AUTH ? IWM_AF_AUTH_TIMEOUT :
                                                   IWM_AF_ASSOC_TIMEOUT,
                   IWM_ETIMEDOUT);
        return;
    }
    if (as->state == IWM_AS_AUTH)
        (void)send_auth(as, now_ms);
    else
        (void)send_assoc(as, now_ms);
}

void iwm_assoc_stop(struct iwm_assoc *as)
{
    int was_up;
    if (!as || as->state == IWM_AS_IDLE)
        return;
    was_up = as->state == IWM_AS_UP;
    if (was_up || as->state == IWM_AS_ASSOC) {
        iwm_assoc_build_deauth(as, IWM_80211_REASON_LEAVING);
        (void)send_frame(as);
    }
    if (was_up && as->ops && as->ops->down)
        as->ops->down(as->ctx);
    as->state = IWM_AS_IDLE;
    as->fail = IWM_AF_NONE;
    as->aid = 0;
}
