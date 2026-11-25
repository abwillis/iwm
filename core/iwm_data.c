/* SPDX-License-Identifier: GPL-2.0-only */
/* Milestone F: 802.3 <-> 802.11 data path on queue 4. */
#if !defined(IWM_RING0)
#include <string.h>
#endif
#include "iwm_data.h"

/* Captured Linux data TX command (queue 4, TID 0): tx_flags 0x818,
 * rate_n_flags 0 (firmware LQ table), sta 0, life_time 0xffffffff,
 * rts retry 60, data retry 15. */
const uint8_t iwm_data_txcmd[IWM_TX_TXCMD_SIZE] = {
    0x00,0x00,0x00,0x00,0x18,0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,
    0x00,0x3c,0x0f,IWM_DATA_TID,0x00,0x00,0x00,0x00,   /* tid_tspec */
};

static uint8_t g_data_frame[IWM_DATA_FRAME_MAX];
static uint8_t g_data_txcmd[IWM_TX_TXCMD_SIZE];

static const uint8_t g_bcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

static int mac_eq(const uint8_t *a, const uint8_t *b)
{
    return memcmp(a, b, 6) == 0;
}

uint8_t iwm_data_eapol_class(const uint8_t *eth, uint16_t len,
                             uint16_t *key_info)
{
    unsigned ki;
    int pairwise, ack, mic, install, secure;
    if (key_info)
        *key_info = 0;
    if (!eth || len < IWM_DATA_ETH_HDR + 4U || eth[12] != 0x88 || eth[13] != 0x8e)
        return 0;
    if (eth[15] != 3U)                    /* EAPOL packet type: not a Key frame */
        return 7;
    if (len < IWM_DATA_ETH_HDR + 4U + 5U)
        return 7;
    ki = ((unsigned)eth[19] << 8) | eth[20];
    if (key_info)
        *key_info = (uint16_t)ki;
    pairwise = (ki & 0x0008U) != 0;
    install = (ki & 0x0040U) != 0;
    ack = (ki & 0x0080U) != 0;
    mic = (ki & 0x0100U) != 0;
    secure = (ki & 0x0200U) != 0;
    if (pairwise) {
        if (ack && !mic)
            return 1;
        if (ack && mic && install)
            return 3;
        if (!ack && mic && secure)
            return 4;
        if (!ack && mic)
            return 2;
        return 7;
    }
    if (ack && mic && secure)
        return 5;
    if (!ack && mic && secure)
        return 6;
    return 7;
}

void iwm_data_init(struct iwm_data *d, struct iwm_tx_transport *tx)
{
    if (!d)
        return;
    memset(d, 0, sizeof(*d));
    d->tx = tx;
}

void iwm_data_link(struct iwm_data *d, const uint8_t own[6],
                   const uint8_t bssid[6])
{
    if (!d || !own || !bssid)
        return;
    memcpy(d->own, own, 6);
    memcpy(d->bssid, bssid, 6);
    d->seq = 0;
    iwm_data_clear_ptk(d);
    d->secure = 0;
    d->up = 1;
}

void iwm_data_unlink(struct iwm_data *d)
{
    if (d) {
        d->up = 0;
        iwm_data_clear_ptk(d);
        d->secure = 0;
    }
}

void iwm_data_set_secure(struct iwm_data *d, int secure)
{
    if (d)
        d->secure = secure ? 1U : 0U;
}

int iwm_data_set_ptk(struct iwm_data *d, const uint8_t key[16], uint8_t keyid)
{
    if (!d || !key || keyid > 3U)
        return IWM_EINVAL;
    d->ptk_valid = 0;
    memcpy(d->ptk, key, 16);
    d->ptk_id = keyid;
    d->ptk_pn_lo = 0;
    d->ptk_pn_hi = 0;
    ++d->ptk_installs;
    d->ptk_valid = 1;
    return IWM_OK;
}

void iwm_data_clear_ptk(struct iwm_data *d)
{
    if (!d)
        return;
    d->ptk_valid = 0;
    memset(d->ptk, 0, sizeof(d->ptk));
    d->ptk_pn_lo = 0;
    d->ptk_pn_hi = 0;
}

/* Insert the CCMP header after the 26-byte QoS header and set Protected.  The
 * PN counts up from 1; byte layout as Linux iwl_mvm_set_tx_cmd_pn(). */
static uint16_t ccmp_wrap(struct iwm_data *d, uint8_t *f, uint16_t flen,
                          uint16_t cap, uint16_t hdr)
{
    uint8_t *h;
    uint16_t i;
    if (flen < hdr || (uint32_t)flen + IWM_CCMP_HDR_LEN > cap)
        return 0;
    for (i = flen; i > hdr; --i)                  /* open a gap, back to front */
        f[i - 1U + IWM_CCMP_HDR_LEN] = f[i - 1U];
    f[1] |= 0x40U;
    if (++d->ptk_pn_lo == 0)
        ++d->ptk_pn_hi;
    h = f + hdr;
    h[0] = (uint8_t)d->ptk_pn_lo;
    h[1] = (uint8_t)(d->ptk_pn_lo >> 8);
    h[2] = 0;
    h[3] = (uint8_t)(0x20U | (d->ptk_id << 6));
    h[4] = (uint8_t)(d->ptk_pn_lo >> 16);
    h[5] = (uint8_t)(d->ptk_pn_lo >> 24);
    h[6] = (uint8_t)d->ptk_pn_hi;
    h[7] = (uint8_t)(d->ptk_pn_hi >> 8);
    return (uint16_t)(flen + IWM_CCMP_HDR_LEN);
}

uint16_t iwm_data_eth_to_80211(struct iwm_data *d, const uint8_t *eth,
                               uint16_t len, uint8_t *out, uint16_t cap)
{
    uint16_t type, body, flen;
    if (!d || !eth || !out || len < IWM_DATA_ETH_HDR || len > IWM_DATA_ETH_MAX)
        return 0;
    type = (uint16_t)((eth[12] << 8) | eth[13]);
    if (type < 0x0600U)                   /* 802.3 length field: not handled */
        return 0;
    body = (uint16_t)(len - IWM_DATA_ETH_HDR);
    flen = (uint16_t)(IWM_DATA_QOS_HDR + IWM_DATA_SNAP_LEN + body);
    if (flen > cap)
        return 0;
    out[0] = 0x88;                        /* QoS data */
    out[1] = 0x01;                        /* ToDS */
    out[2] = 0;                           /* duration: set by firmware */
    out[3] = 0;
    memcpy(out + 4, d->bssid, 6);
    memcpy(out + 10, d->own, 6);
    memcpy(out + 16, eth, 6);             /* DA */
    out[22] = (uint8_t)(d->seq << 4);
    out[23] = (uint8_t)(d->seq >> 4);
    out[24] = IWM_DATA_TID;               /* QoS control: TID, normal ack */
    out[25] = 0;
    /* RFC 1042 SNAP; 802.1H bridge tunnel for IPX and AARP. */
    out[26] = 0xaa;
    out[27] = 0xaa;
    out[28] = 0x03;
    out[29] = 0x00;
    out[30] = 0x00;
    out[31] = (uint8_t)((type == 0x8137U || type == 0x80f3U) ? 0xf8 : 0x00);
    out[32] = eth[12];
    out[33] = eth[13];
    memcpy(out + 34, eth + IWM_DATA_ETH_HDR, body);
    return flen;
}

/* d79: non-QoS data (fc 08 01, 24-byte header, no pad) on a caller-chosen
 * queue with a caller-built TX command.  fpfg: the open BSS answered DHCP and
 * ARP sent this way on management queue 5 and never answered the same frames
 * as QoS TID 7 data on queue 4.  With a pairwise key the frame gets the
 * Protected bit and a CCMP header after the 24-byte header, and the TX
 * command carries the key (sec_ctl 2, key at 20, MH size 24 + 8).  seqctl is
 * the 802.11 sequence-control field (non-QoS frames share one counter with
 * the management frames, kept by the caller). */
int iwm_data_tx_nonqos(struct iwm_data *d, const uint8_t *eth, uint16_t len,
                       unsigned queue, const uint8_t *txcmd, uint16_t seqctl)
{
    uint16_t flen, body, type, seq = 0, info = 0;
    uint8_t cls, *out = g_data_frame;
    int rc, enc;
    if (!d || !d->tx || !eth || !txcmd)
        return IWM_EINVAL;
    if (!d->up)
        return IWM_ESTATE;
    if (len < IWM_DATA_ETH_HDR || len > IWM_DATA_ETH_MAX)
        return d->tx_last_rc = IWM_EINVAL;
    type = (uint16_t)((eth[12] << 8) | eth[13]);
    if (type < 0x0600U)                   /* 802.3 length field: not handled */
        return d->tx_last_rc = IWM_EINVAL;
    cls = iwm_data_eapol_class(eth, len, &info);
    enc = d->ptk_valid;
    if (d->secure && !enc && !cls) {      /* the port is still closed */
        ++d->tx_held;
        return IWM_ESTATE;
    }
    body = (uint16_t)(len - IWM_DATA_ETH_HDR);
    flen = (uint16_t)(IWM_DATA_HDR3 + IWM_DATA_SNAP_LEN + body);
    out[0] = 0x08;                        /* data, non-QoS */
    out[1] = 0x01;                        /* ToDS */
    out[2] = 0;
    out[3] = 0;
    memcpy(out + 4, d->bssid, 6);
    memcpy(out + 10, d->own, 6);
    memcpy(out + 16, eth, 6);             /* DA */
    out[22] = (uint8_t)seqctl;
    out[23] = (uint8_t)(seqctl >> 8);
    out[24] = 0xaa;
    out[25] = 0xaa;
    out[26] = 0x03;
    out[27] = 0x00;
    out[28] = 0x00;
    out[29] = (uint8_t)((type == 0x8137U || type == 0x80f3U) ? 0xf8 : 0x00);
    out[30] = eth[12];
    out[31] = eth[13];
    memcpy(out + 32, eth + IWM_DATA_ETH_HDR, body);
    memcpy(g_data_txcmd, txcmd, IWM_TX_TXCMD_SIZE);
    if (enc) {
        flen = ccmp_wrap(d, out, flen, (uint16_t)sizeof(g_data_frame),
                         IWM_DATA_HDR3);
        if (!flen) {
            ++d->tx_err;
            return d->tx_last_rc = IWM_EINVAL;
        }
        g_data_txcmd[IWM_DATA_TXCMD_SEC_OFF] = IWM_DATA_SEC_CCM;
        memcpy(g_data_txcmd + IWM_DATA_TXCMD_KEY_OFF, d->ptk, 16);
    }
    rc = iwm_tx_send_frame_mh(d->tx, queue, g_data_txcmd, out, flen,
                              IWM_DATA_HDR3,
                              (uint16_t)(IWM_DATA_HDR3 +
                                         (enc ? IWM_CCMP_HDR_LEN : 0U)),
                              &seq);
    if (enc)
        memset(g_data_txcmd + IWM_DATA_TXCMD_KEY_OFF, 0, 16);
    if (rc == IWM_OK) {
        ++d->tx_ok;
        ++d->tx_nonqos;
        if (enc)
            ++d->tx_enc;
        if (cls) {
            ++d->eapol_tx[cls];
            if (cls != 7)
                d->eapol_tx_info = info;
        }
    } else {
        ++d->tx_err;
    }
    return d->tx_last_rc = rc;
}

int iwm_data_tx(struct iwm_data *d, const uint8_t *eth, uint16_t len)
{
    uint16_t flen, seq = 0, info = 0;
    uint8_t cls;
    int rc, enc;
    if (!d || !d->tx)
        return IWM_EINVAL;
    if (!d->up)
        return IWM_ESTATE;
    cls = iwm_data_eapol_class(eth, len, &info);
    enc = d->ptk_valid;
    if (d->secure && !enc && !cls) {      /* the port is still closed */
        ++d->tx_held;
        return IWM_ESTATE;
    }
    flen = iwm_data_eth_to_80211(d, eth, len, g_data_frame,
                                 (uint16_t)sizeof(g_data_frame));
    if (!flen) {
        ++d->tx_err;
        return d->tx_last_rc = IWM_EINVAL;
    }
    memcpy(g_data_txcmd, iwm_data_txcmd, IWM_TX_TXCMD_SIZE);
    if (cls) {
        g_data_txcmd[IWM_DATA_TXCMD_PM_OFF] = (uint8_t)IWM_EAPOL_PM;
        g_data_txcmd[IWM_DATA_TXCMD_PM_OFF + 1U] = 0;
#if IWM_EAPOL_LINUX_CMD
        {
            uint32_t rate = d->eapol_rate ? d->eapol_rate
                                          : IWM_DATA_EAPOL_RATE_DEF;
            uint8_t *f = g_data_txcmd + IWM_DATA_TXCMD_FLAGS_OFF;
            uint8_t *r = g_data_txcmd + IWM_DATA_TXCMD_RATE_OFF;
            f[0] = (uint8_t)IWM_DATA_TX_FLG_ACK;
            f[1] = f[2] = f[3] = 0;
            r[0] = (uint8_t)rate;
            r[1] = (uint8_t)(rate >> 8);
            r[2] = (uint8_t)(rate >> 16);
            r[3] = (uint8_t)(rate >> 24);
        }
#endif
    }
    if (enc) {
        flen = ccmp_wrap(d, g_data_frame, flen, (uint16_t)sizeof(g_data_frame),
                         IWM_DATA_QOS_HDR);
        if (!flen) {
            ++d->tx_err;
            return d->tx_last_rc = IWM_EINVAL;
        }
        g_data_txcmd[IWM_DATA_TXCMD_SEC_OFF] = IWM_DATA_SEC_CCM;
        memcpy(g_data_txcmd + IWM_DATA_TXCMD_KEY_OFF, d->ptk, 16);
    }
    /* d73: w43a - the AP relayed our first encrypted DHCP frame with "00 00"
     * in front of the SNAP header: the firmware was told a 26-byte MAC
     * header (offload_assist 0x2d00) and sent the 2-byte pad as data.  Linux
     * gives 0x3100 (MH 26 + 8 CCMP bytes, pad) for the same frame. */
    rc = iwm_tx_send_frame_mh(d->tx, IWM_TX_DATA_QUEUE, g_data_txcmd,
                              g_data_frame, flen, IWM_DATA_QOS_HDR,
                              (uint16_t)(IWM_DATA_QOS_HDR +
                                         (enc ? IWM_CCMP_HDR_LEN : 0U)),
                              &seq);
    if (enc)
        memset(g_data_txcmd + IWM_DATA_TXCMD_KEY_OFF, 0, 16);
    if (rc == IWM_OK) {
        d->seq = (uint16_t)((d->seq + 1U) & 0x0fffU);
        ++d->tx_ok;
        if (enc)
            ++d->tx_enc;
        if (cls) {
            ++d->eapol_tx[cls];
            if (cls != 7)
                d->eapol_tx_info = info;
        }
    } else {
        ++d->tx_err;
    }
    return d->tx_last_rc = rc;
}

int iwm_data_rx(struct iwm_data *d, const uint8_t *p, uint32_t len,
                uint8_t *eth, uint16_t cap, uint16_t *eth_len)
{
    const uint8_t *f, *b;
    uint32_t flen, hdr, blen, crypt = 0;
    uint8_t fc0, fc1, sa[6];
    int rc, amsdu, i;
    if (!d || !p || !eth || !eth_len)
        return IWM_EINVAL;
    if (!d->up)
        return IWM_ENOTSUP;
    rc = iwm_rx_mpdu_frame(p, len, &f, &flen);
    if (rc != IWM_OK) {
        ++d->rx_bad;
        return rc;
    }
    fc0 = f[0];
    fc1 = f[1];
    if ((fc0 & 0x0cU) != 0x08U) {         /* not a data frame */
        ++d->rx_not_data;
        return IWM_ENOTSUP;
    }
    /* FromDS only, sent by our AP, addressed to us or group. */
    if ((fc1 & 0x03U) != 0x02U || !mac_eq(f + 10, d->bssid) ||
        (!mac_eq(f + 4, d->own) && !(f[4] & 0x01U))) {
        ++d->rx_other_bss;
        return IWM_ENOTSUP;
    }
    if (fc1 & 0x40U) {
        /* Protected: usable only when the firmware decrypted it (CCMP, MIC
         * checked); the CCMP header is skipped below. */
        uint16_t st = iwm_get_le16(p + IWM_RX_MPDU_STATUS_OFF);
        if ((st & IWM_RX_MPDU_STATUS_SEC_MASK) != IWM_RX_MPDU_STATUS_SEC_CCM ||
            !(st & IWM_RX_MPDU_STATUS_MIC_OK)) {
            ++d->rx_protected;
            return IWM_ENOTSUP;
        }
        crypt = IWM_CCMP_HDR_LEN;
    }
    if (fc0 & 0x40U) {                    /* null data / QoS null */
        ++d->rx_null;
        return IWM_ENOTSUP;
    }
    /* Hardware-split A-MSDU subframe: addr3 is stored byte-reversed. */
    amsdu = (p[IWM_RX_MPDU_MFLG2_OFF] & IWM_RX_MPDU_MFLG2_AMSDU) != 0;
    for (i = 0; i < 6; ++i)
        sa[i] = f[16 + (amsdu ? 5 - i : i)];
    if (mac_eq(sa, d->own)) {             /* own broadcast relayed back */
        ++d->rx_echo;
        return IWM_ENOTSUP;
    }
    hdr = (fc0 & 0x80U) ? 26U : 24U;
    /* QoS data with the Order bit set carries a 4-byte HT Control field after
     * the QoS control field; an HT AP sends it for link adaptation. */
    if ((fc0 & 0x80U) && (fc1 & 0x80U))
        hdr += 4U;
    if ((fc0 & 0x80U) && (f[24] & 0x80U) && !amsdu) {
        ++d->rx_amsdu;                    /* aggregate that was not split */
        return IWM_ENOTSUP;
    }
    if (p[IWM_RX_MPDU_MFLG2_OFF] & IWM_RX_MPDU_MFLG2_PAD)
        hdr += 2U;
    if (crypt) {
        hdr += crypt;
        if (!(d->rx_pkt_flags & IWM_RX_PKT_RADA)) {
            if (flen < IWM_CCMP_MIC_LEN) {
                ++d->rx_bad;
                return IWM_EFORMAT;
            }
            flen -= IWM_CCMP_MIC_LEN;     /* the MIC is still in the frame */
        }
    }
    if (flen < hdr + IWM_DATA_SNAP_LEN) {
        ++d->rx_bad;
        return IWM_EFORMAT;
    }
    b = f + hdr;
    blen = flen - hdr;
    if (b[0] != 0xaa || b[1] != 0xaa || b[2] != 0x03 || b[3] != 0x00 ||
        b[4] != 0x00 || (b[5] != 0x00 && b[5] != 0xf8)) {
        ++d->rx_bad;
        return IWM_EFORMAT;
    }
    if (IWM_DATA_ETH_HDR + blen - IWM_DATA_SNAP_LEN > cap ||
        IWM_DATA_ETH_HDR + blen - IWM_DATA_SNAP_LEN > IWM_DATA_ETH_MAX) {
        ++d->rx_bad;
        return IWM_EOVERFLOW;
    }
    memcpy(eth, f + 4, 6);                /* DA */
    memcpy(eth + 6, sa, 6);               /* SA */
    eth[12] = b[6];
    eth[13] = b[7];
    memcpy(eth + IWM_DATA_ETH_HDR, b + IWM_DATA_SNAP_LEN,
           blen - IWM_DATA_SNAP_LEN);
    *eth_len = (uint16_t)(IWM_DATA_ETH_HDR + blen - IWM_DATA_SNAP_LEN);
    ++d->rx_ok;
    if (crypt)
        ++d->rx_decrypted;
    {
        uint16_t info;
        uint8_t cls = iwm_data_eapol_class(eth, *eth_len, &info);
        if (cls) {
            ++d->eapol_rx[cls];
            if (cls != 7)
                d->eapol_rx_info = info;
        }
    }
    if (!(eth[0] & 0x01U))
        ++d->rx_ucast;
    else if (mac_eq(eth, g_bcast))
        ++d->rx_bcast;
    else
        ++d->rx_mcast;
    return IWM_OK;
}

static void put_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

/* Ethernet 14 + IP 20 + UDP 8 + BOOTP op/htype/hlen/hops 4 + xid 4 + secs 2. */
#define IWM_DHCP_FLAGS_OFF      52U

static uint32_t csum_add(uint32_t sum, const uint8_t *p, unsigned n)
{
    unsigned i;
    for (i = 0; i + 1U < n; i += 2U)
        sum += (uint32_t)((p[i] << 8) | p[i + 1U]);
    if (n & 1U)
        sum += (uint32_t)(p[n - 1U] << 8);
    return sum;
}

static uint16_t csum_fold(uint32_t sum)
{
    while (sum >> 16)
        sum = (sum & 0xffffUL) + (sum >> 16);
    return (uint16_t)~sum;
}

uint16_t iwm_data_dhcp_build(const uint8_t own[6], uint32_t xid,
                             uint16_t ip_id, uint16_t bootp_flags,
                             const uint8_t *opts, uint16_t opts_len,
                             uint8_t *out, uint16_t cap)
{
    uint8_t *ip, *udp, *bp;
    uint32_t sum;
    uint16_t c;
    if (!own || !out || cap < IWM_DATA_DHCP_LEN || (opts_len && !opts) ||
        opts_len > 60U)
        return 0;
    memset(out, 0, IWM_DATA_DHCP_LEN);
    memcpy(out, g_bcast, 6);
    memcpy(out + 6, own, 6);
    out[12] = 0x08;                       /* IPv4 */
    out[13] = 0x00;
    ip = out + 14;
    ip[0] = 0x45;
    put_be16(ip + 2, 328);                /* 20 + 8 + 300 */
    put_be16(ip + 4, ip_id);
    ip[8] = 64;
    ip[9] = 17;                           /* UDP */
    memset(ip + 16, 0xff, 4);             /* 0.0.0.0 -> 255.255.255.255 */
    put_be16(ip + 10, csum_fold(csum_add(0, ip, 20)));
    udp = ip + 20;
    put_be16(udp, 68);
    put_be16(udp + 2, 67);
    put_be16(udp + 4, 308);
    bp = udp + 8;
    bp[0] = 1;                            /* BOOTREQUEST */
    bp[1] = 1;                            /* Ethernet */
    bp[2] = 6;
    bp[4] = (uint8_t)(xid >> 24);
    bp[5] = (uint8_t)(xid >> 16);
    bp[6] = (uint8_t)(xid >> 8);
    bp[7] = (uint8_t)xid;
    bp[10] = (uint8_t)(bootp_flags >> 8); /* BOOTP flags: broadcast bit */
    bp[11] = (uint8_t)bootp_flags;
    memcpy(bp + 28, own, 6);              /* chaddr */
    bp[236] = 99; bp[237] = 130; bp[238] = 83; bp[239] = 99;   /* cookie */
    if (opts_len)
        memcpy(bp + 240, opts, opts_len);
    /* UDP checksum over the pseudo header (0.0.0.0, 255.255.255.255, UDP,
     * length 308), the UDP header with a zero checksum and the 300 bytes. */
    sum = csum_add(0, ip + 12, 8);
    sum += 17U + 308U;
    sum = csum_add(sum, udp, 308);
    c = csum_fold(sum);
    put_be16(udp + 6, c ? c : 0xffffU);
    return IWM_DATA_DHCP_LEN;
}

uint16_t iwm_data_dhcp_discover_full(const uint8_t own[6], uint32_t xid,
                                     uint16_t bootp_flags, uint8_t *out,
                                     uint16_t cap)
{
    uint8_t o[32];
    unsigned n = 0, i;
    static const uint8_t prl[11] = { 1, 121, 3, 6, 12, 15, 26, 28, 33, 54, 119 };
    if (!own)
        return 0;
    o[n++] = 53; o[n++] = 1; o[n++] = 1;                    /* DISCOVER */
    o[n++] = 55; o[n++] = 11;
    for (i = 0; i < sizeof(prl); ++i)
        o[n++] = prl[i];
    o[n++] = 57; o[n++] = 2; o[n++] = 0x05; o[n++] = 0xc0;  /* 1472 */
    o[n++] = 61; o[n++] = 7; o[n++] = 1;                    /* Ethernet MAC */
    for (i = 0; i < 6; ++i)
        o[n++] = own[i];
    o[n++] = 255;
    return iwm_data_dhcp_build(own, xid, (uint16_t)xid, bootp_flags, o,
                               (uint16_t)n, out, cap);
}

/* Option block shared by the two builders: [53 type] [50 ip] 55 57 61 145 255,
 * the order dhcpcd uses.  Returns the length, 0 when the client id is too long
 * for the 60-byte option area. */
static unsigned dhcp_opts(uint8_t *o, uint8_t type, int with_ip, uint32_t ip,
                          const uint8_t *cid, uint8_t cid_len)
{
    static const uint8_t prl[11] = { 1, 121, 3, 6, 12, 15, 26, 28, 33, 54, 119 };
    unsigned n = 0, i;
    o[n++] = 53; o[n++] = 1; o[n++] = type;
    if (with_ip) {
        o[n++] = 50; o[n++] = 4;
        o[n++] = (uint8_t)(ip >> 24); o[n++] = (uint8_t)(ip >> 16);
        o[n++] = (uint8_t)(ip >> 8); o[n++] = (uint8_t)ip;
    }
    o[n++] = 55; o[n++] = 11;
    for (i = 0; i < sizeof(prl); ++i)
        o[n++] = prl[i];
    o[n++] = 57; o[n++] = 2; o[n++] = 0x05; o[n++] = 0xc0;      /* 1472 */
    o[n++] = 61; o[n++] = cid_len;
    for (i = 0; i < cid_len; ++i)
        o[n++] = cid[i];
    o[n++] = 145; o[n++] = 1; o[n++] = 1;       /* forcerenew nonce capable */
    o[n++] = 255;
    return n;
}

uint16_t iwm_data_dhcp_request_reboot(const uint8_t own[6], uint32_t xid,
                                      uint16_t ip_id, uint32_t requested_ip,
                                      const uint8_t *client_id, uint8_t cid_len,
                                      uint8_t *out, uint16_t cap)
{
    uint8_t o[64];
    unsigned n;
    if (!own || !client_id || cid_len == 0 || cid_len > 19U)
        return 0;
    n = dhcp_opts(o, 3, 1, requested_ip, client_id, cid_len);
    return iwm_data_dhcp_build(own, xid, ip_id, 0, o, (uint16_t)n, out, cap);
}

uint16_t iwm_data_dhcp_discover_cid(const uint8_t own[6], uint32_t xid,
                                    uint16_t ip_id, uint16_t bootp_flags,
                                    const uint8_t *client_id, uint8_t cid_len,
                                    uint8_t *out, uint16_t cap)
{
    uint8_t o[64];
    unsigned n;
    if (!own || !client_id || cid_len == 0 || cid_len > 19U)
        return 0;
    n = dhcp_opts(o, 1, 0, 0, client_id, cid_len);
    return iwm_data_dhcp_build(own, xid, ip_id, bootp_flags, o, (uint16_t)n,
                               out, cap);
}

uint16_t iwm_data_arp_request(const uint8_t own[6], uint32_t sender_ip,
                              uint32_t target_ip, uint8_t *out, uint16_t cap)
{
    uint8_t *a;
    if (!own || !out || cap < IWM_DATA_ARP_LEN)
        return 0;
    memset(out, 0, IWM_DATA_ARP_LEN);
    memcpy(out, g_bcast, 6);
    memcpy(out + 6, own, 6);
    out[12] = 0x08;                       /* ARP */
    out[13] = 0x06;
    a = out + 14;
    a[1] = 1;                             /* Ethernet */
    a[2] = 0x08;                          /* IPv4 */
    a[4] = 6;
    a[5] = 4;
    a[7] = 1;                             /* request */
    memcpy(a + 8, own, 6);
    a[14] = (uint8_t)(sender_ip >> 24); a[15] = (uint8_t)(sender_ip >> 16);
    a[16] = (uint8_t)(sender_ip >> 8); a[17] = (uint8_t)sender_ip;
    a[24] = (uint8_t)(target_ip >> 24); a[25] = (uint8_t)(target_ip >> 16);
    a[26] = (uint8_t)(target_ip >> 8); a[27] = (uint8_t)target_ip;
    return IWM_DATA_ARP_LEN;
}

uint16_t iwm_data_dhcp_discover_flags(const uint8_t own[6], uint32_t xid,
                                      uint16_t bootp_flags, uint8_t *out,
                                      uint16_t cap)
{
    uint16_t n = iwm_data_dhcp_discover(own, xid, out, cap);
    if (n) {
        out[IWM_DHCP_FLAGS_OFF] = (uint8_t)(bootp_flags >> 8);
        out[IWM_DHCP_FLAGS_OFF + 1U] = (uint8_t)bootp_flags;
    }
    return n;
}

uint16_t iwm_data_dhcp_discover(const uint8_t own[6], uint32_t xid,
                                uint8_t *out, uint16_t cap)
{
    uint8_t *ip, *udp, *bp, *o;
    uint32_t sum = 0;
    unsigned i;
    if (!own || !out || cap < IWM_DATA_DHCP_LEN)
        return 0;
    memset(out, 0, IWM_DATA_DHCP_LEN);
    memcpy(out, g_bcast, 6);
    memcpy(out + 6, own, 6);
    out[12] = 0x08;                       /* IPv4 */
    out[13] = 0x00;
    ip = out + 14;
    ip[0] = 0x45;
    put_be16(ip + 2, 328);                /* 20 + 8 + 300 */
    put_be16(ip + 4, (uint16_t)xid);
    ip[8] = 64;
    ip[9] = 17;                           /* UDP */
    memset(ip + 16, 0xff, 4);             /* 0.0.0.0 -> 255.255.255.255 */
    for (i = 0; i < 20U; i += 2U)
        sum += (uint32_t)((ip[i] << 8) | ip[i + 1]);
    while (sum >> 16)
        sum = (sum & 0xffffUL) + (sum >> 16);
    put_be16(ip + 10, (uint16_t)~sum);
    udp = ip + 20;
    put_be16(udp, 68);
    put_be16(udp + 2, 67);
    put_be16(udp + 4, 308);               /* checksum 0: none (RFC 768) */
    bp = udp + 8;
    bp[0] = 1;                            /* BOOTREQUEST */
    bp[1] = 1;                            /* Ethernet */
    bp[2] = 6;
    bp[4] = (uint8_t)(xid >> 24);
    bp[5] = (uint8_t)(xid >> 16);
    bp[6] = (uint8_t)(xid >> 8);
    bp[7] = (uint8_t)xid;
    bp[10] = 0x80;                        /* broadcast reply */
    memcpy(bp + 28, own, 6);              /* chaddr */
    o = bp + 236;
    o[0] = 99; o[1] = 130; o[2] = 83; o[3] = 99;     /* magic cookie */
    o[4] = 53; o[5] = 1; o[6] = 1;                   /* DHCPDISCOVER */
    o[7] = 55; o[8] = 3; o[9] = 1; o[10] = 3; o[11] = 6;
    o[12] = 255;
    return IWM_DATA_DHCP_LEN;
}
