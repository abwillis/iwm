/* SPDX-License-Identifier: GPL-2.0-only */
/* Data path: 802.3 <-> 802.11 conversion, DHCP probe, scan while connected. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "iwm_data.h"
#include "iwm_genmac.h"

static const uint8_t OWN[6] = { 0xd4, 0x3b, 0x04, 0xc3, 0x04, 0x74 };
static const uint8_t AP[6]  = { 0x80, 0xaf, 0x9f, 0x80, 0xf1, 0x8f };
static const uint8_t AP2[6] = { 0x80, 0xaf, 0x9f, 0x80, 0xf1, 0x90 };
static const uint8_t GW[6]  = { 0x80, 0xaf, 0x9f, 0x80, 0xf1, 0x80 };
static const uint8_t BC[6]  = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

/* RX MPDU payload: 48-byte descriptor (mpdu_len, mac_flags2, status CRC+
 * overrun OK) then the 802.11 frame. */
static uint32_t mk_rx(uint8_t *p, uint8_t fc0, uint8_t fc1, const uint8_t *a1,
                      const uint8_t *a2, const uint8_t *a3, int pad,
                      uint8_t qos0, const uint8_t *body, uint16_t blen)
{
    uint8_t *f = p + 48;
    uint32_t hdr = (fc0 & 0x80) ? 26U : 24U, n;
    memset(p, 0, 48 + 64);
    f[0] = fc0;
    f[1] = fc1;
    memcpy(f + 4, a1, 6);
    memcpy(f + 10, a2, 6);
    memcpy(f + 16, a3, 6);
    if (fc0 & 0x80)
        f[24] = qos0;
    n = hdr + (pad ? 2U : 0U);
    memcpy(f + n, body, blen);
    n += blen;
    p[0] = (uint8_t)n;
    p[1] = (uint8_t)(n >> 8);
    p[3] = (uint8_t)((hdr / 2U) | (pad ? IWM_RX_MPDU_MFLG2_PAD : 0U));
    p[12] = 0x03;
    return 48U + n + 4U;
}

static void rx_seq_time(uint8_t *p, uint16_t seq, uint8_t tid, uint32_t now)
{
    uint8_t *f = p + IWM_RX_MPDU_DESC_SIZE;
    f[22] = (uint8_t)(seq << 4);
    f[23] = (uint8_t)(seq >> 4);
    f[24] = tid;
    p[IWM_RX_MPDU_GP2_OFF] = (uint8_t)now;
    p[IWM_RX_MPDU_GP2_OFF + 1U] = (uint8_t)(now >> 8);
    p[IWM_RX_MPDU_GP2_OFF + 2U] = (uint8_t)(now >> 16);
    p[IWM_RX_MPDU_GP2_OFF + 3U] = (uint8_t)(now >> 24);
}

/* The DHCPDISCOVER Linux (dhcpcd) sent on LWGuest in the d26 capture, as an
 * Ethernet II frame; the network answered it.  xid 7965cca7, IP id ddd9,
 * IP checksum 9bcc, UDP checksum 243a.  Everything between the first 76 bytes
 * and the magic cookie at offset 278, and the 15 bytes after the options, is
 * zero in the capture, so only the two non-zero parts are listed. */
static const uint8_t linux_head[76] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xd4, 0x3b, 0x04, 0xc3, 0x04, 0x74,
    0x08, 0x00, 0x45, 0x00, 0x01, 0x48, 0xdd, 0xd9, 0x00, 0x00, 0x40, 0x11,
    0x9b, 0xcc, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x44,
    0x00, 0x43, 0x01, 0x34, 0x24, 0x3a, 0x01, 0x01, 0x06, 0x00, 0x79, 0x65,
    0xcc, 0xa7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xd4, 0x3b,
    0x04, 0xc3, 0x04, 0x74
};
static const uint8_t linux_opts[45] = {
    0x35, 0x01, 0x01, 0x37, 0x0b, 0x01, 0x79, 0x03, 0x06, 0x0c, 0x0f, 0x1a,
    0x1c, 0x21, 0x36, 0x77, 0x39, 0x02, 0x05, 0xc0, 0x3d, 0x13, 0xff, 0x04,
    0xc3, 0x04, 0x74, 0x00, 0x01, 0x00, 0x01, 0x32, 0x91, 0xe1, 0x1c, 0xd4,
    0x3b, 0x04, 0xc3, 0x04, 0x74, 0x91, 0x01, 0x01, 0xff
};
static uint8_t linux_discover[IWM_DATA_DHCP_LEN];

static void init_linux_discover(void)
{
    memset(linux_discover, 0, sizeof(linux_discover));
    memcpy(linux_discover, linux_head, sizeof(linux_head));
    linux_discover[278] = 0x63;                    /* DHCP magic cookie */
    linux_discover[279] = 0x82;
    linux_discover[280] = 0x53;
    linux_discover[281] = 0x63;
    memcpy(linux_discover + 282, linux_opts, sizeof(linux_opts));
}

/* The DHCPREQUEST Linux dhcpcd sent on fradypondfarms Guest (capture
 * out-frady-open, IP 192.168.10.21 requested, xid 698c0ee6, IP id 9ea9), which
 * the AP answered with an ACK 10 ms later, as an Ethernet II frame. */
static const uint8_t linux_request[342] = {
    0xff,0xff,0xff,0xff,0xff,0xff,0xd4,0x3b,0x04,0xc3,0x04,0x74,
    0x08,0x00,0x45,0x00,0x01,0x48,0x9e,0xa9,0x00,0x00,0x40,0x11,
    0xda,0xfc,0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff,0x00,0x44,
    0x00,0x43,0x01,0x34,0x2d,0xd8,0x01,0x01,0x06,0x00,0x69,0x8c,
    0x0e,0xe6,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xd4,0x3b,
    0x04,0xc3,0x04,0x74,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x63,0x82,0x53,0x63,0x35,0x01,0x03,0x32,0x04,0xc0,
    0xa8,0x0a,0x15,0x37,0x0b,0x01,0x79,0x03,0x06,0x0c,0x0f,0x1a,
    0x1c,0x21,0x36,0x77,0x39,0x02,0x05,0xc0,0x3d,0x13,0xff,0x04,
    0xc3,0x04,0x74,0x00,0x01,0x00,0x01,0x32,0x91,0xe1,0x1c,0xd4,
    0x3b,0x04,0xc3,0x04,0x74,0x91,0x01,0x01,0xff,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00
};
static const uint8_t linux_cid[19] = {
    0xff,0x04,0xc3,0x04,0x74,0x00,0x01,0x00,0x01,0x32,0x91,0xe1,0x1c,0xd4,0x3b,0x04,
    0xc3,0x04,0x74
};

int main(void)
{
    static uint8_t eth[1600], out[1600], p[2048], body[600];
    static uint8_t reorder[IWM_DATA_REORDER_BYTES];
    static struct iwm_data d;
    struct iwm_adapter a;
    static struct iwm_scan_cache cache;
    uint16_t n = 0, i;
    uint32_t len, sum;

    init_linux_discover();
    iwm_data_init(&d, NULL);
    /* not linked: nothing converts */
    assert(iwm_data_tx(&d, eth, 60) == IWM_EINVAL);   /* no transport */
    assert(iwm_data_rx(&d, p, 100, out, sizeof(out), &n) == IWM_ENOTSUP);
    iwm_data_link(&d, OWN, AP);
    assert(d.up && d.seq == 0);

    /* ---- TX conversion: IPv4 to the gateway */
    memcpy(eth, GW, 6);
    memcpy(eth + 6, OWN, 6);
    eth[12] = 0x08; eth[13] = 0x00;
    for (i = 0; i < 46; ++i)
        eth[14 + i] = (uint8_t)(0x40 + i);
    n = iwm_data_eth_to_80211(&d, eth, 60, out, sizeof(out));
    assert(n == 26U + 8U + 46U);
    assert(out[0] == 0x88 && out[1] == 0x01 && out[2] == 0 && out[3] == 0);
    assert(memcmp(out + 4, AP, 6) == 0 && memcmp(out + 10, OWN, 6) == 0 &&
           memcmp(out + 16, GW, 6) == 0);
    assert(out[22] == 0 && out[23] == 0 && out[24] == IWM_DATA_TID &&
           out[25] == 0);
    assert(memcmp(out + 26, "\xaa\xaa\x03\x00\x00\x00\x08\x00", 8) == 0);
    assert(out[34] == 0x40 && out[79] == 0x40 + 45);
    /* sequence field, IPX bridge tunnel, 802.3 length, bounds */
    d.seq = 0x123;
    eth[12] = 0x81; eth[13] = 0x37;
    n = iwm_data_eth_to_80211(&d, eth, 60, out, sizeof(out));
    assert(out[22] == 0x30 && out[23] == 0x12 && out[31] == 0xf8);
    eth[12] = 0x05; eth[13] = 0xdc;
    assert(iwm_data_eth_to_80211(&d, eth, 60, out, sizeof(out)) == 0);
    eth[12] = 0x08; eth[13] = 0x00;
    assert(iwm_data_eth_to_80211(&d, eth, 13, out, sizeof(out)) == 0);
    assert(iwm_data_eth_to_80211(&d, eth, 1515, out, sizeof(out)) == 0);
    assert(iwm_data_eth_to_80211(&d, eth, 60, out, 79) == 0);
    d.seq = 0;

    /* ---- RX: QoS data with firmware pad, unicast to us */
    memcpy(body, "\xaa\xaa\x03\x00\x00\x00\x08\x06", 8);
    for (i = 0; i < 28; ++i)
        body[8 + i] = (uint8_t)(0x10 + i);
    len = mk_rx(p, 0x88, 0x02, OWN, AP, GW, 1, 0, body, 36);
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_OK);
    assert(n == 14U + 28U && memcmp(out, OWN, 6) == 0 &&
           memcmp(out + 6, GW, 6) == 0 && out[12] == 0x08 && out[13] == 0x06 &&
           out[14] == 0x10 && out[41] == 0x10 + 27 && d.rx_ok == 1);
    /* non-QoS, no pad, broadcast */
    len = mk_rx(p, 0x08, 0x02, BC, AP, GW, 0, 0, body, 36);
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_OK);
    assert(memcmp(out, BC, 6) == 0 && n == 42U);
    /* d137: unicast data counted by descriptor rate (the first frame had
     * rate 0); broadcast not counted.  VHT NSS2 MCS 9, 160 MHz, SGI, LDPC. */
    assert(d.rx_rates.norate == 1U && d.rx_rates.ok[IWM_RH_VHT] == 0U);
    len = mk_rx(p, 0x88, 0x02, OWN, AP, GW, 1, 0, body, 36);
    p[IWM_RX_MPDU_RATE_OFF] = 0x19;
    p[IWM_RX_MPDU_RATE_OFF + 1U] = 0x38;
    p[IWM_RX_MPDU_RATE_OFF + 3U] = 0x0c;
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_OK);
    assert(d.rx_rates.ok[IWM_RH_VHT] == 1U && d.rx_rates.att[IWM_RH_VHT] == 1U &&
           d.rx_rates.bw[3] == 1U && d.rx_rates.nss[1] == 1U &&
           d.rx_rates.sgi == 1U && d.rx_rates.ldpc == 1U &&
           d.rx_rates.stbc == 0U && d.rx_rates.mcs[9] == 1U &&
           d.rx_rates.last == 0x0c003819UL && d.rx_rates.norate == 1U);
    d.rx_ok -= 1U;                       /* keep the counts below unchanged */
    d.rx_ucast -= 1U;
    /* drops */
    len = mk_rx(p, 0x88, 0x42, OWN, AP, GW, 1, 0, body, 36);      /* protected */
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_ENOTSUP &&
           d.rx_protected == 1);
    len = mk_rx(p, 0x88, 0x02, OWN, GW, GW, 1, 0, body, 36);      /* other TA */
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_ENOTSUP);
    len = mk_rx(p, 0x88, 0x01, OWN, AP, GW, 1, 0, body, 36);      /* ToDS */
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_ENOTSUP);
    len = mk_rx(p, 0x88, 0x02, GW, AP, GW, 1, 0, body, 36);       /* not us */
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_ENOTSUP &&
           d.rx_other_bss == 3);
    len = mk_rx(p, 0x88, 0x02, BC, AP, OWN, 1, 0, body, 36);      /* echo */
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_ENOTSUP &&
           d.rx_echo == 1);
    len = mk_rx(p, 0xc8, 0x02, OWN, AP, GW, 1, 0, body, 0);       /* QoS null */
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_ENOTSUP &&
           d.rx_null == 1);
    len = mk_rx(p, 0x88, 0x02, OWN, AP, GW, 1, 0x80, body, 36);   /* A-MSDU */
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_ENOTSUP &&
           d.rx_amsdu == 1);
    /* hardware-split subframe (w12: mac_flags2 0x6d, addr3 reversed, QoS
     * A-MSDU bit still set): accepted, SA is the un-reversed addr3 */
    {
        static const uint8_t SAR[6] = { 0x05, 0x04, 0x03, 0x02, 0x01, 0x00 };
        len = mk_rx(p, 0x88, 0x02, OWN, AP, SAR, 1, 0x80, body, 36);
        p[3] |= IWM_RX_MPDU_MFLG2_AMSDU;
        assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_OK);
        assert(n == 14U + 28U && memcmp(out, OWN, 6) == 0 &&
               out[6] == 0x00 && out[7] == 0x01 && out[11] == 0x05 &&
               d.rx_amsdu == 1);
        /* the reversed addr3 equal to our own address is still an echo */
        {
            uint8_t ownr[6];
            int k;
            for (k = 0; k < 6; ++k)
                ownr[k] = OWN[5 - k];
            len = mk_rx(p, 0x88, 0x02, BC, AP, ownr, 1, 0x80, body, 36);
            p[3] |= IWM_RX_MPDU_MFLG2_AMSDU;
            assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) ==
                   IWM_ENOTSUP && d.rx_echo == 2);
        }
    }
    len = mk_rx(p, 0x80, 0x00, BC, AP, AP, 0, 0, body, 36);       /* beacon */
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_ENOTSUP &&
           d.rx_not_data == 1);
    body[0] = 0x42;                                               /* non-SNAP */
    len = mk_rx(p, 0x88, 0x02, OWN, AP, GW, 1, 0, body, 36);
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_EFORMAT);
    body[0] = 0xaa;
    len = mk_rx(p, 0x88, 0x02, OWN, AP, GW, 1, 0, body, 36);
    p[12] = 0x02;                                                 /* CRC bad */
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_EIO);
    len = mk_rx(p, 0x88, 0x02, OWN, AP, GW, 1, 0, body, 36);
    assert(iwm_data_rx(&d, p, len, out, 30, &n) == IWM_EOVERFLOW);
    iwm_data_unlink(&d);
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_ENOTSUP);
    /* Delivered frames by address class; dropped frames are not counted. */
    assert(d.rx_ok == 3U && d.rx_ucast == 2U && d.rx_bcast == 1U &&
           d.rx_mcast == 0U);
    iwm_data_link(&d, OWN, AP);
    {
        static const uint8_t mc[6] = { 0x01, 0x00, 0x5e, 0x00, 0x00, 0x01 };
        len = mk_rx(p, 0x88, 0x02, mc, AP, GW, 1, 0, body, 36);
        assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_OK);
        assert(d.rx_ok == 4U && d.rx_ucast == 2U && d.rx_bcast == 1U &&
               d.rx_mcast == 1U);
    }
    iwm_data_unlink(&d);

    /* ---- QoS data with an HT Control field (Order bit set): the header is
     * 30 bytes, plus the firmware's 2-byte pad when mac_flags2 says so. */
    iwm_data_link(&d, OWN, AP);
    {
        static uint8_t hb[48];
        unsigned k;
        memcpy(hb, "\x11\x22\x33\x44", 4);                      /* HT Control */
        memcpy(hb + 4, "\xaa\xaa\x03\x00\x00\x00\x08\x06", 8);
        for (k = 0; k < 28U; ++k)
            hb[12 + k] = (uint8_t)(0x10 + k);
        len = mk_rx(p, 0x88, 0x82, OWN, AP, GW, 0, 0, hb, 40);
        assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_OK);
        assert(n == 14U + 28U && out[12] == 0x08 && out[13] == 0x06 &&
               out[14] == 0x10 && out[41] == 0x10 + 27);
        memcpy(hb, "\x11\x22\x33\x44\x00\x00", 6);               /* HTC, pad */
        memcpy(hb + 6, "\xaa\xaa\x03\x00\x00\x00\x08\x06", 8);
        for (k = 0; k < 28U; ++k)
            hb[14 + k] = (uint8_t)(0x10 + k);
        len = mk_rx(p, 0x88, 0x82, OWN, AP, GW, 0, 0, hb, 42);
        p[3] = (uint8_t)(p[3] | IWM_RX_MPDU_MFLG2_PAD);
        assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_OK);
        assert(n == 14U + 28U && out[12] == 0x08 && out[14] == 0x10);
        /* Order bit on a non-QoS frame is not an HT Control field. */
        len = mk_rx(p, 0x08, 0x82, OWN, AP, GW, 0, 0, body, 36);
        assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_OK);
        assert(n == 14U + 28U);
    }
    iwm_data_unlink(&d);

    /* ---- d87 receive reorder: hold an out-of-order MPDU, release it behind
     * the missing sequence, suppress duplicates/old frames, and expire a gap
     * after 100 ms.  TID 0 and TID 5 can be active together. */
    iwm_data_link(&d, OWN, AP);
    assert(iwm_data_reorder_bind(&d, reorder, sizeof(reorder)) == IWM_OK);
    assert(iwm_data_ba_start(&d, 0, 10, 4) == IWM_OK);
    memcpy(body, "\xaa\xaa\x03\x00\x00\x00\x08\x06", 8);
    memset(body + 8, 0x11, 28);
    len = mk_rx(p, 0x88, 0x02, OWN, AP, GW, 1, 0, body, 36);
    rx_seq_time(p, 11, 0, 1000);
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_EBUSY);
    memset(body + 8, 0x10, 28);
    len = mk_rx(p, 0x88, 0x02, OWN, AP, GW, 1, 0, body, 36);
    rx_seq_time(p, 10, 0, 1100);
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_OK &&
           out[14] == 0x10);
    assert(iwm_data_reorder_next(&d, out, sizeof(out), &n) == IWM_OK &&
           out[14] == 0x11);
    assert(iwm_data_reorder_next(&d, out, sizeof(out), &n) == IWM_ENODEV);

    /* Duplicate while buffered, then the missing sequence releases both. */
    memset(body + 8, 0x13, 28);
    len = mk_rx(p, 0x88, 0x02, OWN, AP, GW, 1, 0, body, 36);
    rx_seq_time(p, 13, 0, 1200);
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_EBUSY);
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_EBUSY &&
           d.reorder_duplicate == 1);
    memset(body + 8, 0x12, 28);
    len = mk_rx(p, 0x88, 0x02, OWN, AP, GW, 1, 0, body, 36);
    rx_seq_time(p, 12, 0, 1300);
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_OK &&
           out[14] == 0x12);
    assert(iwm_data_reorder_next(&d, out, sizeof(out), &n) == IWM_OK &&
           out[14] == 0x13);

    /* A TID 5 gap expires when a later MPDU (a beacon here) advances device
     * time; the released data is obtained with reorder_next(). */
    assert(iwm_data_ba_start(&d, 5, 20, 4) == IWM_OK);
    memset(body + 8, 0x21, 28);
    len = mk_rx(p, 0x88, 0x02, OWN, AP, GW, 1, 5, body, 36);
    rx_seq_time(p, 21, 5, 2000);
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_EBUSY);
    len = mk_rx(p, 0x80, 0x00, BC, AP, AP, 0, 0, body, 0);
    rx_seq_time(p, 0, 0, 2000 + IWM_DATA_REORDER_TIMEOUT_US + 1U);
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_ENOTSUP);
    assert(iwm_data_reorder_next(&d, out, sizeof(out), &n) == IWM_OK &&
           out[14] == 0x21 && d.reorder_timeout == 1);
    /* 12-bit sequence wrap: 0 follows 4095. */
    assert(iwm_data_ba_start(&d, 0, 4095, 4) == IWM_OK);
    memset(body + 8, 0x00, 28);
    len = mk_rx(p, 0x88, 0x02, OWN, AP, GW, 1, 0, body, 36);
    rx_seq_time(p, 0, 0, 3000);
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_EBUSY);
    memset(body + 8, 0xff, 28);
    len = mk_rx(p, 0x88, 0x02, OWN, AP, GW, 1, 0, body, 36);
    rx_seq_time(p, 4095, 0, 3100);
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_OK &&
           out[14] == 0xff);
    assert(iwm_data_reorder_next(&d, out, sizeof(out), &n) == IWM_OK &&
           out[14] == 0x00);
    /* d97: head is 1.  SN 4000 is behind it: with Retry (fc 0x0a) counted as
     * an AP retransmission, without Retry as a first transmission. */
    {
        uint32_t o = d.reorder_old, r = d.reorder_old_retry;
        uint8_t k = d.reorder_old_n;
        len = mk_rx(p, 0x88, 0x0a, OWN, AP, GW, 1, 0, body, 36);
        rx_seq_time(p, 4000, 0, 3200);
        assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_EBUSY);
        len = mk_rx(p, 0x88, 0x02, OWN, AP, GW, 1, 0, body, 36);
        rx_seq_time(p, 4001, 0, 3300);
        assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_EBUSY);
        assert(d.reorder_old == o + 2U && d.reorder_old_retry == r + 1U);
        if (k < 7U)
            assert(d.reorder_old_seq[k] == 4000 && d.reorder_old_head[k] == 1 &&
                   (d.reorder_old_flag[k] & 1U) &&
                   d.reorder_old_seq[k + 1] == 4001 &&
                   !(d.reorder_old_flag[k + 1] & 1U));
    }
    /* d140: four sessions; with all in use, the idlest one (start or last
     * frame longest before rx_now) may be given up.  check1.log: TID 5 and
     * 0 held both d139 slots while TID 1 carried the download. */
#if IWM_DATA_BA_SESSIONS >= 4
    {
        uint8_t t = 0xff;
        assert(d.reorder_n == IWM_DATA_BA_SESSIONS);
        iwm_data_ba_stop(&d, 0);
        iwm_data_ba_stop(&d, 5);
        assert(iwm_data_ba_idlest(&d, 0, &t) == IWM_ENODEV);
        /* TID 5 and 0 start at device time 10000, TID 2 and 3 at 20000 */
        len = mk_rx(p, 0x88, 0x02, OWN, AP, GW, 1, 6, body, 36);
        rx_seq_time(p, 1, 6, 10000);
        (void)iwm_data_rx(&d, p, len, out, sizeof(out), &n);
        assert(d.rx_now == 10000UL);
        assert(iwm_data_ba_start(&d, 5, 100, 64) == IWM_OK &&
               iwm_data_ba_start(&d, 0, 100, 64) == IWM_OK);
        rx_seq_time(p, 2, 6, 20000);
        (void)iwm_data_rx(&d, p, len, out, sizeof(out), &n);
        assert(iwm_data_ba_start(&d, 2, 100, 64) == IWM_OK &&
               iwm_data_ba_start(&d, 3, 100, 64) == IWM_OK);
        assert(iwm_data_ba_start(&d, 1, 100, 64) == IWM_EBUSY);
        /* TID 5 gets a frame at 30000: TID 0 (since 10000) is idlest */
        len = mk_rx(p, 0x88, 0x02, OWN, AP, GW, 1, 5, body, 36);
        rx_seq_time(p, 100, 5, 30000);
        (void)iwm_data_rx(&d, p, len, out, sizeof(out), &n);
        while (iwm_data_reorder_next(&d, out, sizeof(out), &n) == IWM_OK)
            ;
        assert(iwm_data_ba_idlest(&d, 20001UL, &t) == IWM_EBUSY);
        assert(iwm_data_ba_idlest(&d, 20000UL, &t) == IWM_OK && t == 0);
        iwm_data_ba_stop(&d, t);
        assert(iwm_data_ba_start(&d, 1, 100, 64) == IWM_OK);
        assert(d.reorder[0].frames == 1U && d.reorder[0].tid == 5);
        iwm_data_ba_stop(&d, 1);
        iwm_data_ba_stop(&d, 2);
        iwm_data_ba_stop(&d, 3);
        iwm_data_ba_stop(&d, 5);
        /* storage for two sessions binds as two (d140 fallback) */
        assert(iwm_data_reorder_bind(&d, reorder,
                   IWM_DATA_REORDER_BYTES_N(2U)) == IWM_OK &&
               d.reorder_n == 2U);
        assert(iwm_data_ba_start(&d, 0, 1, 64) == IWM_OK &&
               iwm_data_ba_start(&d, 5, 1, 64) == IWM_OK &&
               iwm_data_ba_start(&d, 1, 1, 64) == IWM_EBUSY);
        iwm_data_ba_stop(&d, 0);
        iwm_data_ba_stop(&d, 5);
        assert(iwm_data_reorder_bind(&d, reorder,
                   IWM_DATA_REORDER_BYTES_N(1U) - 1U) == IWM_EINVAL);
        assert(iwm_data_reorder_bind(&d, reorder, sizeof(reorder)) == IWM_OK);
        /* the head the next test expects */
        assert(iwm_data_ba_start(&d, 0, 1, 4) == IWM_OK);
    }
#endif
    /* d98: hardware-split A-MSDU subframes share one SN (O1b: 17615 "old"
     * drops at head-1 with the A-MSDU bit).  Subframes 1.. follow subframe
     * 0; a resent SN and a repeated index are still dropped. */
    {
        uint32_t sub0 = d.rx_amsdu_sub, old0;
        iwm_data_ba_stop(&d, 0);
        assert(iwm_data_ba_start(&d, 0, 100, 64) == IWM_OK);
#define AMSDU_RX(sn, idx, fc1, mark)                                      \
        do {                                                              \
            memset(body + 8, (mark), 28);                                 \
            len = mk_rx(p, 0x88, (fc1), OWN, AP, GW, 1, 0x80, body, 36);  \
            p[3] |= IWM_RX_MPDU_MFLG2_AMSDU;                              \
            p[IWM_RX_MPDU_AMSDU_INFO_OFF] = (uint8_t)(idx);               \
            rx_seq_time(p, (sn), 0, 4000);                                \
            p[IWM_RX_MPDU_DESC_SIZE + 24] = 0x80;                         \
        } while (0)
        AMSDU_RX(100, 0, 0x02, 0x40);
        assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_OK &&
               out[14] == 0x40);
        old0 = d.reorder_old;
        AMSDU_RX(100, 1, 0x02, 0x41);
        assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_OK &&
               out[14] == 0x41);
        AMSDU_RX(100, 0x82, 0x02, 0x42);  /* index 2, last */
        assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_OK &&
               out[14] == 0x42 && d.rx_amsdu_sub == sub0 + 2U &&
               d.reorder_old == old0);
        AMSDU_RX(100, 2, 0x0a, 0x43);     /* same index again: dropped */
        assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_EBUSY &&
               d.reorder_old == old0 + 1U);
        AMSDU_RX(101, 0, 0x02, 0x50);
        assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_OK);
        AMSDU_RX(100, 0, 0x0a, 0x44);     /* SN 100 resent: dropped... */
        assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_EBUSY);
        AMSDU_RX(100, 1, 0x0a, 0x45);     /* ...with its subframes */
        assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_EBUSY &&
               d.reorder_old == old0 + 3U && d.rx_amsdu_sub == sub0 + 2U);
        /* SN 103 waits for 102; its second subframe goes up at once, then
         * 102 releases 102 and 103. */
        AMSDU_RX(103, 0, 0x02, 0x60);
        assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_EBUSY);
        AMSDU_RX(103, 1, 0x02, 0x61);
        assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_OK &&
               out[14] == 0x61 && d.rx_amsdu_sub == sub0 + 3U);
        AMSDU_RX(102, 0, 0x02, 0x55);
        assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_OK &&
               out[14] == 0x55);
        assert(iwm_data_reorder_next(&d, out, sizeof(out), &n) == IWM_OK &&
               out[14] == 0x60);
        assert(iwm_data_reorder_next(&d, out, sizeof(out), &n) == IWM_ENODEV);
        /* a plain MPDU between subframes closes the SN */
        AMSDU_RX(104, 0, 0x02, 0x70);
        assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_OK);
        memset(body + 8, 0x71, 28);
        len = mk_rx(p, 0x88, 0x02, OWN, AP, GW, 1, 0, body, 36);
        rx_seq_time(p, 105, 0, 4000);
        assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_OK);
        AMSDU_RX(104, 1, 0x02, 0x72);
        assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_EBUSY);
#undef AMSDU_RX
    }
    iwm_data_ba_stop(&d, 0);
    iwm_data_ba_stop(&d, 5);
    iwm_data_unlink(&d);

    /* Roam/reassociation state: a new BSSID starts a fresh sequence space,
     * drops the old PTK and every reorder agreement, and closes the secure
     * port until the new association marks it secure and installs its key. */
    {
        static const uint8_t key[16] = { 1, 2, 3, 4, 5, 6, 7, 8,
                                         9, 10, 11, 12, 13, 14, 15, 16 };
        iwm_data_link(&d, OWN, AP);
        iwm_data_set_secure(&d, 1);
        assert(iwm_data_set_ptk(&d, key, 0) == IWM_OK);
        /* d120: a PN block for protected management frames: 1..4096, data
         * frames continue at 4097; a block across the 32-bit boundary. */
        {
            uint8_t pn[6];
            assert(iwm_data_reserve_pn(&d, 0, pn) == IWM_EINVAL);
            assert(iwm_data_reserve_pn(&d, 4096, pn) == IWM_OK &&
                   pn[0] == 1 && pn[1] == 0 && pn[2] == 0 && pn[3] == 0 &&
                   pn[4] == 0 && pn[5] == 0 && d.ptk_pn_lo == 4096UL &&
                   d.ptk_pn_hi == 0);
            d.ptk_pn_lo = 0xfffffff0UL;
            assert(iwm_data_reserve_pn(&d, 0x20, pn) == IWM_OK &&
                   pn[0] == 0xf1 && pn[3] == 0xff && pn[4] == 0 &&
                   d.ptk_pn_lo == 0x10UL && d.ptk_pn_hi == 1);
            d.ptk_pn_lo = 0xffffffffUL;
            assert(iwm_data_reserve_pn(&d, 1, pn) == IWM_OK &&
                   pn[0] == 0 && pn[3] == 0 && pn[4] == 2 &&
                   d.ptk_pn_lo == 0 && d.ptk_pn_hi == 2);
            d.ptk_pn_hi = 0xffff;
            d.ptk_pn_lo = 0xfffffff0UL;
            assert(iwm_data_reserve_pn(&d, 0x20, pn) == IWM_ERANGE &&
                   d.ptk_pn_lo == 0xfffffff0UL);
            d.ptk_pn_hi = 0;
            d.ptk_pn_lo = 0;
        }
        d.seq = 77;
        assert(iwm_data_ba_start(&d, 0, 50, 64) == IWM_OK &&
               d.reorder[0].active);
        iwm_data_link(&d, OWN, AP2);
        assert(d.up && !d.secure && !d.ptk_valid && d.seq == 0 &&
               memcmp(d.bssid, AP2, 6) == 0 && !d.reorder[0].active &&
               !d.reorder[1].active);
        iwm_data_unlink(&d);
    }

    /* ---- DHCPDISCOVER */
    n = iwm_data_dhcp_discover(OWN, 0x12345678UL, out, sizeof(out));
    assert(n == IWM_DATA_DHCP_LEN && memcmp(out, BC, 6) == 0 &&
           memcmp(out + 6, OWN, 6) == 0 && out[12] == 0x08 && out[13] == 0);
    for (sum = 0, i = 0; i < 20; i += 2)
        sum += (uint32_t)((out[14 + i] << 8) | out[15 + i]);
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    assert(sum == 0xffff);                               /* header checksum */
    assert(out[14 + 9] == 17 && out[34] == 0 && out[35] == 68 &&
           out[36] == 0 && out[37] == 67);
    assert(out[42] == 1 && out[46] == 0x12 && out[49] == 0x78 && out[52] == 0x80);
    assert(memcmp(out + 70, OWN, 6) == 0);
    assert(memcmp(out + 278, "\x63\x82\x53\x63\x35\x01\x01", 7) == 0);
    /* Unicast-reply variant: identical except for the BOOTP flags. */
    {
        static uint8_t uni[IWM_DATA_DHCP_LEN];
        assert(iwm_data_dhcp_discover_flags(OWN, 0x12345678UL, 0, uni,
                                            sizeof(uni)) == IWM_DATA_DHCP_LEN);
        assert(uni[52] == 0 && uni[53] == 0 && out[52] == 0x80 && out[53] == 0);
        out[52] = 0;
        assert(memcmp(uni, out, IWM_DATA_DHCP_LEN) == 0);
        assert(iwm_data_dhcp_discover_flags(OWN, 0x12345678UL, IWM_DHCP_BROADCAST,
                                            uni, sizeof(uni)) == IWM_DATA_DHCP_LEN);
        assert(uni[52] == 0x80 && uni[53] == 0);
        assert(iwm_data_dhcp_discover_flags(OWN, 1, 0, uni, 341) == 0);
    }
    assert(iwm_data_dhcp_discover(OWN, 1, out, 341) == 0);

    /* Linux-identical DISCOVER: the builder reproduces the captured frame
     * byte for byte, including IP and UDP checksums. */
    {
        static uint8_t lx[IWM_DATA_DHCP_LEN];
        static const uint8_t own_lx[6] = { 0xd4, 0x3b, 0x04, 0xc3, 0x04, 0x74 };
        assert(iwm_data_dhcp_build(own_lx, 0x7965cca7UL, 0xddd9, 0, linux_opts,
                                   sizeof(linux_opts), lx, sizeof(lx)) ==
               IWM_DATA_DHCP_LEN);
        assert(memcmp(lx, linux_discover, IWM_DATA_DHCP_LEN) == 0);
        assert(lx[14 + 10] == 0x9b && lx[14 + 11] == 0xcc);     /* IP */
        assert(lx[14 + 26] == 0x24 && lx[14 + 27] == 0x3a);     /* UDP */
        assert(iwm_data_dhcp_build(own_lx, 1, 1, 0, linux_opts, 61, lx,
                                   sizeof(lx)) == 0);            /* too long */
        assert(iwm_data_dhcp_build(own_lx, 1, 1, 0, NULL, 4, lx, sizeof(lx)) == 0);
        assert(iwm_data_dhcp_build(own_lx, 1, 1, 0, linux_opts,
                                   sizeof(linux_opts), lx, 341) == 0);
        /* Default option block: same layout, own MAC as client identifier,
         * valid checksums, requested flags. */
        assert(iwm_data_dhcp_discover_full(own_lx, 0x49570005UL, 0, lx,
                                           sizeof(lx)) == IWM_DATA_DHCP_LEN);
        assert(lx[14 + 4] == 0x00 && lx[14 + 5] == 0x05);          /* IP id */
        assert(memcmp(lx + 14 + 20 + 8 + 28, own_lx, 6) == 0);
        assert(memcmp(lx + 42 + 236 + 4, "\x35\x01\x01\x37\x0b", 5) == 0);
        {
            const uint8_t *o = lx + 42 + 236 + 4;
            assert(o[3 + 13] == 57 && o[3 + 13 + 2] == 0x05 && o[3 + 13 + 3] == 0xc0);
            assert(o[3 + 13 + 4] == 61 && o[3 + 13 + 5] == 7 && o[3 + 13 + 6] == 1 &&
                   memcmp(o + 3 + 13 + 7, own_lx, 6) == 0 && o[3 + 13 + 13] == 255);
        }
        for (sum = 0, i = 0; i < 20; i += 2)
            sum += (uint32_t)((lx[14 + i] << 8) | lx[15 + i]);
        while (sum >> 16)
            sum = (sum & 0xffff) + (sum >> 16);
        assert(sum == 0xffff);                                   /* IP header */
        /* UDP: pseudo header + UDP header + data folds to all ones. */
        sum = 0;
        for (i = 0; i < 8; i += 2)
            sum += (uint32_t)((lx[14 + 12 + i] << 8) | lx[14 + 13 + i]);
        sum += 17U + 308U;
        for (i = 0; i < 308; i += 2)
            sum += (uint32_t)((lx[34 + i] << 8) | lx[35 + i]);
        while (sum >> 16)
            sum = (sum & 0xffff) + (sum >> 16);
        assert(sum == 0xffff);
        assert(iwm_data_dhcp_discover_full(own_lx, 1, IWM_DHCP_BROADCAST, lx,
                                           sizeof(lx)) == IWM_DATA_DHCP_LEN &&
               lx[52] == 0x80);
        assert(iwm_data_dhcp_discover_full(NULL, 1, 0, lx, sizeof(lx)) == 0);
    }

    /* ---- GenMAC: scan request while connected keeps cache and state */
    iwm_adapter_init(&a, NULL, NULL);
    iwm_genmac_bind_scan_cache(&a, &cache);
    a.firmware.state = IWM_FW_RUNNING;
    cache.count = 3;
    iwm_genmac_link_up(&a, AP, -30);
    /* d118: LINKSTATUS carries both the SSIDCONNECT bit (0x1) and the XWLAN
     * bit (0x2) while associated, neither after link down (checked below). */
    {
        struct iwm_oid_request r;
        uint32_t v = 0;
        memset(&r, 0, sizeof(r));
        r.oid = OID_PRIVATE_WRAPPER_LINKSTATUS;
        r.data = &v;
        r.data_length = 4;
        assert(iwm_genmac_oid_get(&a, &r) == IWM_OK && r.bytes_done == 4);
        assert((v & IWM_LINKSTATUS_CONNECTED) &&
               (v & IWM_LINKSTATUS_80211_CONNECTED));
    }
    {
        struct iwm_oid_request r;
        uint32_t v = 0, gen = a.status_generation;
        memset(&r, 0, sizeof(r));
        r.oid = OID_802_11_BSSID_LIST_SCAN;
        r.data = &v;
        r.data_length = 4;
        assert(iwm_genmac_oid_set(&a, &r) == IWM_OK);
        assert(cache.count == 3 && a.state == IWM_ADAPTER_ASSOCIATED &&
               a.status_generation == gen + 1);
        iwm_genmac_scan_complete(&a, IWM_OK);
        assert(a.state == IWM_ADAPTER_ASSOCIATED);
        iwm_genmac_scan_complete(&a, IWM_ETIMEDOUT);
        assert(a.state == IWM_ADAPTER_ASSOCIATED);
        iwm_genmac_link_down(&a);
        {
            struct iwm_oid_request g;
            uint32_t ls = 0xffffffffUL;
            memset(&g, 0, sizeof(g));
            g.oid = OID_PRIVATE_WRAPPER_LINKSTATUS;
            g.data = &ls;
            g.data_length = 4;
            assert(iwm_genmac_oid_get(&a, &g) == IWM_OK && ls == 0);
        }
        assert(iwm_genmac_oid_set(&a, &r) == IWM_OK);
        assert(cache.count == 0 && a.state == IWM_ADAPTER_SCANNING);
        iwm_genmac_scan_complete(&a, IWM_OK);
        assert(a.state == IWM_ADAPTER_READY);
    }

    /* ---- frames of the data-path experiments, against the Linux capture */
    {
        static uint8_t fr[IWM_DATA_DHCP_LEN];
        static const uint8_t own[6] = { 0xd4, 0x3b, 0x04, 0xc3, 0x04, 0x74 };
        static const uint8_t arp_gw[42] = {
            0xff,0xff,0xff,0xff,0xff,0xff,0xd4,0x3b,0x04,0xc3,0x04,0x74,0x08,0x06,
            0x00,0x01,0x08,0x00,0x06,0x04,0x00,0x01,0xd4,0x3b,0x04,0xc3,0x04,0x74,
            0xc0,0xa8,0x0a,0x15,0x00,0x00,0x00,0x00,0x00,0x00,0xc0,0xa8,0x0a,0x01
        };
        uint8_t discover[IWM_DATA_DHCP_LEN];
        assert(iwm_data_dhcp_request_reboot(own, 0x698c0ee6UL, 0x9ea9U,
                   0xc0a80a15UL, linux_cid, sizeof(linux_cid), fr, sizeof(fr)) ==
               IWM_DATA_DHCP_LEN);
        assert(memcmp(fr, linux_request, sizeof(linux_request)) == 0);
        assert(iwm_data_arp_request(own, 0xc0a80a15UL, 0xc0a80a01UL, fr,
                                    sizeof(fr)) == IWM_DATA_ARP_LEN);
        assert(memcmp(fr, arp_gw, sizeof(arp_gw)) == 0);
        assert(iwm_data_arp_request(own, 0, 0xc0a80a15UL, fr, sizeof(fr)) ==
                   IWM_DATA_ARP_LEN && fr[28] == 0 && fr[41] == 0x15);
        /* the DISCOVER carries option 53 = 1, the client id, no option 50 */
        assert(iwm_data_dhcp_discover_cid(own, 0x49570001UL, 0x0001U, 0,
                   linux_cid, sizeof(linux_cid), discover, sizeof(discover)) ==
               IWM_DATA_DHCP_LEN);
        {
            uint16_t i, found53 = 0, found50 = 0, found61 = 0;
            /* options start after the cookie at BOOTP offset 236+4: 14+20+8+240 */
            for (i = 14U + 20U + 8U + 240U; i + 1U < IWM_DATA_DHCP_LEN &&
                 discover[i] != 255U; i = (uint16_t)(i + 2U + discover[i + 1U])) {
                if (discover[i] == 53U)
                    found53 = discover[i + 2U];
                if (discover[i] == 50U)
                    found50 = 1;
                if (discover[i] == 61U)
                    found61 = discover[i + 1U];
            }
            assert(found53 == 1 && found50 == 0 && found61 == 19);
        }
        assert(iwm_data_dhcp_request_reboot(own, 1, 1, 1, linux_cid, 20, fr,
                                            sizeof(fr)) == 0);
        assert(iwm_data_arp_request(own, 1, 2, fr, 41) == 0);
    }

    iwm_data_link(&d, OWN, AP);              /* fresh: no BA, no keys */
    d.rx_dup = 0;
    memcpy(body, "\xaa\xaa\x03\x00\x00\x00\x08\x06", 8);
    /* d112: duplicate detection.  Retry + the same sequence control as the
     * last unicast frame of the TID: dropped; a new SN with Retry, or the
     * same SN on another TID, passes. */
    len = mk_rx(p, 0x88, 0x02, OWN, AP, GW, 1, 0, body, 36);
    rx_seq_time(p, 0x10, 0, 0);
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_OK);
    len = mk_rx(p, 0x88, 0x0a, OWN, AP, GW, 1, 0, body, 36);      /* Retry */
    rx_seq_time(p, 0x10, 0, 0);
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_EBUSY &&
           d.rx_dup == 1);
    len = mk_rx(p, 0x88, 0x0a, OWN, AP, GW, 1, 0, body, 36);
    rx_seq_time(p, 0x10, 5, 0);                                   /* TID 5 */
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_OK);
    len = mk_rx(p, 0x88, 0x0a, OWN, AP, GW, 1, 0, body, 36);
    rx_seq_time(p, 0x11, 0, 0);                                   /* new SN */
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_OK &&
           d.rx_dup == 1);
    len = mk_rx(p, 0x08, 0x02, OWN, AP, GW, 0, 0, body, 36);      /* non-QoS */
    p[48 + 22] = 0x30;
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_OK);
    p[48 + 1] = 0x0a;
    assert(iwm_data_rx(&d, p, len, out, sizeof(out), &n) == IWM_EBUSY &&
           d.rx_dup == 2);
    puts("data path tests passed");
    return 0;
}
