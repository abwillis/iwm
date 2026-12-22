/* SPDX-License-Identifier: GPL-2.0-only */
/* IWM_ASSOC_LINUX_REQ: the 5 GHz association request against the 262-byte
 * request Linux 7.3.8 sent on this 9560 to fradypondfarms (WPA2-PSK, 5 GHz
 * channel 40, capture out-assoc).  Build and run (CORE and OS2HOST are the
 * Makefile variables of those names):
 *   cc -O2 -std=c99 -Wall -Wextra -Iinclude -Itests -DIWM_ASSOC_LINUX_REQ=15
 *      -o test_assoc_linux tests/test_assoc_linux.c $(CORE) $(OS2HOST)
 * 15 = all groups: the frame equals Linux's byte for byte.  1, 2, 4, 8 and
 * sums of them check the groups one by one; 0 checks the default request. */
#include "assert.h"
#include "stdio.h"
#include "string.h"
#include "iwm_assoc.h"

#ifndef IWM_ASSOC_LINUX_REQ
#error build with -DIWM_ASSOC_LINUX_REQ=n
#endif

static const uint8_t OWN[6] = { 0xd4, 0x3b, 0x04, 0xc3, 0x04, 0x74 };
static const uint8_t AP[6]  = { 0x80, 0xaf, 0x9f, 0x80, 0xf1, 0x87 };

/* the whole Linux frame, 262 bytes (bytes 2-3 are the duration the firmware
 * fills) */
static const char LINUX_HEX[] =
    "00003c0080af9f80f187d43b04c3047480af9f80f187100011110a00000e6672"
    "616479706f6e646661726d7301080c1218243048606c21020016244a24012801"
    "2c013001340138013c014001440148014c015001540158015c01600164016801"
    "6c017001740178017c018001840188018c019001950199019d01a101a501a901"
    "ad01b101b50130140100000fac040100000fac040100000fac020c002d1ae719"
    "17ffff00000000000000002c0101000000000000000000007f0a0400ca020140"
    "40c00121bf0cf6018003faff0000faff0020460571000000003b168151535473"
    "7475767778797a7b7c7d7e7f8081008280f4020180dd070050f202000100dd06"
    "506f9a230104";

struct mock { uint8_t last[IWM_ASSOC_FRAME_MAX]; uint16_t len; unsigned txs; };

static int m_prepare(void *c, const struct iwm_scan_result *b)
{ (void)c; (void)b; return IWM_OK; }
static int m_tx(void *c, const uint8_t *f, uint16_t n)
{
    struct mock *m = (struct mock *)c;
    memcpy(m->last, f, n);
    m->len = n;
    ++m->txs;
    return IWM_OK;
}
static void m_up(void *c, uint16_t aid) { (void)c; (void)aid; }
static void m_down(void *c) { (void)c; }
static const struct iwm_assoc_ops ops = { m_prepare, m_tx, m_up, m_down };

static unsigned unhex(const char *s, uint8_t *out)
{
    unsigned n = 0;
    for (; s[0] && s[1]; s += 2, ++n) {
        unsigned v;
        sscanf(s, "%2x", &v);
        out[n] = (uint8_t)v;
    }
    return n;
}

static struct iwm_scan_result ap_bss(void)
{
    /* the AP's rates 6* 9 12* 18 24* 36 48 54, capability 0x1111, HT, VHT, WMM */
    static const uint8_t rates[8] = { 0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c };
    struct iwm_scan_result r;
    memset(&r, 0, sizeof(r));
    memcpy(r.bssid, AP, 6);
    r.ssid_length = 14;
    memcpy(r.ssid, "fradypondfarms", 14);
    r.rssi_dbm = -30;
    r.privacy = 1;
    r.infrastructure_mode = IWM_INFRASTRUCTURE_BSS;
    r.network_type = IWM_NETWORK_TYPE_OFDM5;
    r.ds_config_khz = 5200000UL;
    r.ie_length = 12;
    r.ies[10] = 0x11;
    r.ies[11] = 0x11;
    r.ht = 1;
    r.vht = 1;
    r.wmm = 1;
    memcpy(r.rates, rates, sizeof(rates));
    return r;
}

/* RSN element as Linux sent it (capabilities 0x000c) */
static const uint8_t RSN[22] = {
    0x30, 0x14, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f,
    0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, 0x0c, 0x00
};

static uint16_t request(struct iwm_assoc *as, struct mock *m,
                        struct iwm_adapter *a, struct iwm_scan_result bss)
{
    iwm_adapter_init(a, NULL, NULL);
    assert(iwm_adapter_set_mac(a, OWN) == IWM_OK);
    memset(m, 0, sizeof(*m));
    iwm_assoc_init(as, a, &ops, m);
    as->ht = 1;
    iwm_assoc_set_security(as, RSN, sizeof(RSN));
    assert(iwm_assoc_start(as, &bss, (const uint8_t *)"fradypondfarms", 14, 0) ==
           IWM_OK);
    return iwm_assoc_build_assoc_req(as);
}

int main(void)
{
    static uint8_t want[400];
    struct iwm_adapter a;
    struct iwm_assoc as;
    static struct mock m;
    unsigned wl = unhex(LINUX_HEX, want);
    uint16_t l;
    unsigned i;
    assert(wl == 262U);
    /* Linux's RSN extension element (id 244, 4 bytes, from wpa_supplicant) is
     * part of the WPA setup, not of this switch: leave it out of the expected
     * frame (it follows the supported operating classes). */
    for (i = 28; i + 1U < wl; i += 2U + want[i + 1U]) {
        if (want[i] == 244U) {
            unsigned cut = 2U + want[i + 1U];
            memmove(want + i, want + i + cut, wl - i - cut);
            wl -= cut;
            break;
        }
    }
    assert(wl == 258U);
    l = request(&as, &m, &a, ap_bss());
    assert(l == as.frame_len && l <= IWM_ASSOC_FRAME_MAX);

#if IWM_ASSOC_LINUX_REQ == 15
    /* every group on: the frame is Linux's, byte for byte, except the
     * duration (the firmware fills it) */
    assert(l == wl);
    for (i = 0; i < l; ++i) {
        if (i == 2U || i == 3U)
            continue;
        if (as.frame[i] != want[i]) {
            printf("first difference at byte %u: have %02x want %02x\n", i,
                   as.frame[i], want[i]);
            assert(0);
        }
    }
#else
    /* one or a few groups: those elements are present, the others are not */
    {
        unsigned have_pwr = 0, have_chan = 0, have_rm = 0, have_opc = 0,
                 have_wfa = 0, extlen = 0, pos = 28;
        uint32_t vht = 0;
        while (pos + 2U <= l) {
            unsigned id = as.frame[pos], el = as.frame[pos + 1];
            have_pwr += id == 33;
            have_chan += id == 36;
            have_rm += id == 70;
            have_opc += id == 59;
            have_wfa += id == 221 && el == 6 && as.frame[pos + 2] == 0x50 &&
                        as.frame[pos + 3] == 0x6f;
            if (id == 127)
                extlen = el;
            if (id == 191)
                vht = iwm_get_le32(as.frame + pos + 2);
            pos += 2U + el;
        }
        assert(pos == l);
        assert(have_pwr == ((IWM_ASSOC_LINUX_REQ & 1) ? 1U : 0U));
        assert(have_chan == have_pwr && have_rm == have_pwr && have_opc == have_pwr);
        assert(have_wfa == ((IWM_ASSOC_LINUX_REQ & 8) ? 1U : 0U));
        assert(extlen == ((IWM_ASSOC_LINUX_REQ & 4) ? 10U : 8U));
        assert(vht == ((IWM_ASSOC_LINUX_REQ & 2) ? 0x038001f6UL : 0x039071f6UL));
        assert(((as.frame[24] | (as.frame[25] << 8)) & 0x1100U) ==
               ((IWM_ASSOC_LINUX_REQ & 1) ? 0x1100U : 0U));
    }
#endif

    /* 2.4 GHz: nothing of the experiment applies, the request is the default one */
    {
        struct iwm_scan_result g = ap_bss();
        uint16_t plain;
        g.network_type = IWM_NETWORK_TYPE_OFDM24;
        g.ds_config_khz = 2437000UL;
        g.vht = 0;
        plain = request(&as, &m, &a, g);
        assert(plain < 258U);
        for (i = 28; i + 1U < plain;) {
            assert(as.frame[i] != 33 && as.frame[i] != 36 && as.frame[i] != 70 &&
                   as.frame[i] != 59);
            i += 2U + as.frame[i + 1U];
        }
    }

    /* a 5 GHz AP without Spectrum Management / Radio Measurement: no such
     * capability bits and elements (the bits only come from the AP's own) */
    {
        struct iwm_scan_result n = ap_bss();
        uint16_t nl;
        n.ies[10] = 0x11;
        n.ies[11] = 0x00;
        nl = request(&as, &m, &a, n);
        assert(((as.frame[24] | (as.frame[25] << 8)) & 0x1100U) == 0U);
        assert(nl <= IWM_ASSOC_FRAME_MAX);
        for (i = 28; i + 1U < nl;) {
            assert(as.frame[i] != 33 && as.frame[i] != 36 && as.frame[i] != 70 &&
                   as.frame[i] != 59);
            i += 2U + as.frame[i + 1U];
        }
    }

    puts("assoc Linux-request tests passed");
    return 0;
}
