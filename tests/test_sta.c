/* SPDX-License-Identifier: GPL-2.0-only */
/* E2: association command replay, management TX on queue 5, teardown. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "iwm_sta.h"
#include "iwm_assoc.h"
#include "iwm_data.h"

#define CSR_GP_CNTRL         0x024U
#define CSR_HW_REV           0x028U
#define HBUS_TARG_WRPTR      0x460U

/* d81/d83: TX sequence of data-queue slot i */
#define DQS(i) ((uint16_t)((IWM_TX_DATA_QUEUE << 8) | (i)))
static const uint8_t OWN[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
static const uint8_t AP[6]  = { 0x0a, 0xbb, 0xcc, 0xdd, 0xee, 0xf0 };

struct mock_hw {
    uint32_t regs[2048];
    uint32_t next_phys;
    struct iwm_rx_queue *rxq;
    struct iwm_tx_transport *tx;
    uint16_t rbid;
    uint16_t closed;
    unsigned cmds;
    uint16_t ids[160];
    uint32_t wrptr_log[200];
    unsigned wrptr_n;
    uint8_t last_phy[40];
    uint8_t last_mac[148];
    uint8_t last_lq[88];
    uint8_t last_pm[40];
    uint8_t last_bf[44];
    uint8_t last_mc[32];
    uint8_t last_sta[48];
    uint8_t last_key[IWM_STA_KEY_LEN];
    uint8_t te_remove[36];
    uint8_t scd[2][12];
    unsigned scd_n;
    uint16_t fail_id;          /* command that gets no response */
    int no_te_notif;
    unsigned frames;
};

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
/* d105: the LQ command is asynchronous; deliver its response. */
static void lq_ack(struct iwm_sta *s)
{
    assert(s->lq_wait);
    iwm_sta_notif(s, 0x4e, 0, s->lq_seq, 0, 0);
    assert(!s->lq_wait);
}

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }

static void push(struct mock_hw *m, uint8_t cmd, uint8_t group, uint16_t seq,
                 const uint8_t *pl, uint32_t len)
{
    uint8_t *b = (uint8_t *)m->rxq->buffers.vaddr +
                 (uint32_t)m->rbid * IWM_RX_BUFFER_SIZE;
    uint32_t *used = (uint32_t *)m->rxq->used_desc.vaddr;
    struct iwm_rx_status *s = (struct iwm_rx_status *)m->rxq->status.vaddr;
    memset(b, 0, 16);
    put32(b, 4U + len);
    b[4] = cmd;
    b[5] = group;
    put16(b + 6, seq);
    if (len)
        memcpy(b + 8, pl, len);
    used[m->closed] = (uint32_t)m->rbid + 1U;
    m->rbid = (uint16_t)((m->rbid + 1U) % 500U);
    m->closed = (uint16_t)((m->closed + 1U) & IWM_RX_QUEUE_MASK);
    s->closed_rb_num = m->closed;
}

static void fw_cmd(struct mock_hw *m, uint16_t idx)
{
    const uint8_t *c = (const uint8_t *)m->tx->cmd_buffers.vaddr +
                       (uint32_t)(idx & (IWM_TX_CMD_WINDOW - 1U)) *
                       IWM_TX_CMD_BUFFER_SIZE;
    uint8_t cmd = c[0], group = c[1];
    uint16_t seq = (uint16_t)(c[2] | (c[3] << 8));
    uint16_t id = (uint16_t)(((uint16_t)group << 8) | cmd);
    const uint8_t *pl = c + (group ? 8 : 4);
    uint8_t r[16];
    memset(r, 0, sizeof(r));
    if (m->cmds < 160)
        m->ids[m->cmds] = id;
    ++m->cmds;
    if (id == m->fail_id)
        return;                                /* no response: timeout */
    if (id == 0x08)
        memcpy(m->last_phy, pl, 40);
    if (id == 0x28)
        memcpy(m->last_mac, pl, 148);
    if (id == 0x4e)
        memcpy(m->last_lq, pl, 88);
    if (id == 0xa9)
        memcpy(m->last_pm, pl, 40);
    if (id == 0xd2)
        memcpy(m->last_bf, pl, 44);
    if (id == 0xd0)
        memcpy(m->last_mc, pl, 32);
    if (id == 0x18)
        memcpy(m->last_sta, pl, 48);
    if (id == IWM_STA_KEY_CMD)
        memcpy(m->last_key, pl, IWM_STA_KEY_LEN);
    if (id == 0x18 || id == IWM_STA_KEY_CMD)
        put32(r, 1U);                         /* ADD_STA accepted */
    if (id == 0x1d && pl[4] && m->scd_n < 2)
        memcpy(m->scd[m->scd_n++], pl, 12);
    if (id == 0x29 && pl[4] == 3)
        memcpy(m->te_remove, pl, 36);
    if (id == 0x29 && pl[4] == 1) {
        put32(r + 8, 0x2e01);                  /* unique id */
        push(m, cmd, group, seq, r, 16);
        if (!m->no_te_notif) {
            memset(r, 0, sizeof(r));
            r[0] = 0x55;
            push(m, IWM_STA_CMD_TIME_EVENT_NOTIF, 0, 0x8020, r, 16);
        }
        return;
    }
    push(m, cmd, group, seq, r, 4);
}

static uint32_t mrd(void *p, uint32_t off)
{
    struct mock_hw *m = (struct mock_hw *)p;
    if (off == CSR_GP_CNTRL)
        return m->regs[off >> 2] | 1U;
    return m->regs[(off >> 2) & 2047U];
}

static void mwr(void *p, uint32_t off, uint32_t v)
{
    struct mock_hw *m = (struct mock_hw *)p;
    m->regs[(off >> 2) & 2047U] = v;
    if (off != HBUS_TARG_WRPTR || !m->tx || !m->tx->scheduler_started)
        return;
    if (m->wrptr_n < 200)
        m->wrptr_log[m->wrptr_n++] = v;
    if ((v >> 8) == 0 && (v & 0xffU) != 0) {
        fw_cmd(m, (uint16_t)((v & 0xffU) - 1U));
    } else if ((v >> 8) == IWM_TX_MGMT_QUEUE && (v & 0xffU) != 0) {
        uint8_t r[48];
        memset(r, 0, sizeof(r));
        r[0] = 1;                               /* frame count */
        ++m->frames;
        push(m, IWM_TX_CMD_TX, 0,
             (uint16_t)((IWM_TX_MGMT_QUEUE << 8) | ((v & 0xffU) - 1U)), r, 48);
    }
}

static void mdl(void *p, uint32_t u) { (void)p; (void)u; }

static int malloc_dma(void *p, uint32_t size, uint32_t al, struct iwm_dma_block *b)
{
    struct mock_hw *m = (struct mock_hw *)p;
    void *raw = malloc(size + al);
    if (!raw)
        return IWM_ENOMEM;
    memset(b, 0, sizeof(*b));
    b->alloc_vaddr = raw;
    b->vaddr = (void *)(((size_t)raw + al - 1U) & ~((size_t)al - 1U));
    m->next_phys = IWM_ALIGN_UP(m->next_phys, al);
    b->paddr = m->next_phys;
    m->next_phys += IWM_ALIGN_UP(size, al);
    b->size = size;
    b->alignment = al;
    memset(b->vaddr, 0, size);
    return IWM_OK;
}

static void free_dma(void *p, struct iwm_dma_block *b)
{
    (void)p;
    free(b->alloc_vaddr);
    memset(b, 0, sizeof(*b));
}

static const struct iwm_os_ops ops = {
    mrd, mwr, mdl, malloc_dma, free_dma, NULL, NULL, NULL
};

static struct mock_hw hw;
static struct iwm_adapter a;
static struct iwm_rx_queue q;
static struct iwm_tx_transport tx;
static struct iwm_rt_fw rt;
static struct iwm_sta sta;

static void setup(void)
{
    memset(&hw, 0, sizeof(hw));
    hw.next_phys = 0x10000000U;
    hw.regs[CSR_HW_REV >> 2] = 0x312U;
    iwm_adapter_init(&a, &ops, &hw);
    assert(iwm_adapter_probe(&a, 0x8086, 0xa370, 0, 54) == IWM_OK);
    assert(iwm_adapter_set_mac(&a, OWN) == IWM_OK);
    iwm_rx_init(&q, &a);
    assert(iwm_rx_alloc(&q) == IWM_OK);
    assert(iwm_rx_program(&q) == IWM_OK);
    q.alive_seen = 1;
    iwm_tx_init(&tx, &a);
    assert(iwm_tx_alloc(&tx) == IWM_OK);
    tx.prepared = 1;
    tx.scheduler_started = 1;
    hw.rxq = &q;
    hw.tx = &tx;
    iwm_rt_fw_init(&rt, &a, &q, &tx, NULL);
    q.notif_cb = NULL;
    iwm_sta_init(&sta, &rt, &tx);
    iwm_rt_fw_set_notif_hook(&rt, iwm_sta_notif, &sta);
    assert(q.notif_cb != NULL && q.notif_ctx == &rt);
}

static struct iwm_scan_result bss_at(uint32_t khz)
{
    struct iwm_scan_result b;
    memset(&b, 0, sizeof(b));
    memcpy(b.bssid, AP, 6);
    memcpy(b.ssid, "lab", 3);
    b.ssid_length = 3;
    b.ds_config_khz = khz;
    b.beacon_period = 200;
    b.infrastructure_mode = IWM_INFRASTRUCTURE_BSS;
    return b;
}

static void teardown_all(void)
{
    iwm_tx_free(&tx);
    iwm_rx_free(&q);
}

int main(void)
{
    static const uint8_t auth[30] = {
        0xb0, 0, 0, 0, 0x0a, 0xbb, 0xcc, 0xdd, 0xee, 0xf0,
        0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x0a, 0xbb, 0xcc, 0xdd, 0xee, 0xf0,
        0, 0, 0, 0, 1, 0, 0, 0
    };
    static uint8_t buf[160];
    struct iwm_scan_result bss;
    struct iwm_tx_fq *fq;
    const uint8_t *tfd, *b, *bct;
    uint16_t seq = 0;
    unsigned i, before;

    /* ---- channel helper and band-limited selection */
    assert(iwm_sta_channel_24(2412000UL) == 1 && iwm_sta_channel_24(2462000UL) == 11);
    assert(iwm_sta_channel_24(2484000UL) == 14);
    assert(iwm_sta_channel_24(5180000UL) == 0 && iwm_sta_channel_24(2413000UL) == 0);
    {
        static struct iwm_scan_cache cache;
        struct iwm_scan_result sel;
        memset(&cache, 0, sizeof(cache));
        cache.result[0] = bss_at(5320000UL);
        cache.result[0].rssi_dbm = -40;
        cache.result[1] = bss_at(2412000UL);
        cache.result[1].rssi_dbm = -60;
        cache.count = 2;
        assert(iwm_assoc_select(&cache, (const uint8_t *)"lab", 3, NULL, &sel) == IWM_OK &&
               sel.ds_config_khz == 5320000UL);
        assert(iwm_assoc_select_band(&cache, (const uint8_t *)"lab", 3, NULL,
                                     3000000UL, &sel) == IWM_OK &&
               sel.ds_config_khz == 2412000UL);
        cache.count = 1;
        assert(iwm_assoc_select_band(&cache, (const uint8_t *)"lab", 3, NULL,
                                     3000000UL, &sel) == IWM_ENODEV);
    }

    /* ---- table patching */
    setup();
    memcpy(sta.mac, OWN, 6);
    memcpy(sta.bssid, AP, 6);
    sta.channel = 6;
    sta.beacon_int = 200;
    sta.aid = 0x1234;
    sta.te_id = 0xabcd;
    assert(iwm_sta_build(&sta, &iwm_sta_seq_pre[0], buf) == IWM_OK);      /* PHY */
    assert(get32(buf + 16) == 6 && buf[20] == 1);
    assert(iwm_sta_build(&sta, &iwm_sta_seq_pre[5], buf) == IWM_OK);      /* MAC */
    assert(memcmp(buf + 16, OWN, 6) == 0 && memcmp(buf + 24, AP, 6) == 0);
    assert(get32(buf + 0x74) == 200 && get32(buf + 0x88) == 0);      /* not assoc */
    assert(iwm_sta_build(&sta, &iwm_sta_seq_up[0], buf) == IWM_OK);
    assert(get32(buf + 0x88) == 0x1234 && get32(buf + 0x7c) == 200);
    assert(iwm_sta_build(&sta, &iwm_sta_seq_pre[7], buf) == IWM_OK);      /* ADD_STA */
    assert(memcmp(buf + 8, AP, 6) == 0);
    assert(iwm_sta_build(&sta, &iwm_sta_seq_te[0], buf) == IWM_OK);
    assert(get32(buf + 8) == 0xabcd && buf[4] == 3);
    assert(iwm_sta_build(&sta, &iwm_sta_seq_auth[1], buf) == IWM_OK);     /* SCAN_CFG */
    assert(memcmp(buf + 28, OWN, 6) == 0);
    /* Disconnect MAC contexts carry no beacon timestamps. */
    assert(iwm_sta_build(&sta, &iwm_sta_seq_down[0], buf) == IWM_OK);
    for (i = 0x68; i < 0x74; ++i)
        assert(buf[i] == 0);
    assert(get32(buf + 0x8c) == 0 && get32(buf + 0x64) == 1);

    /* ---- filter_or: ORed into filter_flags of every replayed MAC context and
     * nothing else; captured values are 0x44 (before association) and 0x04
     * (after: beacons are filtered by the firmware). */
    sta.filter_or = IWM_MAC_FILTER_IN_PROMISC | IWM_MAC_FILTER_IN_CONTROL_AND_MGMT;
    assert(iwm_sta_build(&sta, &iwm_sta_seq_pre[5], buf) == IWM_OK);       /* MAC */
    assert(get32(buf + IWM_STA_MAC_FILTER_OFF) == 0x47U);
    assert(memcmp(buf + 16, OWN, 6) == 0 && get32(buf + 0x74) == 200);
    assert(iwm_sta_build(&sta, &iwm_sta_seq_up[7], buf) == IWM_OK);        /* c82 */
    assert(get32(buf + IWM_STA_MAC_FILTER_OFF) == 0x07U);
    assert(iwm_sta_build(&sta, &iwm_sta_seq_pre[7], buf) == IWM_OK);       /* ADD_STA */
    assert(memcmp(buf + 8, AP, 6) == 0);
    sta.filter_or = 0;
    assert(iwm_sta_build(&sta, &iwm_sta_seq_up[7], buf) == IWM_OK);
    assert(get32(buf + IWM_STA_MAC_FILTER_OFF) == 0x04U);

    /* ---- beacon time sync: the three timing words and the DTIM interval of
     * the associated MAC context.  Values of the Linux capture on fradypondfarms
     * Guest: beacon timestamp 0x48ea84079cc, device clock 16284989 (0xf87d3d),
     * DTIM count 0, DTIM period 2, beacon interval 100. */
    {
        uint8_t pl[48 + 24 + 12 + 6 + 8];
        uint8_t *fr = pl + 48;
        uint32_t k;
        memset(pl, 0, sizeof(pl));
        put16(pl, 24 + 12 + 6 + 8);                   /* mpdu_len */
        put32(pl + 12, 0x1b);                         /* CRC and overrun ok */
        put32(pl + 36, 16284989UL);                   /* gp2_on_air_rise */
        fr[0] = 0x80;                                 /* beacon */
        memcpy(fr + 16, AP, 6);                       /* BSSID */
        fr[24] = 0xcc; fr[25] = 0x79; fr[26] = 0x40; fr[27] = 0xa8;
        fr[28] = 0x8e; fr[29] = 0x04;                 /* timestamp */
        put16(fr + 32, 100);                          /* interval */
        fr[36] = 5; fr[37] = 4;                       /* TIM: count 0, period 2 */
        fr[38] = 0; fr[39] = 2; fr[40] = 0; fr[41] = 0;
        setup();
        memcpy(sta.mac, OWN, 6);
        memcpy(sta.bssid, AP, 6);
        sta.channel = 1;
        sta.beacon_int = 100;
        sta.aid = 1;
        /* not while idle, not for another BSSID, not a probe response */
        iwm_sta_beacon_sync(&sta, pl, sizeof(pl));
        assert(!sta.sync_valid);
        sta.phase = IWM_STP_PREPARED;
        fr[16] ^= 1;
        iwm_sta_beacon_sync(&sta, pl, sizeof(pl));
        assert(!sta.sync_valid);
        fr[16] ^= 1;
        fr[0] = 0x50;
        iwm_sta_beacon_sync(&sta, pl, sizeof(pl));
        assert(!sta.sync_valid);
        fr[0] = 0x80;
        /* no sync yet: the replay keeps zeros and one interval as before */
        assert(iwm_sta_build(&sta, &iwm_sta_seq_up[7], buf) == IWM_OK);
        assert(get32(buf + 0x68) == 0 && get32(buf + 0x6c) == 0 &&
               get32(buf + 0x70) == 0 && get32(buf + 0x8c) == 0 &&
               get32(buf + 0x7c) == 100);
        iwm_sta_beacon_sync(&sta, pl, sizeof(pl));
        assert(sta.sync_valid && sta.sync_count == 1 && sta.dtim_count == 0 &&
               sta.dtim_period == 2 && sta.sync_dev_ts == 16284989UL);
        assert(iwm_sta_build(&sta, &iwm_sta_seq_up[7], buf) == IWM_OK);
        assert(get32(buf + 0x64) == 1 && get32(buf + 0x68) == 0x00f87d3dUL &&
               get32(buf + 0x6c) == 0xa84079ccUL && get32(buf + 0x70) == 0x048eUL &&
               get32(buf + 0x74) == 100 && get32(buf + 0x7c) == 200 &&
               get32(buf + 0x88) == 1 && get32(buf + 0x8c) == 0x00f87d3dUL);
        /* a context that is not associated gets only the DTIM interval */
        assert(iwm_sta_build(&sta, &iwm_sta_seq_up[0], buf) == IWM_OK);
        assert(get32(buf + 0x64) == 0 && get32(buf + 0x68) == 0 &&
               get32(buf + 0x8c) == 0 && get32(buf + 0x7c) == 200);
        /* DTIM count 1: both clocks advance by one interval, with carry */
        fr[36] = 5; fr[37] = 4; fr[38] = 1; fr[39] = 2;
        fr[24] = 0xff; fr[25] = 0xff; fr[26] = 0xff; fr[27] = 0xff;
        fr[28] = 0x00; fr[29] = 0x00;
        iwm_sta_beacon_sync(&sta, pl, sizeof(pl));
        assert(sta.sync_count == 2 && sta.dtim_count == 1);
        assert(iwm_sta_build(&sta, &iwm_sta_seq_up[7], buf) == IWM_OK);
        k = 100UL * 1024UL;
        assert(get32(buf + 0x68) == (uint32_t)(16284989UL + k) &&
               get32(buf + 0x6c) == (uint32_t)(0xffffffffUL + k) &&
               get32(buf + 0x70) == 1UL && get32(buf + 0x8c) == 16284989UL);
        /* the disconnect contexts stay free of timing words */
        assert(iwm_sta_build(&sta, &iwm_sta_seq_down[0], buf) == IWM_OK);
        for (i = 0x68; i < 0x74; ++i)
            assert(buf[i] == 0);
        /* once up, beacons no longer change the sync */
        sta.phase = IWM_STP_UP;
        fr[24] = 1;
        iwm_sta_beacon_sync(&sta, pl, sizeof(pl));
        assert(sta.sync_count == 2);
        setup();
    }

    /* ---- initial rates.  w15: the AP's rates are 1/2/5.5/11 (basic) and
     * 6/9/12/18, 24/36/48/54; the Linux capture on it uses CCK 1M for the LQ
     * table (0x420a / 0x820a) and 0x820a for management frames, the replay
     * (captured on a network without CCK) 0x400f / 0x800f. */
    {
        uint8_t ies[12 + 10 + 6 + 20];
        uint8_t txc[IWM_TX_TXCMD_SIZE];
        unsigned k;
        memset(ies, 0, sizeof(ies));
        memcpy(ies + 12, "\x01\x08\x82\x84\x8b\x96\x0c\x12\x18\x24", 10);
        memcpy(ies + 22, "\x32\x04\x30\x48\x60\x6c", 6);
        assert(iwm_sta_rate_from_ies(ies, 28) == 0x020aUL);
        /* a block that stops inside an element is not read past its end */
        assert(iwm_sta_rate_from_ies(ies, 20) == 0UL);
        /* OFDM-only network: keep the replayed table */
        memcpy(ies + 12, "\x01\x08\x8c\x12\x98\x24\xb0\x48\x60\x6c", 10);
        assert(iwm_sta_rate_from_ies(ies, 22) == 0UL);
        /* lowest rate wins, not the first listed; 5.5 and 2 Mbit/s */
        memcpy(ies + 12, "\x01\x04\x96\x8b\x0c\x12", 6);
        assert(iwm_sta_rate_from_ies(ies, 18) == 0x0237UL);
        memcpy(ies + 12, "\x01\x02\x04\x16\x32\x02\x8b\x0c", 8);
        assert(iwm_sta_rate_from_ies(ies, 20) == 0x0214UL);
        assert(iwm_sta_rate_from_ies(0, 0) == 0UL);

        setup();
        memcpy(sta.mac, OWN, 6);
        memcpy(sta.bssid, AP, 6);
        sta.channel = 1;
        sta.beacon_int = 100;
        sta.rate_base = 0;
        assert(iwm_sta_build(&sta, &iwm_sta_seq_up[1], buf) == IWM_OK);
        assert(iwm_sta_seq_up[1].id == 0x04e);
        assert(get32(buf + 20) == 0x400fUL && get32(buf + 24) == 0x800fUL);
        sta.rate_base = 0x020aUL;
        assert(iwm_sta_build(&sta, &iwm_sta_seq_up[1], buf) == IWM_OK);
        for (k = 0; k < 16; ++k)
            assert(get32(buf + 20 + 4 * k) == ((k & 1) ? 0x820aUL : 0x420aUL));
        /* nothing else of the replayed LQ command changes */
        assert(buf[4] == 0x02 && buf[6] == 0x02 && buf[7] == 0x03 &&
               get16(buf + 12) == 0x0fa0 && buf[14] == 3 && buf[15] == 0x3f &&
               get32(buf + 84) == 0);
        /* management TX command */
        iwm_sta_mgmt_txcmd_build(&sta, 0xb0, txc);
        assert(get32(txc + 12) == 0x820aUL && get16(txc + IWM_STA_TX_PM_TIMEOUT_OFF) == 2);
        iwm_sta_mgmt_txcmd_build(&sta, 0x00, txc);
        assert(get16(txc + IWM_STA_TX_PM_TIMEOUT_OFF) == 3);
        iwm_sta_mgmt_txcmd_build(&sta, 0xd0, txc);
        assert(get16(txc + IWM_STA_TX_PM_TIMEOUT_OFF) == 0);
        sta.rate_base = 0;
        iwm_sta_mgmt_txcmd_build(&sta, 0xb0, txc);
        assert(get32(txc + 12) == 0x800fUL && txc[16] == 0 && txc[49] == 0x3c);
        /* iwm_sta_prepare() takes the rate from the scan result */
        {
            struct iwm_scan_result rb = bss_at(2412000UL);
            memcpy(rb.ies, "\0\0\0\0\0\0\0\0\0\0\0\0\x01\x04\x82\x84\x8b\x96", 18);
            rb.ie_length = 18;
            setup();
            assert(iwm_sta_prepare(&sta, &rb, OWN) == IWM_OK);
            assert(sta.rate_base == 0x020aUL);
            iwm_sta_teardown(&sta);
        }
        setup();
    }

    /* prepare takes the parameters byte from the HT capabilities element */
    {
        struct iwm_scan_result rb = bss_at(2412000UL);
        static const uint8_t ht[] = { 45, 26, 0xad, 0x01, 0x03, 0xff, 0xff };
        memset(rb.ies, 0, 12);
        memcpy(rb.ies + 12, ht, sizeof(ht));
        memset(rb.ies + 12 + sizeof(ht), 0, 21);
        rb.ie_length = 12 + 28;
        teardown_all();
        setup();
        assert(iwm_sta_prepare(&sta, &rb, OWN) == IWM_OK);
        assert(sta.ht_ampdu_valid == 1 && sta.ht_ampdu == 0x03);
        iwm_sta_teardown(&sta);
        rb.ie_length = 12;
        setup();
        assert(iwm_sta_prepare(&sta, &rb, OWN) == IWM_OK &&
               sta.ht_ampdu_valid == 0);
        iwm_sta_teardown(&sta);
        setup();
    }

    /* ---- a frequency on no supported grid is refused before any command
     * (5330000 kHz is channel 66; 4900000 is not a Wi-Fi channel) */
    bss = bss_at(5330000UL);
    assert(iwm_sta_prepare(&sta, &bss, OWN) == IWM_ENOTSUP && hw.cmds == 0);
    assert(sta.phase == IWM_STP_IDLE);
    bss = bss_at(4900000UL);
    assert(iwm_sta_prepare(&sta, &bss, OWN) == IWM_ENOTSUP && hw.cmds == 0);
#if !IWM_BAND_5GHZ
    bss = bss_at(5320000UL);                          /* 5 GHz switched off */
    assert(iwm_sta_prepare(&sta, &bss, OWN) == IWM_ENOTSUP && hw.cmds == 0);
#endif
#if IWM_BAND_5GHZ
    /* d87: 5 GHz against the Linux WPA2 capture (channel 161, 5805 MHz),
     * HT secondary below and VHT center 155: PHY width 2, control position 5. */
    bss = bss_at(5805000UL);
    memset(bss.ies, 0, 12);
    bss.ies[12] = 61; bss.ies[13] = 22; bss.ies[14] = 161; bss.ies[15] = 7;
    bss.ies[36] = 192; bss.ies[37] = 5; bss.ies[38] = 1;
    bss.ies[39] = 155;
    bss.ie_length = 43;
    assert(iwm_sta_prepare(&sta, &bss, OWN) == IWM_OK);
    assert(sta.band5 == 1 && sta.channel == 161 &&
           sta.channel_width == IWM_STA_PHY_WIDTH_80 && sta.ctrl_pos == 5 &&
           sta.rate_base == IWM_RATE_PLCP_6M);
    assert(get32(hw.last_phy + 16) == 161 && hw.last_phy[20] == 0 &&
           hw.last_phy[21] == IWM_STA_PHY_WIDTH_80 && hw.last_phy[22] == 5);
    assert(get32(hw.last_mac + IWM_STA_MAC_CCK_OFF) == 0x0fU &&
           get32(hw.last_mac + IWM_STA_MAC_OFDM_OFF) == 0x15U);
    sta.ht_ampdu_valid = 1;
    sta.ht_ampdu = 0x17;
    assert(iwm_sta_build(&sta, &iwm_sta_seq_up[2], buf) == IWM_OK &&
           ((get32(buf + IWM_STA_STAFLAGS_OFF) >> IWM_STA_FLG_FAT_POS) & 3U) ==
           IWM_STA_FLG_FAT_80);
    {
        static uint8_t mtc[IWM_TX_TXCMD_SIZE];
        iwm_sta_mgmt_txcmd_build(&sta, 0xb0U, mtc);
        assert(get32(mtc + IWM_STA_TXCMD_RATE_OFF) == 0x800dUL);
    }
    iwm_sta_teardown(&sta);
    teardown_all();
    setup();
    /* d96: the fradypondfarms AP (channel 36, HT secondary above, VHT
     * width 1, CCFS0 42, CCFS1 50).  Default build (IWM_CHANNEL_WIDTH_MAX
     * 160): width 3, position 3, the Linux 160 MHz capture's PHY context.
     * -dIWM_CHANNEL_WIDTH_MAX=80: 80 MHz, position 1 (the O1 log's width
     * 2). */
    bss = bss_at(5180000UL);
    memset(bss.ies, 0, 12);
    bss.ies[12] = 61; bss.ies[13] = 22; bss.ies[14] = 36; bss.ies[15] = 5;
    bss.ies[36] = 192; bss.ies[37] = 5; bss.ies[38] = 1;
    bss.ies[39] = 42; bss.ies[40] = 50;
    bss.ie_length = 43;
    assert(iwm_sta_prepare(&sta, &bss, OWN) == IWM_OK);
#if IWM_CHANNEL_WIDTH_MAX >= 160
    assert(sta.channel == 36 && sta.channel_width == IWM_STA_PHY_WIDTH_160 &&
           sta.ctrl_pos == 3 && hw.last_phy[21] == 3 && hw.last_phy[22] == 3);
    sta.ht_ampdu_valid = 1;
    sta.ht_ampdu = 0x17;
    assert(iwm_sta_build(&sta, &iwm_sta_seq_up[2], buf) == IWM_OK &&
           ((get32(buf + IWM_STA_STAFLAGS_OFF) >> IWM_STA_FLG_FAT_POS) & 3U) ==
           IWM_STA_FLG_FAT_160);
#else
    assert(sta.channel == 36 && sta.channel_width == IWM_STA_PHY_WIDTH_80 &&
           sta.ctrl_pos == 1 && hw.last_phy[21] == 2 && hw.last_phy[22] == 1);
#endif
    /* d99: without a VHT capabilities element the HT factor is the A-MPDU
     * size (bits 19-21). */
    assert(sta.vht_ampdu == -1);
    sta.ht_ampdu_valid = 1;
    sta.ht_ampdu = 0x03;
    assert(iwm_sta_build(&sta, &iwm_sta_seq_up[2], buf) == IWM_OK &&
           ((get32(buf + IWM_STA_STAFLAGS_OFF) >> 19) & 7U) == 3U);
    iwm_sta_teardown(&sta);
    teardown_all();
    setup();
    /* d99: the AP's VHT capabilities (assoc response: f6 01 80 33, max
     * A-MPDU exponent 7) replace it; Linux sent station_flags 0x1c380000
     * (size 7, density 0) to this AP. */
    bss.ies[43] = 191; bss.ies[44] = 12;
    bss.ies[45] = 0xf6; bss.ies[46] = 0x01; bss.ies[47] = 0x80;
    bss.ies[48] = 0x33;
    memset(bss.ies + 49, 0, 8);
    bss.ie_length = 57;
    assert(iwm_sta_prepare(&sta, &bss, OWN) == IWM_OK && sta.vht_ampdu == 7);
    sta.ht_ampdu_valid = 1;
    sta.ht_ampdu = 0x03;
    assert(iwm_sta_build(&sta, &iwm_sta_seq_up[2], buf) == IWM_OK &&
           ((get32(buf + IWM_STA_STAFLAGS_OFF) >> 19) & 7U) == 7U &&
           ((get32(buf + IWM_STA_STAFLAGS_OFF) >> 23) & 7U) == 0U);
    bss.ie_length = 43;
    iwm_sta_teardown(&sta);
    teardown_all();
    setup();
#if IWM_CHANNEL_WIDTH_MAX >= 160
    /* 80+80 (CCFS1 106, not 8 from 42): stays 80 MHz, position 1. */
    bss.ies[40] = 106;
    assert(iwm_sta_prepare(&sta, &bss, OWN) == IWM_OK &&
           sta.channel_width == IWM_STA_PHY_WIDTH_80 && sta.ctrl_pos == 1);
    iwm_sta_teardown(&sta);
    teardown_all();
    setup();
    /* Deprecated VHT width 2, CCFS0 = 160 MHz center 50: width 3, pos 3. */
    bss.ies[38] = 2; bss.ies[39] = 50; bss.ies[40] = 0;
    assert(iwm_sta_prepare(&sta, &bss, OWN) == IWM_OK &&
           sta.channel_width == IWM_STA_PHY_WIDTH_160 && sta.ctrl_pos == 3);
    iwm_sta_teardown(&sta);
    teardown_all();
    setup();
    /* Channel 64, the top of the same block: HT secondary below, CCFS0 58,
     * CCFS1 50: 14 channels above the center, position 3 + 4 = 7. */
    bss = bss_at(5320000UL);
    memset(bss.ies, 0, 12);
    bss.ies[12] = 61; bss.ies[13] = 22; bss.ies[14] = 64; bss.ies[15] = 7;
    bss.ies[36] = 192; bss.ies[37] = 5; bss.ies[38] = 1;
    bss.ies[39] = 58; bss.ies[40] = 50;
    bss.ie_length = 43;
    assert(iwm_sta_prepare(&sta, &bss, OWN) == IWM_OK &&
           sta.channel == 64 && sta.channel_width == IWM_STA_PHY_WIDTH_160 &&
           sta.ctrl_pos == 7 && hw.last_phy[22] == 7);
    iwm_sta_teardown(&sta);
    teardown_all();
    setup();
    /* d132: the same AP for a card whose capabilities allow less: width_max
     * 80 takes the 80 MHz block (center 58, position 1 + 4), 40 the HT40
     * pair (control below the center: position 4), 20 only the primary. */
    {
        static const unsigned wm[3] = { 80U, 40U, 20U };
        static const uint8_t ew[3] = { IWM_STA_PHY_WIDTH_80,
                                       IWM_STA_PHY_WIDTH_40,
                                       IWM_STA_PHY_WIDTH_20 };
        static const uint8_t ep[3] = { 5U, 4U, 0U };
        unsigned j;
        for (j = 0; j < 3U; ++j) {
            sta.width_max = (uint8_t)wm[j];
            assert(iwm_sta_prepare(&sta, &bss, OWN) == IWM_OK);
            assert(sta.channel_width == ew[j] && sta.ctrl_pos == ep[j] &&
                   hw.last_phy[21] == ew[j] && hw.last_phy[22] == ep[j]);
            iwm_sta_teardown(&sta);
            teardown_all();
            setup();
        }
        /* 0 and anything above the build limit change nothing */
        sta.width_max = 160;
        assert(iwm_sta_prepare(&sta, &bss, OWN) == IWM_OK &&
               sta.channel_width == IWM_STA_PHY_WIDTH_160);
        iwm_sta_teardown(&sta);
        teardown_all();
        setup();
    }
#endif
#endif

    /* HT40 without VHT: primary channel 1, secondary above, control below the
     * 40 MHz center (position 0). */
    bss = bss_at(2412000UL);
    memset(bss.ies, 0, 12);
    bss.ies[12] = 61; bss.ies[13] = 22; bss.ies[14] = 1; bss.ies[15] = 5;
    bss.ie_length = 36;
    assert(iwm_sta_prepare(&sta, &bss, OWN) == IWM_OK &&
           sta.channel_width == IWM_STA_PHY_WIDTH_40 && sta.ctrl_pos == 0 &&
           hw.last_phy[21] == IWM_STA_PHY_WIDTH_40 && hw.last_phy[22] == 0);
    sta.ht_ampdu_valid = 1;
    sta.ht_ampdu = 3;
    assert(iwm_sta_build(&sta, &iwm_sta_seq_up[2], buf) == IWM_OK &&
           ((get32(buf + IWM_STA_STAFLAGS_OFF) >> IWM_STA_FLG_FAT_POS) & 3U) ==
           IWM_STA_FLG_FAT_40);
    iwm_sta_teardown(&sta);
    teardown_all();
    setup();
    /* d132: a card without 802.11n (width_max 20) stays at 20 MHz here */
    sta.width_max = 20;
    assert(iwm_sta_prepare(&sta, &bss, OWN) == IWM_OK &&
           sta.channel_width == IWM_STA_PHY_WIDTH_20 && sta.ctrl_pos == 0 &&
           hw.last_phy[21] == IWM_STA_PHY_WIDTH_20);
    iwm_sta_teardown(&sta);
    teardown_all();
    setup();

    /* ---- full exchange */
    bss = bss_at(2437000UL);
    assert(iwm_sta_prepare(&sta, &bss, OWN) == IWM_OK);
    assert(sta.phase == IWM_STP_PREPARED && hw.cmds == IWM_STA_PRE);
    for (i = 0; i < IWM_STA_PRE; ++i)
        assert(hw.ids[i] == iwm_sta_seq_pre[i].id && sta.log[i].rc == IWM_OK);
    assert(sta.channel == 6 && get32(hw.last_phy + 16) == 6);
    assert(sta.te_active && sta.te_id == 0x2e01 && sta.te_started &&
           sta.te_notif[0] == 0x55);
    /* Queue 5 pointer reset precedes SCD_QUEUE_CFG (queue 5, TID 8, FIFO 3). */
    assert(hw.scd_n == 1 && hw.scd[0][3] == 5 && hw.scd[0][2] == 8 &&
           hw.scd[0][6] == 3);
    for (i = 0; i < hw.wrptr_n && hw.wrptr_log[i] != 0x500U; ++i)
        ;
    assert(i < hw.wrptr_n && hw.wrptr_log[i + 1] == 11U);       /* then cmd 11 */

    /* Authentication frame on queue 5. */
    assert(iwm_sta_tx_mgmt(&sta, auth, sizeof(auth)) == IWM_OK);
    fq = iwm_tx_fq_get(&tx, IWM_TX_MGMT_QUEUE);
    assert(fq && fq->sent == 1 && hw.frames == 1);
    b = (const uint8_t *)fq->bufs.vaddr;
    assert(b[0] == IWM_TX_CMD_TX && b[1] == 0 && get16(b + 2) == 0x0500);
    assert(get16(b + 4) == 30 && get16(b + 6) == 0x0c00);        /* len, MH 12 */
    assert(get16(b + 4 + IWM_STA_TX_PM_TIMEOUT_OFF) == 2);
    assert(get32(b + 4 + 44) == fq->first_tb.paddr + 12U);       /* scratch */
    assert(b[4 + 0x31] == 0x3c && b[4 + 0x32] == 0x0f && b[4 + 0x33] == 8);
    assert(memcmp(b + 60, auth, 30) == 0);
    tfd = (const uint8_t *)fq->tfds.vaddr;
    assert(tfd[3] == 2 && get32(tfd + 4) == fq->first_tb.paddr);
    assert(get16(tfd + 8) == (20U << 4));
    assert(get32(tfd + 10) == fq->bufs.paddr + 20U && get16(tfd + 14) == (70U << 4));
    assert(memcmp(fq->first_tb.vaddr, b, 20) == 0);
    bct = (const uint8_t *)tx.scd_bc_table.vaddr +
          IWM_TX_MGMT_QUEUE * IWM_TX_BC_ENTRIES * IWM_TX_BC_ENTRY_SIZE;
    assert(get16(bct) == 10 && get16(bct + 2U * 256U) == 10);     /* (30+8)/4 */
    /* The TX response reclaims the slot. */
    (void)iwm_rx_drain(&q);
    assert(fq->read == 1 && fq->done == 1 && sta.tx_resp == 1 &&
           sta.txresp_seq[0] == 0x0500 && sta.txresp[0][0] == 1);

    /* Association request: post-auth commands first, pm timeout 3. */
    before = hw.cmds;
    {
        static uint8_t ar[46];
        memcpy(ar, auth, 24);
        ar[0] = 0x00;
        assert(iwm_sta_tx_mgmt(&sta, ar, sizeof(ar)) == IWM_OK);
    }
    assert(hw.cmds == before + IWM_STA_AUTHED && sta.phase == IWM_STP_AUTHED);
    assert(hw.ids[before] == 0x9c && hw.ids[before + 1] == 0x10c);
    b = (const uint8_t *)fq->bufs.vaddr + IWM_TX_FRAME_BUF_SIZE;
    assert(get16(b + 2) == 0x0501 && get16(b + 4 + IWM_STA_TX_PM_TIMEOUT_OFF) == 3);
    /* A second request does not repeat them. */
    before = hw.cmds;
    {
        static uint8_t ar[46];
        assert(iwm_sta_tx_mgmt(&sta, ar, sizeof(ar)) == IWM_OK && hw.cmds == before);
    }

    /* Associated: post-association set with the AID, then TE removal. */
    before = hw.cmds;
    assert(iwm_sta_up(&sta, 5) == IWM_OK && sta.phase == IWM_STP_UP);
    assert(hw.cmds == before + IWM_STA_UP + 1U);
    assert(hw.ids[before + IWM_STA_UP] == 0x29);
    assert(get32(hw.te_remove + 8) == 0x2e01 && !sta.te_active);
    assert(hw.scd_n == 2 && hw.scd[1][3] == IWM_TX_DATA_QUEUE &&
           hw.scd[1][2] == IWM_DATA_TID && hw.scd[1][5] == IWM_DATA_AGG &&
           hw.scd[1][6] == IWM_DATA_TX_FIFO);
    assert(get32(hw.last_mac + 0x88) == 5 && get32(hw.last_mac + 0x74) == 200);
    assert(get32(hw.last_phy + 16) == 6);

    /* d87 receive BA: asynchronous ADD_STA modify, then notification result.
     * Linux's TID 5 request used SSN 3 and a 64-frame receive window. */
    {
        uint8_t tid = 0xff;
        uint32_t status = 0;
        before = hw.cmds;
        assert(iwm_sta_rx_ba_start(&sta, 5, 3, 64) == IWM_OK &&
               sta.ba_pending && hw.cmds == before + 1U &&
               hw.ids[before] == 0x18);
        assert(hw.last_sta[0] == 1 && hw.last_sta[16] == 0 &&
               hw.last_sta[17] == 0x08 && hw.last_sta[28] == 5 &&
               get16(hw.last_sta + 30) == 3 &&
               get16(hw.last_sta + 44) == 64);
        assert(iwm_sta_rx_ba_result(&sta, &tid, &status) == IWM_EBUSY);
        assert(iwm_rx_drain(&q) == IWM_OK && sta.ba_done && !sta.ba_pending);
        assert(iwm_sta_rx_ba_result(&sta, &tid, &status) == IWM_OK &&
               tid == 5 && status == 1 && !sta.ba_done);
        assert(iwm_sta_rx_ba_start(&sta, 8, 0, 65) == IWM_ERANGE);
        /* d140: remove the firmware agreement for TID 5, fire and forget */
        before = hw.cmds;
        assert(iwm_sta_rx_ba_remove(&sta, 5) == IWM_OK &&
               hw.cmds == before + 1U && hw.ids[before] == 0x18 &&
               hw.last_sta[0] == 1 && hw.last_sta[16] == 0 &&
               hw.last_sta[17] == 0x10 && hw.last_sta[28] == 0 &&
               hw.last_sta[29] == 5 && !sta.ba_pending && !sta.ba_done);
        assert(iwm_rx_drain(&q) == IWM_OK && !sta.ba_done);
        assert(iwm_sta_rx_ba_remove(&sta, 16) == IWM_ERANGE);
    }

    /* d88 transmit BA: Linux's ADD_STA modify clears TID 0 from the disable
     * mask and republishes data+management queues (0x430). */
    {
        uint8_t tid = 0xff;
        uint32_t status = 0;
        before = hw.cmds;
        assert(iwm_sta_tx_ba_start(&sta, 0) == IWM_OK &&
               sta.tx_ba_pending && hw.cmds == before + 1U &&
               hw.ids[before] == 0x18);
        assert(hw.last_sta[0] == 1 && get16(hw.last_sta + 2) == 0xfffeU &&
               hw.last_sta[16] == 0 && hw.last_sta[17] == 0x82 &&
               get32(hw.last_sta + 40) == IWM_TX_QMASK);
        assert(iwm_sta_tx_ba_result(&sta, &tid, &status) == IWM_EBUSY);
        assert(iwm_rx_drain(&q) == IWM_OK && sta.tx_ba_done &&
               sta.tx_ba_active);
        assert(iwm_sta_tx_ba_result(&sta, &tid, &status) == IWM_OK &&
               tid == 0 && status == 1 && !sta.tx_ba_done);
        assert(iwm_sta_tx_ba_start(&sta, 0) == IWM_EBUSY);
    }

    /* The initial rate can be changed while associated (the data-path rate
     * experiments of the driver): one LQ command, the same table with the
     * new rate, 0 back to the replayed table, refused when not up. */
    before = hw.cmds;
    assert(get32(hw.last_lq + 20) == 0x400fUL);
    assert(iwm_sta_set_lq_rate(&sta, 0x020aUL) == IWM_OK);
    assert(hw.cmds == before + 1U && hw.ids[before] == 0x4e &&
           sta.rate_base == 0x020aUL);
    assert(get32(hw.last_lq + 20) == 0x420aUL &&
           get32(hw.last_lq + 24) == 0x820aUL &&
           get32(hw.last_lq + 80) == 0x820aUL);
    assert(iwm_sta_set_lq_rate(&sta, 0x000dUL) == IWM_OK &&
           get32(hw.last_lq + 20) == 0x400dUL);
    assert(iwm_sta_set_lq_rate(&sta, 0) == IWM_OK &&
           get32(hw.last_lq + 20) == 0x400fUL && sta.rate_base == 0);
    assert(iwm_sta_set_lq_rate(0, 0) == IWM_EINVAL);

#if IWM_LQ_ADAPT && IWM_LQ_WINDOW == 128
    /* d100 rate adaptation (Linux rs_get_rate_action order).  An 80 MHz
     * long-GI table as iwm_sta_rates_from_assoc() builds it: NSS2 MCS 9-5,
     * NSS1 (STBC) MCS 9-1, legacy 24 and 12 Mbit/s. */
    assert(iwm_rate_kbps(0x4c00f819UL) == 1733333UL);     /* Linux 160 MHz */
    assert(iwm_rate_kbps(0x4c00d019UL) == 780000UL);
    assert(iwm_rate_kbps(0x4c02d009UL) == 390000UL);
    assert(iwm_rate_kbps(0x4800c10dUL) == 104000UL);      /* HT MCS 13 */
    assert(iwm_rate_kbps(0x4009UL) == 24000UL && iwm_rate_kbps(0x420aUL) == 1000UL);
    assert(iwm_rate_kbps(0x0aUL | IWM_RATE_VHT) == 0);    /* MCS 10 */
    {
        static uint8_t tr[44];
        static uint8_t ba[28];
        unsigned k;
        for (k = 0; k < 5U; ++k)
            sta.lq[k] = 0x4c00d019UL - k;              /* NSS2 MCS 9..5 */
        for (k = 5; k < 14U; ++k)
            sta.lq[k] = 0x4c02d009UL - (k - 5U);       /* NSS1 MCS 9..1 */
        sta.lq[14] = 0x4009UL;
        sta.lq[15] = 0x8005UL;
        sta.lq_valid = 1;
        sta.lq_use = 1;
        sta.lq_mimo = 5;
        sta.lq_start = 0;
        sta.lq_pending = 0;
        memset(sta.lq_att, 0, sizeof(sta.lq_att));
        memset(sta.lq_succ, 0, sizeof(sta.lq_succ));
        memset(sta.lq_sr, 0xff, sizeof(sta.lq_sr));
        memset(sta.lq_age, 0, sizeof(sta.lq_age));
        /* single frames at the top rate, each with one retry: the top entry
         * failed every time (success ratio 0) -> forced step down */
        memset(tr, 0, sizeof(tr));
        tr[0] = 1;
        tr[3] = 1;
        put32(tr + 4, sta.lq[0]);
        put16(tr + 36, 0x0201);
        for (k = 0; k < IWM_LQ_WINDOW; ++k)
            iwm_sta_notif(&sta, IWM_TX_CMD_TX, 0, DQS(k & 0x3fU), tr,
                          sizeof(tr));
        assert(sta.lq_sr[0] == 0 && sta.lq_pending == 1 && sta.lq_start == 0);
        before = hw.cmds;
        assert(iwm_sta_rate_adapt_poll(&sta) == IWM_OK &&
               hw.cmds == before + 1U && sta.lq_start == 1 &&
               sta.lq_down == 1 &&
               get32(hw.last_lq + IWM_STA_LQ_RATE_OFF) == sta.lq[1] &&
               hw.last_lq[IWM_STA_LQ_MIMO_OFF] == 4);
        lq_ack(&sta);
        /* clean at entry 1: the entry above is known bad, the one below is
         * not needed (ratio >= IWM_LQ_SR_NO_DOWN) -> hold */
        tr[3] = 0;
        put32(tr + 4, sta.lq[1]);
        before = sta.lq_hold;
        for (k = 0; k < IWM_LQ_WINDOW; ++k)
            iwm_sta_notif(&sta, IWM_TX_CMD_TX, 0, DQS(k & 0x3fU), tr,
                          sizeof(tr));
        assert(sta.lq_sr[1] == 100 && sta.lq_pending == 0 &&
               sta.lq_hold == before + 1U);
        /* entry 0's ratio ages out: the next decision probes it again */
        sta.lq_age[0] = IWM_LQ_STALE;
        for (k = 0; k < IWM_LQ_WINDOW; ++k)
            iwm_sta_notif(&sta, IWM_TX_CMD_TX, 0, DQS(k & 0x3fU), tr,
                          sizeof(tr));
        assert(sta.lq_sr[0] == -1 && sta.lq_pending == -1);
        assert(iwm_sta_rate_adapt_poll(&sta) == IWM_OK && sta.lq_start == 0 &&
               sta.lq_up == 1);
        lq_ack(&sta);
        /* BA notifications at entry 0: an empty BA (nothing acknowledged)
         * counts as one lost attempt (Linux), not 64.  1 + 64 + 64
         * attempts, 128 acknowledged: ratio 99; the entry below (100 %,
         * 702 Mbit/s) is slower in throughput -> hold.  d99 would have
         * counted 64 of 192 lost (33 %) and stepped down. */
        memset(tr, 0, sizeof(tr));
        tr[0] = 2;                                   /* A-MPDU TX response */
        put32(tr + 4, sta.lq[0]);
        iwm_sta_notif(&sta, IWM_TX_CMD_TX, 0, DQS(1), tr, sizeof(tr));
        assert(sta.lq_agg_rate == sta.lq[0]);
        memset(ba, 0, sizeof(ba));
        ba[20] = 0x0b;                    /* flow 11: no reclaim in this test */
        ba[24] = 64;
        ba[25] = 0;
        before = sta.lq_hold;
        {
            /* d137: the rate histogram counts every MPDU of the BA at the
             * aggregate's rate: 64 sent, none acked, then 64 of 64. */
            uint32_t att = sta.tx_rates.att[IWM_RH_VHT];
            uint32_t ok = sta.tx_rates.ok[IWM_RH_VHT];
            assert(sta.lq[0] & IWM_RATE_VHT);
            iwm_sta_notif(&sta, IWM_STA_CMD_BA_NOTIF, 0, 0, ba, sizeof(ba));
            assert(sta.tx_rates.att[IWM_RH_VHT] == att + 64U &&
                   sta.tx_rates.ok[IWM_RH_VHT] == ok &&
                   sta.tx_rates.last == sta.lq[0]);
        }
        assert(sta.lq_att[0] == 1 && sta.lq_succ[0] == 0);
        ba[25] = 64;
        {
            uint32_t ok = sta.tx_rates.ok[IWM_RH_VHT];
            iwm_sta_notif(&sta, IWM_STA_CMD_BA_NOTIF, 0, 0, ba, sizeof(ba));
            assert(sta.tx_rates.ok[IWM_RH_VHT] == ok + 64U);
        }
        iwm_sta_notif(&sta, IWM_STA_CMD_BA_NOTIF, 0, 0, ba, sizeof(ba));
        assert(sta.lq_sr[0] == 99 && sta.lq_pending == 0 &&
               sta.lq_hold == before + 1U);
        /* d138: that was the first decision after the probe up: it held */
        assert(sta.lq_probe_ok == 1U && sta.lq_probe_fail == 0U &&
               sta.lq_up_stale == IWM_LQ_STALE_UP && sta.lq_probe == 0);
        /* an aggregate sent at a fallback entry counts there */
        put32(tr + 4, sta.lq[2]);
        iwm_sta_notif(&sta, IWM_TX_CMD_TX, 0, DQS(2), tr, sizeof(tr));
        iwm_sta_notif(&sta, IWM_STA_CMD_BA_NOTIF, 0, 0, ba, sizeof(ba));
        iwm_sta_notif(&sta, IWM_STA_CMD_BA_NOTIF, 0, 0, ba, sizeof(ba));
        assert(sta.lq_sr[2] == 100 && sta.lq_att[0] == 0 &&
               sta.lq_start == 0 && sta.lq_pending == 0);
        /* a rate not in the table is a miss and counts nowhere */
        before = sta.lq_attr_miss;
        put32(tr + 4, 0x1234UL);
        iwm_sta_notif(&sta, IWM_TX_CMD_TX, 0, DQS(3), tr, sizeof(tr));
        iwm_sta_notif(&sta, IWM_STA_CMD_BA_NOTIF, 0, 0, ba, sizeof(ba));
        assert(sta.lq_attr_miss == before + 1U && sta.lq_att[0] == 0);
        /* two streams to one: NSS2 MCS 5 (468 Mbit/s) moves to NSS1 MCS 9
         * (390 Mbit/s) only while 468 x ratio is below 390 */
        sta.lq_start = 4;
        sta.lq_sr[3] = 0;                 /* the entry above is known bad */
        sta.lq_age[3] = 0;
        put32(tr + 4, sta.lq[4]);
        iwm_sta_notif(&sta, IWM_TX_CMD_TX, 0, DQS(4), tr, sizeof(tr));
        ba[24] = 64;
        ba[25] = 54;                      /* 108 of 128: ratio 84 */
        iwm_sta_notif(&sta, IWM_STA_CMD_BA_NOTIF, 0, 0, ba, sizeof(ba));
        iwm_sta_notif(&sta, IWM_STA_CMD_BA_NOTIF, 0, 0, ba, sizeof(ba));
        assert(sta.lq_sr[4] == 84 && sta.lq_pending == 0);
        ba[25] = 45;                      /* 90 of 128: ratio 70 */
        iwm_sta_notif(&sta, IWM_STA_CMD_BA_NOTIF, 0, 0, ba, sizeof(ba));
        iwm_sta_notif(&sta, IWM_STA_CMD_BA_NOTIF, 0, 0, ba, sizeof(ba));
        assert(sta.lq_sr[4] == 70 && sta.lq_pending == 1);
        assert(iwm_sta_rate_adapt_poll(&sta) == IWM_OK && sta.lq_start == 5 &&
               hw.last_lq[IWM_STA_LQ_MIMO_OFF] == 0);
        /* a lost response must not stop adaptation for good */
        assert(sta.lq_wait && sta.lq_acked == 2);
        sta.lq_pending = 1;
        for (k = 0; k + 1U < IWM_LQ_WAIT_POLLS; ++k)
            assert(iwm_sta_rate_adapt_poll(&sta) == IWM_OK &&
                   sta.lq_start == 5 && sta.lq_wait);
        assert(iwm_sta_rate_adapt_poll(&sta) == IWM_OK &&
               sta.lq_lost == 1 && sta.lq_start == 6 && sta.lq_wait);
        lq_ack(&sta);
        sta.lq_start = 5;
        ba[25] = 70;                      /* done > txed is clamped */
        iwm_sta_notif(&sta, IWM_STA_CMD_BA_NOTIF, 0, 0, ba, 25);  /* short */
        assert(sta.lq_att[5] == 0);
#if IWM_LQ_STALE_UP < IWM_LQ_STALE
        /* d138: check.log.  Head 1 (NSS2 MCS 8) after one window of 66 % at
         * entry 0; entry 2 measured at 99 %.  Clean windows at entry 1 hold
         * while entry 0's 66 % is current; after IWM_LQ_STALE_UP decisions
         * it is forgotten and entry 0 is probed (d137: after 256). */
        {
            unsigned d;
            uint32_t pf = sta.lq_probe_fail;
            sta.lq_start = 1;
            sta.lq_pending = 0;
            sta.lq_up_stale = 0;
            sta.lq_probe = 0;
            memset(sta.lq_att, 0, sizeof(sta.lq_att));
            memset(sta.lq_succ, 0, sizeof(sta.lq_succ));
            memset(sta.lq_sr, 0xff, sizeof(sta.lq_sr));
            memset(sta.lq_age, 0, sizeof(sta.lq_age));
            sta.lq_sr[0] = 66;
            sta.lq_sr[2] = 99;
            memset(tr, 0, sizeof(tr));
            tr[0] = 1;
            put32(tr + 4, sta.lq[1]);
            put16(tr + 36, 0x0201);
            for (d = 0; d < IWM_LQ_STALE_UP; ++d) {
                for (k = 0; k < IWM_LQ_WINDOW; ++k)
                    iwm_sta_notif(&sta, IWM_TX_CMD_TX, 0, DQS(k & 0x3fU), tr,
                                  sizeof(tr));
                assert(sta.lq_pending == 0 && sta.lq_sr[0] == 66);
                sta.lq_age[2] = 0;           /* keep entry 2 current */
            }
            for (k = 0; k < IWM_LQ_WINDOW; ++k)
                iwm_sta_notif(&sta, IWM_TX_CMD_TX, 0, DQS(k & 0x3fU), tr,
                              sizeof(tr));
            assert(sta.lq_sr[0] == -1 && sta.lq_pending == -1 &&
                   sta.lq_probe == 1);
            assert(iwm_sta_rate_adapt_poll(&sta) == IWM_OK &&
                   sta.lq_start == 0);
            lq_ack(&sta);
            /* the probe fails (66 % again): straight back down, and the
             * next probe waits twice as long */
            put32(tr + 4, sta.lq[0]);
            for (k = 0; k < IWM_LQ_WINDOW; ++k) {
                tr[3] = (k % 3U) == 0U ? 1U : 0U;
                if (tr[3])
                    put32(tr + 4, sta.lq[1]);
                else
                    put32(tr + 4, sta.lq[0]);
                iwm_sta_notif(&sta, IWM_TX_CMD_TX, 0, DQS(k & 0x3fU), tr,
                              sizeof(tr));
            }
            assert(sta.lq_pending > 0 && sta.lq_probe_fail == pf + 1U &&
                   sta.lq_up_stale == 2U * IWM_LQ_STALE_UP);
            assert(iwm_sta_rate_adapt_poll(&sta) == IWM_OK &&
                   sta.lq_start >= 1);
            lq_ack(&sta);
            tr[3] = 0;
            sta.lq_up_stale = 0;
            sta.lq_probe = 0;
        }
#endif
        sta.lq_start = 0;
        sta.lq_pending = 0;
        memset(sta.lq_att, 0, sizeof(sta.lq_att));
        memset(sta.lq_succ, 0, sizeof(sta.lq_succ));

        /* d122: single frames in the Linux reading (reported rate = the
         * entry that carried the acknowledged attempt).  Head 0; every
         * frame fails at entries 0-5 and gets through at entry 6 (NSS1
         * MCS 8, r = 6).  The walk charges 0-5 with a failure and 6 with
         * a success; d121 charged entry 6 with a failure only. */
        memset(sta.lq_sr, 0xff, sizeof(sta.lq_sr));
        memset(sta.lq_age, 0, sizeof(sta.lq_age));
        memset(tr, 0, sizeof(tr));
        tr[0] = 1;
        tr[3] = 6;
        put32(tr + 4, sta.lq[6]);
        put16(tr + 36, 0x0201);
        before = sta.lq_sf_final;
        for (k = 0; k + 1U < IWM_LQ_WINDOW; ++k)
            iwm_sta_notif(&sta, IWM_TX_CMD_TX, 0, DQS(k & 0x3fU), tr,
                          sizeof(tr));
        assert(sta.lq_sf_final == before + IWM_LQ_WINDOW - 1U);
        assert(sta.lq_att[0] == IWM_LQ_WINDOW - 1U && sta.lq_succ[0] == 0 &&
               sta.lq_att[5] == IWM_LQ_WINDOW - 1U && sta.lq_succ[5] == 0 &&
               sta.lq_att[6] == IWM_LQ_WINDOW - 1U &&
               sta.lq_succ[6] == IWM_LQ_WINDOW - 1U && sta.lq_att[7] == 0);
        /* the 128th frame closes every window: entry 0 at 0 % (forced
         * down); entries 1-5 at 0 %, entry 6 at 100 % -> straight to 6 */
        iwm_sta_notif(&sta, IWM_TX_CMD_TX, 0, DQS(1), tr, sizeof(tr));
        assert(sta.lq_sr[0] == 0 && sta.lq_sr[5] == 0 &&
               sta.lq_sr[6] == 100 && sta.lq_pending == 6);
        before = sta.lq_jump;
        assert(iwm_sta_rate_adapt_poll(&sta) == IWM_OK && sta.lq_start == 6 &&
               sta.lq_jump == before + 5U &&
               get32(hw.last_lq + IWM_STA_LQ_RATE_OFF) == sta.lq[6]);
        lq_ack(&sta);
        /* head 6 now: a clean frame there counts as a success at 6 */
        tr[3] = 0;
        before = sta.lq_sf_clean;
        iwm_sta_notif(&sta, IWM_TX_CMD_TX, 0, DQS(2), tr, sizeof(tr));
        assert(sta.lq_sf_clean == before + 1U && sta.lq_att[6] == 1 &&
               sta.lq_succ[6] == 1);
        /* the head's rate with retries: the other reading, one failure at
         * the head only */
        tr[3] = 2;
        before = sta.lq_sf_initial;
        iwm_sta_notif(&sta, IWM_TX_CMD_TX, 0, DQS(3), tr, sizeof(tr));
        assert(sta.lq_sf_initial == before + 1U && sta.lq_att[6] == 2 &&
               sta.lq_succ[6] == 1 && sta.lq_att[7] == 0 && sta.lq_att[8] == 0);
        /* a straggler from the old table (head 0's rate, no retry) */
        tr[3] = 0;
        put32(tr + 4, sta.lq[0]);
        before = sta.lq_sf_other;
        iwm_sta_notif(&sta, IWM_TX_CMD_TX, 0, DQS(4), tr, sizeof(tr));
        assert(sta.lq_sf_other == before + 1U && sta.lq_att[0] == 0);
        /* the walk past the end of the table stays on the last entry */
        sta.lq_start = 14;
        memset(sta.lq_att, 0, sizeof(sta.lq_att));
        memset(sta.lq_succ, 0, sizeof(sta.lq_succ));
        tr[3] = 3;
        put32(tr + 4, sta.lq[15]);
        iwm_sta_notif(&sta, IWM_TX_CMD_TX, 0, DQS(5), tr, sizeof(tr));
        assert(sta.lq_att[14] == 1 && sta.lq_succ[14] == 0 &&
               sta.lq_att[15] == 3 && sta.lq_succ[15] == 1);
        /* d123: on a VHT link the head stops at entry 13 (NSS1 MCS 1);
         * entry 14 (OFDM 24M) is never the head, and no LQ is sent */
        {
            uint8_t vht = sta.lq_vht, ht = sta.lq_ht;
            unsigned cmds;
            sta.lq_vht = 1;
            sta.lq_start = 13;
            sta.lq_pending = 1;
            before = sta.lq_floor;
            cmds = hw.cmds;
#if !IWM_LQ_LEGACY_HEAD
            assert(iwm_sta_rate_adapt_poll(&sta) == IWM_OK &&
                   sta.lq_start == 13 && sta.lq_floor == before + 1U &&
                   hw.cmds == cmds && !sta.lq_pending);
            /* a multi-step decision from 10 is cut at 13 */
            sta.lq_start = 10;
            sta.lq_pending = 5;
            assert(iwm_sta_rate_adapt_poll(&sta) == IWM_OK &&
                   sta.lq_start == 13 &&
                   get32(hw.last_lq + IWM_STA_LQ_RATE_OFF) == sta.lq[13]);
            lq_ack(&sta);
#else
            /* d124 default: the head may take the legacy entry 14 */
            assert(iwm_sta_rate_adapt_poll(&sta) == IWM_OK &&
                   sta.lq_start == 14 && sta.lq_floor == before &&
                   hw.cmds == cmds + 1U);
            lq_ack(&sta);
            sta.lq_start = 13;
#endif
            /* a legacy-only link still uses the legacy entries as head */
            sta.lq_vht = 0;
            sta.lq_ht = 0;
            sta.lq_pending = 1;
            assert(iwm_sta_rate_adapt_poll(&sta) == IWM_OK &&
                   sta.lq_start == 14);
            lq_ack(&sta);
            sta.lq_vht = vht;
            sta.lq_ht = ht;
        }
        sta.lq_start = 0;
        sta.lq_pending = 0;
        memset(sta.lq_att, 0, sizeof(sta.lq_att));
        memset(sta.lq_succ, 0, sizeof(sta.lq_succ));
        memset(sta.lq_sr, 0xff, sizeof(sta.lq_sr));
    }
#endif

    /* ADD_STA carries the AP's aggregation limits: size from bits 0-1 and
     * density from bits 2-4 of its A-MPDU parameters byte (w17: 0x03 -> size 3,
     * density 0; the replayed capture had size 3, density 5). */
    assert(sta.ht_ampdu_valid == 0);
    assert(iwm_sta_build(&sta, &iwm_sta_seq_up[2], buf) == IWM_OK);
    assert(get32(buf + 20) == 0x12980000UL);           /* replayed: no AP data */
    sta.ht_ampdu_valid = 1;
    sta.ht_ampdu = 0x03;
    assert(iwm_sta_build(&sta, &iwm_sta_seq_up[2], buf) == IWM_OK);
    assert(get32(buf + 20) == 0x10180000UL && get32(buf + 24) == 0x3ffa0000UL);
    sta.ht_ampdu = 0x17;                                 /* size 3, density 5 */
    assert(iwm_sta_build(&sta, &iwm_sta_seq_up[2], buf) == IWM_OK);
    assert(get32(buf + 20) == 0x12980000UL);
    sta.ht_ampdu = 0x0e;                                 /* size 2, density 3 */
    assert(iwm_sta_build(&sta, &iwm_sta_seq_up[5], buf) == IWM_OK);
    assert(get32(buf + 20) == 0x11900000UL);
    assert(iwm_sta_build(&sta, &iwm_sta_seq_pre[11], buf) == IWM_OK);  /* not flagged */
    /* w19: the last ADD_STA of the association (it enables queue 4; Linux #102)
     * still carried size 3 / density 5, Linux sent 0x10180000 on this AP. */
    sta.ht_ampdu = 0x03;
    assert(iwm_sta_seq_up[IWM_STA_UP - 1].id == 0x018 &&
           (iwm_sta_seq_up[IWM_STA_UP - 1].flags & IWM_SS_STAHT));
    assert(iwm_sta_build(&sta, &iwm_sta_seq_up[IWM_STA_UP - 1], buf) == IWM_OK);
    assert(get32(buf + 20) == 0x10180000UL && get32(buf + 24) == 0x3ffa0000UL);
    sta.ht_ampdu_valid = 0;
    assert(iwm_sta_build(&sta, &iwm_sta_seq_up[IWM_STA_UP - 1], buf) == IWM_OK);
    assert(get32(buf + 20) == 0x12980000UL);          /* no AP data: replayed */

    /* The Linux tail #96-#99: MAC context, power with PM on, beacon filter,
     * multicast filter with the solicited-node address of the own MAC. */
    before = hw.cmds;
    assert(iwm_sta_send_tail(&sta) == IWM_OK && hw.cmds == before + 4U);
    assert(hw.ids[before] == 0x28 && hw.ids[before + 1] == 0xa9 &&
           hw.ids[before + 2] == 0xd2 && hw.ids[before + 3] == 0xd0);
    assert(get32(hw.last_mac + 0x64) == 1 && get32(hw.last_mac + 0x88) == 5 &&
           get32(hw.last_mac + IWM_STA_MAC_FILTER_OFF) == 0x04U);
    assert(get16(hw.last_pm + 4) == 0x1003 && get16(hw.last_pm + 6) == 25 &&
           get32(hw.last_pm + 8) == 100000UL && hw.last_pm[34] == 20 &&
           hw.last_pm[36] == 50);
    assert(get32(hw.last_bf + 0) == 5 && get32(hw.last_bf + 8) == 0x48 &&
           get32(hw.last_bf + 40) == 1);
    assert(hw.last_mc[2] == 3 && memcmp(hw.last_mc + 4, AP, 6) == 0 &&
           memcmp(hw.last_mc + 12, "\x33\x33\x00\x00\x00\x01", 6) == 0 &&
           memcmp(hw.last_mc + 18, "\x01\x00\x5e\x00\x00\x01", 6) == 0 &&
           memcmp(hw.last_mc + 24, "\x33\x33\xff\x33\x44\x55", 6) == 0);
    assert(iwm_sta_send_tail(0) == IWM_EINVAL);
    /* the tail left power management on; power_off sends the replayed table */
    before = hw.cmds;
    assert(iwm_sta_power_off(&sta) == IWM_OK && hw.cmds == before + 1U &&
           hw.ids[before] == 0xa9 && get16(hw.last_pm + 4) == 0x0001);
    assert(iwm_sta_power_off(0) == IWM_EINVAL);

    /* Receive filter window: promiscuous data, then back. */
    before = hw.cmds;
    assert(iwm_sta_set_filter(&sta, IWM_MAC_FILTER_IN_PROMISC) == IWM_OK &&
           hw.cmds == before + 1U && hw.ids[before] == 0x28 &&
           get32(hw.last_mac + IWM_STA_MAC_FILTER_OFF) == 0x05U &&
           sta.filter_or == 1UL);
    assert(iwm_sta_set_filter(&sta, 0) == IWM_OK &&
           get32(hw.last_mac + IWM_STA_MAC_FILTER_OFF) == 0x04U);
    assert(iwm_sta_set_filter(0, 0) == IWM_EINVAL);
    {
        struct iwm_sta idle;
        memset(&idle, 0, sizeof(idle));
        assert(iwm_sta_send_tail(&idle) == IWM_ESTATE &&
               iwm_sta_set_filter(&idle, 1) == IWM_ESTATE);
    }

    /* Data path on queue 4 (enabled by the post-association set). */
    {
        static struct iwm_data d;
        static uint8_t eth[60];
        struct iwm_tx_fq *dq = iwm_tx_fq_get(&tx, IWM_TX_DATA_QUEUE);
        const uint8_t *db;
        iwm_data_init(&d, &tx);
        memset(eth, 0x5a, sizeof(eth));
        eth[12] = 0x08;
        eth[13] = 0x06;
        assert(iwm_data_tx(&d, eth, 60) == IWM_ESTATE);   /* not linked */
        iwm_data_link(&d, OWN, AP);
        assert(iwm_data_tx(&d, eth, 60) == IWM_OK && d.tx_ok == 1 && d.seq == 1);
        assert(dq->sent == 1 && dq->write == 1);
        db = (const uint8_t *)dq->bufs.vaddr;
        assert(db[0] == IWM_TX_CMD_TX && get16(db + 2) == DQS(0));
        assert(get16(db + 4) == 80U && get16(db + 6) == 0x2d00);  /* len, MH */
        assert(get32(db + 8) == (0x818UL | IWM_TX_FLG_MH_PAD) &&
               db[4 + 16] == 0);                    /* flags (+MH_PAD), sta */
        assert(db[4 + 0x31] == 0x3c && db[4 + 0x32] == 0x0f &&
               db[4 + 0x33] == IWM_DATA_TID);                      /* tid_tspec */
        assert(db[60 + 24] == IWM_DATA_TID);                        /* QoS TID */
        assert(db[60] == 0x88 && db[61] == 0x01 && memcmp(db + 64, AP, 6) == 0);
        assert(db[86] == 0 && db[87] == 0);                         /* pad */
        assert(db[88] == 0xaa && db[94] == 0x08 && db[95] == 0x06);
        assert(iwm_data_tx(&d, eth, 60) == IWM_OK && d.seq == 2);
        db += IWM_TX_FRAME_BUF_SIZE;
        assert(db[60 + 22] == 0x10);                                /* seq 1 */
        /* d62: EAPOL as Linux sends it: tx_flags 0x8, explicit rate,
         * pm_frame_timeout 2; other data keeps the template */
        eth[12] = 0x88;
        eth[13] = 0x8e;
        eth[14] = 1;
        eth[15] = 3;
        eth[19] = 0x01;
        eth[20] = 0x0a;                                             /* M2 */
        d.eapol_rate = 0x820aUL;
        assert(iwm_data_tx(&d, eth, 60) == IWM_OK && d.eapol_tx[2] == 1U);
        db += IWM_TX_FRAME_BUF_SIZE;
        assert(get32(db + 8) == (0x8UL | IWM_TX_FLG_MH_PAD) &&
               get32(db + 16) == 0x820aUL);
        assert(get16(db + 4 + 52) == IWM_EAPOL_PM && db[4 + 17] == 0);
        d.eapol_rate = 0;
        assert(iwm_data_tx(&d, eth, 60) == IWM_OK);
        db += IWM_TX_FRAME_BUF_SIZE;
        assert(get32(db + 16) == IWM_DATA_EAPOL_RATE_DEF);
        eth[12] = 0x08;
        eth[13] = 0x06;
        assert(iwm_data_tx(&d, eth, 60) == IWM_OK);
        db += IWM_TX_FRAME_BUF_SIZE;
        assert(get32(db + 8) == (0x818UL | IWM_TX_FLG_MH_PAD) &&
               get32(db + 16) == 0 &&
               get16(db + 4 + 52) == 0);
        /* d141: 5 GHz data without the BT priority bits, as Linux sends it */
        iwm_data_set_band(&d, 1);
        assert(iwm_data_tx(&d, eth, 60) == IWM_OK);
        db += IWM_TX_FRAME_BUF_SIZE;
        assert(get32(db + 8) == ((IWM_DATA_5G_BT_PRIO ? 0x818UL : 0x18UL) |
                                 IWM_TX_FLG_MH_PAD));
        iwm_data_set_band(&d, 0);
        /* d73: encrypted data: MH size counts the CCMP header (Linux 0x3100),
         * the pad stays after the 26-byte header, the CCMP header follows */
        {
            static const uint8_t k[16] = { 1, 2, 3, 4, 5, 6, 7, 8,
                                           9, 10, 11, 12, 13, 14, 15, 16 };
            static const uint8_t k2[16] = { 16, 15, 14, 13, 12, 11, 10, 9,
                                            8, 7, 6, 5, 4, 3, 2, 1 };
            assert(iwm_data_set_ptk(&d, k, 0) == IWM_OK);
            assert(iwm_data_tx(&d, eth, 60) == IWM_OK);
            db += IWM_TX_FRAME_BUF_SIZE;
            assert(get16(db + 4) == 88U && get16(db + 6) == 0x3100U);
            assert(db[4 + 17] == IWM_DATA_SEC_CCM && db[61] == 0x41);
            assert(db[86] == 0 && db[87] == 0);                     /* pad */
            assert(db[88] == 1 && db[91] == 0x20 && db[96] == 0xaa);
            /* Pairwise rekey: publish the new key atomically and restart its
             * PN space.  The next encrypted frame uses PN 1 and key k2. */
            assert(iwm_data_set_ptk(&d, k2, 0) == IWM_OK &&
                   d.ptk_installs == 2 && d.ptk_pn_lo == 0);
            assert(iwm_data_tx(&d, eth, 60) == IWM_OK && d.ptk_pn_lo == 1);
            db += IWM_TX_FRAME_BUF_SIZE;
            assert(db[88] == 1 && memcmp(db + 4 + IWM_DATA_TXCMD_KEY_OFF,
                                        k2, 16) == 0);
            iwm_data_clear_ptk(&d);
            assert(iwm_data_tx(&d, eth, 60) == IWM_OK);
            db += IWM_TX_FRAME_BUF_SIZE;
            assert(get16(db + 6) == 0x2d00U);           /* clear: MH 13 + pad */
        }
    }

    /* Action frame (ADDBA response) while associated: queue 5, Linux
     * pm_frame_timeout 0 (association request 3, authentication 2). */
    {
        static uint8_t act[33];
        const uint8_t *ab;
        memset(act, 0, sizeof(act));
        act[0] = 0xd0;
        memcpy(act + 4, AP, 6);
        memcpy(act + 10, OWN, 6);
        memcpy(act + 16, AP, 6);
        act[24] = 3; act[25] = 1; act[26] = 0xaa; act[27] = 37;
        before = (unsigned)fq->sent;
        assert(iwm_sta_tx_mgmt(&sta, act, sizeof(act)) == IWM_OK);
        assert(fq->sent == before + 1U);
        ab = (const uint8_t *)fq->bufs.vaddr +
             (uint32_t)(before & (IWM_TX_FRAME_WINDOW - 1U)) * IWM_TX_FRAME_BUF_SIZE;
        assert(get16(ab + 4 + IWM_STA_TX_PM_TIMEOUT_OFF) == 0);
        assert(get16(ab + 4) == 33U && ab[60] == 0xd0 && ab[60 + 25] == 1);
        (void)iwm_rx_drain(&q);                  /* its TX response */
    }

    /* Rekey robustness: replace the pairwise slot in place, install a new GTK
     * before removing the old GTK, and keep key bytes out of command logs. */
    {
        struct iwm_sta_key key;
        uint32_t status = 0;
        unsigned k;
        memset(&key, 0, sizeof(key));
        key.pairwise = 1;
        key.keylen = 16;
        for (k = 0; k < 16U; ++k)
            key.key[k] = (uint8_t)(k + 1U);
        assert(iwm_sta_set_key(&sta, &key, 0, &status) == IWM_OK && status == 1 &&
               hw.last_key[1] == IWM_STA_KEY_OFF_PAIRWISE &&
               memcmp(hw.last_key + 4, key.key, 16) == 0);
        for (k = 0; k < 16U; ++k)
            key.key[k] = (uint8_t)(0xa0U + k);
        assert(iwm_sta_set_key(&sta, &key, 0, &status) == IWM_OK &&
               memcmp(hw.last_key + 4, key.key, 16) == 0);
        key.pairwise = 0;
        key.keyid = 1;
        assert(iwm_sta_set_key(&sta, &key, 0, &status) == IWM_OK &&
               hw.last_key[1] == 1 && (get16(hw.last_key + 2) &
               IWM_STA_KEY_FLG_MCAST));
        key.keyid = 2;
        assert(iwm_sta_set_key(&sta, &key, 0, &status) == IWM_OK &&
               hw.last_key[1] == 2);
        key.keyid = 1;
        assert(iwm_sta_set_key(&sta, &key, 1, &status) == IWM_OK &&
               (get16(hw.last_key + 2) & IWM_STA_KEY_FLG_NOT_VALID) &&
               get32(hw.last_key + 4) == 0);
        /* d120: management frame protection: STA_KEY_MFP on the added key
         * (pairwise 0x800a, group id 1 0xc10a); never on a removal. */
        assert(!(get16(hw.last_key + 2) & IWM_STA_KEY_FLG_MFP));
        key.mfp = 1;
        key.pairwise = 1;
        key.keyid = 0;
        assert(iwm_sta_set_key(&sta, &key, 0, &status) == IWM_OK &&
               get16(hw.last_key + 2) == 0x800aU);
        key.pairwise = 0;
        key.keyid = 1;
        assert(iwm_sta_set_key(&sta, &key, 0, &status) == IWM_OK &&
               get16(hw.last_key + 2) == 0xc10aU);
        assert(iwm_sta_set_key(&sta, &key, 1, &status) == IWM_OK &&
               !(get16(hw.last_key + 2) & IWM_STA_KEY_FLG_MFP));
        /* IGTK/BIGTK use CMAC, management key slots 4-7 and an initial IPN. */
        memset(&key, 0, sizeof(key));
        key.keyid = 4;
        key.keylen = 16;
        key.cipher = IWM_STA_KEY_CIPHER_CMAC;
        key.mfp = 1;
        key.rx_seq_valid = 1;
        key.rx_seq[0] = 0x23;
        memset(key.key, 0x5a, sizeof(key.key));
        assert(iwm_sta_set_key(&sta, &key, 0, &status) == IWM_OK &&
               hw.last_key[1] == 4 && get16(hw.last_key + 2) == 0xc00eU &&
               hw.last_key[36] == 0x23);
    }

    /* Disconnect: full sequence minus the two skipped RX-queue syncs (0x502);
     * queues back to 0. */
    before = hw.cmds;
    iwm_sta_teardown(&sta);
    assert(hw.cmds == before + IWM_STA_DOWN - 2U && sta.phase == IWM_STP_IDLE);
    {
        unsigned k = 0, skipped = 0;
        for (i = 0; i < IWM_STA_DOWN; ++i) {
            if (iwm_sta_seq_down[i].flags & IWM_SS_SKIP) {
                assert(iwm_sta_seq_down[i].id == 0x502U);
                ++skipped;
                continue;
            }
            assert(hw.ids[before + k] == iwm_sta_seq_down[i].id);
            ++k;
        }
        assert(skipped == 2U && k == IWM_STA_DOWN - 2U);
    }
    for (i = 0; i < hw.cmds; ++i)
        assert(hw.ids[i] != 0x502U);
    assert(fq->read == 0 && fq->write == 0);
    iwm_sta_teardown(&sta);                          /* idempotent */
    assert(hw.cmds == before + IWM_STA_DOWN - 2U);

    /* Unsupported transitions. */
    assert(iwm_sta_tx_mgmt(&sta, auth, sizeof(auth)) == IWM_ESTATE);
    assert(iwm_sta_up(&sta, 1) == IWM_ESTATE);
    teardown_all();

    /* ---- failure inside the pre-auth set: short teardown */
    setup();
    hw.fail_id = 0x18;                                /* first ADD_STA times out */
    bss = bss_at(2412000UL);
    assert(iwm_sta_prepare(&sta, &bss, OWN) == IWM_ETIMEDOUT);
    assert(sta.phase == IWM_STP_FAILED && sta.fail_id == 0x18);
    before = hw.cmds;
    hw.fail_id = 0;
    iwm_sta_teardown(&sta);
    assert(hw.cmds == before + IWM_STA_ABORT && sta.phase == IWM_STP_IDLE);
    assert(hw.ids[before] == 0x1e && hw.ids[before + IWM_STA_ABORT - 1U] == 0x08);
    teardown_all();

    /* ---- no time-event notification: logged wait, not fatal; short
     * teardown removes the still-active time event first */
    setup();
    hw.no_te_notif = 1;
    bss = bss_at(2412000UL);
    assert(iwm_sta_prepare(&sta, &bss, OWN) == IWM_OK);
    assert(!sta.te_started && sta.te_wait_us == IWM_STA_TE_WAIT_US && sta.te_active);
    before = hw.cmds;
    iwm_sta_teardown(&sta);
    assert(hw.cmds == before + 1U + IWM_STA_ABORT && hw.ids[before] == 0x29);
    teardown_all();

    /* ---- d20: a command timeout ends the set at once; two in a row mark the
     * firmware dead and further commands fail without waiting. */
    setup();
    bss = bss_at(2412000UL);
    assert(iwm_sta_prepare(&sta, &bss, OWN) == IWM_OK);
    assert(iwm_sta_tx_mgmt(&sta, auth, sizeof(auth)) == IWM_OK);
    {
        static uint8_t ar[46];
        memcpy(ar, auth, 24);
        ar[0] = 0x00;
        assert(iwm_sta_tx_mgmt(&sta, ar, sizeof(ar)) == IWM_OK);
    }
    assert(iwm_sta_up(&sta, 5) == IWM_OK && sta.phase == IWM_STP_UP);
    assert(rt.cmd_timeouts == 0 && !rt.dead);
    before = hw.cmds;
    hw.fail_id = 0xa9;                       /* 2nd teardown command: no answer */
    iwm_sta_teardown(&sta);
    assert(sta.phase == IWM_STP_IDLE && sta.fail_id == 0xa9);
    assert(hw.cmds == before + 2U);          /* 0x28 answered, 0xa9 timed out, stop */
    assert(rt.cmd_timeouts == 1 && rt.consec_timeouts == 1 && !rt.dead);
    before = hw.cmds;
    assert(iwm_rt_fw_send(&rt, 0xa9, NULL, 0, NULL, 0, NULL) == IWM_ETIMEDOUT);
    assert(rt.cmd_timeouts == 2 && rt.dead && hw.cmds == before + 1U);
    before = hw.cmds;
    assert(iwm_rt_fw_send(&rt, 0x03, NULL, 0, NULL, 0, NULL) == IWM_EIO);
    assert(hw.cmds == before && rt.cmd_timeouts == 2);   /* nothing was queued */
    hw.fail_id = 0;
    assert(iwm_sta_prepare(&sta, &bss, OWN) == IWM_EIO && hw.cmds == before);
    teardown_all();
    /* A response resets the run of timeouts. */
    setup();
    hw.fail_id = 0x03;
    assert(iwm_rt_fw_send(&rt, 0x03, NULL, 0, NULL, 0, NULL) == IWM_ETIMEDOUT);
    hw.fail_id = 0;
    assert(iwm_rt_fw_send(&rt, 0x04, NULL, 0, NULL, 0, NULL) == IWM_OK);
    assert(rt.consec_timeouts == 0 && rt.cmd_timeouts == 1 && !rt.dead);
    hw.fail_id = 0x03;
    assert(iwm_rt_fw_send(&rt, 0x03, NULL, 0, NULL, 0, NULL) == IWM_ETIMEDOUT);
    assert(!rt.dead);
    teardown_all();

    /* ---- d27: stale TX responses must not wedge a queue.  After a reset
     * (write = read = 0) three late responses for slots 2..4 arrive; the next
     * frame must still go out (it failed with rc -4 before). */
    setup();
    {
        static uint8_t f[64], tc[IWM_TX_TXCMD_SIZE];
        struct iwm_tx_fq *sq;
        memset(f, 0, sizeof(f));
        f[0] = 0x88;
        sq = iwm_tx_fq_get(&tx, IWM_TX_DATA_QUEUE);
        assert(iwm_tx_queue_set_ptr(&tx, IWM_TX_DATA_QUEUE, 0) == IWM_OK);
        iwm_tx_frame_done(&tx, DQS(2));
        iwm_tx_frame_done(&tx, DQS(3));
        iwm_tx_frame_done(&tx, DQS(4));
        assert(sq->read == 0 && sq->done == 0 && sq->stale == 3U);
        assert(iwm_tx_send_frame(&tx, IWM_TX_DATA_QUEUE, tc, f, 60, 26, &seq) == IWM_OK);
        assert(iwm_tx_send_frame(&tx, IWM_TX_DATA_QUEUE, tc, f, 60, 26, &seq) == IWM_OK);
        /* In flight: slots 0 and 1.  A response for slot 1 reclaims both, a
         * second one for slot 1 and one for slot 2 do not.  d135: the
         * repeated slot 1 is behind read (already reclaimed): late; slot 2
         * was never sent: stale. */
        iwm_tx_frame_done(&tx, DQS(1));
        assert(sq->read == 2 && sq->done == 1U);
        iwm_tx_frame_done(&tx, DQS(1));
        iwm_tx_frame_done(&tx, DQS(2));
        assert(sq->read == 2 && sq->done == 1U && sq->stale == 4U &&
               sq->late == 1U);
        /* Index wrap: reclaim across 255 -> 0. */
        sq->read = 254; sq->write = 2; sq->done = 0;
        iwm_tx_frame_done(&tx, DQS(0));
        assert(sq->read == 1 && sq->done == 1U);
        iwm_tx_frame_done(&tx, 0x0200 + 0x04);     /* unknown queue: ignored */
        iwm_tx_frame_done(&tx, 0x0900);
        assert(sq->read == 1 && sq->done == 1U);
    }
    teardown_all();

    /* ---- transport: QoS data header padding, window, bad queue */
    setup();
    {
        static uint8_t f[64], tc[IWM_TX_TXCMD_SIZE];
        memset(f, 0, sizeof(f));
        f[0] = 0x88;
        assert(iwm_tx_queue_set_ptr(&tx, IWM_TX_DATA_QUEUE, 0) == IWM_OK);
        assert(iwm_tx_send_frame(&tx, IWM_TX_DATA_QUEUE, tc, f, 60, 26, &seq) == IWM_OK);
        fq = iwm_tx_fq_get(&tx, IWM_TX_DATA_QUEUE);
        b = (const uint8_t *)fq->bufs.vaddr;
        assert(seq == DQS(0) && get16(b + 6) == 0x2d00);          /* MH 13 + pad */
        assert(get16((const uint8_t *)fq->tfds.vaddr + 14) == ((4U + 56U + 62U - 20U) << 4));
        for (i = 1; i < IWM_TX_FRAME_WINDOW - 1U; ++i)
            assert(iwm_tx_send_frame(&tx, IWM_TX_DATA_QUEUE, tc, f, 60, 26, &seq) == IWM_OK);
        assert(iwm_tx_send_frame(&tx, IWM_TX_DATA_QUEUE, tc, f, 60, 26, &seq) == IWM_EBUSY);
        /* d135: the data path refuses a full window before converting the
         * frame: no CCMP PN, no sequence number used, counted as busy. */
        assert(iwm_tx_frame_full(&tx, IWM_TX_DATA_QUEUE) == 1 &&
               iwm_tx_frame_full(&tx, 3) == 0);
        {
            static struct iwm_data dd;
            static const uint8_t own[6] = { 2, 0, 0, 0, 0, 1 };
            static const uint8_t ap[6] = { 2, 0, 0, 0, 0, 2 };
            static uint8_t eth[60], key[16];
            uint32_t pn_lo;
            uint16_t sq;
            memset(eth, 0, sizeof(eth));
            memcpy(eth, ap, 6);
            memcpy(eth + 6, own, 6);
            eth[12] = 0x08;                       /* IPv4 */
            iwm_data_init(&dd, &tx);
            iwm_data_link(&dd, own, ap);
            assert(iwm_data_set_ptk(&dd, key, 0) == IWM_OK);
            pn_lo = dd.ptk_pn_lo;
            sq = dd.seq;
            assert(iwm_data_tx(&dd, eth, sizeof(eth)) == IWM_EBUSY);
            assert(dd.ptk_pn_lo == pn_lo && dd.seq == sq &&
                   dd.tx_busy == 1U && dd.tx_err == 0U && dd.tx_ok == 0U);
        }
        iwm_tx_frame_done(&tx, DQS(0));
        assert(iwm_tx_frame_full(&tx, IWM_TX_DATA_QUEUE) == 0);
        assert(iwm_tx_send_frame(&tx, IWM_TX_DATA_QUEUE, tc, f, 60, 26, &seq) == IWM_OK);
        /* d98: reclaim by BA scd_ssn.  read is 1, write is the window. */
        {
            static uint8_t ba[28];
            uint32_t st = fq->stale;
            assert(fq->read == 1 && fq->write == IWM_TX_FRAME_WINDOW);
            assert(iwm_tx_reclaim_to(&tx, IWM_TX_DATA_QUEUE, 1) == 0);
            assert(iwm_tx_reclaim_to(&tx, IWM_TX_DATA_QUEUE, 6) == 5 &&
                   fq->read == 6);
            assert(iwm_tx_reclaim_to(&tx, IWM_TX_DATA_QUEUE,
                                     IWM_TX_FRAME_WINDOW + 3U) == 0 &&
                   fq->read == 6 && fq->stale == st + 1U);
            /* d135: an ssn behind read (already reclaimed): late */
            assert(iwm_tx_reclaim_to(&tx, IWM_TX_DATA_QUEUE, 5) == 0 &&
                   fq->read == 6 && fq->stale == st + 1U && fq->late == 1U);
            memset(ba, 0, sizeof(ba));
            ba[20] = IWM_TX_DATA_QUEUE;
            ba[22] = 0x09;                /* scd_ssn 0x109: index 9 */
            ba[23] = 0x01;
            ba[24] = 3;
            ba[25] = 3;
            iwm_sta_notif(&sta, IWM_STA_CMD_BA_NOTIF, 0, 0, ba, sizeof(ba));
            assert(fq->read == 9 && sta.ba_reclaimed == 3 &&
                   sta.ba_mpdus == 3 && sta.ba_acked == 3);
            assert(iwm_tx_reclaim_to(&tx, IWM_TX_DATA_QUEUE,
                                     IWM_TX_FRAME_WINDOW) ==
                   IWM_TX_FRAME_WINDOW - 9U && fq->read == fq->write);
        }
        assert(iwm_tx_send_frame(&tx, 3, tc, f, 60, 26, &seq) == IWM_EINVAL);
        assert(iwm_tx_send_frame(&tx, IWM_TX_DATA_QUEUE, tc, f, 20, 24, &seq) == IWM_EINVAL);
        assert(iwm_tx_send_frame(&tx, IWM_TX_DATA_QUEUE, tc, f, 2000, 24, &seq) == IWM_EOVERFLOW);
    }
    teardown_all();

    /* d86: rate table from the Link_to_Nowhere association response (d84,
     * 5 GHz channel 149): HT cap 0x09ef (LDPC, RX STBC 1), MCS 0-15, rates
     * 6/9/12/18/24/36/48/54 -> MIMO2 MCS 13, 12 (both antennas), SISO MCS
     * 7..0 with STBC, OFDM 24 and 12, then the basic 6 Mb/s. */
    {
        static const uint8_t ar[244] = {
        0x01,0x08,0x8c,0x12,0x98,0x24,0xb0,0x48,0x60,0x6c,0xdd,0x07,0x50,0x6f,0x9a,0x1b,
        0x06,0x01,0x20,0x46,0x05,0x02,0x00,0x01,0x00,0x00,0xdd,0x18,0x00,0x50,0xf2,0x02,
        0x01,0x01,0x80,0x00,0x03,0xa4,0x00,0x00,0x27,0xa4,0x00,0x00,0x42,0x43,0x5e,0x00,
        0x62,0x32,0x2f,0x00,0x2d,0x1a,0xef,0x09,0x17,0xff,0xff,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x3d,0x16,0x95,0x05,0x05,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xdd,0x1e,0x00,0x90,0x4c,0x33,0xef,0x09,
        0x17,0xff,0xff,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xdd,0x1a,0x00,0x90,0x4c,0x34,0x95,0x05,
        0x05,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0xbf,0x0c,0xb1,0x79,0xc9,0x33,0xfa,0xff,0x0c,0x03,0xfa,0xff,
        0x0c,0x03,0xc0,0x05,0x01,0x9b,0x00,0xfc,0xff,0x7f,0x0a,0x00,0x00,0x08,0x80,0x00,
        0x00,0x00,0x40,0x00,0x40,0xdd,0x07,0x00,0x0c,0x43,0x00,0x00,0x00,0x00,0xdd,0x21,
        0x00,0x0c,0xe7,0x00,0x00,0x00,0x00,0xbf,0x0c,0xb1,0x01,0xc0,0x33,0x2a,0xff,0x92,
        0x04,0x2a,0xff,0x92,0x04,0xc0,0x05,0x00,0x00,0x00,0x2a,0xff,0xc3,0x03,0x01,0x02,
        0x02,0xf4,0x01,0x20
        };
        static const uint8_t legacy24[] = { 1, 8, 0x82, 0x84, 0x8b, 0x96,
                                            0x0c, 0x12, 0x18, 0x24,
                                            50, 4, 0x30, 0x48, 0x60, 0x6c };
        static struct iwm_sta ls;
        static uint8_t lqb[88];
        memset(&ls, 0, sizeof(ls));
        ls.band5 = 1;
        ls.rate_base = IWM_RATE_PLCP_6M;
        /* d135: MCS 15 is the top (the AP receives MCS 0-15), four MIMO2
         * entries 15..12 (each faster than SISO MCS 7), and short GI: HT
         * cap 0x09ef announces SGI 20 MHz (bit 5). */
        assert(iwm_sta_rates_from_assoc(&ls, ar, sizeof(ar), 1) == 14);
        assert(ls.lq_valid && ls.lq_ht == 2 && ls.lq_mimo == 4);
        assert(ls.lq[0] == 0x4800e10fUL && ls.lq[1] == 0x4800e10eUL &&
               ls.lq[2] == 0x4800e10dUL && ls.lq[3] == 0x4800e10cUL);
        assert(ls.lq[4] == 0x4802e107UL && ls.lq[11] == 0x4802e100UL);
        assert(ls.lq[12] == 0x4009UL && ls.lq[13] == 0x8005UL);
        assert(ls.lq[14] == 0x400dUL && ls.lq[15] == 0x800dUL);
        assert(iwm_rate_kbps(ls.lq[0]) == 144444UL);   /* MCS 15, SGI */
        /* d135: an AP that receives MCS 8-13 only and has no SGI 20 MHz:
         * top MCS 13, long GI, MIMO2 13 and 12 (MCS 11 is slower than
         * SISO MCS 7). */
        {
            static uint8_t ar2[sizeof(ar)];
            static struct iwm_sta l2;
            memcpy(ar2, ar, sizeof(ar));
            assert(ar2[52] == 45U && ar2[58] == 0xffU);
            ar2[54] = 0xcf;                     /* HT cap: SGI 20 off */
            ar2[58] = 0x3f;                     /* MCS 8-13 */
            memset(&l2, 0, sizeof(l2));
            l2.band5 = 1;
            l2.rate_base = IWM_RATE_PLCP_6M;
            assert(iwm_sta_rates_from_assoc(&l2, ar2, sizeof(ar2), 1) == 12);
            assert(l2.lq_mimo == 2 && l2.lq[0] == 0x4800c10dUL &&
                   l2.lq[1] == 0x4800c10cUL && l2.lq[2] == 0x4802c107UL);
        }
        /* the LQ command carries it only once lq_use is set */
        {
            unsigned q;
            for (q = 0; q < IWM_STA_UP && iwm_sta_seq_up[q].id != 0x04eU; ++q)
                ;
            assert(q < IWM_STA_UP);
            assert(iwm_sta_build(&ls, &iwm_sta_seq_up[q], lqb) == IWM_OK);
            assert(get32(lqb + 20) == 0x400dUL && lqb[5] == 0);
            ls.lq_use = 1;
            assert(iwm_sta_build(&ls, &iwm_sta_seq_up[q], lqb) == IWM_OK);
            assert(get32(lqb + 20) == 0x4800e10fUL && lqb[5] == 4 &&
                   get32(lqb + 80) == 0x800dUL);
        }
        /* d87: with the captured 80 MHz PHY context and VHT capabilities,
         * start at VHT MCS 9 NSS2, then VHT SISO/STBC. */
        /* d99: that AP announces short GI for 80 MHz (VHT capability bit
         * 5), not for 160 MHz (bit 6): bit 13 on the 80 MHz entries only. */
        /* d100: IWM_LQ_MIMO_MAX two-stream MCS from 9 down (each faster
         * than one-stream MCS 9), one stream down to fill 14, then the two
         * legacy rates; the table falls monotonically. */
        ls.channel_width = IWM_STA_PHY_WIDTH_80;
        {
            int n = iwm_sta_rates_from_assoc(&ls, ar, sizeof(ar), 1);
            unsigned m = IWM_LQ_MIMO_MAX < 5U ? IWM_LQ_MIMO_MAX : 5U;
            unsigned last = (m + 10U < 14U ? m + 10U : 14U) - 1U;
            uint32_t sgi = IWM_VHT_SGI ? 0x2000UL : 0UL;
            unsigned k;
            assert(n == (int)last + 3);   /* 16 with the default 5 */
            assert(ls.lq_vht && ls.lq_ht == 2 && ls.lq_mimo == m);
            assert(ls.lq[0] == (0x4c00d019UL | sgi) &&
                   ls.lq[1] == (0x4c00d018UL | sgi));
            assert(ls.lq[m] == (0x4c02d009UL | sgi) &&
                   ls.lq[last] == ((0x4c02d009UL - (last - m)) | sgi) &&
                   (ls.lq[last + 1U] & ~IWM_RATE_ANT_AB) == 0x0009UL &&
                   (ls.lq[last + 2U] & ~IWM_RATE_ANT_AB) == 0x0005UL);
            for (k = 0; k < last; ++k)
                assert(iwm_rate_kbps(ls.lq[k]) >
                       iwm_rate_kbps(ls.lq[k + 1U]));
        }
        /* d96: 160 MHz sets width bits 11-12 to 3 (0x1800). */
        ls.channel_width = IWM_STA_PHY_WIDTH_160;
        assert(iwm_sta_rates_from_assoc(&ls, ar, sizeof(ar), 1) >= 14);
        assert(ls.lq[0] == 0x4c00d819UL && ls.lq[1] == 0x4c00d818UL &&
               ls.lq[ls.lq_mimo] == 0x4c02d809UL);
        /* d99: with bit 6 set (the fradypondfarms AP: f6 01 80 33), short GI
         * at 160 MHz: Linux's 0x4c00f819. */
        {
            static uint8_t ar2[244];
            memcpy(ar2, ar, sizeof(ar2));
            assert(ar2[0xa4] == 0xbf && ar2[0xa5] == 0x0c);
            ar2[0xa6] |= 0x40U;             /* VHT capabilities, byte 0 */
            assert(iwm_sta_rates_from_assoc(&ls, ar2, sizeof(ar2), 1) >= 14);
            assert(ls.lq[0] == (IWM_VHT_SGI ? 0x4c00f819UL : 0x4c00d819UL) &&
                   ls.lq[ls.lq_mimo] ==
                       (IWM_VHT_SGI ? 0x4c02f809UL : 0x4c02d809UL));
            /* d99: the A-MPDU exponent from the same element (b1 79 c9 33:
             * bits 23-25 = 7) on 5 GHz; untouched on 2.4 GHz. */
            {
                uint8_t b5 = ls.band5;
                ls.band5 = 1;
                ls.vht_ampdu = -1;
                assert(iwm_sta_rates_from_assoc(&ls, ar2, sizeof(ar2), 1) >= 14 &&
                       ls.vht_ampdu == 7);
                ls.band5 = 0;
                ls.vht_ampdu = -1;
                assert(iwm_sta_rates_from_assoc(&ls, ar2, sizeof(ar2), 1) >= 14 &&
                       ls.vht_ampdu == -1);
                ls.band5 = b5;
            }
        }
        ls.channel_width = IWM_STA_PHY_WIDTH_20;
        /* HT not announced: legacy only, top down */
        assert(iwm_sta_rates_from_assoc(&ls, ar, sizeof(ar), 0) == 8);
        assert(ls.lq_ht == 0 && ls.lq_mimo == 0 && ls.lq[0] == 0x4003UL &&
               ls.lq[1] == 0x8001UL && ls.lq[7] == 0x800dUL &&
               ls.lq[8] == 0x400dUL);
        /* 2.4 GHz legacy AP with CCK basic rates: OFDM then CCK, CCK 1M pad */
        ls.band5 = 0;
        ls.rate_base = IWM_RATE_CCK | IWM_RATE_PLCP_CCK_1M;
        assert(iwm_sta_rates_from_assoc(&ls, legacy24, sizeof(legacy24), 1) == 12);
        assert(ls.lq_ht == 0 && ls.lq[0] == 0x4003UL &&
               ls.lq[8] == 0x426eUL && ls.lq[11] == 0x820aUL &&
               ls.lq[12] == 0x420aUL);
        assert(iwm_sta_rates_from_assoc(0, ar, 4, 1) == IWM_EINVAL);

        /* d132: device limits.  Reference: the unlimited table of the same
         * AP (HT path at 20 MHz, then the VHT path at 80 MHz). */
        {
            static struct iwm_sta ref, dv;
            uint32_t lq_ref[IWM_STA_LQ_RATES];
            unsigned i, nref;
            int r;
            memset(&ref, 0, sizeof(ref));
            ref.band5 = 1;
            ref.rate_base = IWM_RATE_PLCP_6M;
            nref = (unsigned)iwm_sta_rates_from_assoc(&ref, ar, sizeof(ar), 1);
            memcpy(lq_ref, ref.lq, sizeof(lq_ref));
            /* two streams on two chains: identical to no limit */
            memset(&dv, 0, sizeof(dv));
            dv.band5 = 1;
            dv.rate_base = IWM_RATE_PLCP_6M;
            dv.nss_max = 2;
            dv.tx_ant = 3;
            assert((unsigned)iwm_sta_rates_from_assoc(&dv, ar, sizeof(ar), 1) ==
                   nref);
            assert(memcmp(dv.lq, lq_ref, sizeof(lq_ref)) == 0 &&
                   dv.lq_mimo == ref.lq_mimo && dv.lq_ht == ref.lq_ht);
            /* one stream, chain A only: HT MCS 7..0, nothing but chain A, no
             * STBC, no two-stream entry */
            dv.nss_max = 1;
            dv.tx_ant = 1;
            r = iwm_sta_rates_from_assoc(&dv, ar, sizeof(ar), 1);
            assert(r > 0 && dv.lq_ht == 1 && dv.lq_mimo == 0);
            /* SISO MCS 7, short GI, chain A, no STBC (unlimited: 0x4802e107) */
            assert(dv.lq[0] == 0x48006107UL && lq_ref[4] == 0x4802e107UL);
            for (i = 0; i < IWM_STA_LQ_RATES; ++i) {
                assert((dv.lq[i] & IWM_RATE_ANT_AB) == IWM_RATE_ANT_A);
                assert(!(dv.lq[i] & IWM_RATE_STBC));
                assert(!(dv.lq[i] & IWM_RATE_VHT_NSS2));
            }
            assert(dv.lq[0] != lq_ref[0]);
            /* chain B only */
            dv.tx_ant = 2;
            r = iwm_sta_rates_from_assoc(&dv, ar, sizeof(ar), 1);
            assert(r > 0 && dv.lq_mimo == 0);
            for (i = 0; i < IWM_STA_LQ_RATES; ++i)
                assert((dv.lq[i] & IWM_RATE_ANT_AB) == IWM_RATE_ANT_B);
            /* the management frame rate follows the chain, too */
            {
                static uint8_t mtc[IWM_TX_TXCMD_SIZE];
                dv.tx_ant = 1;
                iwm_sta_mgmt_txcmd_build(&dv, 0xb0U, mtc);
                assert((get32(mtc + IWM_STA_TXCMD_RATE_OFF) &
                        IWM_RATE_ANT_AB) == IWM_RATE_ANT_A);
                dv.tx_ant = 3;
                iwm_sta_mgmt_txcmd_build(&dv, 0xb0U, mtc);
                assert((get32(mtc + IWM_STA_TXCMD_RATE_OFF) &
                        IWM_RATE_ANT_AB) == IWM_RATE_ANT_B);
            }
            /* PHY_CONTEXT: the captured words (tx 3, rx valid 3 << 1 with idle
             * and active count 1: 0x1406) stay without limits and with the
             * two-chain limits; one chain A takes tx 1 and rx 0x1402 */
            {
                static uint8_t pc[160];
                unsigned q;
                for (q = 0; q < IWM_STA_PRE && iwm_sta_seq_pre[q].id != 0x008U; ++q)
                    ;
                assert(q < IWM_STA_PRE);
                memset(&dv, 0, sizeof(dv));
                dv.channel = 36;
                assert(iwm_sta_build(&dv, &iwm_sta_seq_pre[q], pc) == IWM_OK);
                assert(get32(pc + IWM_STA_PHY_TXCHAIN_OFF) == 3UL &&
                       get32(pc + IWM_STA_PHY_RXCHAIN_OFF) == 0x1406UL);
                dv.tx_ant = 3;
                dv.rx_ant = 3;
                assert(iwm_sta_build(&dv, &iwm_sta_seq_pre[q], pc) == IWM_OK);
                assert(get32(pc + IWM_STA_PHY_TXCHAIN_OFF) == 3UL &&
                       get32(pc + IWM_STA_PHY_RXCHAIN_OFF) == 0x1406UL);
                dv.tx_ant = 1;
                dv.rx_ant = 1;
                assert(iwm_sta_build(&dv, &iwm_sta_seq_pre[q], pc) == IWM_OK);
                assert(get32(pc + IWM_STA_PHY_TXCHAIN_OFF) == 1UL &&
                       get32(pc + IWM_STA_PHY_RXCHAIN_OFF) == 0x1402UL);
                dv.tx_ant = 2;                 /* tx alone leaves rx as captured */
                dv.rx_ant = 0;
                assert(iwm_sta_build(&dv, &iwm_sta_seq_pre[q], pc) == IWM_OK);
                assert(get32(pc + IWM_STA_PHY_TXCHAIN_OFF) == 2UL &&
                       get32(pc + IWM_STA_PHY_RXCHAIN_OFF) == 0x1406UL);
                dv.rx_ant = 2;                 /* chain B only: 2 << 1 = 4 */
                assert(iwm_sta_build(&dv, &iwm_sta_seq_pre[q], pc) == IWM_OK);
                assert(get32(pc + IWM_STA_PHY_TXCHAIN_OFF) == 2UL &&
                       get32(pc + IWM_STA_PHY_RXCHAIN_OFF) == 0x1404UL);
                /* the channel words are untouched by the chain words */
                assert(get32(pc + IWM_STA_PHY_CHAN_OFF) == 36UL);
            }
            /* MIMO disabled by the SKU on a two-chain card: one stream, both
             * chains still alternate, no STBC */
            dv.nss_max = 1;
            dv.tx_ant = 3;
            r = iwm_sta_rates_from_assoc(&dv, ar, sizeof(ar), 1);
            assert(r > 0 && dv.lq_mimo == 0 && dv.lq_ht == 1);
            {
                unsigned a_n = 0, b_n = 0;
                for (i = 0; i < IWM_STA_LQ_RATES; ++i) {
                    assert(!(dv.lq[i] & IWM_RATE_STBC));
                    a_n += (dv.lq[i] & IWM_RATE_ANT_AB) == IWM_RATE_ANT_A;
                    b_n += (dv.lq[i] & IWM_RATE_ANT_AB) == IWM_RATE_ANT_B;
                }
                assert(a_n > 0 && b_n > 0);
            }
            /* VHT at 80 MHz, one stream on chain A: no NSS2 entry, VHT MCS
             * up to the AP's one-stream limit (9), chain A only */
            memset(&dv, 0, sizeof(dv));
            dv.band5 = 1;
            dv.rate_base = IWM_RATE_PLCP_6M;
            dv.channel_width = IWM_STA_PHY_WIDTH_80;
            dv.nss_max = 1;
            dv.tx_ant = 1;
            r = iwm_sta_rates_from_assoc(&dv, ar, sizeof(ar), 1);
            assert(r > 0 && dv.lq_vht == 1 && dv.lq_mimo == 0 &&
                   dv.lq_ht == 1);
            assert((dv.lq[0] & IWM_RATE_VHT) && (dv.lq[0] & 0xfUL) == 9UL);
            for (i = 0; i < IWM_STA_LQ_RATES; ++i) {
                assert((dv.lq[i] & IWM_RATE_ANT_AB) == IWM_RATE_ANT_A);
                assert(!(dv.lq[i] & IWM_RATE_STBC));
                assert(!(dv.lq[i] & IWM_RATE_VHT_NSS2));
            }
            /* an AP whose two-stream limit (MCS 8) is below its one-stream
             * one (MCS 9): a one-stream card still reaches MCS 9 */
            {
                static uint8_t ar3[sizeof(ar)];
                unsigned q;
                memcpy(ar3, ar, sizeof(ar));
                for (q = 0; q + 14U < sizeof(ar3) &&
                            !(ar3[q] == 0xbfU && ar3[q + 1U] == 0x0cU); ++q)
                    ;
                assert(q + 14U < sizeof(ar3) && ar3[q + 6U] == 0xfaU);
                ar3[q + 6U] = 0xf6U;           /* stream 1: 0-9, stream 2: 0-8 */
                memset(&dv, 0, sizeof(dv));
                dv.band5 = 1;
                dv.rate_base = IWM_RATE_PLCP_6M;
                dv.channel_width = IWM_STA_PHY_WIDTH_80;
                assert(iwm_sta_rates_from_assoc(&dv, ar3, sizeof(ar3), 1) > 0);
                assert(dv.lq_mimo > 0 && (dv.lq[0] & IWM_RATE_VHT_NSS2) &&
                       (dv.lq[0] & 0xfUL) == 8UL);
                dv.nss_max = 1;
                dv.tx_ant = 1;
                assert(iwm_sta_rates_from_assoc(&dv, ar3, sizeof(ar3), 1) > 0);
                assert(dv.lq_mimo == 0 && !(dv.lq[0] & IWM_RATE_VHT_NSS2) &&
                       (dv.lq[0] & 0xfUL) == 9UL);
            }
            /* and unlimited, the same AP gets the two-stream entries */
            memset(&dv, 0, sizeof(dv));
            dv.band5 = 1;
            dv.rate_base = IWM_RATE_PLCP_6M;
            dv.channel_width = IWM_STA_PHY_WIDTH_80;
            r = iwm_sta_rates_from_assoc(&dv, ar, sizeof(ar), 1);
            assert(r > 0 && dv.lq_mimo > 0 && (dv.lq[0] & IWM_RATE_VHT_NSS2));
        }
    }

    puts("station tests passed");
    return 0;
}
