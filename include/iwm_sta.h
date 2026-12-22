/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef IWM_STA_H
#define IWM_STA_H
#include "iwm_rt_fw.h"
#include "iwm_scan.h"

/* Milestone E2: firmware side of station association (PHY context, binding,
 * MAC context, AP station, time event, management queue 5, TX command), the
 * part reached through struct iwm_assoc_ops.  Every command is the Linux
 * iwlwifi command captured on this card (core/iwm_sta_seq.c) with the own
 * MAC, BSSID, channel, beacon interval, AID and time-event id patched.  The
 * capture is 2.4 GHz only; a 5 GHz BSS is refused (IWM_ENOTSUP). */

#define IWM_SS_NONE         0xffffU
#define IWM_SS_NONFATAL     0x0001U  /* log the result and continue */
#define IWM_SS_PHY_CHAN     0x0002U  /* le32 channel at 16, band at 20 */
#define IWM_SS_MACCTX       0x0004U  /* bi 0x74, dtim interval 0x7c, aid 0x88 */
#define IWM_SS_TE_ADD       0x0008U  /* response le32 at 8 = time-event id */
#define IWM_SS_TE_REMOVE    0x0010U  /* le32 at 8 = time-event id */
#define IWM_SS_SET_PTR      0x0020U  /* SCD_QUEUE_CFG enable: queue ptr 0 first */
#define IWM_SS_SKIP         0x0040U  /* captured, but not sent (see iwm_sta.c) */
#define IWM_SS_TSYNC        0x0080U  /* MAC context: fill the beacon time sync */
#define IWM_SS_LQ           0x0100U  /* LQ command: patch the 16 initial rates */
#define IWM_SS_MC3          0x0200U  /* MCAST_FILTER: 3rd address = solicited-node */
#define IWM_SS_STAHT        0x0400U  /* ADD_STA: aggregation size and density of the AP */

#define IWM_STA_PRE         12U
#define IWM_STA_AUTHED      2U
#define IWM_STA_UP          19U
#define IWM_STA_TE_DONE     1U
#define IWM_STA_DOWN        26U
#define IWM_STA_TAIL        4U
#define IWM_STA_ABORT       7U

#define IWM_STA_PHY_CHAN_OFF   16U
#define IWM_STA_PHY_BAND_OFF   20U
#define IWM_STA_PHY_WIDTH_OFF  21U
#define IWM_STA_PHY_CTRL_OFF   22U
/* d132: PHY_CONTEXT txchain_info and rxchain_info (rxchain: valid chains
 * << 1, idle count << 10, active count << 12). */
#define IWM_STA_PHY_TXCHAIN_OFF 24U
#define IWM_STA_PHY_RXCHAIN_OFF 28U
#define IWM_STA_PHY_BAND_24    1U   /* capture value for 2412 MHz */
#define IWM_STA_PHY_BAND_5     0U   /* Linux PHY_BAND_5; IWM_PHY_BAND_5 in the BSD header */
#define IWM_STA_PHY_WIDTH_20   0U
#define IWM_STA_PHY_WIDTH_40   1U
#define IWM_STA_PHY_WIDTH_80   2U
/* d96: 160 MHz.  The Linux 160 MHz capture (iwlcap-L1, channel 36, center
 * 50) sent PHY_CONTEXT dword 5 = 0x00030300: band 0, width 3, position 3. */
#define IWM_STA_PHY_WIDTH_160  3U
/* Widest channel selected from HT/VHT operation elements: 20, 40, 80 or
 * 160.  The default is 160; -dIWM_CHANNEL_WIDTH_MAX=80 lowers it (d132: a
 * command-line value now takes effect; the unconditional define above the
 * #ifndef used to override it). */
#ifndef IWM_CHANNEL_WIDTH_MAX
#define IWM_CHANNEL_WIDTH_MAX  160U
#endif
#define IWM_STA_MAC_CCK_OFF    32U  /* MAC context cck_rates (ACK/CTS response set) */
#define IWM_STA_MAC_OFDM_OFF   36U  /* MAC context ofdm_rates */
/* 5 GHz: the 2.4 GHz commands with the band-dependent items changed: PHY
 * context band 0 and channel, MAC context response rates cck 0x0f / ofdm 0x15
 * (or the AP's basic OFDM set), OFDM 6 Mbit/s as the LQ, management and EAPOL
 * rate (0x400d/0x800d), and the channel number from the 5 GHz grid.  d83:
 * checked against the Linux WPA2 capture, which is a 5 GHz association
 * (channel 161): PHY 000000a1 band 0, MAC cck 0x0f ofdm 0x15, LQ and EAPOL
 * 0x800d.  d87 selects 40/80 MHz from HT/VHT operation elements (that capture:
 * width 2, control position 5).  0: 5 GHz is refused with IWM_ENOTSUP. */
#ifndef IWM_BAND_5GHZ
#define IWM_BAND_5GHZ          1
#endif
#define IWM_STA_MAC_FILTER_OFF 52U   /* MAC context filter_flags */
#define IWM_MAC_FILTER_IN_PROMISC          0x1UL
#define IWM_MAC_FILTER_IN_CONTROL_AND_MGMT 0x2UL
#define IWM_STA_MAC_ASSOC_OFF  0x64U   /* is_assoc */
#define IWM_STA_MAC_DTIM_TIME_OFF 0x68U /* le32: device time of the next DTIM */
#define IWM_STA_MAC_DTIM_TSF_OFF  0x6cU /* le64: AP TSF of the next DTIM */
#define IWM_STA_MAC_BI_OFF     0x74U
#define IWM_STA_MAC_DTIM_OFF   0x7cU
#define IWM_STA_MAC_AID_OFF    0x88U
#define IWM_STA_MAC_ARRIVE_OFF 0x8cU   /* le32: device time of the sync beacon */
#define IWM_STA_TE_ID_OFF      8U
#define IWM_STA_STAFLAGS_OFF   20U     /* ADD_STA: le32 station_flags */
#define IWM_STA_FLG_FAT_POS    26U
#define IWM_STA_FLG_FAT_MASK   (3UL << IWM_STA_FLG_FAT_POS)
#define IWM_STA_FLG_FAT_20     0U
#define IWM_STA_FLG_FAT_40     1U
/* API 46 uses value 3 for 80 MHz.  The Linux capture's 5 GHz ADD_STA carried
 * station_flags 0x1eb80000 (fat 3); d87 incorrectly retained fat 0. */
#define IWM_STA_FLG_FAT_80     3U
/* d96: 160 MHz uses the same value.  The Linux 160 MHz capture's ADD_STA
 * carried station_flags 0x1c380000: fat 3, as at 80 MHz. */
#define IWM_STA_FLG_FAT_160    3U
#define IWM_STA_MC3_OFF        24U     /* MCAST_FILTER: third address */
#define IWM_STA_LQ_RATE_OFF    20U     /* LQ command: 16 le32 rate_n_flags */
#define IWM_STA_LQ_RATES       16U
#define IWM_STA_TXCMD_RATE_OFF 12U     /* TX command: le32 rate_n_flags */
/* rate_n_flags (legacy format of this firmware): PLCP value in the low byte,
 * bit 9 = CCK, bits 14/15 = antenna A/B.  Linux alternates A and B in the LQ
 * table and sends management frames on B. */
#define IWM_RATE_CCK           0x0200UL
#define IWM_RATE_ANT_A         0x4000UL
#define IWM_RATE_ANT_B         0x8000UL
#define IWM_RATE_PLCP_CCK_1M   0x0aUL
#define IWM_RATE_PLCP_6M       0x0dUL
#define IWM_RATE_PLCP_9M       0x0fUL
/* Initial rate policy.  1: follow Linux on an AP that offers CCK rates (use
 * its lowest rate for the LQ table and for management frames); 0: always the
 * replayed capture (OFDM 9M).  w15: the AP's basic rates are 1/2/5.5/11 Mbps,
 * Linux used CCK 1M (0x420a) for the LQ table and 0x820a for management
 * frames; the replay sent both at OFDM 9M (0x400f/0x800f), copied from a
 * capture on a network without CCK rates. */
#ifndef IWM_RATE_AUTO
#define IWM_RATE_AUTO          1
#endif
#define IWM_STA_SCD_QUEUE_OFF  3U
#define IWM_STA_TX_PM_TIMEOUT_OFF 52U
#define IWM_STA_CMD_TIME_EVENT_NOTIF 0x2aU
#define IWM_STA_TE_WAIT_US     1000000UL
#define IWM_STA_LOG            96U   /* d20: 48 hid 12 of 26 teardown commands */
#define IWM_STA_TXRESP_LOG     4U
#define IWM_STA_TXRESP_BYTES   48U

struct iwm_sta_seq_cmd {
    uint16_t id;
    uint16_t len;
    const uint8_t *data;      /* NULL: all zero; trailing zeros implied */
    uint16_t mac_off;         /* own MAC, or IWM_SS_NONE */
    uint16_t bssid_off;       /* BSSID, or IWM_SS_NONE */
    uint16_t flags;
};

extern const struct iwm_sta_seq_cmd iwm_sta_seq_pre[IWM_STA_PRE];
extern const struct iwm_sta_seq_cmd iwm_sta_seq_auth[IWM_STA_AUTHED];
extern const struct iwm_sta_seq_cmd iwm_sta_seq_up[IWM_STA_UP];
extern const struct iwm_sta_seq_cmd iwm_sta_seq_te[IWM_STA_TE_DONE];
extern const struct iwm_sta_seq_cmd iwm_sta_seq_down[IWM_STA_DOWN];
/* Linux commands #96-#99 of the association, which the replay of #75-#95 never
 * sent: the associated MAC context once more, the power table with power
 * management on (flags 0x1003; the replay keeps 0x0001), the beacon filter with
 * its last word 1 and the multicast filter with the solicited-node address. */
extern const struct iwm_sta_seq_cmd iwm_sta_seq_tail[IWM_STA_TAIL];
extern const struct iwm_sta_seq_cmd iwm_sta_seq_fail[IWM_STA_ABORT];
extern const uint8_t iwm_sta_mgmt_txcmd[IWM_TX_TXCMD_SIZE];

enum iwm_sta_phase {
    IWM_STP_IDLE = 0,
    IWM_STP_PREPARED,     /* contexts, station and queue 5 in place */
    IWM_STP_AUTHED,       /* post-authentication commands sent */
    IWM_STP_UP,           /* associated configuration sent */
    IWM_STP_FAILED
};

struct iwm_sta_log {
    uint16_t id;
    uint16_t resp_len;
    int32_t rc;
    uint32_t resp0;
    uint32_t resp1;
    uint32_t resp2;
};

/* Diagnostics: called after every station-layer firmware command with the
 * exact payload that was built and sent, its send result and the response
 * length.  Runs in the caller's context (IOCTL or an RX drain inside it). */
typedef void (*iwm_sta_cmd_fn)(void *ctx, uint16_t id, const uint8_t *cmd,
                               uint16_t length, int rc, uint16_t resp_len,
                               const uint8_t *resp);

struct iwm_sta {
    struct iwm_rt_fw *rt;
    struct iwm_tx_transport *tx;
    uint8_t phase;
    uint8_t mac[6];
    uint8_t bssid[6];
    uint8_t channel;
    uint8_t channel_width;    /* firmware channel mode: 0=20, 1=40, 2=80, 3=160 */
    /* d132: limits of this card (iwm_caps.h), set by the OS layer after
     * iwm_sta_init(); 0 = none.  width_max: widest channel in MHz the
     * association may use (below IWM_CHANNEL_WIDTH_MAX it lowers it).
     * nss_max: spatial streams the transmitter can send (1 or 2); with 1 no
     * rate entry uses STBC.  tx_ant / rx_ant: transmit and receive chain
     * masks (A = 1, B = 2); they replace the two-chain words of the replayed
     * PHY_CONTEXT commands, and a card with a single transmit chain has every
     * rate entry name that chain. */
    uint8_t width_max;
    uint8_t nss_max;
    uint8_t tx_ant;
    uint8_t rx_ant;
    uint8_t ctrl_pos;         /* firmware control-channel position */
    uint8_t te_active;        /* time event added and not yet removed */
    uint8_t te_started;       /* TIME_EVENT notification seen */
    uint16_t aid;
    uint16_t beacon_int;
    /* Bits ORed into filter_flags (offset IWM_STA_MAC_FILTER_OFF) of every MAC
     * context the replay builds, from the first one on (build flag
     * IWM_RXPROMISC: promiscuous 0x1, control and management 0x2).  w6 log: a
     * MAC context sent once more after association, to add these bits, cost
     * the firmware the beacons of the BSS (31-32 MISSED_BEACONS notifications)
     * and every data TX response, so the experiment proved nothing; here the
     * replayed sequence is unchanged apart from the filter word.  Set before
     * iwm_sta_prepare(); survives prepare and teardown. */
    uint32_t filter_or;
    /* Beacon time sync.  Linux fills three words of every MAC context with
     * is_assoc = 1 (dtim_time, dtim_tsf, assoc_beacon_arrive_time) from the last
     * beacon it saw before association: the AP timestamp in the beacon, the
     * device clock (RX descriptor gp2_on_air_rise) at its arrival, and the DTIM
     * count (Linux iwl_mvm_mac_ctxt_cmd_sta()).  w13 log vs the Linux capture
     * of the same AP: the replay sent all three as 0 and the DTIM interval as
     * one beacon interval, the AP uses a DTIM period of 2.  Fed by
     * iwm_sta_beacon_sync() from the RX path while the association runs. */
    /* rate_n_flags without the antenna bits for the LQ table and management
     * frames; 0 keeps the replayed OFDM 9M.  See IWM_RATE_AUTO. */
    uint32_t rate_base;
    uint8_t band5;            /* 1: the BSS is on 5 GHz; 0 (default): 2.4 GHz */
    uint8_t ofdm_ack;         /* 5 GHz: OFDM response-rate set of the MAC context */
    /* A-MPDU parameters byte of the AP's HT capabilities element (max length
     * exponent in bits 0-1, minimum MPDU start spacing in bits 2-4).  The
     * station flags of ADD_STA carry both (w17: the replay sent size 3, density
     * 5 from a capture on another AP; Linux sent size 3, density 0 for this AP
     * whose parameters byte is 0x03). */
    uint8_t ht_ampdu;
    uint8_t ht_ampdu_valid;
    /* d99: maximum A-MPDU length exponent from the AP's VHT capabilities
     * (bits 23-25), or -1 without a VHT capabilities element. */
    int8_t vht_ampdu;
    /* d86: rate table of the association (iwm_sta_rates_from_assoc()).  Used
     * by every LQ command from iwm_sta_up() on; before that, and when no
     * table was built, the LQ command carries rate_base as before. */
    uint32_t lq[16];
    uint8_t lq_valid;
    uint8_t lq_mimo;          /* MIMO entries at the start (LQ mimo_delim) */
    uint8_t lq_use;           /* set by iwm_sta_up(), cleared by teardown */
    uint8_t lq_ht;            /* 0 legacy, 1 HT SISO, 2 HT MIMO2 */
    uint8_t lq_vht;           /* VHT entries, with width from channel_width */
    uint8_t lq_start;         /* host adaptation: first base-table entry used */
    int8_t lq_pending;        /* +1 step down, -1 step up, 0 no LQ update */
    /* d105: the LQ command of a rate change is asynchronous (Linux
     * CMD_ASYNC); lq_wait = sent, response not seen yet. */
    uint8_t lq_wait;
    uint16_t lq_seq;          /* its command sequence */
    uint16_t lq_wait_polls;   /* polls since it was sent */
    uint32_t lq_acked;        /* responses seen */
    uint32_t lq_lost;         /* given up on after IWM_LQ_WAIT_POLLS */
    /* d100: rate statistics per base-table entry (index into lq[]).  The
     * open window counts attempts and successes; at IWM_LQ_WINDOW attempts
     * the window closes into lq_sr (percent, -1 = no data), which ages out
     * after IWM_LQ_STALE decisions so a better rate is probed again. */
    uint16_t lq_att[16];
    uint16_t lq_succ[16];
    int8_t lq_sr[16];
    uint16_t lq_age[16];
    /* d138: current age limit for entries above the head (0 = not set:
     * IWM_LQ_STALE_UP); probe = the head moved up onto an entry with no
     * current ratio and has not been decided there yet (entry + 1). */
    uint16_t lq_up_stale;
    uint8_t lq_probe;
    uint32_t lq_probe_ok;
    uint32_t lq_probe_fail;
    uint32_t lq_agg_rate;     /* initial rate of the last A-MPDU TX response */
    uint32_t lq_decisions;
    uint32_t lq_hold;         /* decisions that kept the rate */
    uint32_t lq_attr_miss;    /* results whose rate is not in lq[] */
    /* d122: single-frame TX responses by how their rate relates to the
     * table head (lq_start) and failure_frame r: rate = lq[start + r] (the
     * Linux reading: rate of the successful attempt), rate = lq[start] with
     * r > 0 (an initial-rate reading, or retries of one entry), r = 0, or
     * neither (a straggler from an earlier table).  lq_sf_retries: sum of
     * r; lq_jump: entries skipped by multi-step decisions. */
    uint32_t lq_sf_final;
    uint32_t lq_sf_initial;
    uint32_t lq_sf_clean;
    uint32_t lq_sf_other;
    uint32_t lq_sf_retries;
    uint32_t lq_jump;
    uint32_t lq_floor;        /* d123: steps refused at the legacy floor */
    uint32_t ba_notifs;
    uint32_t ba_mpdus;
    uint32_t ba_acked;
    uint32_t ba_reclaimed;
    /* d101: size distribution of queue-10 BA reclaim bursts: 1, 2-4, 5-8,
     * 9-16, 17-32, 33-48, 49-63, 64+. */
    uint32_t ba_reclaim_hist[8];
    uint32_t ba_all_lost;     /* d99: BAs with txed > 0 and nothing acked */
    uint32_t ba_partial;      /* d99: BAs with 0 < acked < txed */
    /* d137: data-queue MPDUs by rate: A-MPDUs from the BA notification
     * (txed / acked at the rate of the aggregate's TX response), single
     * frames from their TX response (one attempt at the reported rate). */
    struct iwm_rate_hist tx_rates;
    uint32_t lq_updates;
    uint32_t lq_down;
    uint32_t lq_up;
    uint32_t lq_last_rate;
    uint8_t sync_valid;
    uint8_t dtim_count;       /* DTIM count of the sync beacon */
    uint8_t dtim_period;      /* AP DTIM period; 0 = not known, used as 1 */
    uint8_t sync_tsf[8];      /* beacon timestamp field, little endian */
    uint32_t sync_dev_ts;     /* device clock at the beacon, microseconds */
    uint32_t sync_count;      /* beacons of the BSS seen since prepare */
    uint32_t te_id;
    int32_t rc;
    uint16_t fail_id;
    uint32_t te_wait_us;
    uint8_t te_notif[24];
    uint16_t te_notif_len;
    /* every command sent, in order */
    struct iwm_sta_log log[IWM_STA_LOG];
    uint16_t log_n;
    /* management TX */
    uint32_t tx_sent;
    uint32_t tx_resp;
    /* d114: management-queue (5) TX results: EAPOL before the PTK, ADDBA,
     * deauthentication.  status le16 at +36 (low byte 1 = acknowledged),
     * failure_frame (retries) at +3.  Never reset: callers take deltas. */
    uint32_t mq_ok;
    uint32_t mq_fail;
    uint16_t mq_last_status;
    uint8_t mq_last_retries;
    uint16_t txresp_len[IWM_STA_TXRESP_LOG];
    uint16_t txresp_seq[IWM_STA_TXRESP_LOG];
    uint8_t txresp[IWM_STA_TXRESP_LOG][IWM_STA_TXRESP_BYTES];
    uint8_t txresp_n;
    /* d87: asynchronous ADD_STA receive-BA update.  It is sent from the RX
     * callback without waiting; iwm_sta_notif() reclaims it and records the
     * firmware result before the OS layer transmits the ADDBA response. */
    uint8_t ba_pending;
    uint8_t ba_done;
    uint8_t ba_tid;
    uint16_t ba_seq;
    uint16_t ba_ssn;
    uint16_t ba_window;
    uint32_t ba_status;
    int32_t ba_rc;
    /* Transmit BA ADD_STA update (STA_MODIFY_QUEUES | TID_DISABLE_TX). */
    uint8_t tx_ba_pending;
    uint8_t tx_ba_done;
    uint8_t tx_ba_active;
    uint8_t tx_ba_tid;
    uint16_t tx_ba_seq;
    uint32_t tx_ba_status;
    int32_t tx_ba_rc;
    /* d111: asynchronous ADD_STA_KEY (iwm_sta_set_key_async(), the
     * in-driver supplicant).  One in flight; iwm_sta_notif() reclaims it. */
    uint8_t key_wait;
    uint16_t key_seq;
    uint16_t key_wait_polls;
    uint32_t key_status;      /* status word of the last response */
    uint32_t key_acked;       /* responses with the accepted bit */
    uint32_t key_rejected;    /* responses without it */
    uint32_t key_lost;        /* given up on (see the OS layer) */
    /* diagnostics hook; set after iwm_sta_init(), survives prepare/teardown */
    iwm_sta_cmd_fn cmd_hook;
    void *cmd_hook_ctx;
};

void iwm_sta_init(struct iwm_sta *sta, struct iwm_rt_fw *rt,
                  struct iwm_tx_transport *tx);
void iwm_sta_set_cmd_hook(struct iwm_sta *sta, iwm_sta_cmd_fn fn, void *ctx);
/* Lowest rate of a BSS that offers CCK rates, as rate_n_flags without the
 * antenna (CCK flag + PLCP); 0 when the BSS lists no CCK rate.  ies[] is the
 * scan result block: 12 fixed beacon bytes, then the elements. */
uint32_t iwm_sta_rate_from_ies(const uint8_t *ies, unsigned n);
/* d86: rate_n_flags bits of this firmware (Linux fw/api/rs.h, v1 format)
 * and the HT entries Linux put in its LQ tables on this card (captures
 * out-frady-open, out-wpa2): HT MCS 3 SISO = 0x4802c103 (bit 30, LDPC,
 * STBC, antennas A+B, HT, MCS 3), MIMO2 MCS 12 = 0x4800c10c (no STBC). */
#define IWM_RATE_HT            0x00000100UL
#define IWM_RATE_ANT_AB        0x0000c000UL
#define IWM_RATE_STBC          0x00020000UL
#define IWM_RATE_LDPC          0x08000000UL
#define IWM_RATE_LINUX_B30     0x40000000UL   /* set on every Linux HT entry */
#define IWM_RATE_VHT           0x04000000UL
#define IWM_RATE_WIDTH_40      0x00000800UL
#define IWM_RATE_WIDTH_80      0x00001000UL
/* d96: bits 11-12 = 3.  Linux's 160 MHz LQ entries: 0x4c00f819 (VHT NSS2
 * MCS 9, 160 MHz, short GI, LDPC, antennas A+B). */
#define IWM_RATE_WIDTH_160     0x00001800UL
#define IWM_RATE_VHT_NSS2      0x00000010UL
/* d99: short guard interval (rate_n_flags bit 13).  Linux's 160 MHz LQ
 * entries carry it (0x4c00f819); d98 sent 0x4c00d819. */
#define IWM_RATE_SGI           0x00002000UL
/* d99: 1 = short GI on VHT 80/160 entries when the AP's VHT capabilities
 * announce it (bit 5 for 80 MHz, bit 6 for 160 MHz); 0 = long GI (d98). */
#ifndef IWM_VHT_SGI
#define IWM_VHT_SGI            1
#endif
#define IWM_STA_LQ_MIMO_OFF    5U             /* LQ mimo_delim */
/* Highest HT MCS index a static table starts from (0-15; 8-15 are MIMO2).
 * The firmware tries the 16 entries in order, one transmission each, so a
 * frame that fails at the top falls back down the table by itself. */
/* d105: rate_adapt_poll() polls an unanswered async LQ command this many
 * times before it gives up on the response. */
#ifndef IWM_LQ_WAIT_POLLS
#define IWM_LQ_WAIT_POLLS      4096U
#endif
/* d93: 0 = no host rate adaptation (the table starts at its first entry and
 * stays there; the firmware still falls back down it per frame).  For the
 * block-ack captures (O4) so the rate is not moved during the measurement. */
#ifndef IWM_LQ_ADAPT
#define IWM_LQ_ADAPT           1
#endif
/* d100: throughput-based adaptation, after Linux rs_get_rate_action():
 * a rate is left for the next lower one only when its success ratio is at
 * or below IWM_LQ_SR_FORCE_DOWN, or when the lower rate's measured
 * throughput (ratio x PHY rate) is higher - and never while the ratio is at
 * or above IWM_LQ_SR_NO_DOWN or the current throughput exceeds the lower
 * rate's PHY rate.  A higher rate is tried when it has no current data.
 * d98/d99 stepped down on 15 % loss in a 256-MPDU window and up after three
 * windows under 5 %: check1.log made 518 table changes in one session,
 * 0 -> 1 -> 0 most of the time and down to NSS1 MCS 6, and its log lines
 * filled the 64 KB buffer before the disconnect summary.
 * IWM_LQ_WINDOW: attempts per decision; IWM_LQ_STALE: decisions after
 * which another entry's ratio is forgotten. */
#ifndef IWM_LQ_WINDOW
#define IWM_LQ_WINDOW          128U
#endif
#ifndef IWM_LQ_SR_FORCE_DOWN
#define IWM_LQ_SR_FORCE_DOWN   15
#endif
#ifndef IWM_LQ_SR_NO_DOWN
#define IWM_LQ_SR_NO_DOWN      85
#endif
#ifndef IWM_LQ_STALE
#define IWM_LQ_STALE           256U
#endif
/* d138: decisions after which the ratio of an entry ABOVE the table head
 * (a faster rate, which the firmware never tries while the head is below
 * it) is forgotten, so the faster rate is probed again.  check.log: one
 * window at 66 % moved the head from NSS2 MCS 9 to MCS 8; IWM_LQ_STALE (256
 * decisions, about 33000 MPDUs) had not run out when the session ended, so
 * MCS 9 was never tried again (down 1 up 0 hold 1936, sr[0] still 66).  A
 * probe that is answered by a step straight back down doubles the limit
 * (up to IWM_LQ_STALE); a probe that holds restores it.  Entries below the
 * head keep IWM_LQ_STALE: the firmware falls back through them per frame
 * and refreshes them.  IWM_LQ_STALE_UP = IWM_LQ_STALE: d137 behaviour. */
#ifndef IWM_LQ_STALE_UP
#define IWM_LQ_STALE_UP        32U
#endif
/* d100: VHT two-stream entries at the top of the table (Linux: mimo_delim
 * 6, MCS 9 9 8 8 7 7 in its 160 MHz LQ_CMD).  Only MCS faster than the
 * one-stream top rate are used, so the table falls monotonically.  d99 had
 * 2 (MCS 9, 8): one step below MCS 8 halved the PHY rate. */
/* d122: 1 = a step down goes straight to the lower entry with the best
 * measured throughput (the single-frame walk fills the statistics of every
 * entry a frame passed through); 0 = one entry per decision (d100-d121). */
#ifndef IWM_LQ_MULTI_DOWN
#define IWM_LQ_MULTI_DOWN      1
#endif
/* d123: 0 = on an HT/VHT link the table head never moves onto a legacy
 * (OFDM/CCK) entry.  An A-MPDU needs an HT or VHT rate: with a legacy head
 * every data frame goes out alone (down.log/sup.log: the head walked to
 * entry 14, OFDM 24 Mbit/s, right after the transmit block-ack agreement
 * was made).  The legacy entries stay in the table as the firmware's
 * per-frame fallback.  1 = d100-d122 behaviour. */
/* d124: back to 1 by default.  bup.log: every VHT entry failed on the
 * first attempt (entry 13, NSS1 MCS1, 7 %; aggregates 1629 of 1659 with an
 * empty block-ack bitmap) while OFDM 24M got 93 %.  With the head held on a
 * VHT entry each frame pays a failed VHT attempt before the fallback.
 * Build with -dIWM_LQ_LEGACY_HEAD=0 once VHT transmission works. */
#ifndef IWM_LQ_LEGACY_HEAD
#define IWM_LQ_LEGACY_HEAD     1
#endif
/* d124: experiment switches for the VHT part of the rate table, to find
 * which property of the VHT transmission the AP cannot receive.  Linux
 * (mvm/rs.c ucode_rate_from_rs_rate()) uses what d123 uses by default.
 * IWM_LQ_SISO_ANT: one-stream entries 0 = both antennas with STBC when the
 *   AP takes STBC (d100-d123), 1 = antenna A only, no STBC, 2 = antenna B
 *   only, no STBC.
 * IWM_LQ_MAX_WIDTH: rate bandwidth cap, 3 = 160 MHz (PHY width), 2 = 80,
 *   1 = 40.  The PHY context is unchanged (a narrower PPDU on the primary
 *   channel, as Linux sends when it lowers the bandwidth).
 * IWM_LQ_LDPC: 0 = BCC coding instead of LDPC.
 * IWM_LQ_MIMO_MAX (above): 0 = no two-stream entries. */
#ifndef IWM_LQ_SISO_ANT
#define IWM_LQ_SISO_ANT        0
#endif
#ifndef IWM_LQ_MAX_WIDTH
#define IWM_LQ_MAX_WIDTH       3
#endif
#ifndef IWM_LQ_LDPC
#define IWM_LQ_LDPC            1
#endif
#ifndef IWM_LQ_MIMO_MAX
#define IWM_LQ_MIMO_MAX        5U
#endif
#define IWM_STA_CMD_BA_NOTIF   0xc5U
/* d135: 15 (was 13).  The 9560 is 2x2 and sends HT MCS 0-15; the table
 * also stops at the highest MCS the AP's Supported MCS Set receives.  Build
 * with -dIWM_LQ_HT_MAX=13 -dIWM_HT_SGI=0 for the d134 HT table. */
#ifndef IWM_LQ_HT_MAX
#define IWM_LQ_HT_MAX          15U
#endif
/* d135: 1 = short GI on HT entries when the AP's HT capabilities announce
 * it for the channel width (bit 5 for 20 MHz, bit 6 for 40 MHz), as
 * IWM_VHT_SGI does for VHT; 0 = long GI (d134). */
#ifndef IWM_HT_SGI
#define IWM_HT_SGI             1
#endif
/* Build the association's rate table from the association response elements
 * (supported rates 1/50, HT capabilities 45): HT MIMO2 and SISO MCS from the
 * top down when ht_allowed and the AP has HT, then the AP's OFDM/CCK rates
 * from the top down, padded with rate_base.  Returns the number of entries
 * before padding, or a negative IWM error. */
int iwm_sta_rates_from_assoc(struct iwm_sta *sta, const uint8_t *ies,
                             unsigned n, int ht_allowed);
/* Send the LQ command again with another initial rate (0: the replayed
 * table).  Associated stations only; the rate stays in rate_base. */
int iwm_sta_set_lq_rate(struct iwm_sta *sta, uint32_t rate_base);
/* Start the firmware half of an RX block-ack agreement without waiting for a
 * response (safe from the RX callback).  The command is ADD_STA mode MODIFY,
 * modify_mask ADD_BA_TID, with the TID, SSN and receive window Linux sent.
 * iwm_sta_rx_ba_result() returns IWM_EBUSY until the response arrives, then
 * consumes it and returns IWM_OK or the recorded error. */
int iwm_sta_rx_ba_start(struct iwm_sta *sta, uint8_t tid, uint16_t ssn,
                        uint16_t window);
int iwm_sta_rx_ba_result(struct iwm_sta *sta, uint8_t *tid,
                         uint32_t *status);
/* d140: end the firmware half of an RX agreement: ADD_STA MODIFY,
 * modify_mask REMOVE_BA_TID (0x10), remove_immediate_ba_tid = tid (Linux
 * iwl_mvm_sta_rx_agg(start = false)).  Sent without waiting; its response
 * matches no pending sequence and is ignored.  Does not touch a pending
 * iwm_sta_rx_ba_start(). */
int iwm_sta_rx_ba_remove(struct iwm_sta *sta, uint8_t tid);
/* Enable transmit aggregation for a negotiated TID.  The data queue is already
 * configured as an aggregation queue; this ADD_STA modify clears that TID in
 * tid_disable_tx and republishes the queue mask, matching the Linux capture. */
int iwm_sta_tx_ba_start(struct iwm_sta *sta, uint8_t tid);
int iwm_sta_tx_ba_result(struct iwm_sta *sta, uint8_t *tid,
                          uint32_t *status);
/* Apply a rate decision accumulated from TX responses.  Call outside the RX
 * notification callback, before a later data transmit.  Returns IWM_OK when
 * no change is pending or an LQ update was sent. */
int iwm_sta_rate_adapt_poll(struct iwm_sta *sta);
/* d100: nominal PHY rate of a rate_n_flags word in kbit/s (legacy, HT,
 * VHT; width, NSS, short GI); 0 if it cannot be decoded. */
uint32_t iwm_rate_kbps(uint32_t rate_n_flags);
/* d119: initial TX rate in use (kbit/s): the base-table entry host rate
 * adaptation starts at, else the fixed rate_base; 0 when not up or unknown. */
uint32_t iwm_sta_tx_rate_kbps(const struct iwm_sta *sta);
/* The management TX command for a frame whose first byte is fc0: the replayed
 * template with the PM timeout and, when rate_base is set, the rate. */
void iwm_sta_mgmt_txcmd_build(const struct iwm_sta *sta, uint8_t fc0,
                              uint8_t *out);
/* The Linux commands #96-#99 (see iwm_sta_seq_tail).  Associated stations
 * only; stops at the first command the firmware does not answer. */
int iwm_sta_send_tail(struct iwm_sta *sta);
/* Send the replayed power table again (flags 0x0001: power management off).
 * iwm_sta_send_tail() leaves flags 0x1003 in place and nothing restored it, so
 * since d39 the DHCP probes that end a run have run with power management on
 * (w23: the firmware reports 4.47 s of sleep), which Linux never does without
 * telling the AP through the PM bit of its frames; OS/2 does not set that bit.
 * Associated stations only. */
int iwm_sta_power_off(struct iwm_sta *sta);
/* Change the receive filter bits ORed into every MAC context (filter_or) and
 * send the associated MAC context again.  IWM_MAC_FILTER_IN_PROMISC passes all
 * data frames of the channel to the host; 0 returns to the replayed filter.
 * Associated stations only. */
int iwm_sta_set_filter(struct iwm_sta *sta, uint32_t filter_or);
/* Feed every RX MPDU payload (descriptor + frame) of the receive path.  While
 * the association runs (prepared or authenticated) a beacon of the BSS updates
 * the time sync above; anything else is ignored. */
void iwm_sta_beacon_sync(struct iwm_sta *sta, const uint8_t *payload,
                         uint32_t length);
/* Channel number for a 2.4 GHz frequency in kHz, 0 otherwise. */
uint8_t iwm_sta_channel_24(uint32_t khz);
/* Channel number for a 5 GHz frequency in kHz (36-64, 100-144, 149-177 on the
 * 20 MHz grid, 4 apart), 0 otherwise. */
uint8_t iwm_sta_channel_5(uint32_t khz);
/* OFDM response-rate set of a BSS for the MAC context (bit 0 = 6 Mbit/s, bit 1
 * = 9, 2 = 12, 3 = 18, 4 = 24, 5 = 36, 6 = 48, 7 = 54): the OFDM rates the BSS
 * marks as basic; 0x15 (6, 12 and 24, the mandatory rates) when it marks none.
 * Linux iwl_mvm_ack_rates() derives the 2.4 GHz capture's 0x05 the same way
 * from that AP's CCK basic rates; the 5 GHz value has no capture yet. */
uint8_t iwm_sta_ofdm_ack_from_ies(const uint8_t *ies, unsigned n);
/* Notification hook (install with iwm_rt_fw_set_notif_hook): time-event
 * notification and TX responses of queues 4/5. */
void iwm_sta_notif(void *ctx, uint8_t cmd, uint8_t group, uint16_t seq,
                   const uint8_t *payload, uint32_t length);
/* assoc prepare(): commands 61-72, then wait up to 1 s for the time event to
 * start (logged, not fatal). */
int iwm_sta_prepare(struct iwm_sta *sta, const struct iwm_scan_result *bss,
                    const uint8_t mac[6]);
/* assoc tx_mgmt(): a management frame on queue 5.  Before the first
 * association request the post-authentication commands 73-74 are sent. */
int iwm_sta_tx_mgmt(struct iwm_sta *sta, const uint8_t *frame, uint16_t length);
/* assoc up(): commands 75-94 with the AID, then the time-event removal. */
int iwm_sta_up(struct iwm_sta *sta, uint16_t aid);
/* Undo: full disconnect sequence after UP, the short one otherwise. */
void iwm_sta_teardown(struct iwm_sta *sta);
/* Build one table entry into out (exposed for host tests). */
int iwm_sta_build(const struct iwm_sta *sta, const struct iwm_sta_seq_cmd *c,
                  uint8_t *out);

/* ADD_STA_KEY (0x17), the 64-byte layout of API 46 as Linux
 * iwl_mvm_send_sta_key() sends it (WPA2 capture, 5 GHz AP): sta_id, key_offset,
 * le16 key_flags, key[32], rx_secur_seq_cnt[16], tkip_rx_tsc_byte2, reserved,
 * tkip_rx_ttak[5].  Pairwise key: offset 0, flags 0x000a (CCM | key map); group
 * key id 1: offset 1, flags 0x410a (multicast | key id 1 | CCM | key map);
 * removal: flags 0x0808 (not valid | key map), key material zero.  The
 * firmware encrypts with the key carried in every TX command and decrypts
 * received frames with the key kept in this table. */
#define IWM_STA_KEY_CMD            0x017U
#define IWM_STA_KEY_LEN            64U
#define IWM_STA_KEY_STA_ID         0U      /* the AP is station 0 */
#define IWM_STA_KEY_FLG_CCM        0x0002U
#define IWM_STA_KEY_FLG_CMAC       0x0006U
#define IWM_STA_KEY_FLG_KEY_MAP    0x0008U
#define IWM_STA_KEY_FLG_KEYID_POS  8U
#define IWM_STA_KEY_FLG_NOT_VALID  0x0800U
#define IWM_STA_KEY_FLG_MCAST      0x4000U
/* d120: STA_KEY_MFP (fw/api/sta.h): Linux iwl_mvm_send_sta_key() sets it on
 * every key of a station with management frame protection (sta->mfp). */
#define IWM_STA_KEY_FLG_MFP        0x8000U
#define IWM_STA_KEY_OFF_PAIRWISE   0U
#define IWM_STA_KEY_OFF_GROUP0     4U      /* group key id 0; ids 1-3 use 1-3 */
#define IWM_STA_KEY_STATUS_OK      0x1UL
#define IWM_STA_KEY_CIPHER_CCM     0U
#define IWM_STA_KEY_CIPHER_CMAC    1U

struct iwm_sta_key {
    uint8_t pairwise;         /* 1: PTK (TX and RX), 0: GTK (RX) */
    uint8_t keyid;            /* GTK 0-3, IGTK 4/5, BIGTK 6/7 */
    uint8_t keylen;           /* 16 */
    uint8_t key[16];
    uint8_t cipher;           /* IWM_STA_KEY_CIPHER_* */
    uint8_t rx_seq_valid;
    uint8_t rx_seq[6];        /* initial receive PN/IPN, least significant first */
    uint8_t mfp;              /* d120: association uses management frame
                                 protection: IWM_STA_KEY_FLG_MFP */
};

/* Build the command into out (IWM_STA_KEY_LEN bytes); exposed for host tests. */
int iwm_sta_key_build(const struct iwm_sta_key *k, int remove, uint8_t *out);
/* Send it on the UP station and wait for the answer.  status receives the
 * firmware's status word (bit 0 set: accepted); an addition the firmware did
 * not accept returns IWM_EIO.  The key never reaches the diagnostics hook. */
int iwm_sta_set_key(struct iwm_sta *sta, const struct iwm_sta_key *k,
                    int remove, uint32_t *status);
/* d111: the same command without waiting (callable from the RX drain).
 * IWM_EBUSY while a previous one has no response yet; the response is
 * counted in key_acked/key_rejected by iwm_sta_notif(). */
int iwm_sta_set_key_async(struct iwm_sta *sta, const struct iwm_sta_key *k,
                          int remove);
#endif

