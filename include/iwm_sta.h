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
#define IWM_STA_PHY_BAND_24    1U   /* capture value for 2412 MHz */
#define IWM_STA_PHY_BAND_5     0U   /* Linux PHY_BAND_5; IWM_PHY_BAND_5 in the BSD header */
#define IWM_STA_MAC_CCK_OFF    32U  /* MAC context cck_rates (ACK/CTS response set) */
#define IWM_STA_MAC_OFDM_OFF   36U  /* MAC context ofdm_rates */
/* 5 GHz: the 2.4 GHz commands with the band-dependent items changed: PHY
 * context band 0 and channel, MAC context response rates cck 0x0f / ofdm 0x15
 * (or the AP's basic OFDM set), OFDM 6 Mbit/s as the LQ, management and EAPOL
 * rate (0x400d/0x800d), and the channel number from the 5 GHz grid.  d83:
 * checked against the Linux WPA2 capture, which is a 5 GHz association
 * (channel 161): PHY 000000a1 band 0, MAC cck 0x0f ofdm 0x15, LQ and EAPOL
 * 0x800d.  Linux uses 80 MHz (PHY width 2, control position 5); this driver
 * stays at 20 MHz.  0: 5 GHz is refused with IWM_ENOTSUP. */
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
    uint16_t txresp_len[IWM_STA_TXRESP_LOG];
    uint16_t txresp_seq[IWM_STA_TXRESP_LOG];
    uint8_t txresp[IWM_STA_TXRESP_LOG][IWM_STA_TXRESP_BYTES];
    uint8_t txresp_n;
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
/* Send the LQ command again with another initial rate (0: the replayed
 * table).  Associated stations only; the rate stays in rate_base. */
int iwm_sta_set_lq_rate(struct iwm_sta *sta, uint32_t rate_base);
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
#define IWM_STA_KEY_FLG_KEY_MAP    0x0008U
#define IWM_STA_KEY_FLG_KEYID_POS  8U
#define IWM_STA_KEY_FLG_NOT_VALID  0x0800U
#define IWM_STA_KEY_FLG_MCAST      0x4000U
#define IWM_STA_KEY_OFF_PAIRWISE   0U
#define IWM_STA_KEY_OFF_GROUP0     4U      /* group key id 0; ids 1-3 use 1-3 */
#define IWM_STA_KEY_STATUS_OK      0x1UL

struct iwm_sta_key {
    uint8_t pairwise;         /* 1: PTK (TX and RX), 0: GTK (RX) */
    uint8_t keyid;            /* 0-3 */
    uint8_t keylen;           /* 16 */
    uint8_t key[16];
};

/* Build the command into out (IWM_STA_KEY_LEN bytes); exposed for host tests. */
int iwm_sta_key_build(const struct iwm_sta_key *k, int remove, uint8_t *out);
/* Send it on the UP station and wait for the answer.  status receives the
 * firmware's status word (bit 0 set: accepted); an addition the firmware did
 * not accept returns IWM_EIO.  The key never reaches the diagnostics hook. */
int iwm_sta_set_key(struct iwm_sta *sta, const struct iwm_sta_key *k,
                    int remove, uint32_t *status);
#endif

