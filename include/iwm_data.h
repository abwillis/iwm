/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef IWM_DATA_H
#define IWM_DATA_H
#include "iwm_tx.h"
#include "iwm_scan.h"

/* Milestone F: data path for an associated open BSS.
 *
 * TX: an Ethernet II frame becomes an 802.11 QoS data frame (ToDS, addr1 =
 * BSSID, addr2 = own MAC, addr3 = destination, TID 0) with an RFC 1042 /
 * 802.1H SNAP header, queued on data queue 4 with the TX command Linux used
 * on this card (tx_flags 0x818, rate from the firmware rate table, retry
 * limits 60/15).  Header, flags and sequence handling match the captured
 * Linux data frames (w32.txt, mark=assoc).
 *
 * RX: a REPLY_RX_MPDU payload carrying a FromDS data frame from the BSS
 * becomes an Ethernet II frame (DA = addr1, SA = addr3).  The 2-byte pad the
 * firmware inserts after a 26-byte QoS header (descriptor mac_flags2 bit 5,
 * Linux IWL_RX_MPDU_MFLG2_PAD) is skipped.  The 9000 hardware de-aggregates
 * A-MSDUs: every subframe arrives as its own descriptor with mac_flags2 bit 6
 * set and the MAC header copied, addr3 byte-reversed (Linux
 * iwl_mvm_flip_address); the source address is that reversed addr3.  Only an
 * A-MSDU that was not de-aggregated (QoS bit without the descriptor flag), a
 * protected frame the firmware did not decrypt, null data and an own echo are
 * dropped and counted.
 *
 * WPA2 (CCMP): the 4-way handshake is the supplicant's; its key OIDs end in
 * iwm_data_set_ptk() (pairwise key) and ADD_STA_KEY (iwm_sta_set_key()).  With
 * a pairwise key every TX frame gets the Protected bit and an 8-byte CCMP
 * header after the 802.11 header, and its TX command carries the key
 * (sec_ctl 2, key at offset 20): the firmware encrypts and appends the MIC.
 * On RX the firmware decrypts with the key in its station table and marks the
 * descriptor (status sec = CCM, MIC ok); the CCMP header (and the MIC, unless
 * the firmware stripped it: RADA flag of the packet header) is removed here.
 * Until the pairwise key is installed only EAPOL frames are sent on a secured
 * association (the controlled port of mac80211). */

#define IWM_DATA_ETH_HDR        14U
#define IWM_DATA_ETH_MAX        1514U
#define IWM_DATA_QOS_HDR        26U
#define IWM_DATA_SNAP_LEN       8U
#define IWM_CCMP_HDR_LEN        8U
#define IWM_CCMP_MIC_LEN        8U
#define IWM_DATA_FRAME_MAX      (IWM_DATA_QOS_HDR + IWM_CCMP_HDR_LEN + \
                                 IWM_DATA_SNAP_LEN + 1500U)
/* TX command (iwl_tx_cmd): sec_ctl at 17 (TX_CMD_SEC_CCM = 2), key[16] at 20. */
#define IWM_DATA_TXCMD_SEC_OFF  17U
#define IWM_DATA_TXCMD_KEY_OFF  20U
#define IWM_DATA_SEC_CCM        0x02U
/* RX descriptor status word (le16 at IWM_RX_MPDU_STATUS_OFF): bits 8-10 hold
 * the security type (2 = CCM), bit 6 the MIC check.  The packet header's
 * RADA bit (FH_RSCSR_RADA_EN) says the firmware stripped the MIC. */
#define IWM_RX_MPDU_STATUS_MIC_OK   0x0040U
#define IWM_RX_MPDU_STATUS_SEC_MASK 0x0700U
#define IWM_RX_MPDU_STATUS_SEC_CCM  0x0200U
#define IWM_RX_PKT_RADA             0x04000000UL
/* d63: data TID.  w34/w35: queue 4 set up for TID 0 on the best-effort FIFO
 * (aggregation queue) took the first EAPOL frame and the firmware asserted on
 * the second (LMAC 0edc, UMAC 20000070, both runs alike, with either TX
 * command).  Linux (WPA2 capture) sends EAPOL and its first data on queue 4
 * set up for TID 7 on the voice FIFO (SCD_QUEUE_CFG 04070000 40030101,
 * tid_tspec 7, QoS TID 7): six frames, no assert.  7 = that layout; build
 * with -dIWM_DATA_TID=0 for the earlier TID 0 / best-effort queue. */
#ifndef IWM_DATA_TID
#define IWM_DATA_TID            0U    /* d81: best effort, as Linux queue 10 */
#endif
/* Aggregation flag of the data queue's SCD_QUEUE_CFG.  The old queue-4 path
 * asserted before the d81 move to Linux's queue 10 and the d82 MH_PAD fix.
 * Linux configures queue 10 as aggregate from the start, then enables TID 0
 * after the transmit ADDBA exchange.  d88 follows that sequence.  Build with
 * -dIWM_DATA_AGG=0 for the d87 non-aggregation fallback. */
#ifndef IWM_DATA_AGG
#define IWM_DATA_AGG            1U
#endif
#define IWM_DATA_TX_FIFO        (IWM_DATA_TID >= 6U ? 3U : \
                                 (IWM_DATA_TID >= 4U ? 2U : \
                                  (IWM_DATA_TID == 1U || IWM_DATA_TID == 2U ? 0U : 1U)))
#define IWM_RX_MPDU_MFLG2_OFF   3U
#define IWM_RX_MPDU_MFLG2_PAD   0x20U
#define IWM_RX_MPDU_MFLG2_AMSDU 0x40U   /* hardware de-aggregated subframe */
/* d98: iwl_rx_mpdu_desc amsdu_info (byte 4, after mpdu_len, mac_flags1 and
 * mac_flags2): bits 0-6 subframe index, bit 7 last subframe (Linux
 * IWL_RX_MPDU_AMSDU_SUBFRAME_IDX_MASK / _LAST_SUBFRAME). */
#define IWM_RX_MPDU_AMSDU_INFO_OFF  4U
#define IWM_RX_MPDU_AMSDU_IDX_MASK  0x7fU

/* d87 receive A-MPDU reorder storage.  The AP in d86 requests two 64-frame
 * agreements (TID 5 and TID 0); two concurrent sessions cover them.  Frame
 * bytes live in a separately allocated block so the OS/2 64 KB DGROUP does
 * not grow by 194 KB.
 * d140: four sessions.  check1.log: TID 5 and TID 0 took both slots at
 * association and carried 37 frames; the AP's 52 requests for TID 1, which
 * carried the -R download, were all declined ("slots"), so every frame of
 * it arrived without a block-ack agreement.  -dIWM_DATA_BA_SESSIONS=2 for
 * the d139 storage (195 KB; four take 389 KB).  The usable count follows
 * the size of the storage bound (iwm_data_reorder_bind()), so the OS layer
 * can fall back to a smaller block. */
#ifndef IWM_DATA_BA_SESSIONS
#define IWM_DATA_BA_SESSIONS       4U
#endif
#define IWM_DATA_BA_WINDOW_MAX     64U
#define IWM_DATA_REORDER_TIMEOUT_US 100000UL
/* storage for n sessions: n windows plus the one spare frame */
#define IWM_DATA_REORDER_BYTES_N(n) (((n) * IWM_DATA_BA_WINDOW_MAX + 1U) * \
                                     IWM_DATA_ETH_MAX)
#define IWM_DATA_REORDER_BYTES     IWM_DATA_REORDER_BYTES_N(IWM_DATA_BA_SESSIONS)
/* d140: a session that has had no frame for this long may be given to a
 * new agreement when all are in use (iwm_data_ba_idlest()). */
#ifndef IWM_DATA_BA_IDLE_US
#define IWM_DATA_BA_IDLE_US        500000UL
#endif
#define IWM_REORDER_EMPTY          0U
#define IWM_REORDER_BUFFERED       1U
#define IWM_REORDER_READY          2U

struct iwm_reorder_slot {
    uint16_t seq;
    uint16_t length;
    uint32_t arrival;
    uint32_t ready_order;
    uint8_t state;
};

struct iwm_reorder_session {
    uint8_t active;
    uint8_t tid;
    uint16_t head;
    uint16_t window;
    /* d98: the hardware splits an A-MSDU into one descriptor per subframe,
     * all with the same SN.  The first one accepted opens the SN; later
     * subframes of it (higher index, nothing else in between) follow it
     * instead of being dropped as "old" behind the head it moved. */
    uint8_t amsdu_open;
    uint8_t amsdu_idx;
    uint16_t amsdu_sn;
    uint32_t last;            /* d140: device time of its last frame / start */
    uint32_t frames;          /* d140: frames of its TID since start */
    struct iwm_reorder_slot slot[IWM_DATA_BA_WINDOW_MAX];
};

struct iwm_data {
    struct iwm_tx_transport *tx;
    uint8_t up;
    uint8_t own[6];
    uint8_t bssid[6];
    uint16_t seq;             /* 802.11 sequence number for IWM_DATA_TID */
    uint32_t tx_ok;
    uint32_t tx_err;          /* d135: real failures only, not tx_busy */
    uint32_t tx_busy;         /* d135: refused, data window full (EBUSY) */
    int32_t tx_last_rc;
    uint32_t rx_ok;
    uint32_t rx_ucast;        /* of rx_ok: addressed to this station */
    uint32_t rx_bcast;        /* of rx_ok: ff:ff:ff:ff:ff:ff */
    uint32_t rx_mcast;        /* of rx_ok: other group addresses */
    uint32_t rx_not_data;     /* management/control frames */
    uint32_t rx_other_bss;    /* not FromDS from our BSSID / not for us */
    uint32_t rx_echo;         /* our own broadcast relayed back */
    uint32_t rx_protected;
    uint32_t rx_amsdu;
    uint32_t rx_null;
    uint32_t rx_bad;          /* hardware status, truncation, non-SNAP */
    /* EAPOL frames by class (iwm_data_eapol_class): 1-4 messages 1-4 of the
     * 4-way handshake, 5-6 the group key handshake, 7 other EAPOL (EAP, start,
     * logoff), counted when delivered (rx) or queued (tx). */
    uint32_t eapol_rx[8];
    uint32_t eapol_tx[8];
    uint16_t eapol_rx_info;   /* key information field of the last EAPOL-Key RX */
    uint16_t eapol_tx_info;
    /* WPA2 / CCMP.  secure: the association announced a security element, so
     * data waits for the pairwise key.  ptk_valid is set last and cleared
     * first, so a transmit racing a key change never sees a half-written key. */
    uint8_t secure;
    uint8_t ptk_valid;
    uint8_t ptk_id;
    uint8_t ptk[16];
    uint32_t ptk_pn_lo;       /* last PN used (48 bits: lo, then hi) */
    uint16_t ptk_pn_hi;
    uint32_t rx_pkt_flags;    /* packet header word of the frame being received */
    uint32_t tx_enc;          /* frames sent encrypted */
    uint32_t tx_held;         /* non-EAPOL frames held back until the key is in */
    uint32_t rx_decrypted;    /* protected frames the firmware decrypted */
    uint32_t ptk_installs;
    /* d62: rate_n_flags for EAPOL frames (lowest basic rate with the antenna
     * bit), set by the OS layer at association; 0 = IWM_DATA_EAPOL_RATE_DEF. */
    uint32_t eapol_rate;
    uint8_t *reorder_mem;
    uint32_t reorder_size;
    unsigned reorder_n;       /* d140: sessions the bound storage holds */
    uint32_t rx_now;          /* d140: device time of the last data frame */
    struct iwm_reorder_session reorder[IWM_DATA_BA_SESSIONS];
    uint32_t reorder_ready_order;
    uint32_t reorder_queued;
    uint32_t reorder_released;
    uint32_t reorder_duplicate;
    uint32_t reorder_old;
    uint32_t reorder_timeout;
    uint32_t reorder_jump;
    /* d97: what the "old" drops are.  Retry set: the AP sent the MPDU again
     * (a duplicate of one already received, or a hole filled after the head
     * moved past it).  Retry clear: a first transmission the reorder head
     * was already ahead of, i.e. a frame lost in this driver.  skipped: SNs
     * the head passed with nothing buffered (timeout or jump). */
    uint32_t rx_qos_retry;    /* unicast QoS data of a BA TID with Retry */
    uint32_t reorder_old_retry;
    /* d112: unicast data frames with Retry set that repeat the previous
     * sequence control of their TID (17 = non-QoS) and were dropped.  d111
     * log: the AP's retransmitted EAPOL message 3 reached the supplicant
     * twice (same SN, Retry, no BA session). */
    uint16_t rx_last_sc[17];
    uint32_t rx_last_valid;   /* bit per entry of rx_last_sc */
    uint32_t rx_dup;
    uint32_t reorder_skipped;
    uint8_t reorder_old_n;
    uint16_t reorder_old_seq[8];
    uint16_t reorder_old_head[8];
    uint8_t reorder_old_flag[8];   /* bit 0 Retry, bit 1 A-MSDU present */
    uint32_t rx_amsdu_sub;    /* d98: subframes 2..n delivered with their SN */
    /* d137: unicast data received from the AP by rate (descriptor
     * rate_n_flags), one count per MPDU (A-MSDU subframe 0 only).  Cleared
     * by iwm_data_link(). */
    struct iwm_rate_hist rx_rates;
    /* d141: 1 while associated on 5 GHz (iwm_data_set_band()).  Selects
     * the data TX flags: no Bluetooth priority bits on 5 GHz. */
    uint8_t band5;
};

/* Class of an Ethernet frame for the EAPOL counters: 0 not EAPOL (ethertype
 * 0x888E), else as above.  Key information bits (big endian): 3 pairwise, 6
 * install, 7 ack, 8 MIC, 9 secure.  Message 1: pairwise, ack, no MIC.
 * Message 2: pairwise, MIC, no ack, no secure.  Message 3: pairwise, ack, MIC,
 * install.  Message 4: pairwise, MIC, secure, no ack.  Group message 1: group,
 * ack, MIC, secure.  Group message 2: group, MIC, secure, no ack. */
uint8_t iwm_data_eapol_class(const uint8_t *eth, uint16_t len,
                             uint16_t *key_info);
/* pm_frame_timeout of the TX command (offset 52 of iwm_data_txcmd), 2 for
 * EAPOL (Linux PM_FRAME_MGMT for IEEE80211_TX_CTRL_PORT_CTRL_PROTO frames). */
#define IWM_DATA_TXCMD_PM_OFF   52U
#define IWM_DATA_PM_MGMT        2U
/* d69: pm_frame_timeout used for EAPOL.  w38o/w38w: two data frames on queue
 * 4 with pm_frame_timeout 0 (open path, DHCP probes) both completed; the
 * second EAPOL frame with pm_frame_timeout 2 asserted the firmware in every
 * run since w33 - with TID 0 or 7, aggregation on or off, tx_flags 0x818 or
 * 0x8, LQ or explicit rate.  0 = test; -dIWM_EAPOL_PM=2 for the Linux value
 * (PM_FRAME_MGMT). */
#ifndef IWM_EAPOL_PM
#define IWM_EAPOL_PM            0U
#endif
/* d62: EAPOL TX command as Linux sends it (WPA2 capture, the only EAPOL
 * frame in out-wpa2/iwl-tx-payloads.txt): tx_flags 0x0008 (ACK only: no
 * STA_RATE, no SEQ_CTL), an explicit rate_n_flags (lowest basic rate,
 * antenna B: 0x800d on that 5 GHz AP) and pm_frame_timeout 2.  w33/w34: the
 * first M2, sent with the data template (tx_flags 0x0818, rate from the LQ
 * table), was acknowledged; the second never got a TX response and the
 * firmware asserted while handling it (LMAC hcmd c0104001 = data queue
 * index 1).  Build with -dIWM_EAPOL_LINUX_CMD=0 for the old command. */
#ifndef IWM_EAPOL_LINUX_CMD
#define IWM_EAPOL_LINUX_CMD     1
#endif
#define IWM_DATA_TXCMD_FLAGS_OFF 4U
#define IWM_DATA_TXCMD_RATE_OFF  12U
#define IWM_DATA_TX_FLG_ACK      0x00000008UL
/* d141: TX_CMD_FLG_BT_PRIO (tx_flags bits 11-12).  The data template's 0x818
 * is a 2.4 GHz Linux capture, priority 1 in bits 11-12.  The Linux capture on
 * the 5 GHz 160 MHz BSS (iperf3 upload 959 Mbit/s) sent every data frame with
 * 0x18 (0x19 with PROT_REQUIRE above the RTS threshold): no BT priority on
 * 5 GHz.  This driver sent 0x818 on every band, and on that BSS its VHT
 * aggregates were almost never acknowledged.  1 = old behaviour (keep the
 * BT priority bits on 5 GHz). */
#define IWM_DATA_TX_FLG_BT_PRIO  0x00001800UL
#ifndef IWM_DATA_5G_BT_PRIO
#define IWM_DATA_5G_BT_PRIO      0
#endif
#define IWM_DATA_EAPOL_RATE_DEF  0x0000800dUL   /* OFDM 6M, antenna B */

void iwm_data_init(struct iwm_data *d, struct iwm_tx_transport *tx);
/* Associated: start converting frames for this BSS. */
void iwm_data_link(struct iwm_data *d, const uint8_t own[6],
                   const uint8_t bssid[6]);
void iwm_data_unlink(struct iwm_data *d);
/* The association announced a security element (WPA / WPA2).  Call after
 * iwm_data_link(); until a pairwise key follows only EAPOL is transmitted. */
void iwm_data_set_secure(struct iwm_data *d, int secure);
/* d141: band of the associated BSS (1 = 5 GHz).  Call after iwm_data_link();
 * kept until the next call. */
void iwm_data_set_band(struct iwm_data *d, int band5);
/* Pairwise CCMP key accepted by the firmware (iwm_sta_set_key()); the packet
 * number restarts.  Returns IWM_EINVAL for a key id above 3. */
int iwm_data_set_ptk(struct iwm_data *d, const uint8_t key[16], uint8_t keyid);
/* d120: take the next n packet numbers of the pairwise key out of the data
 * path's sequence for another user of the same key (protected management
 * frames: the transmitter never uses a PN twice with one temporal key; the
 * receiver keeps a separate replay counter for management frames, so that
 * block may lie below the data frames' PNs).  first receives the first PN of
 * the block, PN0 first.  Same locking as iwm_data_tx().  IWM_EINVAL without
 * a key or for n = 0, IWM_ERANGE when the 48-bit space would wrap. */
int iwm_data_reserve_pn(struct iwm_data *d, uint32_t n, uint8_t first[6]);
void iwm_data_clear_ptk(struct iwm_data *d);
/* Bind externally allocated storage, then create/remove receive block-ack
 * sessions.  The storage must remain valid until the next bind/init. */
int iwm_data_reorder_bind(struct iwm_data *d, void *memory, uint32_t size);
int iwm_data_ba_start(struct iwm_data *d, uint8_t tid, uint16_t ssn,
                      uint16_t window);
void iwm_data_ba_stop(struct iwm_data *d, uint8_t tid);
/* d140: with every usable session active, the TID of the one whose last
 * frame (or start) is longest ago, if that is at least min_idle_us before
 * the last data frame received (rx_now).  IWM_OK and *tid when found,
 * IWM_EBUSY when every session is busier, IWM_ENODEV when a session is
 * free (nothing to evict). */
int iwm_data_ba_idlest(const struct iwm_data *d, uint32_t min_idle_us,
                       uint8_t *tid);
/* Copy the oldest frame released by any reorder session. */
int iwm_data_reorder_next(struct iwm_data *d, uint8_t *eth, uint16_t cap,
                          uint16_t *eth_len);

/* Ethernet II -> 802.11 QoS data into out (cap bytes); returns the frame
 * length or 0 when the frame cannot be converted. */
uint16_t iwm_data_eth_to_80211(struct iwm_data *d, const uint8_t *eth,
                               uint16_t len, uint8_t *out, uint16_t cap);
/* Convert and queue on data queue 4. */
int iwm_data_tx(struct iwm_data *d, const uint8_t *eth, uint16_t len);
/* iwm_data_dhcp_discover() with a chosen BOOTP flags field: 0x0000 asks the
 * server for a reply unicast to our MAC (what Linux dhcpcd sends), 0x8000
 * (IWM_DHCP_BROADCAST, what iwm_data_dhcp_discover() sends) for a reply
 * broadcast to ff:ff:ff:ff:ff:ff.  The flags are not covered by the IP
 * header checksum and the UDP checksum is 0, so nothing else changes. */
#define IWM_DHCP_BROADCAST      0x8000U
uint16_t iwm_data_dhcp_discover_flags(const uint8_t own[6], uint32_t xid,
                                      uint16_t bootp_flags, uint8_t *out,
                                      uint16_t cap);
/* DHCPDISCOVER built the way the Linux client dhcpcd sent it on LWGuest (d26
 * capture, answered): IP header checksum AND UDP checksum, IP id and an
 * explicit option block.  opts is the option list after the magic cookie,
 * ending with 255 (at most 60 bytes); the BOOTP area is padded with zeros to
 * 300 bytes.  iwm_data_dhcp_discover() and _flags() send UDP checksum 0, which
 * RFC 768 allows but some relays and firewalls drop. */
uint16_t iwm_data_dhcp_build(const uint8_t own[6], uint32_t xid,
                             uint16_t ip_id, uint16_t bootp_flags,
                             const uint8_t *opts, uint16_t opts_len,
                             uint8_t *out, uint16_t cap);
/* The same with the default option block: 53 DISCOVER, 55 parameter request
 * list (as dhcpcd), 57 max message size 1472, 61 client identifier (type 1 +
 * own MAC).  The IP id is the low half of xid. */
uint16_t iwm_data_dhcp_discover_full(const uint8_t own[6], uint32_t xid,
                                     uint16_t bootp_flags, uint8_t *out,
                                     uint16_t cap);
/* Frames for the data-path experiments, all Ethernet II from own.  The Linux
 * capture on this AP (fradypondfarms Guest) shows dhcpcd sending a DHCPREQUEST
 * for its previous address (INIT-REBOOT: option 50, no server id, no ciaddr,
 * BOOTP flags 0) that the AP's server answers with an ACK 10 ms later, while
 * no OS/2 DHCPDISCOVER has ever been answered.  dhcp_request_reboot() builds
 * that request with the same option order as dhcpcd (53 REQUEST, 50, 55, 57,
 * 61, 145), dhcp_discover_cid() the matching DISCOVER (53, 55, 57, 61, 145).
 * client_id is the option 61 value (type byte first), cid_len at most 19.  IPs
 * are host-order words (192.168.10.21 = 0xC0A80A15).  Both return
 * IWM_DATA_DHCP_LEN, or 0 on bad arguments. */
uint16_t iwm_data_dhcp_request_reboot(const uint8_t own[6], uint32_t xid,
                                      uint16_t ip_id, uint32_t requested_ip,
                                      const uint8_t *client_id, uint8_t cid_len,
                                      uint8_t *out, uint16_t cap);
uint16_t iwm_data_dhcp_discover_cid(const uint8_t own[6], uint32_t xid,
                                    uint16_t ip_id, uint16_t bootp_flags,
                                    const uint8_t *client_id, uint8_t cid_len,
                                    uint8_t *out, uint16_t cap);
/* ARP request who-has target_ip tell sender_ip, broadcast; 42 bytes
 * (IWM_DATA_ARP_LEN).  sender_ip 0 builds an ARP probe. */
#define IWM_DATA_ARP_LEN        42U
uint16_t iwm_data_arp_request(const uint8_t own[6], uint32_t sender_ip,
                              uint32_t target_ip, uint8_t *out, uint16_t cap);
/* RX MPDU payload (descriptor + frame) -> Ethernet II.
 *   IWM_OK       converted, *eth_len set
 *   IWM_EBUSY    valid frame buffered behind a sequence gap
 *   IWM_ENOTSUP  not a data frame for this station (counted)
 *   IWM_EIO / IWM_EFORMAT / IWM_EOVERFLOW  dropped (counted) */
int iwm_data_rx(struct iwm_data *d, const uint8_t *payload, uint32_t len,
                uint8_t *eth, uint16_t cap, uint16_t *eth_len);

/* Data TX command template (56 bytes; length, offload, scratch set per
 * frame by iwm_tx_send_frame). */
extern const uint8_t iwm_data_txcmd[IWM_TX_TXCMD_SIZE];

/* Link test: a broadcast DHCPDISCOVER from own (Ethernet II, 342 bytes). */
#define IWM_DATA_DHCP_LEN       342U
uint16_t iwm_data_dhcp_discover(const uint8_t own[6], uint32_t xid,
                                uint8_t *out, uint16_t cap);
#endif
