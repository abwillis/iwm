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
#define IWM_DATA_HDR3           24U    /* non-QoS data header */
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
/* d65: aggregate flag of the data queue's SCD_QUEUE_CFG.  w34-w36: queue 4
 * enabled as an aggregation queue asserted the firmware on its second frame
 * (LMAC 0edc / UMAC 20000070, hcmd = FIFO, slot 1), with TID 0 or 7; queue 5,
 * a non-aggregation queue, never did.  0 = plain queue (test); build with
 * -dIWM_DATA_AGG=1 for the Linux setting. */
#ifndef IWM_DATA_AGG
#define IWM_DATA_AGG            0U
#endif
#define IWM_DATA_TX_FIFO        (IWM_DATA_TID >= 6U ? 3U : \
                                 (IWM_DATA_TID >= 4U ? 2U : \
                                  (IWM_DATA_TID == 1U || IWM_DATA_TID == 2U ? 0U : 1U)))
#define IWM_RX_MPDU_MFLG2_OFF   3U
#define IWM_RX_MPDU_MFLG2_PAD   0x20U
#define IWM_RX_MPDU_MFLG2_AMSDU 0x40U   /* hardware de-aggregated subframe */

struct iwm_data {
    struct iwm_tx_transport *tx;
    uint8_t up;
    uint8_t own[6];
    uint8_t bssid[6];
    uint16_t seq;             /* 802.11 sequence number for IWM_DATA_TID */
    uint32_t tx_ok;
    uint32_t tx_err;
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
    uint32_t tx_nonqos;       /* frames sent by iwm_data_tx_nonqos() */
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
#define IWM_DATA_EAPOL_RATE_DEF  0x0000800dUL   /* OFDM 6M, antenna B */

void iwm_data_init(struct iwm_data *d, struct iwm_tx_transport *tx);
/* Associated: start converting frames for this BSS. */
void iwm_data_link(struct iwm_data *d, const uint8_t own[6],
                   const uint8_t bssid[6]);
void iwm_data_unlink(struct iwm_data *d);
/* The association announced a security element (WPA / WPA2).  Call after
 * iwm_data_link(); until a pairwise key follows only EAPOL is transmitted. */
void iwm_data_set_secure(struct iwm_data *d, int secure);
/* Pairwise CCMP key accepted by the firmware (iwm_sta_set_key()); the packet
 * number restarts.  Returns IWM_EINVAL for a key id above 3. */
int iwm_data_set_ptk(struct iwm_data *d, const uint8_t key[16], uint8_t keyid);
void iwm_data_clear_ptk(struct iwm_data *d);

/* Ethernet II -> 802.11 QoS data into out (cap bytes); returns the frame
 * length or 0 when the frame cannot be converted. */
uint16_t iwm_data_eth_to_80211(struct iwm_data *d, const uint8_t *eth,
                               uint16_t len, uint8_t *out, uint16_t cap);
/* Convert and queue on data queue 4. */
int iwm_data_tx(struct iwm_data *d, const uint8_t *eth, uint16_t len);
/* d79: as non-QoS data on queue with txcmd as the base TX command (see
 * iwm_data.c); seqctl = 802.11 sequence-control field. */
int iwm_data_tx_nonqos(struct iwm_data *d, const uint8_t *eth, uint16_t len,
                       unsigned queue, const uint8_t *txcmd, uint16_t seqctl);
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
