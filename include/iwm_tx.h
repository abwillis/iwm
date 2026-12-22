/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef IWM_TX_H
#define IWM_TX_H

#include "iwm_hw.h"

/* 9560/9000-family legacy FH/SCD transport geometry.  Linux allocates 31
 * queue byte-count tables and 256 hardware TFDs per queue; this bounded step
 * instantiates only the DQA command queue (queue 0, FIFO 7). */
#define IWM_TX_NUM_QUEUES          31U
#define IWM_TX_CMD_QUEUE           0U
/* DQA auxiliary queue (Linux mvm->aux_queue = 1).  The host only owns its TFD
 * ring and producer pointer; firmware configures the SCD through
 * SCD_QUEUE_CFG (Linux iwl_mvm_enable_txq with a NULL transport cfg). */
#define IWM_TX_AUX_QUEUE           1U
/* Frame queues used by Linux on this card (capture: CBBC 0x19e0/0x19e4
 * published at every load, SCD_QUEUE_CFG queue 5 = station 0 TID 8 FIFO 3
 * before authentication, queue 4 = station 0 TID 0 FIFO 1 after
 * association).  Each has a 256-entry TFD ring and a 32-slot buffer window. */
/* d81: data queue number.  Linux (WPA2 capture) sends best-effort data
 * (TID 0) on queue 10: SCD_QUEUE_CFG 0a000000 40010101 (TID 0, FIFO 1 = BE,
 * window 64), ADD_STA tfd_queue_msk 0x430, TXPATH_FLUSH mask 0x430.  The
 * driver's data queue was 4 (Linux's TID 7 voice queue).  -dIWM_TX_DATA_QUEUE=4
 * for the old number.  Must be 2..15 (CBBC 0-15 bank) and not 5. */
#ifndef IWM_TX_DATA_QUEUE
#define IWM_TX_DATA_QUEUE          10U
#endif
/* tfd_queue_msk of ADD_STA / queue mask of TXPATH_FLUSH: data + management */
#define IWM_TX_QMASK  ((1UL << IWM_TX_DATA_QUEUE) | (1UL << 5))
#define IWM_TX_MGMT_QUEUE          5U
#define IWM_TX_FRAME_QUEUES        2U
/* d98: frames a data/management queue can hold in flight (power of two,
 * at most 128).  32 (d97 and before) let 31 through: O1b refused 1034938 of
 * 2051174 NDIS sends with EBUSY and capped every A-MPDU below the 63 the LQ
 * command allows.  d99: 128.  At 64 O1d still refused 1924 of 8706 sends
 * (22 %): one 64-frame block-ack window filled the queue, so the next
 * aggregate could not be queued until the previous BA arrived.  128 holds
 * two windows; it costs 128 KB more DMA memory per queue than 64.
 * -dIWM_TX_FRAME_WINDOW=64 restores d98. */
#ifndef IWM_TX_FRAME_WINDOW
#define IWM_TX_FRAME_WINDOW        128U
#endif
#define IWM_TX_FRAME_BUF_SIZE      2048U
/* Linux struct iwl_tx_cmd (pre-gen2) is 56 bytes; the 802.11 header follows
 * it in the command, padded to a multiple of 4 (offload_assist MH_PAD). */
#define IWM_TX_CMD_TX              0x1cU
#define IWM_TX_TXCMD_SIZE          56U
#define IWM_TX_TXCMD_LEN_OFF       0U
#define IWM_TX_TXCMD_OFFLOAD_OFF   2U
#define IWM_TX_TXCMD_STA_OFF       16U
#define IWM_TX_TXCMD_DRAM_LSB_OFF  44U
#define IWM_TX_TXCMD_DRAM_MSB_OFF  48U
/* d51: raw copy of the first data-queue frames handed to the firmware, kept
 * for the log so they can be compared byte for byte with a Linux capture.
 * cmd[] is the TX command (56 bytes, zero padded to 64); frame[] holds the
 * first 64 bytes of the 802.11 frame (header, LLC/SNAP, start of the IP
 * header). */
#ifndef IWM_TX_DUMP_N
#define IWM_TX_DUMP_N              2U    /* d88: bounded fallback diagnostics */
#endif
#define IWM_TX_DUMP_CMD            64U
#define IWM_TX_DUMP_FRAME          64U
#define IWM_TX_OFFLOAD_MH_SHIFT    8U
#define IWM_TX_OFFLOAD_MH_PAD      0x2000U
/* d82: TX_CMD_FLG_MH_PAD (tx_flags bit 20), "2-byte padding after the MAC
 * header".  Linux iwl_trans_pcie_tx() (pre-gen2) sets it in the TX command
 * when the TX command + header TB is not dword-sized, i.e. for every frame
 * with a 26-byte QoS header.  The Linux captures could not show it: the
 * kprobe sits at iwl_trans_pcie_tx+0x4, before the transport sets the flag,
 * so the captured tx_flags (0x18/0x818) never carried it and neither did
 * this driver.  Without it the firmware sends the two pad bytes as data:
 * the AndroidAP relay (w43a) showed "00 00 aa aa 03" after the QoS header,
 * and no QoS data frame was ever answered while non-QoS (24-byte header, no
 * pad) frames were (fpfg). */
#define IWM_TX_TXCMD_FLAGS_OFF     4U
#define IWM_TX_FLG_MH_PAD          0x00100000UL
#define IWM_TX_CMD_FIFO            7U
#define IWM_TX_HW_QUEUE_SIZE       256U
#define IWM_TX_CMD_WINDOW          32U
#define IWM_TX_TFD_SIZE            128U
#define IWM_TX_TFD_ALIGNMENT       256U
#define IWM_TX_KEEP_WARM_SIZE      4096U
#define IWM_TX_KEEP_WARM_ALIGNMENT 4096U
#define IWM_TX_BC_ENTRIES          320U
#define IWM_TX_BC_ENTRY_SIZE       2U
#define IWM_TX_BC_ALIGNMENT        1024U
#define IWM_TX_FIRST_TB_SIZE       64U
#define IWM_TX_CMD_BUFFER_SIZE     4096U
/* Linux IWL_FIRST_TB_SIZE: the first TB of a host command is copied into the
 * per-slot first-TB buffer; the remainder is mapped from the command buffer. */
#define IWM_TX_FIRST_TB_COPY       20U
/* Legacy (group 0) host-command header: cmd, group, le16 sequence.
 * Wide (group != 0) header adds le16 length, reserved, version (Linux
 * struct iwl_cmd_header_wide). */
#define IWM_TX_CMD_HDR_SIZE        4U
#define IWM_TX_CMD_HDR_WIDE_SIZE   8U
#define IWM_TX_CMD_MAX_PAYLOAD     (IWM_TX_CMD_BUFFER_SIZE - IWM_TX_CMD_HDR_WIDE_SIZE)

struct iwm_tx_debug {
    uint32_t keep_warm;
    uint32_t cmd_cbbc;
    uint32_t fh_config_0;
    uint32_t fh_config_7;
    uint32_t fh_chicken;
    uint32_t scd_sram_base;
    uint32_t scd_dram_base;
    uint32_t scd_txfact;
    uint32_t scd_cmd_rdptr;
    uint32_t scd_cmd_wrptr;
    uint32_t scd_cmd_status;
    uint32_t hbus_wrptr;
    uint8_t allocated;
    uint8_t prepared;
    uint8_t scheduler_started;
};

struct iwm_tx_fq {
    struct iwm_dma_block tfds;
    struct iwm_dma_block first_tb;
    struct iwm_dma_block bufs;
    uint16_t read;
    uint16_t write;
    uint8_t queue;
    uint32_t sent;
    uint32_t done;
    uint32_t stale;           /* responses outside the in-flight window */
    /* d135: of those, the ones for a slot at most one frame window behind
     * read: already reclaimed by a block-ack notification (aggregation),
     * normal.  stale now counts only the others. */
    uint32_t late;
};

struct iwm_tx_dump {
    uint16_t seq;             /* TX command sequence (queue << 8 | index) */
    uint16_t length;          /* full 802.11 frame length */
    uint16_t hdr_len;         /* 802.11 header length passed to the TX path */
    uint16_t frame_len;       /* bytes kept in frame[] */
    uint8_t cmd[IWM_TX_DUMP_CMD];
    uint8_t frame[IWM_TX_DUMP_FRAME];
};

struct iwm_tx_transport {
    struct iwm_adapter *adapter;
    struct iwm_dma_block keep_warm;
    struct iwm_dma_block scd_bc_table;
    struct iwm_dma_block cmd_tfds;
    struct iwm_dma_block cmd_first_tb;
    struct iwm_dma_block cmd_buffers;
    struct iwm_dma_block aux_tfds;  /* queue 1 TFD ring, no frames queued */
    struct iwm_tx_fq fq[IWM_TX_FRAME_QUEUES];  /* queues 4 and 5 */
    uint32_t scd_base;
    uint16_t read;
    uint16_t write;
    uint8_t allocated;
    uint8_t prepared;
    uint8_t scheduler_started;
    uint8_t dump_n;                            /* entries used in dump[] */
    struct iwm_tx_dump dump[IWM_TX_DUMP_N];    /* first data-queue frames */
};

void iwm_tx_init(struct iwm_tx_transport *tx, struct iwm_adapter *adapter);
int iwm_tx_alloc(struct iwm_tx_transport *tx);
void iwm_tx_free(struct iwm_tx_transport *tx);

/* Linux ordering for pre-ALIVE transport setup: stop SCD FIFOs, publish the
 * keep-warm page and command TFD ring, but do not start the scheduler yet. */
int iwm_tx_prepare(struct iwm_tx_transport *tx);

/* Linux starts the SCD only after a valid firmware ALIVE notification. */
int iwm_tx_start_scheduler(struct iwm_tx_transport *tx);
void iwm_tx_stop(struct iwm_tx_transport *tx);

/* Doorbell helper for the later host-command patch.  No command is submitted
 * by this transport-only step; the bounded producer index is testable now. */
int iwm_tx_set_write_ptr(struct iwm_tx_transport *tx, uint16_t write_ptr);
/* Queue one host command on queue 0 and ring the doorbell (Linux
 * iwl_pcie_enqueue_hcmd, pre-22000 TFD).  Group 0 uses the 4-byte legacy
 * header, any other group the 8-byte wide header.  *seq receives the
 * sequence the firmware echoes in its response. */
int iwm_tx_send_cmd(struct iwm_tx_transport *tx, uint8_t cmd, uint8_t group,
                    const void *payload, uint16_t length, uint16_t *seq);
/* Linux iwl_trans_pcie_txq_enable(cfg == NULL): set a data queue's producer
 * pointer (HBUS_TARG_WRPTR = ptr | queue << 8) before SCD_QUEUE_CFG. */
int iwm_tx_queue_set_ptr(struct iwm_tx_transport *tx, unsigned queue,
                         uint16_t ptr);
/* Queue one 802.11 frame on frame queue 4 or 5 (Linux iwl_trans_pcie_tx,
 * pre-gen2): command header (TX_CMD 0x1c, sequence queue << 8 | index),
 * the 56-byte TX command given by the caller (length, offload_assist and
 * scratch pointer are filled here), the 802.11 header padded to 4, then the
 * body.  TB0 is the first 20 bytes, TB1 the rest; the scheduler byte-count
 * entry is (len + 8) in dwords | sta_id << 12.  hdr_len is the 802.11 header
 * size (24 management, 26 QoS data). */
int iwm_tx_send_frame(struct iwm_tx_transport *tx, unsigned queue,
                      const uint8_t *txcmd, const uint8_t *frame,
                      uint16_t length, uint16_t hdr_len, uint16_t *seq);
/* d73: as iwm_tx_send_frame(), with the MAC-header size the firmware is told
 * (offload_assist MH size) given apart from hdr_len.  For a frame the
 * firmware encrypts, Linux counts the security header in it: CCMP QoS data
 * has offload_assist 0x3100 = MH 17 words (26 header + 8 CCMP) | PAD, the pad
 * still going after the 26-byte header (WPA2 capture).  mh_len = hdr_len
 * gives iwm_tx_send_frame(). */
int iwm_tx_send_frame_mh(struct iwm_tx_transport *tx, unsigned queue,
                         const uint8_t *txcmd, const uint8_t *frame,
                         uint16_t length, uint16_t hdr_len, uint16_t mh_len,
                         uint16_t *seq);
/* d135: nonzero when iwm_tx_send_frame_mh() on queue would refuse the next
 * frame with IWM_EBUSY (window full).  0 for an unknown or unprepared queue,
 * so the send path still reports those itself. */
int iwm_tx_frame_full(struct iwm_tx_transport *tx, unsigned queue);
/* TX response for seq (queue << 8 | index): reclaim through that slot.  A
 * response for a slot that is not in flight is ignored and counted in
 * iwm_tx_fq.late (up to one window behind read) or iwm_tx_fq.stale. */
void iwm_tx_frame_done(struct iwm_tx_transport *tx, uint16_t seq);
/* d98: reclaim every in-flight frame of queue before index ssn (the BA
 * notification's scd_ssn, the first frame not yet resolved).  Returns the
 * number of frames reclaimed; an ssn outside the in-flight window reclaims
 * nothing and counts as late or stale, as for iwm_tx_frame_done(). */
unsigned iwm_tx_reclaim_to(struct iwm_tx_transport *tx, unsigned queue,
                           uint16_t ssn);
/* Software indices of a frame queue back to 0 (queue (re)enabled at 0). */
int iwm_tx_frame_queue_reset(struct iwm_tx_transport *tx, unsigned queue);
struct iwm_tx_fq *iwm_tx_fq_get(struct iwm_tx_transport *tx, unsigned queue);
/* Reclaim command-queue slots up to and including the one for seq. */
void iwm_tx_cmd_done(struct iwm_tx_transport *tx, uint16_t seq);

void iwm_tx_debug_snapshot(struct iwm_tx_transport *tx,
                           struct iwm_tx_debug *debug);

/* d137: data frames by rate_n_flags class (Linux fw/api/rs.h v1 format, the
 * bits named in iwm_sta.h): transmitted data MPDUs (iwm_sta) and received
 * unicast data frames (iwm_data), one association each.  att[] and ok[]
 * per modulation (legacy CCK/OFDM, HT, VHT): frames sent and acknowledged
 * (TX), or received in both (RX).  The width, stream, GI, coding and MCS
 * counters count ok frames of HT/VHT rates only; HT MCS 8-15 count as MCS
 * 0-7 with two streams.  norate: results that carried no rate (0). */
#define IWM_RH_LEGACY           0U
#define IWM_RH_HT               1U
#define IWM_RH_VHT              2U
struct iwm_rate_hist {
    uint32_t att[3];
    uint32_t ok[3];
    uint32_t norate;
    uint32_t bw[4];           /* 20, 40, 80, 160 MHz */
    uint32_t nss[2];          /* one, two spatial streams */
    uint32_t sgi;
    uint32_t ldpc;
    uint32_t stbc;
    uint32_t mcs[10];
    uint32_t last;            /* rate_n_flags of the last frame counted */
};
void iwm_rate_hist_add(struct iwm_rate_hist *h, uint32_t rate_n_flags,
                       uint32_t att, uint32_t ok);

#endif


