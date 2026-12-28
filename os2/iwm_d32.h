/* os2/iwm_d32.h -- Drv32 glue shared by the strategy and probe files. */
#ifndef IWM_D32_H
#define IWM_D32_H

#include "Dev32lib.h"
/* IWM_OK and the other IWM_* status codes returned by the calls below. */
#include "iwm_types.h"

int iwm_d32_m1(void);

/* Register the driver and claimed PCI/MSI resources with Resource Manager. */
int iwm_d32_rm_create_driver(void);
int iwm_d32_rm_create_adapter(unsigned long bar0, unsigned long bar_size,
                              unsigned short irq, unsigned short pin,
                              unsigned short bdf);
void iwm_d32_rm_destroy(int destroy_driver);

/* Mapped CSR window left in place by a successful iwm_d32_m1(), or 0. */
volatile unsigned long *iwm_d32_csr(void);

/* Create the adapter and bind the firmware store; call once M1 passed. */
int iwm_d32_fw_attach(void);

/* d129: init-time firmware load.  Picks the image for the probed device (or
 * uses 'file': a bare name is looked up in 'dir', a name containing \ / or :
 * is used as given), reads it with the Drv32 D32File* calls (init time only)
 * and stages it through the IWMFWLD BEGIN/DATA/COMMIT path.  The INIT/runtime
 * boot runs at the first IOCTL.  Call from StratInit after iwm_d32_fw_attach. */
int iwm_d32_fw_autoload(const char *file, const char *dir);

/* d130: request the init-time load before iwm_d32_fw_attach(); the attach
 * then reads the file after the adapter and store exist but BEFORE NdisInit()
 * opens LANTRAN.LOG, and writes the lantran.log result after NDIS start. */
void iwm_d32_fw_autoload_request(const char *file, const char *dir);

/* d130: boot-screen trace (DevHlp_Save_Message via iprintf), so a hang at
 * DEVICE= init shows the last step reached.
 * d131: off by default.  The d130 build trapped (TRAP 000e in OS2KRNL, CR2
 * 00530972) with no IWM32: line on screen, so iprintf at DEVICE= init is
 * itself unproven.  -dIWM_BOOT_TRACE=1 turns it back on. */
#ifndef IWM_BOOT_TRACE
#define IWM_BOOT_TRACE 0
#endif
#if IWM_BOOT_TRACE
#define IWM_BT(msg) iprintf("IWM32: %s\n", (msg))
#define IWM_BT1(fmt, a) iprintf("IWM32: " fmt "\n", (a))
#else
#define IWM_BT(msg) ((void)0)
#define IWM_BT1(fmt, a) ((void)0)
#endif

/* lantran.log entry from IWM32.MSG; ins is the %1 insert or 0. */
void iwm_d32_log_msg(unsigned num, const char *ins);

/* STRATEGY_GENIOCTL for firmware-loader category 0x91 and GenMAC 0x99. */
void iwm_d32_ioctl(REQPACKET *prp);

/* Shared ring-0 lock and ISR-to-firmware-loader notification path. */
void iwm_d32_lock(void);
void iwm_d32_unlock(void);
void iwm_d32_irq_notify(unsigned long cause);
/* Transmit one Ethernet II frame (14-byte header + payload, at most 1514
 * bytes) on data queue 4 while associated.  Entry point for the NDIS MAC
 * layer; returns IWM_ESTATE when not associated. */
int iwm_d32_data_tx(const void *eth, unsigned short len);
/* d101: current queue-10 occupancy, for NDIS backpressure telemetry. */
unsigned iwm_d32_data_inflight(void);
/* d103: hand frames waiting in the NDIS transmit queue to the hardware;
 * called after an interrupt-time RX drain (BA notifications free the
 * window).  No-op when the queue is empty or the transmit lock is held. */
void iwm_d32_ndis_tx_kick(void);
/* d104: nonzero while NdisDriverStartXmit()/iwm_d32_ndis_tx_kick() hold the
 * transmit spinlock.  Task-time waits must not yield the processor then. */
int iwm_d32_ndis_tx_busy(void);
/* d106: nonzero while the NDIS software transmit queue holds frames. */
int iwm_d32_ndis_tx_pending(void);
/* d109: iwm_d32_data_tx() under the NDIS transmit spinlock (EAPOL path). */
int iwm_d32_ndis_tx_locked(const void *eth, unsigned short len);
/* d111: fn(ctx) under the NDIS transmit spinlock, or IWM_EBUSY at once
 * while any context holds it. */
int iwm_d32_ndis_try_locked(int (*fn)(void *), void *ctx);
/* d106: allocate the task-time transmit-kick context hook (call at attach). */
void iwm_d32_tx_kick_init(void);
/* Bind the Drv32 NDIS 2.0.1 MAC callbacks to the generic IWM adapter. */
struct iwm_ndis_context;
struct iwm_adapter;
void iwm_d32_ndis_bind(struct iwm_ndis_context *ndis,
                       struct iwm_adapter *adapter);
/* One log line of NDIS open/transmit/indication counters. */
void iwm_d32_ndis_log(const char *why);
/* Receive-indication outcomes: how often the protocol accepted, declined or
 * failed a frame, and the last NdisRcvLkAhead return code. */
void iwm_d32_ndis_log_rx(const char *why);
/* d140: receive frames the protocol refused with OUT_OF_RESOURCE and that
 * wait to be offered again (iwm_d32_ndis.c, IWM_NDIS_RXHOLD).  service
 * offers them again, oldest first; call it as the RX drain owner. */
int iwm_d32_ndis_rx_held(void);
void iwm_d32_ndis_rx_service(void);
/* CSR_INT_MASK writes from task level go through here: the ISR restores
 * this shadow instead of the value it read on entry, so a mask the task
 * changed while the ISR ran is not overwritten with a stale one. */
void iwm_d32_set_int_mask(unsigned long mask);
/* d105: one log line with the longest interrupt-handler run (cycle counter)
 * and how many runs exceeded 1, 10 and 100 ms. */
void iwm_d32_isr_log(const char *why);
/* d106: cycle counter (rdtsc, low 32 bits) for hold/wait measurements. */
unsigned long iwm_d32_tsc(void);
/* d140: TSC cycles per millisecond measured at probe time (0 = unknown). */
unsigned long iwm_d32_tsc_ms(void);
/* d148: monotonic milliseconds (starts at 1, 0 = no cycle-counter rate
 * measured).  IOCTL thread only. */
unsigned long iwm_d32_ms(void);
/* d117a: one-shot RX periodic interrupt in about 8 ms (Linux
 * iwl_pcie_irq_handler(): CSR_INT_PERIODIC_REG = CSR_INT_PERIODIC_ENA).
 * Used when an RX drain leaves buffers behind, so the next interrupt-time
 * drain picks them up instead of the caller's thread. */
void iwm_d32_rx_periodic_arm(void);
/* One log line: ISR entries (all / zero cause / all-ones), MSI count,
 * CSR_INT, CSR_INT_MASK, CSR_FH_INT_STATUS, shadow mask, PCI command and
 * MSI capability (control, address, data). */
void iwm_d32_int_dump(const char *tag);
/* MSI Enable (control bit 0) was found cleared during the INIT command
 * phase (log: msictl 0081 at initload, 0080 at initseq) with no driver
 * write to config space.  If it is clear, set it again and log the
 * before/after control word; returns 1 when a re-arm was needed. */
int iwm_d32_msi_rearm(const char *tag);
/* MSI capability control word, bit 0 = MSI Enable (one config read). */
unsigned iwm_d32_msi_ctl(void);

/* Filled by iwm_d32_m1(); reported by the strategy READ handler. */
extern volatile unsigned long iwm_m1_rc;
extern volatile unsigned long iwm_m1_hwrev;
extern volatile unsigned long iwm_m1_irq;
extern volatile unsigned long iwm_m1_irq_count;
/* x001: identity of the function iwm_d32_m1() selected; the firmware
 * attach passes vendor/device to iwm_adapter_probe(). */
extern volatile unsigned short iwm_m1_vendor;
extern volatile unsigned short iwm_m1_device;
extern volatile unsigned short iwm_m1_subvendor;
extern volatile unsigned short iwm_m1_subdevice;
/* d132: CSR_HW_RF_ID read with CSR_HW_REV (iwm_silicon_decode() in
 * iwm_caps.h), and PCIe Device Control 2 (capability offset +0x28): 0xffff
 * when the function has no PCIe capability.  Bit 10 is LTR Mechanism Enable,
 * the condition under which Linux sends LTR_CONFIG. */
extern volatile unsigned long iwm_m1_rfid;
extern volatile unsigned short iwm_m1_devctl2;

#endif



