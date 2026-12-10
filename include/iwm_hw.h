/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef IWM_HW_H
#define IWM_HW_H

#include "iwm_types.h"
#include "iwm_pci_ids.h"
#include "iwm_fw_proto.h"

struct iwm_scan_cache;

#define IWM_TX_RING_COUNT        256U
#define IWM_RX_LEGACY_RING_COUNT 256U
#define IWM_RX_MQ_RING_COUNT     512U
#define IWM_RX_BUFFER_SIZE       4096U
#define IWM_ICT_SIZE             4096U

struct iwm_dma_block {
    void *vaddr;          /* aligned address exposed to the hardware layer */
    uint32_t paddr;       /* aligned DMA32 physical address */
    uint32_t size;
    uint32_t alignment;
    void *alloc_vaddr;    /* OS allocation base, used when alignment shifted */
    uint32_t alloc_size;
};

struct iwm_os_ops {
    uint32_t (*mmio_read32)(void *context, uint32_t offset);
    void (*mmio_write32)(void *context, uint32_t offset, uint32_t value);
    void (*delay_us)(void *context, uint32_t usec);
    int (*dma_alloc)(void *context, uint32_t size, uint32_t alignment,
                     struct iwm_dma_block *block);
    void (*dma_free)(void *context, struct iwm_dma_block *block);
    void (*lock)(void *context);
    void (*unlock)(void *context);
    void (*log)(void *context, int level, const char *message);
};

enum iwm_adapter_state {
    IWM_ADAPTER_DOWN = 0,
    IWM_ADAPTER_PROBED,
    IWM_ADAPTER_FW_WAIT,
    IWM_ADAPTER_READY,
    IWM_ADAPTER_SCANNING,
    IWM_ADAPTER_ASSOCIATED,
    IWM_ADAPTER_ERROR
};

struct iwm_ring_plan {
    uint16_t tx_count;
    uint16_t rx_count;
    uint16_t tx_desc_size;
    uint16_t rx_desc_size;
    uint32_t tx_desc_bytes;
    uint32_t rx_desc_bytes;
};

/* One OID_802_11_ADD_KEY / OID_802_11_REMOVE_KEY request, parsed.  NDIS
 * KeyIndex bit 31 = transmit key, bit 30 = pairwise key, bit 29 = KeyRSC valid,
 * bits 0-7 = key index.  Only 16-byte (CCMP) keys are accepted. */
#define IWM_KEY_MAX 32U
struct iwm_key_req {
    uint8_t pending;          /* set by the OID, cleared by the OS layer */
    uint8_t remove;           /* 1: REMOVE_KEY */
    uint8_t pairwise;
    uint8_t tx;
    uint8_t rsc_valid;
    uint8_t index;
    uint8_t keylen;
    uint8_t bssid[6];
    uint8_t rsc[8];           /* little endian; all zero unless rsc_valid */
    uint8_t key[IWM_KEY_MAX];
};

struct iwm_adapter {
    const struct iwm_device_config *cfg;
    const struct iwm_os_ops *ops;
    void *os_context;
    uint32_t bar0;
    uint8_t irq;
    uint8_t lan_number;
    uint16_t state;
    uint32_t hw_rev;
    uint32_t hpm_debug;  /* HPM_DEBUG read before the software reset */
    uint32_t hpm_after;      /* HPM_DEBUG after the persistence clear */
    uint32_t wfpm_ctrl[2];   /* WFPM_CTRL_REG before/after ENABLE_WFPM */
    int32_t wfpm_rc;         /* wake + ENABLE_WFPM result */
    uint32_t ureg_chick[2];  /* UREG_CHICK before/after MSI_ENABLE */
    uint32_t pending_interrupts;
    uint32_t link_speed_kbps;
    int32_t rssi_dbm;
    uint32_t status_generation;
    uint32_t infrastructure_mode;
    uint32_t authentication_mode;
    uint32_t encryption_status;
    uint32_t privacy_filter;
    uint32_t power_mode;
    uint32_t network_type;
    uint8_t connected;
    uint8_t mac_valid;
    uint8_t mac[6];
    uint8_t bssid[6];
    uint8_t ssid[32];
    uint8_t ssid_length;
    struct iwm_scan_cache *scan_cache;
    /* Recorded by OID_802_11_SSID / BSSID / DISASSOCIATE SET and consumed by
     * the OS layer: 0 none, 1 associate, 2 disassociate. */
    uint8_t assoc_request;
    /* d127: OID_IWM_RADIO (iwm_iwpa_oid.h); 1 while the radio is switched
     * off: no association and no firmware scan is started.  d135: the OS
     * layer also stops the firmware and powers the NIC down. */
    uint8_t radio_off;
    /* d132: transmit and receive chains the firmware and the NVM both allow
     * (iwm_caps.h), set by the OS layer after the INIT image has read the NVM.
     * 0: not known, the chains of the firmware PHY_SKU TLV apply.  Linux:
     * iwl_mvm_get_valid_tx_ant() / iwl_mvm_get_valid_rx_ant(). */
    uint8_t tx_chains;
    uint8_t rx_chains;
    /* d132: PCIe Device Control 2 "LTR Mechanism Enable" at probe: 0 not read,
     * 1 clear, 2 set.  ltr_follow = 1 makes the runtime sequence skip
     * LTR_CONFIG while it is clear, as Linux iwl_mvm_config_ltr() does. */
    uint8_t ltr_bus;
    uint8_t ltr_follow;
    uint8_t req_bssid_valid;
    uint8_t req_bssid[6];
    /* OID_802_11_ASSOCIATION_INFORMATION, see iwm_genmac_set_assoc_info() */
    uint8_t ai_valid;
    uint8_t ai_ie_len;
    uint8_t ai_ie[48];
    uint8_t ai_ap[6];
    uint16_t ai_req_cap;
    uint16_t ai_listen;
    uint16_t ai_resp_cap;
    uint16_t ai_status;
    uint16_t ai_aid;
    /* Key OID requests seen (ADD_WEP, ADD_KEY, REMOVE_KEY).  ADD_KEY and
     * REMOVE_KEY are parsed into key_req and carried out by the OS layer
     * (iwm_genmac_oid_set() only checks and records them); ADD_WEP is
     * answered NOT_SUPPORTED. */
    uint32_t key_oids;
    uint32_t key_added;       /* ADD_KEY requests the firmware accepted */
    uint32_t key_removed;     /* REMOVE_KEY requests carried out */
    uint32_t key_failed;      /* key requests that failed or were refused */
    struct iwm_key_req key_req;
    /* 1 once the pairwise key is in the firmware.  NDIS reports a cipher that
     * is enabled but has no key as ...KeyAbsent (see OID_802_11_ENCRYPTION_STATUS
     * in iwm_genmac.c). */
    uint8_t pairwise_key;
    struct iwm_fw_session firmware;
    struct iwm_ring_plan ring_plan;
    struct iwm_dma_block tx_desc;
    struct iwm_dma_block rx_desc;
    struct iwm_dma_block ict;
};

void iwm_adapter_init(struct iwm_adapter *adapter,
                      const struct iwm_os_ops *ops, void *context);
int iwm_adapter_probe(struct iwm_adapter *adapter, uint16_t vendor,
                      uint16_t device, uint32_t bar0, uint8_t irq);
int iwm_prepare_card_hw(struct iwm_adapter *adapter);
int iwm_stop_device(struct iwm_adapter *adapter);
/* d135: Linux iwl_pcie_apm_stop() tail: clear INIT_DONE after the caller
 * stopped bus mastering and reset the NIC (D0A -> D0U, low power). */
int iwm_apm_stop(struct iwm_adapter *adapter);
int iwm_grab_nic_access(struct iwm_adapter *adapter);
void iwm_release_nic_access(struct iwm_adapter *adapter);
int iwm_plan_rings(const struct iwm_adapter *adapter,
                   struct iwm_ring_plan *plan);
int iwm_allocate_rings(struct iwm_adapter *adapter);
void iwm_free_rings(struct iwm_adapter *adapter);
/* Called from deferred interrupt work when the runtime ALIVE notification
 * arrives; moves firmware LOADING -> RUNNING and the adapter to READY. */
int iwm_adapter_fw_alive(struct iwm_adapter *adapter);
/* Read the factory MAC address from the CSR window at csr_base (Linux
 * mac_addr_from_csr, 0x380 for the 9000 family): STRAP registers first, the
 * OTP registers when STRAP is not a valid unicast address. On success the
 * address is installed with iwm_adapter_set_mac(). raw[4] receives the four
 * register values (STRAP0, STRAP1, OTP0, OTP1) for diagnostics; may be NULL. */
int iwm_adapter_read_csr_mac(struct iwm_adapter *adapter, uint32_t csr_base,
                             uint32_t raw[4]);
/* Bind the OS-owned physical firmware store. A non-NULL store may only be
 * bound while no image is in flight; NULL always unbinds and resets the
 * firmware session (used by detach after iwm_stop_device). */
int iwm_adapter_set_fw_store(struct iwm_adapter *adapter,
                             struct iwm_blob *store);
int iwm_adapter_set_mac(struct iwm_adapter *adapter, const uint8_t mac[6]);

#endif



