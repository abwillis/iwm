# Target adapter: Intel 8086:9DF0 (Cannon Point-LP CNVi, 9000 family)

Status (d132): never run.  Every capture and log in this tree is from the
8086:a370.  This note is for whoever boots the driver on a 9DF0 first.

## What the driver assumes for 9DF0

core/iwm_devices.c gives it the a370 configuration: family 9000, multi-queue
RX, integrated, 650 us crystal latency (Linux iwl9560_mac_cfg).  The firmware
is iwlwifi-9000-pu-b0-jf-b0-46.ucode.  Linux does not take the firmware name
from the PCI ID but from CSR_HW_REV and CSR_HW_RF_ID; the "iwm: silicon" line
decodes them and states what Linux would load.

## d132 capability limits

The NVM-derived capabilities (core/iwm_caps.c, d130) now also limit the rest
of the driver: the chains (firmware PHY_SKU AND NVM) go into
TX_ANT_CONFIGURATION, SCAN_CFG_CMD, PHY_CONFIGURATION and the replayed
PHY_CONTEXT commands (txchain_info, rxchain_info); the rate table sends no
more streams than there are transmit chains and uses only that chain; no
channel is wider than the capabilities allow.  This supersedes the "Not
covered" remark in item 5 of docs/TARGET_A370.md.  On the a370 (two chains,
160 MHz channel flags) the commands and rate table must stay as in d131; the
"iwm: chains" and "iwm: sta limits" lines state it.

## Before booting

* Boot with the loader as in install/CONFIG.SYS.example (RUN=IWMFWLD.EXE
  /AUTO).  Leave /FWAUTO off (d129 and d130 hung or trapped with it).
* Supply the firmware yourself; it is not distributed here.
* A 1x1 9462/9461 shares this device ID with the 2x2 9560.  d132 limits the
  chains, streams and width to what the NVM states, but nothing has run on a
  one-chain card.  The "iwm: silicon" line names the model.

## Lines to send back

    iwm: bdf ...                      PCI ID and subsystem
    iwm: HW_REV ... RF_ID ... DEVCTL2 ...
    iwm: cfg ...
    iwm: silicon ...                  decoded by the fields Linux uses
    iwm: WARNING ...                  any silicon warning
    Intel device 9df0: loading ...    firmware file chosen by IWMFWLD
    iwm: initseq ...  and  iwm: nvm sec ...
    iwm: caps ...                     NVM chains, SKU, 160 MHz flag
    iwm: chains ...  iwm: sta limits ...  iwm: ltr ...
    iwm: runtime phy-cfg ...

If the probe stops, the BAR0 line (iwm: BAR0 hi:lo decode rc) shows whether
BAR0 sits above 4 GiB, which the driver refuses (rc 4).

Under Linux on the same machine: lspci -nn -vv for the adapter and the
iwlwifi line "PCI dev 9df0/xxxx, rev=0x..., rfid=0x..." from dmesg.

## Build knobs (IWM_DEFS)

    -dIWM_CAPS=0           announce the captured HT/VHT elements, no limits
    -dIWM_CAPS_CHAINS=0    do not apply the NVM chains to commands and rates
    -dIWM_CAPS_WIDTH=0     do not cap the channel width by the capabilities
    -dIWM_CHANNEL_WIDTH_MAX=80    never go above 80 MHz (default 160)
    -dIWM_LTR_FOLLOW_BUS=1 skip LTR_CONFIG while PCIe DevCtl2 LTR is off
