/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef IWM_IWPA_OID_H
#define IWM_IWPA_OID_H

/* d111: private GenMAC OIDs of the in-driver WPA2-PSK supplicant, shared by
 * the driver and SSIDCONNECT.  All fields little endian.
 *
 * SET OID_IWM_IWPA_CONFIG (IWM_IWPA_CFG_LEN bytes):
 *   +0  version   IWM_IWPA_VERSION
 *   +4  flags     IWM_IWPA_F_ENABLE: use the PMK below for associations to
 *                 this SSID; 0: disable and wipe the PMK
 *   +8  ssid_len  1-32 (enable only)
 *   +12 ssid[32]
 *   +44 pmk[32]   PBKDF2-SHA1(passphrase, SSID, 4096, 32), or the raw PSK
 *   +76 seed[32]  caller entropy for the nonce pool (optional, any bytes)
 * Enabling switches the driver's 802.1X EAPOL queue (WPA_SUPPLICANT.EXE
 * path) off; WPA_SUPPLICANT.EXE turning 802.1X on (SET ffffff0b = 1)
 * disables the internal supplicant.  Exactly one of the two is active.
 *
 * GET OID_IWM_IWPA_STATUS (IWM_IWPA_STATUS_LEN bytes, 16 dwords):
 *   0 version  1 enabled  2 state (IWM_SUPP_* states)  3 last error
 *   4 rx m1  5 tx m2  6 rx m3  7 tx m4  8 rx g1  9 tx g2
 *   10 PTK installs  11 GTK installs  12 failures
 *   13 firmware key commands accepted  14 rejected or lost
 *   15 flags: IWM_IWPA_S_*
 * d115: with a buffer of IWM_IWPA_STATUS_LEN3 bytes two more dwords follow:
 *   18 WPA3 (SAE): state | last error << 8 | 1 << 16 when configured
 *      (iwm_sae.h IWM_SAE_* / IWM_SAE_E_*)
 *   19 the status code the AP gave in an SAE Authentication frame
 * d112: with a buffer of IWM_IWPA_STATUS_LEN2 bytes two more dwords follow
 * (a d111 driver fills only the first 64 bytes):
 *   16 the AP's last disconnect: frame control byte << 16 | reason code
 *      (0xc0 deauthentication, 0xa0 disassociation; 0 = none); d114:
 *      bits 24-27 the supplicant state at that moment (2 = message 2
 *      sent, no message 3: with reason 15 a wrong passphrase)
 *   17 AP disconnects since the driver was loaded */
#define OID_IWM_IWPA_CONFIG     0xFFFFFF20UL
#define OID_IWM_IWPA_STATUS     0xFFFFFF21UL
/* d115: SET OID_IWM_IWPA_CONFIG2 (IWM_IWPA_CFG2_LEN bytes): WPA3-Personal
 * (SAE).  The password goes to the driver, because the SAE password element
 * depends on both MAC addresses.
 *   +0   version   2
 *   +4   flags     IWM_IWPA_F_ENABLE; 0: disable and wipe the password
 *   +8   ssid_len  1-32
 *   +12  ssid[32]
 *   +44  pwd_len   1-128
 *   +48  pwd[128]
 *   +176 seed[32]  caller entropy for the random pool
 * Mutually exclusive with OID_IWM_IWPA_CONFIG (WPA2-PSK) and with
 * WPA_SUPPLICANT.EXE, like it. */
#define OID_IWM_IWPA_CONFIG2    0xFFFFFF22UL
#define IWM_IWPA_VERSION2       2UL
#define IWM_IWPA_CFG2_LEN       208U
#define IWM_IWPA_VERSION        1UL
#define IWM_IWPA_F_ENABLE       0x00000001UL
#define IWM_IWPA_CFG_LEN        108U
#define IWM_IWPA_STATUS_LEN     64U
#define IWM_IWPA_STATUS_LEN2    72U
#define IWM_IWPA_STATUS_LEN3    80U
#define IWM_IWPA_S_ACTIVE       0x00000001UL  /* runs this association */
#define IWM_IWPA_S_PTK_IN_USE   0x00000002UL  /* data path encrypts */
#define IWM_IWPA_S_PENDING      0x00000004UL  /* key/TX work queued */
#define IWM_IWPA_S_LINK_LOST    0x00000008UL  /* d112: the AP ended this association (dword 16) */

/* d127: radio switch, shared by the driver and SSIDCONNECT /RADIO.
 *   SET OID_IWM_RADIO (4 bytes): 1 enable, 0 disable; anything else is
 *       NDIS_STATUS_INVALID_DATA.
 *   GET OID_IWM_RADIO (4 bytes): 1 enabled, 0 disabled.
 * Disabling ends an association (as OID_802_11_DISASSOCIATE does) and empties
 * the scan cache.  While disabled the driver starts no firmware scan and no
 * association: OID_802_11_SSID SET with a name is refused with
 * NDIS_STATUS_ADAPTER_NOT_READY (a "leave" SSID is still accepted), and
 * OID_802_11_BSSID_LIST_SCAN succeeds with an empty list.  d135: disabling
 * also powers the radio down (Linux rfkill / airplane mode): the firmware is
 * stopped and the NIC reset into its low-power uninitialised state, so
 * nothing is transmitted or received.  Enabling boots the INIT and runtime
 * images again from the copy the driver keeps; the SET returns when the
 * firmware is running (a few seconds), and a failed boot leaves the switch
 * off (GET returns 0).  The radio is enabled when the driver loads.  GenMAC
 * has no radio OID (XWLAN's genmac.dim DimEnableRadio only disassociates),
 * so this one is private. */
#define OID_IWM_RADIO           0xFFFFFF23UL
#define IWM_RADIO_OFF           0UL
#define IWM_RADIO_ON            1UL

#endif
