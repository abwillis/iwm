# Changes

## 0.21

- `/GATEWAY a.b.c.d` (`/GW`) with `/IP`: after `ifconfig`, `route delete default` (failure ignored) and `route add default a.b.c.d -hopcount 1`. The gateway must be another host address in the `/IP` subnet.
- `/NAMESERVER a.b.c.d` (`/DNS`, up to three) with `/IP`: replaces the `nameserver` lines of `%ETC%\RESOLV2` and keeps all other lines; written as `RESOLV2.SCN`, moved into place, previous file kept as `RESOLV2.SCB`.
- Either failure exits with code 5 after the address has been set.
- Simulator: `SSIDCONNECT_SIM_ROUTE_FAIL=1`.

## 0.20

- `/IP a.b.c.d /NETMASK a.b.c.d` (`/MASK` accepted) sets a static IPv4 address instead of starting DHCP. After the association is confirmed the `/SD` cleanup runs (recorded DHCP client stopped, `ifconfig lanN down`, `ifconfig lanN delete`), then `ifconfig lanN a.b.c.d netmask m.m.m.m up`. No default route or name server is set. A failing `ifconfig` exits with code 5.
- Both options are required together; the netmask must be contiguous and the address a unicast host address inside it. They cannot be combined with `/DHCP auto|dhclient|dhcpstrt`, `/SCAN`, `/STATUS`, `/DISC`, or `/RADIO off`.
- Simulator: `SSIDCONNECT_SIM_IFCONFIG_FAIL=1`.

## 0.19

- `/STATUS` now also shows the adapter's MAC address, the security of the current association, the supplicant that handles it, and the key and handshake state:
  - **Security**: open, WPA-Personal, WPA2-Personal (PSK), WPA2-Enterprise (802.1X), or WPA3-Personal (SAE), read from the security element the association request announced (`OID_802_11_ASSOCIATION_INFORMATION`). **Ciphers** (pairwise and group) and **PMF** (required, capable, not used) come from the same element.
  - **Supplicant**: `driver (internal supplicant)` when the driver's own supplicant (`/IWPA`) runs the association; `WPA_SUPPLICANT.EXE (inferred; ...)` when the link is secured and the driver's supplicant is off or idle; `none needed (open network)`. The driver has no GET for the 802.1X state WPA_SUPPLICANT.EXE sets, so the external supplicant is inferred and the process itself is not checked.
  - **Keys**: whether the pairwise key is installed (`OID_802_11_ENCRYPTION_STATUS`). **Handshake**, **Last error** and **SAE error** show the driver supplicant's state, counters and last failure while it runs the association.
  - **Last AP drop** and **AP drops**: the AP's last deauthentication or disassociation with its reason, and how many the driver has seen since it loaded (driver d112 or later), shown with the link up or down. With the link down and the driver's supplicant configured, **Supplicant** says which one is set for the next connection.
- Started with no arguments, SSIDCONNECT prints the help text on stdout and exits 0, like `/?`, `/H` and `/HELP` (it printed it on stderr as a usage error before). Real usage errors still go to stderr.
- Simulator: `SSIDCONNECT_SIM_SEC=open|wpa|wpa2|wpa3|wpa2ent|wpa2sha256|none`, `SSIDCONNECT_SIM_SUPP=internal`, `SSIDCONNECT_SIM_NOKEY=1`, `SSIDCONNECT_SIM_NOASSOC=1`, `SSIDCONNECT_SIM_DROP=1`, `SSIDCONNECT_SIM_IDLE=1`.

## 0.18

- `/STATUS` shows the current connection and changes nothing: whether the radio is on, whether the link is up and, while it is, the SSID, BSSID, band and channel, the current transmit rate in Mbit/s, and the signal level in dBm. It then shows the DHCP client SSIDCONNECT recorded for the interface (`%ETC%\SCD_lanN.DHC`) and the IPv4 address and netmask that `netstat -a` lists for it. `/INT lanN` names the interface; without it the driver's own LAN number is used.
- `/STATUS` runs before the radio check, so a radio that is switched off is reported and not refused. It can be combined only with `/INT`, `/DEV`, `/QUIET`, `/TIMEOUT`, and `/POLL`.
- The speed is the rate the driver's rate table currently starts at (OID `OID_GEN_LINK_SPEED`); it is not a measured throughput and it follows rate adaptation. The channel width and the 802.11n/ac/ax mode are not available through any OID the driver answers.
- Simulator: `SSIDCONNECT_SIM_NETSTAT` (replacement `netstat -a` text), `SSIDCONNECT_SIM_NONETSTAT=1`, `SSIDCONNECT_SIM_NETSTAT_FAIL=1`.

## 0.17

- `/V` or `/VERSION` prints the version and exits 0, as `/HELP` does. The version is now major.minor.build, where build is the IWM driver build (`IWM_VER_BUILD`) the program was built with, for example `0.17.133`; the help header shows the same string.
- `wmake -f makefile.wat ring3` writes a BLDLEVEL description into `SSIDCONNECT.EXE` (`bldlevel SSIDCONNECT.EXE`). The major.minor is set in `tools/ssidconnect.c` and repeated in `makefile.wat`; a mismatch stops the build.

## 0.16

- `/RADIO off` and `/RADIO on`: the radio switch of the IWM driver (d127 or later, private OID `0xFFFFFF23`). Off ends the association, waits for confirmed link-down and, with `/INT lanN /SD`, cleans up the interface without restarting DHCP; while off the driver starts no scan and no association. On runs alone or in front of a connect or `/SCAN`.
- Without `/RADIO on`, `/SCAN` and connect are refused with a clear message while the driver reports the radio off. A driver without the OID is reported (exit code 2) when `/RADIO` is given and is otherwise unaffected.
- Simulator: `SSIDCONNECT_SIM_RADIOOFF=1` (radio starts off), `SSIDCONNECT_SIM_NORADIO=1` (driver without the OID).

## 0.15

- `/IWPA /SAE password`: WPA3-Personal (SAE, group 19, CCMP, management frame protection) handled by the IWM driver itself (driver d115 or later); `/WPA` may be omitted or `wpa3`. The password goes to the driver with private OID `0xFFFFFF22` because the SAE password element depends on both MAC addresses (unlike the WPA2 PMK, which is derived here). `/IWPA /PSK` is unchanged.
- After an association that did not complete, the driver's SAE state is read back and explained: wrong password (the AP's confirm does not verify), an AP that requires hash-to-element, an AP that does not answer the commit, and so on.
- A deauthentication whose reason is encrypted (management frame protection) is reported as such instead of a made-up reason code.
- Simulator: `SSIDCONNECT_SIM_BADSAE=1`.

## 0.14

- `/SD` stops the DHCP client SSIDCONNECT started on the interface: `dhclient -r lanN` for DHCLIENT.EXE, `dhcpmon -r`/`-t` for DHCPSTRT.EXE (recorded in `%ETC%\SCD_lanN.DHC`); both when nothing is recorded.
- `/IWPA`: a deauthentication with reason 15 while the driver was still waiting for message 3 is reported as a probable wrong passphrase (driver d114 reports the supplicant state at the loss). A real AP does not send message 3 when it cannot verify message 2, so the driver never sees a MIC failure itself.
- Simulator: `SSIDCONNECT_SIM_BADPSK=1`.

## 0.13

- `/IWPA`: after the driver reports the keys installed, the link is watched for 2 s before DHCP is started. An AP that ends the association in that time (d111 a.log: LWEmp disassociated the station with reason 250 right after the handshake) is reported with its reason code, and DHCP is not started.
- `/DISC` on an adapter that is no longer associated (for example after the AP ended the association) now succeeds without sending anything, shows the AP's last disconnect reason when the driver reports it (d112), and still runs `/SD` cleanup.
- Simulator: `SSIDCONNECT_SIM_APLOST=1` simulates the AP ending the association.

## 0.12

- Added `/IWPA`: WPA2-PSK (CCMP) handled by the IWM driver's own supplicant (driver d111 or later) instead of `WPA_SUPPLICANT.EXE`. The PMK is derived here (PBKDF2-SHA1) and passed with private OID `0xFFFFFF20`; DHCP starts only after the driver reports the pairwise key in use (OID `0xFFFFFF21`), and a failed handshake is reported with its cause.
- `/IWPA` requires `/PSK`, accepts `/WPA wpa2|auto`, and is rejected with `/WPACONF`, `/KEEPCONF`, `/SAE`, `/TKIP`, `/PMF required`, `/HIDDEN`, `/SCAN`, and `/DISC`.
- Built together with `core/iwm_crypto.c`; the simulator answers the two new OIDs.

## 0.8

- Added `/BSSID xx:xx:xx:xx:xx:xx` to associate with one specific access point (open networks only). It sets `OID_802_11_BSSID` before `OID_802_11_SSID`; a connect without `/BSSID` resets it to "any" (all-ones), so an earlier `/BSSID` run is not inherited.
- `/BSSID` is rejected with `/SCAN`, `/DISC`, `/WPA`, and `/WPACONF`; all-zero, all-ones, and group addresses are rejected.

## 0.7

- Added `/WPA auto|wpa|wpa2|wpa3|transition` to generate a temporary `wpa_supplicant` configuration and launch `WPA_SUPPLICANT.EXE`.
- Added `/PSK`, `/SAE`, `/CCMP`, `/TKIP`, `/PMF`, and `/HIDDEN` generated-policy controls.
- Made WPA/WPA2 auto negotiation the default generated policy when `/WPA auto` is selected.
- Added `/WPACONF file` for a pre-existing persistent configuration that is never modified or deleted.
- Generated files are deleted by the background command session after `WPA_SUPPLICANT.EXE` exits, or immediately if launch fails.
- WPA launch uses XWLAN's `-i lanN -c file` form and still requires GenMAC link/media/current-SSID acknowledgement before DHCP.
- Added strict WPA option compatibility, credential, cipher, PMF, SSID, and safe-path validation.
- Added WPA, WPA2, WPA3-SAE, transition, persistent-file, cleanup, and invalid-combination tests.

## 0.6

- Extended `/SD` to support `/SSID "name" /DISC /INT lanN /SD`.
- After verified disassociation, runs `dhcpmon -r`, `dhcpmon -t`, `ifconfig lanN down`, and `ifconfig lanN delete`.
- Does not run `DHCPSTRT` in disconnect cleanup mode.
- Requires `/INT` and `/SD` together when used with `/DISC`; rejects either one alone.
- Preserves exact-current-SSID verification before any disassociation or interface cleanup.
- Added cleanup-order, no-restart, quiet, dash/slash, and invalid-combination tests.

## 0.5

- Added `/DISC` and `-DISC` disassociate mode, used as `/SSID "name" /DISC`.
- Verifies that the adapter is associated with the exact requested SSID before issuing `OID_802_11_DISASSOCIATE`.
- Waits for link status, media status, and current SSID to confirm link-down.
- Prevents DHCP and interface changes in disassociate mode.
- Rejects `/DISC` with `/INT`, `/SCAN`, `/SD`, `/DHCP`, or `/NOSCAN`.
- Added success, quiet, dash/slash, mixed-prefix, mismatch, missing-SSID, and option-conflict tests.

## 0.4

- Added OS/2-style `/OPTION` support for every named parameter.
- Retained equivalent `-OPTION` support; slash and dash forms may be mixed.
- Kept option matching case-insensitive, including `/?`, `/H`, and `/HELP`.
- Updated help text and examples to show slash notation first.
- Added slash-only, dash-only, mixed-prefix, lowercase, help, scan, and `/SD` tests.

## 0.3

- Added opt-in `-SD` mode for stale classic OS/2 DHCP state.
- When `-SD` is supplied, runs `dhcpmon -r`, `dhcpmon -t`, `ifconfig lanN down`, and `ifconfig lanN delete` before `dhcpstrt -i lanN`.
- Made the validated `-INT` value the only source of `lanN` in the cleanup commands.
- Made `-SD` force `DHCPSTRT` and reject incompatible scan, dhclient, and no-DHCP combinations.
- Added executable-presence checks, cleanup warnings, sequencing tests, and documentation.

## 0.2

- Added standalone `-SCAN` mode to request a scan and print SSID, BSSID, channel, RSSI, frequency, and security state.
- Made `-SCAN -NOSCAN` list the driver's existing scan cache without requesting a new scan.
- Rejected `-SCAN` when combined with `-SSID` or `-INT`.
- Added strict validation for the variable-length `NDIS_802_11_BSSID_LIST_EX` response.
- Added fresh-cache, existing-cache, and mutually-exclusive argument tests.

## 0.1

- Added `-SSID` and `-INT` command-line parsing.
- Added GenMAC open-network setup and optional scan.
- Added synchronous SSID-request acknowledgement checks.
- Added link-status, media-status, current-SSID, BSSID, and RSSI confirmation.
- Prevented DHCP startup unless the requested association is confirmed.
- Added automatic ISC `DHCLIENT.EXE` selection with classic `DHCPSTRT.EXE` fallback.
- Added configurable timeout, polling, device, DHCP mode, and no-scan options.
- Added a host-only flow test.
