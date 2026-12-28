# SSIDCONNECT for OS/2

`SSIDCONNECT.EXE` is a small ring-3 CLI for initial testing with Intel IWM/GenMAC and compatible wireless drivers. It can list the driver's visible-SSID cache, connect directly to an open network, launch `WPA_SUPPLICANT.EXE` for WPA-family networks, or disassociate from a verified current SSID. Every connection path waits for a positive link acknowledgement, verifies the driver's current SSID, and only then starts DHCP on the requested OS/2 LAN interface.

Every named option accepts either the customary OS/2 slash prefix or a dash,
case-insensitively. These are equivalent and may be mixed:

```text
ssidconnect.exe /SSID "LWGuest" /INT lan1 /SD
ssidconnect.exe -SSID "LWGuest" -INT lan1 -SD
ssidconnect.exe /SSID "LWGuest" -INT lan1 /SD
```

## Example

```text
ssidconnect.exe /SSID "LWGuest" /INT lan1
```

Expected successful flow:

```text
SSIDCONNECT: requesting open-network association with "LWGuest" via \DEV\WRND32$.
SSIDCONNECT: SSID request acknowledged; waiting for link confirmation.
SSIDCONNECT: connected to "LWGuest"; BSSID xx:xx:xx:xx:xx:xx, RSSI -42 dBm.
SSIDCONNECT: started DHCLIENT.EXE for lan1 (session n).
```

DHCP is never started after an OID failure, SSID mismatch, or association timeout.

## WPA supplicant mode

`SSIDCONNECT` can launch `WPA_SUPPLICANT.EXE` with either a generated temporary
configuration or an existing persistent configuration. It follows XWLAN's
interface form, `WPA_SUPPLICANT.EXE -i lanN -c file`, then waits for the normal
GenMAC link/media/SSID acknowledgement before starting DHCP.

### Generated temporary configuration

The default generated policy requested in this design is WPA/WPA2 automatic
negotiation:

```text
ssidconnect.exe /SSID "LWGuest" /INT lan1 /WPA auto /PSK "passphrase"
```

Other generated policies are explicit:

```text
rem WPA-PSK with TKIP
ssidconnect.exe /SSID "LegacyNet" /INT lan1 /WPA wpa /PSK "passphrase" /TKIP

rem WPA2-PSK/RSN with CCMP
ssidconnect.exe /SSID "SecureNet" /INT lan1 /WPA wpa2 /PSK "passphrase" /CCMP

rem WPA3-SAE with required protected management frames
ssidconnect.exe /SSID "ModernNet" /INT lan1 /WPA wpa3 /SAE "password" /CCMP

rem WPA2-PSK/WPA3-SAE transition network
ssidconnect.exe /SSID "TransitionNet" /INT lan1 /WPA transition \
  /PSK "passphrase" /SAE "password" /CCMP
```

Generated configurations contain `ap_scan=2`, one network block, the requested
SSID, protocol/key-management policy, cipher policy, credentials, and PMF
policy where applicable. `/HIDDEN` adds `scan_ssid=1`. `/CCMP` and `/TKIP`
override the per-mode cipher defaults; both may be supplied for WPA/WPA2 auto
negotiation. WPA3 modes reject TKIP.

The generated file is passed only to `WPA_SUPPLICANT.EXE`. The supplicant is
started in a background OS/2 command session whose next command deletes the
temporary file when the supplicant process exits. If launch fails, the file is
deleted immediately. The PSK or SAE password is not placed on the supplicant's
command line, although a `/PSK` or `/SAE` value is naturally visible on the
original `SSIDCONNECT` command line.

### Existing persistent configuration

Use `/WPACONF` to launch with an existing file:

```text
ssidconnect.exe /SSID "CorporateNet" /INT lan1 \
  /WPACONF "C:\MPTN\ETC\wpa_supplicant.conf"
```

The file must already exist. It is neither modified nor deleted. `/WPACONF`
cannot be combined with `/WPA`, `/PSK`, `/SAE`, `/CCMP`, `/TKIP`, `/PMF`, or
`/HIDDEN`. `/SSID` is still required so the reported connected SSID can be
verified before DHCP starts.

### Generated policy matrix

| `/WPA` mode | Key management | Protocol | Default ciphers | Default PMF | Credential |
|---|---|---|---|---|---|
| `auto` | WPA-PSK | WPA and RSN | CCMP and TKIP | Unspecified | `/PSK` |
| `wpa` | WPA-PSK | WPA | TKIP | Unspecified | `/PSK` |
| `wpa2` | WPA-PSK | RSN | CCMP | Unspecified | `/PSK` |
| `wpa3` | SAE | RSN | CCMP | Required | `/SAE`, or `/PSK` as the SAE password |
| `transition` | WPA-PSK and SAE | RSN | CCMP | Optional | `/PSK`; optional distinct `/SAE` |

WPA3 requires a supplicant build with SAE support and compatible driver and
firmware support. In the current IWM d27 source, GenMAC key-installation OIDs
remain a driver milestone, so WPA-family association cannot complete with that
driver until key command support is implemented. The launcher remains useful
with compatible GenMAC drivers and for testing the developing IWM path.

## Driver supplicant mode (`/IWPA`, 0.12)

With the IWM driver from d111 on, WPA2-PSK can be handled by the driver
itself instead of `WPA_SUPPLICANT.EXE`:

```text
ssidconnect.exe /SSID "SecureNet" /INT lan1 /IWPA /PSK "passphrase"
```

`SSIDCONNECT` derives the PMK (PBKDF2-SHA1, 4096 iterations, salted with the
SSID; a 64-digit hexadecimal `/PSK` is used as the PMK directly), hands it to
the driver with the private OID `0xFFFFFF20`, sets WPA2-PSK/AES through the
standard NDIS OIDs and requests the SSID. After the usual link, media and SSID
acknowledgement it polls the driver's supplicant status (OID `0xFFFFFF21`)
until the pairwise key is in use, and only then starts DHCP. A failure is
reported with its cause (for example a MIC failure, almost always a wrong
passphrase).

Scope of the driver supplicant: WPA2 (RSN), PSK, CCMP pairwise and CCMP group
keys. It answers group rekeys and PTK rekeys by itself for the life of the
association; nothing stays running in ring 3. WPA1, TKIP (also a TKIP group
cipher on a mixed-mode AP), WPA3-SAE, 802.1X/EAP and required management frame
protection remain with `/WPA` and `WPA_SUPPLICANT.EXE`.

`/IWPA` requires `/PSK`; `/WPA` may be omitted or given as `wpa2` or `auto`.
It cannot be combined with `/WPACONF`, `/KEEPCONF`, `/SAE`, `/TKIP`,
`/PMF required` or `/HIDDEN`. `/BSSID`, `/NOSCAN`, `/DHCP`, `/SD`,
`/TIMEOUT` and `/POLL` work as in the other connect modes.

The two supplicants are mutually exclusive in the driver: `/IWPA` switches the
driver's 802.1X EAPOL queue off, and `WPA_SUPPLICANT.EXE` switching 802.1X on
disables the driver supplicant and wipes its PMK. Stop a running
`WPA_SUPPLICANT.EXE` before using `/IWPA`.

The passphrase appears on the `SSIDCONNECT` command line as with `/WPA`; it is
not written to any file and is never passed to the driver.

## WPA3-Personal with the driver supplicant (`/IWPA /SAE`, 0.15)

```text
ssidconnect.exe /SSID "SecureNet" /INT lan1 /IWPA /SAE "password"
```

The driver (d115 or later) authenticates with SAE (group 19, hunting-and-pecking
password element), associates with AKM 00-0f-ac:8, CCMP, management frame
protection capable and required and the SAE PMKID, and runs the 4-way
handshake with the SAE variant (key descriptor version 0, PTK by KDF-SHA-256,
MIC AES-128-CMAC). The access point must offer SAE with CCMP and management
frame protection.  Hash-to-element is selected when the BSS advertises it;
hunting-and-pecking remains available for older BSSs.  Transition-mode networks
(WPA2-PSK + SAE) work: the station chooses SAE.

Limits: no group other than 19, password identifier, rejected-group retry,
PMKSA caching or FT.  Management frame protection includes protected unicast
action/deauthentication/disassociation, SA Query, IGTK/BIP group management,
and BIGTK beacon verification.  API-46 CMAC/BIGTK key installation still needs
9560 hardware validation.  WPA_SUPPLICANT.EXE cannot do SAE through NDIS;
`/WPA wpa3` remains for drivers with their own support.

## Disassociate mode

Disassociate from the currently connected SSID without starting DHCP or
changing a TCP/IP interface:

```text
ssidconnect.exe /SSID "LWGuest" /DISC
```

The utility first confirms that the adapter is associated and that the
driver's current SSID exactly matches `/SSID`. It then sends
`OID_802_11_DISASSOCIATE` and waits for link status, media status, and the
current SSID to confirm link-down. A mismatched SSID is rejected without
issuing the disassociate request.

`/DISC` requires `/SSID` and cannot be combined with `/SCAN`, `/DHCP`, or
`/NOSCAN`. `/DEV`, `/TIMEOUT`, `/POLL`, and `/QUIET` remain available. `/INT`
and `/SD` are accepted only when supplied together for the optional cleanup
mode described below.

To disassociate and also stop/delete the interface's classic DHCP state, use
the existing `/SD` option together with `/INT`:

```text
ssidconnect.exe /SSID "LWGuest" /DISC /INT lan1 /SD
```

After disassociation is confirmed, this runs:

```text
dhcpmon -r
dhcpmon -t
ifconfig lan1 down
ifconfig lan1 delete
```

Unlike connect mode with `/SD`, disconnect mode does **not** run `DHCPSTRT`
afterward. With `/DISC`, `/INT` and `/SD` must be supplied together; neither is
accepted alone. The SSID mismatch safeguard remains in force, so no
disassociation or interface cleanup occurs unless the current SSID exactly
matches `/SSID`.

## Radio switch (`/RADIO`, 0.16)

Switch the adapter's radio off or on (IWM driver d127 or later):

```text
ssidconnect.exe /RADIO off
ssidconnect.exe /RADIO off /INT lan1 /SD
ssidconnect.exe /RADIO on
ssidconnect.exe /RADIO on /SSID "SecureNet" /INT lan1 /IWPA /PSK "passphrase"
```

`/RADIO off` sets the driver's private OID `0xFFFFFF23` to 0, which ends any
association exactly as `OID_802_11_DISASSOCIATE` does, then waits for link
status, media status and the current SSID to confirm link-down. No SSID check
is made: the switch applies to whatever the adapter is doing. `/INT lanN /SD`
(always together) then stops the DHCP client and deletes the interface as
`/DISC /SD` does; DHCP is not restarted.

While the radio is off the driver starts no firmware scan and no association,
so nothing is transmitted:

- `OID_802_11_SSID` SET with a name is refused with
  `NDIS_STATUS_ADAPTER_NOT_READY` (the empty "leave" SSID is still accepted).
- `OID_802_11_BSSID_LIST_SCAN` succeeds and the scan list is empty.
- `SSIDCONNECT` without `/RADIO on` refuses `/SCAN` and connect with
  "the radio is disabled; add /RADIO on" (exit code 3). `/DISC` still works.

With IWM driver d135 or later `/RADIO off` is an RF power-off (airplane
mode, as Linux rfkill): after the disassociation the driver stops the
firmware, stops DMA, resets the NIC and leaves it in its uninitialised
low-power state, so nothing is transmitted or received. `/RADIO on` boots the
firmware again from the copy the driver kept at load (no IWMFWLD run is
needed) and returns when it is running, which takes a few seconds; if that
boot fails the driver reports the radio still off and SSIDCONNECT says the
driver did not confirm the radio on. Drivers d127 to d134 only refuse scans
and associations: their firmware keeps running and the receiver stays
powered. The radio is on whenever the driver loads.

`/RADIO on` sets the OID to 1. Alone it only enables the radio; followed by a
connect (any connect form) or `/SCAN`, the radio is enabled first and the
operation then runs as usual. `/RADIO on` cannot be combined with `/DISC`;
`/RADIO off` cannot be combined with `/SSID`, `/SCAN`, `/DISC`, `/DHCP`,
`/NOSCAN`, `/BSSID` or WPA options. `/DEV`, `/TIMEOUT`, `/POLL` and `/QUIET`
remain available. A driver without the OID (IWM before d127, other GenMAC
drivers) is reported and exit code 2 is returned; nothing is sent.

XWLAN and `WPA_SUPPLICANT.EXE` do not know this OID. GenMAC has no radio OID:
XWLAN's own "Enable radio" (genmac.dim `DimEnableRadio`) only disassociates and
stops the supplicant, and re-enabling reissues the connection, which the
driver refuses while `/RADIO off` is in force. Stop a running
`WPA_SUPPLICANT.EXE` before `/RADIO off`; otherwise its association attempts
are refused and logged until it is stopped or the radio is switched on.

+## Status mode (`/STATUS`, 0.18; security details 0.19)

Show the current connection without changing anything:

```text
ssidconnect.exe /STATUS [/INT lanN]
```

Example output:

```text
SSIDCONNECT: current connection status.
Radio:        on
Link:         connected
SSID:         LWGuest
BSSID:        02:11:22:33:44:55
Channel:      5 GHz, channel 36 (5180 MHz)
Speed:        866.7 Mbit/s (current transmit rate)
Signal:       -52 dBm
DHCP:         DHCLIENT.EXE (started by SSIDCONNECT on lan1)
IP address:   192.168.4.42  netmask 255.255.252.0  (lan1)
```

- **Radio** is the state of the driver's radio switch (`/RADIO`). `/STATUS` runs before the radio check, so a radio that is off is reported.
- **Link, SSID, BSSID, Channel, Speed, Signal** come from the driver. While the link is down only Radio, Link, DHCP, and IP address are shown.
- **Channel** is read from the driver's scan cache entry for the associated BSS; no scan is started. If the BSS is not in the cache, only the band is shown.
- **Speed** is the rate the driver's rate table currently starts at. It follows rate adaptation and is not a measured throughput or the receive rate.
- **Signal** is the driver's averaged received signal level of the AP in dBm.
- **DHCP** shows the client SSIDCONNECT recorded in `%ETC%\SCD_lanN.DHC` when it started DHCP and that `/SD` has not cleared. It does not prove the client is still running, and it says nothing about a client started by hand or an address set by hand.
- **IP address** comes from `netstat -a` (`NETSTAT.EXE` must be on `PATH`), which lists one `addr ... Interface N mask ...` line per address. The line whose Interface number is the interface's LAN number is shown; the loopback is ignored. The interface is `/INT`, else the LAN number the driver reports. If no line matches but the output holds exactly one other address, that address is shown with its Interface number, so a different numbering is visible and not hidden.

`/STATUS` cannot be combined with `/SSID`, `/SCAN`, `/DISC`, `/RADIO`, `/SD`, `/DHCP`, `/NOSCAN`, `/BSSID`, or WPA options. `/INT`, `/DEV`, and `/QUIET` remain available; `/QUIET` only removes the heading line. The exit code is 0 whenever the status could be read, including when the link is down.

## Scan mode

Request a driver scan and display the resulting SSIDs:

```text
ssidconnect.exe /SCAN
```

Display the driver's existing scan cache without requesting a new scan:

```text
ssidconnect.exe /SCAN /NOSCAN
```

Example output:

```text
SSID                             BSSID               CH RSSI(dBm) FREQ(MHz) SECURITY
LWGuest                          02:11:22:33:44:55    1       -42      2412 open
ShopNet                          02:aa:bb:cc:dd:ee   36       -67      5180 secured
```

`/SCAN` is a standalone operating mode and cannot be combined with `/SSID`, `/INT`, `/DISC`, or `/SD`. It never starts DHCP. `/DEV`, `/NOSCAN`, and `/QUIET` remain available in scan mode.

## Supported connection type

This first-test utility configures an **open infrastructure network** only:

- automatic/open authentication
- encryption disabled
- accept-all privacy filter
- stale WEP key slots cleared

It intentionally does not accept a passphrase or configure WPA/WPA2. WPA requires `wpa_supplicant`, EAPOL transport, and working key-installation OIDs.

## DHCP behavior

The default `/DHCP auto` mode searches the current directory and `PATH` in this order:

1. `DHCLIENT.EXE lanN` — the current XWLAN/ArcaOS ISC client path.
2. `DHCPSTRT.EXE -i lanN -d 0` — the classic OS/2 fallback.

The selected client is launched as an independent background session after association is confirmed. Override with:

```text
/DHCP dhclient
/DHCP dhcpstrt
/DHCP none
```

`/DHCP none` is useful for testing only the driver association acknowledgement.

### Static address

`/IP a.b.c.d /NETMASK a.b.c.d` (`/MASK` is accepted for `/NETMASK`) sets a
static IPv4 address instead of starting a DHCP client:

```text
ssidconnect.exe /SSID "Office" /INT lan1 /IWPA /PSK secret123 /IP 192.168.1.50 /NETMASK 255.255.255.0
```

After the association is confirmed, SSIDCONNECT runs the `/SD` cleanup (stops
the DHCP client recorded for the interface, `ifconfig lanN down`,
`ifconfig lanN delete`) so no DHCP client replaces the address later, then
`ifconfig lanN a.b.c.d netmask m.m.m.m up`. `/SD` is implied. No default
route and no name server are set.

`/IP` and `/NETMASK` must be given together. The netmask must be contiguous
and the address must be a unicast host address inside it (not the network or
broadcast address). They cannot be combined with `/DHCP auto`, `dhclient`, or
`dhcpstrt` (`/DHCP none` is accepted), nor with `/SCAN`, `/STATUS`, `/DISC`,
or `/RADIO off`. A failing `ifconfig` gives exit code 5, as a DHCP launch
failure does.

With a static address, `/GATEWAY a.b.c.d` (`/GW`) sets the default route and
`/NAMESERVER a.b.c.d` (`/DNS`, up to three times) sets the name servers:

```text
ssidconnect.exe /SSID "Office" /INT lan1 /IWPA /PSK secret123 /IP 192.168.1.50 /NETMASK 255.255.255.0 /GATEWAY 192.168.1.1 /NAMESERVER 192.168.1.1 /NAMESERVER 1.1.1.1
```

- The gateway must be another host address in the `/IP` subnet. After
  `ifconfig`, SSIDCONNECT runs `route delete default` (its failure is ignored:
  there may be no default route) and `route add default a.b.c.d -hopcount 1`.
- The name servers replace every `nameserver` line of `%ETC%\RESOLV2`
  (normally `\MPTN\ETC\RESOLV2`); `domain`, `search`, and all other lines are
  kept. The new file is written as `RESOLV2.SCN` and moved into place; the
  previous file is kept as `RESOLV2.SCB`.
- Both require `/IP` and `/NETMASK`. A failing `route` command or a
  `RESOLV2` that cannot be written gives exit code 5; the address stays set.

### Optional classic-DHCP reset

Use `/SD` when a previous `DHCPSTRT` session may prevent another one from
starting:

```text
ssidconnect.exe /SSID "LWGuest" /INT lan1 /SD
```

After association is confirmed, `/SD` deliberately runs this sequence and
then starts `DHCPSTRT`:

```text
dhcpmon -r
dhcpmon -t
ifconfig lan1 down
ifconfig lan1 delete
dhcpstrt -i lan1
```

The `lanN` value is taken only from the validated `/INT` argument. These four
cleanup commands are **never** issued unless `/SD` is explicitly supplied.
`/SD` forces the classic `DHCPSTRT` path even when `/DHCP` is omitted, and is
therefore incompatible with `/DHCP dhclient`, `/DHCP none`, and `/SCAN`.
In `/DISC /INT lanN /SD` mode, the same four cleanup commands run after
link-down confirmation, but `DHCPSTRT` is intentionally not restarted.

Before changing interface state, the utility verifies that `DHCPMON.EXE`,
`IFCONFIG.EXE`, and `DHCPSTRT.EXE` are available. Individual cleanup-command
errors are reported as warnings and the sequence continues because a missing
old lease or already-deleted interface is an expected condition. Failure to
find a required executable prevents the cleanup and DHCP launch.

## Build on OS/2

Open an Open Watcom environment, copy `ssidconnect.c` and `build.cmd` to the same directory, then run:

```text
build.cmd
```

Equivalent command:

```text
wcl386 -q -bt=os2 -l=os2v2 -d__OS2__ -i=include -fe=ssidconnect.exe tools\ssidconnect.c core\iwm_crypto.c
```

From 0.12 the program is built together with the driver's `core\iwm_crypto.c`
(PBKDF2 for `/IWPA`) and needs `include\iwm_iwpa_oid.h`; `build-ring3.cmd` in
the driver tree does this.

The program uses only OS/2 system APIs and the GenMAC IOCTL contract; no XWLAN libraries are linked.

## Options

```text
ssidconnect.exe /SSID "name" /INT lanN [options]
ssidconnect.exe /SSID "name" /INT lanN /WPA mode /PSK key
ssidconnect.exe /SSID "name" /INT lanN /WPACONF file
ssidconnect.exe /SSID "name" /DISC [options]
ssidconnect.exe /SSID "name" /DISC /INT lanN /SD [options]
ssidconnect.exe /SCAN [/NOSCAN] [options]
ssidconnect.exe /STATUS [/INT lanN] [options]
ssidconnect.exe /RADIO off [/INT lanN /SD] [options]
ssidconnect.exe /RADIO on [connect options]

/SCAN                   List SSIDs; not with /SSID, /INT, /DISC, or /SD
/STATUS                 Show radio, link, SSID, channel, speed, signal, DHCP client, IP
/DISC                   Disassociate; /INT is allowed only together with /SD
/RADIO on|off           Radio switch (IWM d127+); off: /INT only with /SD
/DEV device             Default: \DEV\WRND32$
/TIMEOUT seconds        1..600; default 30
/POLL milliseconds      50..5000; default 250
/DHCP mode              auto, dhclient, dhcpstrt, or none
/IP a.b.c.d             Static IPv4 address instead of DHCP (with /NETMASK)
/NETMASK a.b.c.d        Netmask for /IP (/MASK is accepted)
/GATEWAY a.b.c.d        Default route for /IP (/GW is accepted)
/NAMESERVER a.b.c.d     Name server for /IP, up to 3 (/DNS is accepted)
/WPA mode               auto, wpa, wpa2, wpa3, or transition
/PSK key                8-63 printable characters or 64 hex digits
/SAE password           Explicit 1-63 character SAE password
/CCMP | /TKIP           Generated-config cipher selection
/PMF policy             disabled, optional, or required
/HIDDEN                 Scan for a hidden SSID in generated config
/WPACONF file           Persistent existing config; never deleted
/SD                     Stop old DHCP and delete lanN; connect mode restarts it
/NOSCAN                 Reuse the driver's existing scan cache
/BSSID xx:xx:xx:xx:xx:xx
                        Associate only to this BSSID (open networks only)
/QUIET                  Print errors only
/V | /VERSION           Show the program and driver-tree version
/? | /H | /HELP         Show help
```

The version is major.minor.build: major.minor is the SSIDCONNECT version
(this file and CHANGES-SSIDConnect.md), build is the IWM driver build it was
built with.  `wmake -f makefile.wat ring3` also writes it into the BLDLEVEL
description (`bldlevel SSIDCONNECT.EXE`); `build-ring3.cmd` and the host
simulator report build 0 and write no BLDLEVEL.

A leading `-` can replace `/` for every option shown above. Long option values
such as `dhclient`, `dhcpstrt`, and `none` are unchanged.

The driver-reported LAN number is queried. A mismatch with `/INT` produces a warning, but the explicit `/INT` value remains authoritative for DHCP.

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | Scan or status displayed, association/DHCP completed, disassociation confirmed, radio switched, or `/DHCP none` |
| 1 | Invalid command line |
| 2 | Driver open/type failure; `/STATUS` when the link status cannot be read; `/RADIO` with a driver that has no radio switch |
| 3 | Scan/link request, WPA configuration, or supplicant launch failed; SSID mismatch; radio switch not confirmed; radio disabled without `/RADIO on` |
| 4 | Association, disassociation, or `/RADIO off` link-down acknowledgement timed out |
| 5 | Link operation succeeded, but DHCP cleanup prerequisites or client launch failed |

## Host-flow check

`test-host.sh` builds a Linux simulation that exercises argument parsing, generated WPA/WPA2/WPA3/transition configurations, persistent-config retention, fresh/cached scan listing, scan-mode exclusivity, verified disassociation, disassociate-plus-interface cleanup without DHCP restart, the request → acknowledgement → DHCP ordering, and the opt-in `/SD` cleanup order. It does not test OS/2 ABI linkage or real hardware.
