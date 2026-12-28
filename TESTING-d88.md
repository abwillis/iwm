# d88 hardware test matrix

The host tests verify command construction and state transitions. These tests require the Intel 9560 and an OS/2 network and therefore are not run by `make test`.

## 1. Open-network regression

1. Build the default configuration (`IWM_DATA_AGG=1`, `IWM_DIAG=0`).
2. Connect to `LWGuest` or `fradypondfarms Guest` with `ssidconnect`.
3. Renew DHCP, ping the gateway with small and 1500-byte payloads, resolve a DNS name, and upload a file of at least 32 MiB.
4. Disconnect explicitly.

Pass criteria:

- DHCP ACK, bidirectional ARP, ICMP, DNS, and TCP upload complete.
- No firmware assert, command timeout, or queue stall.
- ADD_STA reports `fat 0` on the 20 MHz AP.
- `txba request`, `txba response ... status 0`, and `txba fw ... active 1` appear after initial traffic.
- The disconnect summary reports `txba ... ok 1` and no unexpected reject.

Fallback isolation builds:

- `IWM_DEFS=-dIWM_DATA_AGG=0` disables transmit aggregation.
- `IWM_DEFS=-dIWM_CHANNEL_WIDTH_MAX=20` forces 20 MHz.
- `IWM_DEFS=-dIWM_CHANNEL_WIDTH_MAX=80` never goes above 80 MHz. The default is 160: 160 MHz is used when the AP's VHT operation element announces it and the card's NVM allows it.
- `IWM_DEFS=-dIWM_LQ_MIMO_MAX=2` (d100) restores the d99 rate table (two-stream VHT MCS 9 and 8 only); the default is 5.
- `IWM_DEFS=-dIWM_LQ_ADAPT=0` keeps the table at its first entry (no host rate adaptation).
- `IWM_DEFS="-dIWM_LQ_HT_MAX=13 -dIWM_HT_SGI=0"` (d135) restores the d134 HT table top (MCS 13, long GI); the default is MCS 15, capped by the AP's MCS set, with short GI when the AP announces it.
- `IWM_DEFS=-dIWM_ASSOC_5GHZ_FLOOR=0` (d135) restores d84-d134 BSS selection (5 GHz +10 dB score only); the default takes any 5 GHz BSS at or above -70 dBm over 2.4 GHz.
- `IWM_DEFS=-dIWM_MCC_COUNTRY=0x5553` (d145) sends one more MCC_UPDATE after the start-up scan, country "US" (first character in the high byte), source `IWM_MCC_SOURCE` (default 5, as Linux sent it). Off by default: the firmware stays in the world domain "00". The `mcc` log lines show what the firmware answered to each update: `mcc N sent 5553 src 5 ... resp len 220 status S mcc 5553 ... flags n 4 F36 F40 F44 F48` (hex country; F36 to F48 are the raw flag words of channels 36, 40, 44 and 48).

## 2. 5 GHz VHT80, transmit BA, and aggregation

Connect to `Link_to_Nowhere` with its 5 GHz BSSID and run a large upload and download.

Pass criteria:

- `link use`: `chan 149 band5 1 width 2 ctrlpos 1` (an AP announcing 160 MHz: `width 3`). `link ap` shows the AP's VHT widths, short-GI and A-MPDU exponent bits that limit the choice.
- `rates tx` and `rates rx` (with `lq live` and at disconnect): data MPDUs by modulation (acked/sent for TX), width, streams, short GI, LDPC and MCS. With the default `IWM_LQ_LEGACY_HEAD=1`, the TX `legacy` count is the part of the upload sent unaggregated at OFDM rates.
- Associated ADD_STA: `fat 3`.
- Data queue: `aggregate 1`.
- Transmit ADDBA: request TID 0, AP response status 0/window 64, firmware status bit 0 set, `active 1`.
- Aggregated TX responses reclaim the queue; no `EBUSY` stall after 31 frames.
- Throughput is recorded for the default build and the `IWM_DATA_AGG=0` fallback.

## 3. Rate adaptation

Run the large upload first near the AP, then at a location where retries rise, then return near the AP.

Pass criteria:

- The initial table still begins at VHT80 MCS 9 NSS2.
- A retry-heavy 32-frame window moves `lq start` down and sends one new LQ command.
- Three retry-free windows move it up one entry.
- Each table retains firmware fallback to lower VHT/OFDM rates.
- The disconnect summary reports update/down/up counts and the last transmitted rate.

## 4. Rekey

Set the WPA2 AP group-rekey interval to a short value (for example 60 seconds), remain connected for at least three intervals, and keep bidirectional traffic running.

Pass criteria:

- Group EAPOL message 1/2 counts advance for every interval.
- A new GTK is added before the old GTK is removed; neither operation fails.
- Traffic continues across every GTK replacement.
- If a pairwise rekey is forced, a second PTK install succeeds, its transmit PN restarts at 1 for the new key, and no plaintext data escapes while the key is unavailable.

## 5. Roam/reassociation

Use two APs with the same SSID/security and distinct BSSIDs.

1. Connect while pinned to BSSID A and start continuous ping plus an upload.
2. Reconnect while pinned to BSSID B.
3. Repeat B to A at least ten times.
4. Separately deauthenticate the station from the AP and verify link-down handling.

Pass criteria:

- Every requested BSSID change tears down the old station and creates a new association.
- QoS sequence, PTK/PN, RX reorder sessions, TX BA state, and rate-adaptation position reset for the new BSSID.
- WPA2 completes and traffic resumes after each explicit reconnect.
- AP-initiated deauthentication is reported and tears down cleanly. A deauthentication from the AP is not followed by an automatic reconnect; that stays with `ssidconnect`/the supplicant.

### 5a. Automatic roaming and PMKSA caching (d148)

Two or more APs with the same SSID and security, internal supplicant (XWLAN or `ssidconnect`, no `WPA_SUPPLICANT.EXE`), no BSSID pinned.  XWLAN (or another program) must keep polling the driver: roaming runs at the end of GenMAC IOCTLs.

1. Connect near AP A, start a continuous ping, walk towards AP B until the link to A is at or below -70 dBm.
2. Expect `iwm: scan roam assoc 1 ...`, `iwm: roam bss ...` lines, then `iwm: roam weak to <B> ...` and `iwm: roam weak up`.
3. Walk back to A; expect the reverse.  With WPA3 the second visit to a BSS logs `iwm: pmksa use: open auth` and no SAE exchange.
4. Power AP A off while associated to it; expect `iwm: assoc lost: N beacons missed` and a roam to B (`roam lost to`).
5. Check the first `iwm: missed beacons first:` line: expected >= received, and since-rx <= consec.

Pass criteria:

- No roam within 5 s of an association; no roam to a BSS that is not at least 8 dB stronger.
- With no better BSS, `roam scan: no BSS` repeats at 15, 30, 60, 120, 120 ... s.
- Traffic resumes after every roam; the `roam down` summary counts match the log.
- A refused PMKSA (`pmksa refused`) is followed by a full SAE that succeeds.

## 6. Diagnostic-volume check

The default `IWM_DIAG=0` build must omit `cmdx`, `dqtxraw`, `rxafter`, `rxip`, and per-frame `txdump` output. Association, key, BA, rate-update, `link`, `rates`, `lq probe`, `addba why`/`addba sessions`/`addba rec`, `ndis rxhold`, error, and disconnect summary lines remain. Build with `-dIWM_DIAG=1` only when raw investigation is needed.



