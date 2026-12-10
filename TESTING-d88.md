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
- `IWM_DEFS=-dIWM_CHANNEL_WIDTH_MAX=160` (d96) allows 160 MHz when the AP's VHT operation element announces it; the default stays 80.
- `IWM_DEFS=-dIWM_LQ_MIMO_MAX=2` (d100) restores the d99 rate table (two-stream VHT MCS 9 and 8 only); the default is 5.
- `IWM_DEFS=-dIWM_LQ_ADAPT=0` keeps the table at its first entry (no host rate adaptation).
- `IWM_DEFS="-dIWM_LQ_HT_MAX=13 -dIWM_HT_SGI=0"` (d135) restores the d134 HT table top (MCS 13, long GI); the default is MCS 15, capped by the AP's MCS set, with short GI when the AP announces it.
- `IWM_DEFS=-dIWM_ASSOC_5GHZ_FLOOR=0` (d135) restores d84-d134 BSS selection (5 GHz +10 dB score only); the default takes any 5 GHz BSS at or above -70 dBm over 2.4 GHz.

## 2. 5 GHz VHT80, transmit BA, and aggregation

Connect to `Link_to_Nowhere` with its 5 GHz BSSID and run a large upload and download.

Pass criteria:

- PHY context: `width 2 ctrlpos 1` on channel 149.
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
- AP-initiated deauthentication is reported and tears down cleanly. Automatic background roaming is not implemented; reconnection is initiated by `ssidconnect`/the supplicant.

## 6. Diagnostic-volume check

The default `IWM_DIAG=0` build must omit `cmdx`, `dqtxraw`, `rxafter`, `rxip`, and per-frame `txdump` output. Association, key, BA, rate-update, error, and disconnect summary lines remain. Build with `-dIWM_DIAG=1` only when raw investigation is needed.
