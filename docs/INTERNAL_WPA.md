# Internal WPA2-PSK supplicant (d111)

The driver can run the WPA2-PSK key handshakes itself, as an alternative to
`WPA_SUPPLICANT.EXE`. Either one is used per association; both remain
available.

| | `WPA_SUPPLICANT.EXE` (`ssidconnect /WPA ...`) | Driver (`ssidconnect /IWPA /PSK ...`) |
|---|---|---|
| WPA2-PSK, CCMP | yes | yes |
| WPA1, TKIP, TKIP group | supplicant yes, driver keys CCMP only | no |
| WPA3-SAE, 802.1X/EAP, PMF required | supplicant side only | no |
| Ring-3 process during the association | yes | no |
| Group / PTK rekey | supplicant | driver |

## Files

- `core/iwm_crypto.c` - SHA-1, HMAC-SHA1, IEEE 802.11 PRF, PBKDF2-SHA1,
  AES-128, RFC 3394 key wrap. Checked against FIPS 180/197, RFC 2202,
  RFC 3394 and the IEEE 802.11 PRF and PSK test vectors (`tests/test_supp.c`).
- `core/iwm_supp.c` - EAPOL-Key state machine (4-way handshake, retransmitted
  message 3, PTK rekey, group key handshake), OS independent.
- `include/iwm_iwpa_oid.h` - private OIDs `0xFFFFFF20` (config) and
  `0xFFFFFF21` (status), shared with SSIDCONNECT.
- `os2/iwm_d32_fw.c` - glue (iwpa block before `as_up()`).
- `core/iwm_sta.c` - `iwm_sta_set_key_async()`: ADD_STA_KEY without waiting.

## Contexts

EAPOL frames are handled where they arrive, inside the RX drain. Replies of
the initial handshake go out unencrypted on the management queue at once (the
same path the `WPA_SUPPLICANT.EXE` frames take). Encrypted replies (rekey,
group message 2), the data-path PTK switch and the firmware key commands are
deferred to `iwpa_service()`, run at the end of every `isr_drain()` pass while
that context owns the drain. The NDIS transmit lock is taken only when no
context holds it (`iwm_d32_ndis_try_locked()`), so it can never be nested; the
firmware key goes out as an asynchronous command, so nothing waits inside the
drain.

## Log lines

- `iwm: iwpa config on ssid len N (802.1X queue off)` / `iwm: iwpa config off`
- `iwm: iwpa start rc R ie N ap-ie N` - association up, handshake armed
- `iwm: iwpa rx len N info XXXX act A state S err E pend P` - per EAPOL frame
  (`act` 1 = reply, 2 = PTK, 4 = GTK, 8 = failure)
- `iwm: iwpa key pairwise fw rc R`, `... pairwise data rc R ptk 1`,
  `... group id N fw rc R`
- `iwm: iwpa keys|down|fail ...` - counters: messages, installs, drops,
  plain/encrypted sends, lock-busy retries, firmware key acks/rejects/losses

`err` values: 1 no PMK, 2 malformed, 3 descriptor version (WPA1/TKIP or
SHA-256 AKM), 4 replay, 5 MIC (wrong passphrase), 6 ANonce mismatch,
7 key data unwrap, 8 no GTK, 9 RSN element mismatch, 10 group cipher not
CCMP, 11 out of order.

## Test

1. `ssidconnect /SSID name /INT lan0 /IWPA /PSK "passphrase"` on a WPA2-PSK
   (CCMP) AP; expect `WPA2 keys installed by the driver` and DHCP.
2. Wrong passphrase: expect `MIC check failed - wrong passphrase?`, no DHCP.
3. Group rekey interval 60 s on the AP, traffic running: `g1`/`g2` counters
   advance, `gtk` installs follow, traffic continues.
4. `WPA_SUPPLICANT.EXE` afterwards (`ssidconnect /WPA wpa2 ...`): the log shows
   `iwpa config off (WPA_SUPPLICANT.EXE started 802.1X)` and the supplicant
   path works as before.


## d112

- AP-side disconnects: the first deauthentication/disassociation is kept
  (later ones no longer overwrite its reason), data sends are refused from
  the moment it arrives until the teardown at the next IOCTL, and the
  status OID reports it (flag `IWM_IWPA_S_LINK_LOST`, dwords 16-17 with a
  72-byte buffer).
- Keys this association installed in the firmware are removed at link down.
- Unicast data frames with Retry that repeat the last sequence control of
  their TID are dropped (`rxdup` in the `iwpa` and `reorder` log lines).
- New log lines: `iwm: iwpa key remove pairwise|group id N rc R st S`;
  `iwm: assoc lost: AP sent ... reason R (first of N, M sends refused since)`.

## d114

- A handshake reply built while the station was still being brought up
  (message 1 arriving during `iwm_sta_up()`) is held and sent as soon as the
  station is up, instead of being dropped (`deferred` in the `iwpa` line,
  `iwm: iwpa deferred reply sent rc R`).
- Wrong passphrase: the AP cannot verify message 2, sends no message 3,
  repeats message 1 and deauthenticates with reason 15. The status OID
  dword 16 now carries the supplicant state at the loss (bits 24-27), and
  SSIDCONNECT 0.14 reports it as a probable wrong passphrase.
- Management-queue TX results since the association (`mq ok/fail`, last
  status, retries) in the `iwpa` line: whether the AP acknowledged the
  unencrypted handshake replies.
