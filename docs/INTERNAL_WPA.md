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

## d115: WPA3-Personal (SAE)

Why: LWEmp (a Catalyst 9800 WPA2/WPA3 transition WLAN) ends WPA2-PSK
clients after the handshake with vendor reason codes (250, 108) for the OS/2
driver *and* for Linux forced to WPA2-PSK, while Linux with SAE works.

- `core/iwm_ecc.c`: NIST P-256 (16-bit limbs, Montgomery, Jacobian points),
  checked against the `cryptography` library (166 cases incl. P+P, P+(-P), r*P).
- `core/iwm_crypto.c`: SHA-256, HMAC-SHA256, KDF-SHA-256 (802.11 12.7.1.6.2),
  AES-128-CMAC, checked against hashlib/hmac/cryptography.
- `core/iwm_sae.c`: the SAE station side (commit, anti-clogging token, confirm,
  retransmitted commit, failure cases); known answers from the independent
  `tests/sae_ref.py`.
- `core/iwm_assoc.c`: SAE authentication frames (algorithm 3), the RSN element
  of a WPA3 association (28 bytes, 44 with the PMKID), status 30 (association
  rejected temporarily): wait for the comeback time and ask again.
- `core/iwm_supp.c`: AKM 8 (descriptor version 0, KDF-SHA-256 PTK, CMAC MIC),
  IGTK key data element parsed.
- Config: OID `0xFFFFFF22`; status OID dwords 18-19 (SAE state, error, AP status).
- Log lines: `iwm: sae prepare ...`, `iwm: sae attempt state S err E ap status N
  tx commit .. confirm .. rx commit .. confirm .. hnp N comebacks N`,
  `iwm: iwpa start ... akm SAE`, `iwm: iwpa rx ... act 1x` (bit 0x10: IGTK seen).

SAE `err`: 1 no password, 2 no password element, 3 malformed, 4 group, 5 scalar,
6 element, 7 reflection, 8 confirm mismatch (wrong password), 9 AP refused
(status code in `ap status`), 10 AP requires H2E (status 126), 11 token loop.

## d127: H2E and complete PMF paths

- SAE group 19 selects hash-to-element when the BSS advertises RSNXE SAE-H2E
  bit 5 (or the H2E-only membership selector).  PT uses HKDF-SHA-256, two
  48-byte field reductions and the P-256 SSWU map; PWE is the MAC-derived
  scalar times PT.  The association request and EAPOL message 2 carry RSNXE,
  message 3 must repeat H2E, commits use status 126, and anti-clogging tokens
  use extension container 93.
- IGTK and BIGTK KDEs are parsed, installed in Intel key slots with CMAC/MFP
  flags and their initial IPN, and retained in software for BIP-CMAC-128.
  Group-addressed deauthentication/disassociation frames and negotiated
  protected beacons are checked for a fresh MMIE before use.
- Locally generated deauthentication/disassociation, block-ack actions and SA
  Query actions use the existing software CCMP management-frame path.
- Protected SA Query requests are answered.  A clear unicast teardown on an MFP
  link starts a protected SA Query; five 205-ms response windows precede the
  teardown.

Hardware validation still required: API-46 CMAC key slots (especially BIGTK
ids 6/7) have not been exercised on the 9560 firmware.  The portable P-256
implementation remains variable-time as documented in `iwm_ecc.h`; H2E removes
the hunting-and-pecking retry loop but does not make that arithmetic constant
time.  Only group 19 is offered, so no rejected-group retry/list is generated.


