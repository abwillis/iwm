#!/bin/bash
# iwl-ba-extract.sh  rev ba-1
# Decode block-ack evidence from an iwl-capture.sh raw trace (iwl-w32.txt):
#   notif kprobe lines (iwl_notification_wait_notify payloads) with
#     cmd 0xc5 group 0  -> BA notification
#     cmd 0x1c group 0  -> TX response (frame_count > 1 = A-MPDU response)
#   tx kprobe lines     -> queue and 802.11 sequence number of every frame
#   tracing_mark_write  -> run phase ("ba up wlan0", ...)
# Outputs in OUTDIR:
#   iwl-ba.txt          every BA notification: hex, and the fields of the
#                       ASSUMED layout (Linux struct iwl_mvm_ba_notif, from
#                       memory, to be checked against iwl-src-ba.txt):
#                       +0 addr[6] +8 sta_id +9 tid +10 seq_ctl +12 bitmap
#                       (le64) +20 scd_flow +22 scd_ssn +24 txed +25 txed_2_done
#                       +26 reduced_txp; "pop" = bits set in the bitmap
#   iwl-agg-txresp.txt  every TX response with frame_count > 1: queue,
#                       frame_count, failure_frame, rate, the per-frame
#                       status/sequence words from +36, and the SCD SSN read
#                       at 36 + 4 * frame_count
#   iwl-tx-seq.txt      per mark and TX queue: frames, first/last sequence
#   iwl-ba-summary.txt  per mark: counts, txed/done totals, bitmap checks,
#                       A-MPDU response status values
# Usage: ./iwl-ba-extract.sh RAW_TRACE OUTDIR
set -u
raw="${1:?usage: $0 RAW_TRACE OUTDIR}"
out="${2:?usage: $0 RAW_TRACE OUTDIR}"
[ -r "$raw" ] || { echo "cannot read $raw" >&2; exit 1; }
mkdir -p "$out" || { echo "cannot create $out" >&2; exit 1; }
command -v gawk >/dev/null || { echo "gawk required" >&2; exit 1; }
gawk -v OUT="$out" '
function hv(s) {
    sub(/^0x/, "", s)
    return s == "" ? 0 : strtonum("0x" s)
}
function arg(name,   p, s) {
    p = index($0, " " name "=")
    if (p == 0)
        return ""
    s = substr($0, p + length(name) + 2)
    if (substr(s, 1, 1) == "{") {
        sub(/}.*$/, "", s)
        return substr(s, 2)
    }
    sub(/ .*$/, "", s)
    return s
}
# append the le32 words of an array argument to B[] as bytes
function words(s,   n, t, i, v) {
    if (s == "" || s ~ /fault/)
        return 0
    n = split(s, t, ",")
    for (i = 1; i <= n; i++) {
        v = hv(t[i])
        B[NB++] = and(v, 255)
        B[NB++] = and(rshift(v, 8), 255)
        B[NB++] = and(rshift(v, 16), 255)
        B[NB++] = and(rshift(v, 24), 255)
    }
    return n
}
function le16(i) { return B[i] + B[i + 1] * 256 }
function le32(i) { return B[i] + B[i + 1] * 256 + B[i + 2] * 65536 + B[i + 3] * 16777216 }
function pop8(x,   c) {
    c = 0
    while (x) { c += and(x, 1); x = rshift(x, 1) }
    return c
}
function hexr(from, cnt,   s, i) {
    s = ""
    for (i = from; i < from + cnt && i < NB; i++)
        s = s sprintf("%02x", B[i])
    return s
}
function tsof(   i) {
    for (i = 1; i <= NF; i++)
        if ($i ~ /^[0-9]+\.[0-9]+:$/)
            return substr($i, 1, length($i) - 1)
    return ""
}
BEGIN {
    BAF = OUT "/iwl-ba.txt"; AGF = OUT "/iwl-agg-txresp.txt"
    TSF = OUT "/iwl-tx-seq.txt"; SUM = OUT "/iwl-ba-summary.txt"
    printf "" > BAF; printf "" > AGF
    mark = "start"
}
/ tracing_mark_write: / {
    m = $0
    sub(/^.*tracing_mark_write: */, "", m)
    sub(/^IWLCAP /, "", m)
    gsub(/[ \t]+/, "_", m)
    mark = m
    MARKS[mark] = 1
    next
}
/ tx: / {
    q = arg("txq")
    NB = 0
    words(arg("f0"))
    k = mark " txq " q
    ++TXN[k]
    if (NB >= 24) {
        s = rshift(le16(22), 4)
        if (!(k in TXFIRST))
            TXFIRST[k] = s
        TXLAST[k] = s
    }
    next
}
/ (notif|stat): / {
    c = hv(arg("cmd")); g = hv(arg("grp")); sq = hv(arg("seq"))
    if (g != 0 || (c != 197 && c != 28))
        next
    lnf = hv(arg("lnf"))
    plen = and(lnf, 16383) - 4
    NB = 0
    for (i = 0; i < 8; i++)
        if (words(arg("n" i)) == 0)
            break
    if (plen < 0 || plen > NB)
        plen = NB
    ts = tsof()
    if (c == 197) {
        ++nba; ++BAN[mark]
        bl = le32(12); bh = le32(16)
        pc = 0
        for (i = 12; i < 20; i++)
            pc += pop8(B[i])
        txed = B[24]; done = B[25]
        BATX[mark] += txed; BADONE[mark] += done
        if (pc != done)
            ++BAPOPBAD[mark]
        printf "ba %d ts %s mark %s seq 0x%04x len %d | addr %02x:%02x:%02x:%02x:%02x:%02x sta %u tid %u seqctl 0x%04x (sn %u) bitmap %08x%08x pop %u flow %u ssn %u txed %u done %u txp %u | %s\n",
               nba, ts, mark, sq, plen, B[0], B[1], B[2], B[3], B[4], B[5],
               B[8], B[9], le16(10), rshift(le16(10), 4), bh, bl, pc,
               le16(20), le16(22), txed, done, B[26], hexr(0, plen) > BAF
        next
    }
    fc = B[0]
    qn = and(rshift(sq, 8), 31)
    ++TRN[mark " q " qn " frames " (fc > 1 ? "agg" : "1")]
    if (fc <= 1)
        next
    ++nag; ++AGN[mark]; AGFR[mark] += fc
    st = ""
    for (i = 0; i < fc && 36 + 4 * i + 4 <= plen; i++) {
        v = le16(36 + 4 * i)
        st = st sprintf(" %04x/%u", v, rshift(le16(38 + 4 * i), 4))
        ++AGST[mark " state 0x" sprintf("%03x", and(v, 4095))]
    }
    ssn = (36 + 4 * fc + 4 <= plen) ? and(le32(36 + 4 * fc), 4095) : -1
    printf "agg %d ts %s mark %s q %u seq 0x%04x len %d frames %u fail %u rts %u rate %08x ssn %d | status/sn%s | %s\n",
           nag, ts, mark, qn, sq, plen, fc, B[3], B[2], le32(4), ssn, st,
           hexr(0, plen) > AGF
    next
}
END {
    for (k in TXN)
        printf "%s frames %d sn %s..%s\n", k, TXN[k],
               (k in TXFIRST) ? TXFIRST[k] : "-", (k in TXLAST) ? TXLAST[k] : "-" | "sort > \047" TSF "\047"
    close("sort > \047" TSF "\047")
    printf "# per mark: BA notifications, txed/done totals, bitmap popcount != done,\n# A-MPDU TX responses and their frames; then TX responses by queue/kind and\n# A-MPDU per-frame state values (layouts ASSUMED, see header)\n" > SUM
    for (m in MARKS) {}
    for (m in BAN)
        printf "ba     %-28s notif %d txed %d done %d pop-mismatch %d\n", m, BAN[m], BATX[m], BADONE[m], BAPOPBAD[m] + 0 >> SUM
    for (m in AGN)
        printf "agg    %-28s responses %d frames %d\n", m, AGN[m], AGFR[m] >> SUM
    for (k in TRN)
        printf "txresp %-40s %d\n", k, TRN[k] >> SUM
    for (k in AGST)
        printf "state  %-40s %d\n", k, AGST[k] >> SUM
    printf "BA notifications %d, A-MPDU TX responses %d\n", nba, nag
}' "$raw" | tee -a "$out/iwl-ba-summary.txt"
