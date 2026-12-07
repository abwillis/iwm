#!/bin/bash
# iwl-txcap.sh - Linux reference for the OS/2 iwm upload problem.
# Usage: sudo ./iwl-txcap.sh OUTDIR [CON] [IPERF_SERVER] [IPERF_PORT]
#   CON: NetworkManager connection name (default fradypondfarms)
#   RECONNECT=0 in the environment skips the down/up (no association
#   commands in the trace).
#   PWFILE=/path in the environment: nmcli passwd-file for the activation
#   (line "802-11-wireless-security.psk:PASSWORD"), needed when the profile
#   does not store the password (agent-owned secret, no agent under sudo).
set -u
OUT=${1:?usage: $0 OUTDIR [con] [server] [port]}
CON=${2:-fradypondfarms}
SRV=${3:-speedtest.dal13.us.leaseweb.net}
PORT=${4:-5201}
RECONNECT=${RECONNECT:-1}
PWFILE=${PWFILE:-}
DEV=$(iw dev | awk '/Interface/{print $2; exit}')
mkdir -p "$OUT"
log() { echo "=== $* ($(date +%T.%N))" | tee -a "$OUT/steps.txt"; }

log "environment dev $DEV con $CON"
{ uname -a; iw --version; bpftrace --version; nmcli --version; } > "$OUT/env.txt" 2>&1
nmcli -t -f NAME,DEVICE,TYPE con show --active > "$OUT/nm-active-before.txt" 2>&1
iw reg get > "$OUT/reg.txt" 2>&1

# ---- full firmware command and data TX command payloads ----
cat > "$OUT/hcmd.bt" <<'EOF'
kprobe:iwl_trans_send_cmd
{
    $c = (struct iwl_host_cmd *)arg1;
    $id = $c->id;
    $l0 = $c->len[0];
    $l1 = $c->len[1];
    printf("HCMD %llu id %x len %u+%u\n", nsecs, $id, $l0, $l1);
    if ($l0 > 0)   { printf("  d0+000 %r\n", buf($c->data[0], $l0 < 64 ? $l0 : 64)); }
    if ($l0 > 64)  { printf("  d0+040 %r\n", buf((uint8 *)$c->data[0] + 64,  $l0 < 128 ? $l0 - 64 : 64)); }
    if ($l0 > 128) { printf("  d0+080 %r\n", buf((uint8 *)$c->data[0] + 128, $l0 < 192 ? $l0 - 128 : 64)); }
    if ($l0 > 192) { printf("  d0+0c0 %r\n", buf((uint8 *)$c->data[0] + 192, $l0 < 256 ? $l0 - 192 : 64)); }
    if ($l1 > 0)   { printf("  d1+000 %r\n", buf($c->data[1], $l1 < 64 ? $l1 : 64)); }
}
kprobe:iwl_trans_tx
{
    @txn = @txn + 1;
    if (@txn <= 400 || (uint64)@txn % 2000 == 0) {
        $p = (uint8 *)arg2 + 4;          /* iwl_device_tx_cmd: 4-byte header */
        printf("TXCMD %llu n %llu q %d\n", nsecs, @txn, (int32)arg3);
        printf("  t+000 %r\n", buf($p, 64));
        printf("  t+040 %r\n", buf($p + 64, 32));
    }
}
EOF

log "start bpftrace"
bpftrace -B line "$OUT/hcmd.bt" > "$OUT/hcmd.txt" 2>&1 &
BTPID=$!

# wait until the probes are attached; older bpftrace prints
# "Attaching N probes...", newer (v0.27 here) prints "Attached N probes"
ATTACH_RE='^Attach(ing|ed) [0-9]+ probe'
n=0
until grep -Eq "$ATTACH_RE" "$OUT/hcmd.txt" 2>&1; do
    if ! kill -0 $BTPID 2>&1; then
        log "bpftrace exited before attaching; see $OUT/hcmd.txt"; exit 1
    fi
    n=$((n + 1))
    [ $n -gt 60 ] && { log "bpftrace did not attach in 30 s"; kill -INT $BTPID; exit 1; }
    sleep 0.5
done
log "bpftrace attached: $(grep -E "$ATTACH_RE" "$OUT/hcmd.txt")"

stop_bt() { kill -INT $BTPID; wait $BTPID; }

# ---- reconnect inside the trace, waiting on state, not on a timer ----
if [ "$RECONNECT" = 1 ]; then
    if [ -n "$PWFILE" ] && [ ! -r "$PWFILE" ]; then
        log "PWFILE $PWFILE not readable"; stop_bt; exit 1
    fi
    log "nmcli con down $CON"
    nmcli con down "$CON" > "$OUT/nm-down.txt" 2>&1
    log "nmcli con down rc $?"
    if [ -n "$PWFILE" ]; then
        log "nmcli -w 90 con up $CON passwd-file $PWFILE"
        nmcli -w 90 con up "$CON" passwd-file "$PWFILE" > "$OUT/nm-up.txt" 2>&1
        rc=$?
    else
        log "nmcli -w 90 con up $CON"
        nmcli -w 90 con up "$CON" > "$OUT/nm-up.txt" 2>&1
        rc=$?
    fi
    log "nmcli con up rc $rc"
    [ $rc -ne 0 ] && { log "activation failed; see $OUT/nm-up.txt"; stop_bt; exit 1; }
fi

# associated, keys installed, address and default route present
# (NetworkManager's wpa_supplicant has no per-interface ctrl socket here,
#  so wpa_cli cannot be used; nmcli device state 100 = connected)
n=0
while :; do
    st=$(nmcli -g GENERAL.STATE device show "$DEV" 2>&1)
    ip4=$(ip -4 -o addr show dev "$DEV" 2>&1 | awk '{print $4}')
    rt=$(ip route show default dev "$DEV" 2>&1)
    if echo "$st" | grep -q '^100' && [ -n "$ip4" ] && [ -n "$rt" ]; then
        break
    fi
    n=$((n + 1))
    [ $n -gt 120 ] && { log "link not ready in 60 s: $st"; stop_bt; exit 1; }
    sleep 0.5
done
log "link ready ip $ip4"
iw dev "$DEV" link > "$OUT/link-before.txt" 2>&1
nmcli -f GENERAL,WIFI-PROPERTIES,AP device show "$DEV" > "$OUT/nm-device.txt" 2>&1
BSS=$(awk '/^Connected to/{print $3}' "$OUT/link-before.txt")
iw dev "$DEV" station dump > "$OUT/station-before.txt" 2>&1
iw dev "$DEV" scan dump > "$OUT/scan-dump.txt" 2>&1
ethtool -S "$DEV" > "$OUT/ethtool-before.txt" 2>&1

# station debugfs directory exists only after the (re)association
RSDIR=$(find /sys/kernel/debug/ieee80211 -path "*stations/$BSS*" \
        -name rate_scale_table -printf '%h\n' 2>&1 | grep -v 'Permission' | head -1)
log "bss $BSS rs dir ${RSDIR:-none}"

poll() {   # station + rate-scaling state every 2 s while $1 runs
    while [ -e /proc/$1 ]; do
        date +%s.%N >> "$OUT/poll.txt"
        iw dev "$DEV" station dump >> "$OUT/poll.txt" 2>&1
        if [ -n "$RSDIR" ]; then
            for f in rate_scale_table rate_stats_table drv_tx_stats; do
                [ -r "$RSDIR/$f" ] && { echo "--- $f"; cat "$RSDIR/$f"; } >> "$OUT/poll.txt" 2>&1
            done
        fi
        sleep 2
    done
}

log "upload (iperf3 -P 4 -t 30)"
iperf3 -c "$SRV" -p "$PORT" -P 4 -t 30 --forceflush > "$OUT/iperf-up.txt" 2>&1 &
IP=$!; poll $IP; wait $IP
log "upload rc $?"

log "download (iperf3 -R -P 4 -t 15)"
iperf3 -c "$SRV" -p "$PORT" -R -P 4 -t 15 --forceflush > "$OUT/iperf-down.txt" 2>&1
log "download rc $?"

log "stop bpftrace"
stop_bt
iw dev "$DEV" station dump > "$OUT/station-after.txt" 2>&1
ethtool -S "$DEV" > "$OUT/ethtool-after.txt" 2>&1
log "done"
