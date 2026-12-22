#!/bin/bash
# iwl-capture.sh  revision cmp-8g
# Linux reference capture for the OS/2 Intel 9560/CNVi (8086:a370, fw API 46)
# driver. Superset of cmp-6 (which is a superset of cmp-5): keeps the
# register/host-command/TX kprobe capture that folds into the OS/2 WRND32$
# wtrace tables, the native iwlwifi/mac80211/cfg80211 tracepoints, and the
# open-network and WPA2-PSK exercises, and ADDS (cmp-7):
#   * notification/response payloads: kprobe on iwl_notification_wait_notify
#     (every firmware response and notification except RX MPDUs, including
#     STATISTICS 0x9d), decoded to hex in iwl-notif.txt;
#   * firmware statistics: every 0x9c response / 0x9d notification as a
#     hex dump (iwl-stats.txt) plus the le32 words that changed across the
#     whole run and across the traffic window (iwl-stats-delta.txt), for
#     direct comparison with the OS/2 "fwstatraw" dump;
#   * periodic statistics during traffic: "iw station dump" every
#     STATS_INTERVAL seconds (mac80211 asks iwlmvm for STATISTICS each time),
#     with the station counters kept in iw-station-poll.txt;
#   * RX frames as delivered to mac80211: kprobe on ieee80211_rx_napi (frame
#     header and skb->cb = struct ieee80211_rx_status) in iwl-rxframes.txt;
#   * RX MPDU descriptors: native iwlwifi_dev_rx rendered with the tracefs
#     "fields" option (rxbuf bytes), decoded like the OS/2 "rxdesc" lines in
#     iwl-rx-mpdu.txt;
#   * Linux's own structure layouts (pahole, module BTF or DWARF) for the
#     statistics notification, RX descriptor, MAC context, ADD_STA, LQ,
#     power, beacon/multicast filter and rx_status structures (iwl-structs.txt);
#   * extra context: ethtool -S, /proc/interrupts, /proc/net/wireless,
#     iw scan dump (with unknown IEs), iw phy info, survey dump, power_save.
#
# cmp-8: the RX receive path, compared field by field with the OS/2 parser.
# The kernel exposes no iwlwifi tracepoints, so the firmware RX descriptor is
# read with kprobes on named iwlmvm functions (no module-specific offsets):
#   rxd    iwl_mvm_rx_fill_status(mvm, desc, hdr, skb, phy_data, queue): desc
#          (%si, 48 bytes on 9000 hardware), phy_data (%r8), the 802.11 header
#          and body (%dx) and the queue (%r9) of every frame mac80211 gets;
#   rxe    entry of iwl_mvm_rx_mpdu_mq(mvm, napi, rxb, queue): every MPDU
#          packet, including the ones dropped before rxd;
#   rxpkt  entry of iwl_mvm_rx_mq (and rxpkr: iwl_mvm_rx_mq_rss): every packet
#          of every receive buffer, with the buffer page and the offset of the
#          packet inside it.  Several offsets on one page prove that one
#          receive buffer carries several packets; the OS/2 driver processes
#          the first packet of each buffer only.
# Outputs: iwl-rxdesc.txt (one line per frame: descriptor fields, 802.11
# header fields, and the verdict OS/2 iwm_data_rx() would give the frame),
# iwl-rxdesc-summary.txt, iwl-rxrb.txt (packets per receive buffer),
# iwl-rxrb-summary.txt, iwl-ids.txt (own MAC and BSSID, written on
# association, read by the decoder) and iwl-src-extract.txt (the Linux source
# of the RX path, when kernel-source is installed; IWL_SRC=dir overrides).
# Environment: RXD=1 (0 disables rxd/rxe/rxpkt/rxpkr), RXD_HDR_CHUNKS=1
# (224-byte blocks of header and body per frame), SRC_DUMP=1.
#
# The proven cmp-5 fold ("process") and diff ("compare") are delegated to the
# existing script (IWL_LEGACY=/path, else ./iwl-capture-cmp5.sh) so the exact
# OS/2 wtrace format is never re-derived here.
#
#   sudo ./iwl-capture.sh capture [outdir]       # one combined capture
#   sudo OPEN_SSID=name ./iwl-capture.sh capture out-open
#   sudo WPA_SSID=name WPA_PSK=secret ./iwl-capture.sh capture out-wpa
#        ./iwl-capture.sh process RAW_TRACE outdir        # -> legacy
#        ./iwl-capture.sh compare WRND32_LOG outdir [n]   # -> legacy
#        ./iwl-capture.sh extract RAW_TRACE outdir [FIELDS_FILE]
#                                       # re-run the cmp-7 decoders offline
#
# Key environment (open exercise):
#   OPEN_SSID / OPEN_FREQ / ASSOC_WAIT=25 / ASSOC_SECONDS=8
#
# Key environment (WPA2 exercise):
#   WPA_SSID / WPA_PSK / WPA_WAIT=30 / WPA_DRIVER=nl80211 / WPA_SECONDS=8
#   WPA_BSSID=aa:bb:cc:dd:ee:ff   pin the BSSID (band) in the generated conf
#
# Shared:
#   TRAFFIC=1 DHCP_SECONDS=15 PING_COUNT=10 PCAP=1 PING_TARGET=addr
#   SCAN=1 SCAN_SECONDS=8 INIT_SECONDS=5 RT_SECONDS=8 BUF_KB=65536
#   IWL_DEBUG=0x0 (module debug bitmap) PM=0 SUSPEND=0 SUSPEND_SECONDS=15
#   CMD_OFFSETS="id flags len" SKB_OFFSETS="len data [cb]" IFACE=wlanN
#   PAYLOAD_CHUNKS=8 TX_PAYLOAD_CHUNKS=1 TX_FRAME_CHUNKS=2 ALLOW_MISSING=0
#
# cmp-7 additions (each 1 = on, 0 = off):
#   NOTIF=1 NOTIF_CHUNKS=5      notification payload kprobe, 224-byte blocks
#   BA_PROBE=1 BA_WORDS=32 BA_TXRESP=0   cmp-8e: when iwl_notification_wait_notify
#                               is not probe-able, probe iwl_mvm_rx_common and
#                               keep only BA notifications (cmd 0xc5; BA_TXRESP=1
#                               adds TX responses, cmd 0x1c) as "notif" events,
#                               BA_WORDS 32-bit words of payload each; decoded
#                               to iwl-ba-notif.txt / iwl-ba-notif-summary.txt
#   RXFRAME=1 RXFRAME_CHUNKS=1  ieee80211_rx_napi frame kprobe
#   RX_FIELDS=1                 render native RX/hcmd events with all fields
#   STATS_POLL=1 STATS_INTERVAL=1  station dump (statistics) poll in traffic
#   STRUCTS=1                   pahole structure layouts
#
# cmp-7b: iwl-rx-mpdu.txt was a 0-byte file because the native tracepoints
# were looked up while iwlwifi/iwlmvm/mac80211 were unloaded ("native trace
# ABSENT" in iwl-probe-info.txt); module trace events exist only while the
# module is loaded, so no iwlwifi_dev_rx events were recorded.
#   * native events are armed with "set_event :mod:NAME" where the kernel
#     accepts it, and enabled again after the modules are loaded (INIT_SECONDS);
#   * iwl-rx-mpdu.txt always says why it is empty instead of being 0 bytes;
#   * iwl-rx-status.txt / iwl-rx-status-summary.txt: ieee80211_rx_status
#     (skb->cb) of every frame given to mac80211, decoded (rate/encoding,
#     A-MPDU reference, signal, chains, flags) plus the "sta" pointer;
#   * iwl-structs.txt: mvm_statistics_* names, the expanded statistics
#     notification layout, and a "layout missing" report in iwl-probe-info.txt;
#   * STATS_KICK=1: statistics requested after the traffic (power save on)
#     so a second 0x9d sample exists; absolute last-sample words in
#     iwl-stats-delta.txt.
#
# cmp-7a: restored from the cmp-5 line (iwl-capture-cmp5.sh, rev "cmp-6"):
#   ASSOC_SSID / ASSOC_FREQ     accepted as aliases of OPEN_SSID / OPEN_FREQ
#   DHCP_CMD="..."              own DHCP command ($IF is the interface)
#   STATIC_IP=a.b.c.d/nn STATIC_GW=a.b.c.d  used when no lease is obtained
#   PORTAL_WAIT=0               seconds to pause after DHCP for a captive portal
#   NATIVE_TRACE=1              0: do not enable the native tracepoints
#   WANT_DEBUGFS=1              iwlwifi/ieee80211 debugfs snapshot (iwl-debugfs.txt)
#   WANT_FWERR=1                devcoredump watcher (iwl-devcoredump.bin)
#   plus iwl-meta.txt, dmesg-full.txt, dmesg-tail*.txt on association
#   failure, ip-route-<tag>.txt, the native event count, and a cleanup that
#   disables the native tracepoint groups again.
set -u
SCRIPT_REV="cmp-8g"
T=/sys/kernel/tracing
GROUP=iwlcap
TCPDUMP_PID=""
EVENT_PID=""
WPA_PID=""
STATS_PID=""
FWERR_PID=""
DHCP_KIND=""
OUT_DIR="$PWD"
IF=""
die()
{
    echo "ERROR: $*" >&2
    exit 1
}
mark()
{
    echo "IWLCAP $*" > "$T/trace_marker"
    echo "mark: $*"
}
# --------------------------------------------------------------------------
# process / compare : delegate to the proven cmp-5 implementation.
# --------------------------------------------------------------------------
find_legacy()
{
    local c
    for c in \
        "${IWL_LEGACY:-}" \
        ./iwl-capture-cmp5.sh \
        ./iwl-capture.cmp5.sh \
        ./iwl-capture5.sh
    do
        [ -n "$c" ] && [ -r "$c" ] && {
            echo "$c"
            return 0
        }
    done
    return 1
}
delegate()
{
    local sub="$1"
    local legacy
    shift
    if legacy=$(find_legacy); then
        echo "delegating '$sub' to $legacy"
        bash "$legacy" "$sub" "$@"
        return $?
    fi
    die "no cmp-5 script found for '$sub'; set IWL_LEGACY=/path/to/iwl-capture-cmp5.sh (the proven fold/diff is intentionally not re-implemented here)"
}
# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------
has_fn()
{
    grep -qE "^$1( |\$)" "$T/available_filter_functions"
}
find_iface()
{
    local d
    local drv
    for d in /sys/class/net/*; do
        drv=$(readlink -f "$d/device/driver" 2>>"$INFO")
        case "$drv" in
            */iwlwifi)
                basename "$d"
                return 0
                ;;
        esac
    done
    return 1
}
try_probe()
{
    if echo "$1" >> "$T/kprobe_events"; then
        echo "armed: $1" | tee -a "$INFO"
        return 0
    fi
    echo "kprobe rejected: $1" >&2
    if [ -e "$T/error_log" ]; then
        tail -n 3 "$T/error_log" >&2
    fi
    return 1
}
offsets_from_pahole()
{
    pahole -C iwl_host_cmd "$@" 2>>"$INFO" |
        awk '
        function off(l, i, n, f) {
            n = split(l, f, /[ \t]+/)
            for (i = 1; i <= n; i++)
                if (f[i] == "/*")
                    return f[i + 1]
            return ""
        }
        /[ \t]id;/ {
            id = off($0)
        }
        /[ \t]flags;/ {
            fl = off($0)
        }
        /[ \t]len\[/ {
            ln = off($0)
        }
        END {
            if (id != "" && fl != "" && ln != "")
                print id, fl, ln
        }'
}
# sk_buff len, data and (cmp-7) cb offsets; cb is optional for callers that
# only need the first two.
skb_offsets()
{
    pahole -C sk_buff /sys/kernel/btf/vmlinux 2>>"$INFO" |
        awk '
        function off(l, n) {
            if (match(l, /\/\*[ \t]*[0-9]+/)) {
                n = substr(l, RSTART + 2, RLENGTH - 2)
                gsub(/[ \t]/, "", n)
                return n
            }
            return ""
        }
        /[ \t*]len;/ && ln == "" {
            ln = off($0)
        }
        /[ \t*]data;/ && dt == "" {
            dt = off($0)
        }
        /[ \t]cb\[/ && cb == "" {
            cb = off($0)
        }
        END {
            if (ln != "" && dt != "")
                print ln, dt, cb
        }'
}
# --------------------------------------------------------------------------
# cmp-7: Linux structure layouts.  Module BTF (split on vmlinux) first, then
# DWARF from the (decompressed) module.  Missing structures are simply absent.
# --------------------------------------------------------------------------
module_ko()
{
    local mod="$1"
    local ko
    ko=$(modinfo -n "$mod" 2>>"$INFO") || return 1
    case "$ko" in
        *.zst)
            zstd -dcf "$ko" > "$OUT_DIR/$mod.ko" 2>>"$INFO" &&
                ko="$OUT_DIR/$mod.ko"
            ;;
        *.xz)
            xz -dcf "$ko" > "$OUT_DIR/$mod.ko" 2>>"$INFO" &&
                ko="$OUT_DIR/$mod.ko"
            ;;
        *.gz)
            gzip -dcf "$ko" > "$OUT_DIR/$mod.ko" 2>>"$INFO" &&
                ko="$OUT_DIR/$mod.ko"
            ;;
    esac
    echo "$ko"
}
dump_structs()
{
    local f="$OUT_DIR/iwl-structs.txt"
    local mod
    local list
    local out
    local ko
    [ "${STRUCTS:-1}" = "1" ] || return 0
    command -v pahole >/dev/null || {
        echo "pahole missing; iwl-structs.txt skipped" | tee -a "$INFO"
        return 0
    }
    : > "$f"
    for mod in iwlmvm iwlwifi mac80211; do
        case "$mod" in
            mac80211)
                list="ieee80211_rx_status,ieee80211_hdr,ieee80211_mgmt"
                ;;
            *)
                list="iwl_rx_packet,iwl_cmd_header,iwl_rx_mpdu_desc,iwl_rx_mpdu_desc_v1,iwl_rx_mpdu_desc_v3"
                list="$list,iwl_notif_statistics,iwl_notif_statistics_v10,iwl_notif_statistics_v11"
                list="$list,mvm_statistics_rx,mvm_statistics_rx_phy,mvm_statistics_rx_non_phy,mvm_statistics_rx_ht_phy"
                list="$list,mvm_statistics_tx,mvm_statistics_tx_non_phy,mvm_statistics_tx_non_phy_agg,mvm_statistics_tx_channel_width"
                list="$list,mvm_statistics_general,mvm_statistics_general_common,mvm_statistics_dbg,mvm_statistics_div"
                list="$list,mvm_statistics_bt_activity,mvm_statistics_load"
                list="$list,iwl_statistics_cmd,iwl_mac_ctx_cmd,iwl_mac_data_sta,iwl_ac_qos"
                list="$list,iwl_mvm_add_sta_cmd,iwl_mvm_add_sta_cmd_v7,iwl_add_sta_resp,iwl_scd_txq_cfg_cmd"
                list="$list,iwl_lq_cmd,iwl_mac_power_cmd,iwl_beacon_filter_cmd,iwl_mcast_filter_cmd"
                list="$list,iwl_sf_cfg_cmd,iwl_time_quota_cmd,iwl_binding_cmd,iwl_phy_context_cmd"
                list="$list,iwl_rss_config_cmd,iwl_rxq_sync_cmd,iwl_tx_cmd,iwl_tx_resp,iwl_mvm_tx_resp"
                list="$list,iwl_ba_notif,iwl_mvm_ba_notif,iwl_frame_release,iwl_rx_phy_info"
                list="$list,iwl_mvm_rx_phy_data,iwl_rx_no_data,iwl_bar_frame_release"
                ;;
        esac
        out=""
        if [ -r "/sys/kernel/btf/$mod" ]; then
            out=$(pahole --btf_base /sys/kernel/btf/vmlinux -C "$list" \
                "/sys/kernel/btf/$mod" 2>>"$INFO")
            [ -n "$out" ] && echo "===== $mod (BTF) =====" >> "$f"
        fi
        if [ -z "$out" ] && ko=$(module_ko "$mod"); then
            out=$(pahole -F dwarf -C "$list" "$ko" 2>>"$INFO")
            [ -n "$out" ] && echo "===== $mod (DWARF $ko) =====" >> "$f"
        fi
        if [ -n "$out" ]; then
            echo "$out" >> "$f"
        else
            echo "===== $mod: no layouts (no BTF, no DWARF) =====" >> "$f"
        fi
    done
    # cmp-7b: the notification with every nested structure expanded, so the
    # offsets of the OS/2 "fwstatraw" dump can be matched without type names.
    if [ -r /sys/kernel/btf/iwlmvm ]; then
        out=$(pahole -E --btf_base /sys/kernel/btf/vmlinux \
            -C iwl_notif_statistics /sys/kernel/btf/iwlmvm 2>>"$INFO")
        if [ -n "$out" ]; then
            echo "===== iwlmvm: iwl_notif_statistics expanded (BTF) =====" >> "$f"
            echo "$out" >> "$f"
        fi
    fi
    for t in mvm_statistics_rx mvm_statistics_tx mvm_statistics_general \
             mvm_statistics_load iwl_mac_ctx_cmd iwl_mvm_add_sta_cmd \
             iwl_lq_cmd; do
        grep -q "^struct $t {" "$f" ||
            echo "layout missing: $t (types used only as locals are not in BTF; DWARF needs kernel-default-debuginfo)" |
                tee -a "$INFO"
    done
    echo "structure layouts: $(grep -c '^struct ' "$f") -> $f" | tee -a "$INFO"
}
# --------------------------------------------------------------------------
# Native iwlwifi + stack trace events in the same tracefs session.
# --------------------------------------------------------------------------
enable_native()
{
    local e
    if [ "${NATIVE_TRACE:-1}" != "1" ]; then
        echo "native tracepoints disabled (NATIVE_TRACE=0)" | tee -a "$INFO"
        return 0
    fi
    for e in \
        iwlwifi \
        iwlwifi_io \
        iwlwifi_msg \
        iwlwifi_ucode \
        iwlwifi_data \
        mac80211 \
        cfg80211
    do
        if [ -d "$T/events/$e" ]; then
            echo 1 > "$T/events/$e/enable" &&
                echo "native trace enabled: $e" | tee -a "$INFO"
        else
            echo "native trace not registered: $e (module not loaded at this point, or built without tracing)" |
                tee -a "$INFO"
        fi
    done
}
# cmp-7b: module trace events exist only while the module is loaded, and the
# modules are unloaded when the first enable_native runs.  ":mod:" asks the
# kernel to enable a module's events when it loads (not every kernel accepts
# it); enable_native runs again once the modules are up.
arm_native_modules()
{
    local m
    [ "${NATIVE_TRACE:-1}" = "1" ] || return 0
    [ -e "$T/set_event" ] || return 0
    for m in iwlwifi iwlmvm mac80211 cfg80211; do
        if echo ":mod:$m" >> "$T/set_event" 2>>"$INFO"; then
            echo "set_event :mod:$m accepted" | tee -a "$INFO"
        else
            echo "set_event :mod:$m rejected" | tee -a "$INFO"
        fi
    done
}
# Extract one optional native trace category.  This kernel has mac80211 and
# cfg80211 tracepoints, but no CONFIG_IWLWIFI_DEVICE_TRACING groups.  An empty
# grep result is therefore documented in the artifact instead of leaving a
# misleading zero-byte file.
split_native_one()
{
    local raw="$1"
    local pattern="$2"
    local dst="$3"
    local why="$4"
    grep -aE "$pattern" "$raw" > "$dst" || true
    if [ ! -s "$dst" ]; then
        printf '# no records: %s\n' "$why" > "$dst"
    fi
}
split_native()
{
    local raw="$1"
    local out="$2"
    local why="the running kernel exposes no iwlwifi native tracepoint group; use the corresponding kprobe artifact and iwl-probe-info.txt"
    split_native_one "$raw" ' iwlwifi_dev_hcmd' \
        "$out/iwl-fwcmds.txt" "$why; host commands are in iwl-cmd-payloads.txt and iwl-cmds.txt"
    split_native_one "$raw" ' iwlwifi_dev_rx' \
        "$out/iwl-rx.txt" "$why; RX descriptors are in iwl-rxdesc.txt"
    split_native_one "$raw" ' iwlwifi_dev_tx' \
        "$out/iwl-txframes.txt" "$why; TX data is in iwl-tx-payloads.txt and iwl-tx.txt"
    split_native_one "$raw" ' iwlwifi_dev_ucode' \
        "$out/iwl-ucode.txt" "$why"
    split_native_one "$raw" ' iwlwifi_(dbg|msg)' \
        "$out/iwl-msg.txt" "$why"
    split_native_one "$raw" ' (ieee80211|drv_|rdev_)' \
        "$out/iwl-mac80211.txt" "no mac80211/cfg80211 records matched"
    echo "native trace artifacts written (comment-only files mean the native group was unavailable); kprobe RX is in iwl-rxdesc.txt" |
        tee -a "$INFO"
}
# cmp-7: re-render the native events with every field (dynamic arrays as
# bytes).  The trace buffer is read, not consumed, so this is a second view of
# the same events.  Needs the tracefs "fields" option (kernel 6.3+).
render_fields()
{
    local f="$OUT_DIR/iwl-native-fields.txt"
    [ "${RX_FIELDS:-1}" = "1" ] || return 0
    if [ ! -e "$T/options/fields" ]; then
        echo "tracefs 'fields' option absent; RX descriptors from native events unavailable (iwl-rxframes.txt still has the headers)" |
            tee -a "$INFO"
        return 0
    fi
    echo 1 > "$T/options/fields"
    grep -aE 'tracing_mark_write|iwlwifi_dev_(rx|rx_data|hcmd|tx|ucode_event|ucode_cont_event|ucode_wrap_event)' \
        "$T/trace" > "$f" || true
    echo 0 > "$T/options/fields"
    if ! grep -q iwlwifi_dev_ "$f"; then
        printf '%s\n' \
            '# no iwlwifi native-field records: CONFIG_IWLWIFI_DEVICE_TRACING is unavailable; descriptor data is captured by the rxd kprobe in iwl-rxdesc.txt' \
            > "$f"
    fi
    echo "native events with fields: $(grep -c iwlwifi_dev_ "$f") -> $f" |
        tee -a "$INFO"
}
ctx()
{
    local tag="$1"
    local f="$OUT_DIR/iwl-context.txt"
    {
        echo "===== $tag ($(date)) ====="
    } >> "$f"
    if [ -n "$IF" ]; then
        ip -s link show dev "$IF" >> "$f" 2>>"$f"
        iw dev "$IF" info >> "$f" 2>>"$f"
        iw dev "$IF" link >> "$f" 2>>"$f"
        iw dev "$IF" get power_save >> "$f" 2>>"$f"
        iw dev "$IF" survey dump >> "$f" 2>>"$f"
        if ! iw dev "$IF" station dump \
            > "$OUT_DIR/iw-station-$tag.txt" 2>>"$f" ||
           [ ! -s "$OUT_DIR/iw-station-$tag.txt" ]; then
            printf '# no station record at snapshot %s; the interface may already be disconnected\n' "$tag" \
                > "$OUT_DIR/iw-station-$tag.txt"
        fi
        if command -v ethtool >/dev/null; then
            ethtool -S "$IF" \
                > "$OUT_DIR/ethtool-S-$tag.txt" 2>>"$f"
        fi
    fi
    {
        echo "--- /proc/net/wireless ---"
        cat /proc/net/wireless
        echo "--- /proc/interrupts (iwlwifi) ---"
        grep -i iwlwifi /proc/interrupts
    } >> "$f" 2>>"$f"
    if command -v rfkill >/dev/null; then
        rfkill list >> "$f" 2>>"$f"
    fi
}
snapshot_static()
{
    local f="$OUT_DIR/iwl-sysinfo.txt"
    local p
    local g
    {
        echo "kernel: $(uname -r)"
        echo "script: $SCRIPT_REV"
        echo "--- lockdown ---"
        cat /sys/kernel/security/lockdown
        echo "--- config ---"
        zgrep -hE 'IWLWIFI|IWLMVM|MAC80211_DEBUGFS|KPROBE_EVENTS|DEBUG_INFO_BTF' /proc/config.gz
        echo "--- /proc/interrupts (iwlwifi) ---"
        grep -i iwlwifi /proc/interrupts
        echo "--- lspci ---"
        lspci -nnvvv -s 00:14.3
    } > "$f" 2>>"$f"
    if [ -n "$IF" ] && command -v ethtool >/dev/null; then
        ethtool -i "$IF" >> "$f" 2>>"$f"
    fi
    for p in /sys/module/iwlwifi/parameters/* /sys/module/iwlmvm/parameters/* /sys/module/mac80211/parameters/*; do
        if [ -r "$p" ]; then
            echo "param $(basename "$(dirname "$(dirname "$p")")")/$(basename "$p")=$(cat "$p")" >> "$f"
        fi
    done
    if [ -d /sys/kernel/debug/iwlwifi ]; then
        find /sys/kernel/debug/iwlwifi -maxdepth 3 -type f \
            >> "$f" 2>>"$f"
        for g in \
            /sys/kernel/debug/iwlwifi/*/iwlmvm/fw_ver \
            /sys/kernel/debug/iwlwifi/*/iwlmvm/stations_notify
        do
            if [ -r "$g" ]; then
                {
                    echo "== $g =="
                    cat "$g"
                } >> "$f" 2>>"$f"
            fi
        done
    fi
    dmesg |
        grep -iE 'iwlwifi|iwlmvm' |
        tail -n 120 \
        > "$OUT_DIR/iwl-dmesg.txt"
}
# cmp-7: radio capabilities as Linux advertises them (HT caps, rates, ciphers).
snapshot_phy()
{
    local phy
    [ -n "$IF" ] || return 0
    command -v iw >/dev/null || return 0
    phy=$(iw dev "$IF" info 2>>"$INFO" | awk '/wiphy/ { print "phy" $2; exit }')
    [ -n "$phy" ] || return 0
    iw phy "$phy" info > "$OUT_DIR/iw-phy-info.txt" 2>&1
    iw reg get > "$OUT_DIR/iw-reg.txt" 2>&1
}
# --------------------------------------------------------------------------
# cmp-7a: restored from the cmp-5 line.
# --------------------------------------------------------------------------
# One-shot context so a capture is interpretable months later.
collect_metadata()
{
    local M="$OUT_DIR/iwl-meta.txt"
    {
        echo "=== script/kernel ==="
        echo "$SCRIPT_REV"
        uname -a
        date -u
        echo "=== lspci -nnvvv (network) ==="
        lspci -nnvvv 2>&1 |
            awk '/[Nn]etwork controller/ { p = 1 } /^$/ { p = 0 } p'
        echo "=== modinfo iwlwifi ==="
        modinfo iwlwifi 2>&1
        echo "=== modinfo iwlmvm ==="
        modinfo iwlmvm 2>&1
        echo "=== firmware/driver ==="
        if [ -n "${IF:-}" ] && command -v ethtool >/dev/null; then
            ethtool -i "$IF" 2>&1
        fi
        echo "=== iw reg get ==="
        if command -v iw >/dev/null; then
            iw reg get 2>&1
        fi
        echo "=== CONFIG_IWLWIFI (if present) ==="
        zgrep -hE 'IWLWIFI|IWLMVM|DEVICE_TRACING' /proc/config.gz 2>&1
    } > "$M"
    echo "wrote $M" | tee -a "$INFO"
}
# Driver state the on-air/host trace cannot show (absent without
# CONFIG_IWLWIFI_DEBUGFS; the file then says so).
collect_debugfs()
{
    local d=/sys/kernel/debug
    local dst="$OUT_DIR/iwl-debugfs.txt"
    local f
    [ "${WANT_DEBUGFS:-1}" = "1" ] || return 0
    : > "$dst"
    if [ ! -d "$d/iwlwifi" ] && [ ! -d "$d/ieee80211" ]; then
        echo "no iwlwifi/ieee80211 debugfs (CONFIG_IWLWIFI_DEBUGFS / CONFIG_MAC80211_DEBUGFS off, or debugfs not mounted)" >> "$dst"
    fi
    for f in $(find "$d/iwlwifi" "$d/ieee80211" -maxdepth 4 \
              \( -name 'fw_info' -o -name 'stations' -o -name 'rs_data' \
                 -o -name 'drv_rx_stats' -o -name 'rf' -o -name 'fw_rx_stats' \
                 -o -name 'fw_ver' \) 2>>"$INFO"); do
        echo "=== $f ===" >> "$dst"
        cat "$f" >> "$dst" 2>&1
    done
    if [ ! -s "$dst" ]; then
        printf '%s\n' \
            '# no matching iwlwifi/ieee80211 debugfs files; CONFIG_IWLWIFI_DEBUGFS and CONFIG_MAC80211_DEBUGFS are unavailable on this kernel' \
            > "$dst"
    fi
    echo "wrote $dst" | tee -a "$INFO"
}
# Firmware assert path: on a crash the devcoredump is the richest artifact.
arm_fw_error()
{
    [ "${WANT_FWERR:-1}" = "1" ] || return 0
    (
        while :; do
            cd=$(ls -d /sys/class/devcoredump/devcd* 2>>"$INFO" | head -n1)
            if [ -n "$cd" ] && [ -r "$cd/data" ]; then
                cat "$cd/data" > "$OUT_DIR/iwl-devcoredump.bin" 2>>"$INFO"
                echo 1 > "$cd/data" 2>>"$INFO"
                echo "devcoredump captured -> iwl-devcoredump.bin" | tee -a "$INFO"
            fi
            sleep 2
        done
    ) &
    FWERR_PID=$!
    echo "firmware-error watcher armed (pid $FWERR_PID)" | tee -a "$INFO"
}
stop_fw_error()
{
    [ -n "$FWERR_PID" ] || return 0
    kill -TERM "$FWERR_PID" 2>>"$INFO" || true
    wait "$FWERR_PID" 2>>"$INFO" || true
    FWERR_PID=""
}
have_ipv4()
{
    [ -n "$(ip -4 -o addr show dev "$1" scope global)" ]
}
# cmp-8: own MAC and BSSID, read by the RX decoder to reproduce the OS/2
# verdicts (iwm_data_rx checks the BSSID and the destination address).
save_ids()
{
    local I="$1"
    local own
    local bss
    own=$(cat "/sys/class/net/$I/address" 2>>"$INFO")
    bss=$(iw dev "$I" link 2>>"$INFO" |
        awk '/^Connected to/ { print $3; exit }')
    if [ -z "$own" ] || [ -z "$bss" ]; then
        echo "ids: own MAC or BSSID not found" | tee -a "$INFO"
        return 0
    fi
    echo "own $own bssid $bss" >> "$OUT_DIR/iwl-ids.txt"
    echo "ids: own $own bssid $bss" | tee -a "$INFO"
}
# cmp-8: the Linux source behind the RX decoders (needs kernel-source).  The
# receive-buffer loop, the descriptor structures with their bit definitions,
# and the iwlmvm functions that consume the descriptor.
dump_src()
{
    local d="${IWL_SRC:-/usr/src/linux/drivers/net/wireless/intel/iwlwifi}"
    local f="$OUT_DIR/iwl-src-extract.txt"
    [ "${SRC_DUMP:-1}" = "1" ] || return 0
    : > "$f"
    if [ ! -d "$d" ]; then
        echo "no iwlwifi source at $d (install kernel-source or set IWL_SRC)" |
            tee -a "$INFO" "$f"
        return 0
    fi
    {
        echo "===== running kernel: $(uname -r); source trees ====="
        ls -d /usr/src/linux-* 2>>"$INFO"
        echo "===== fw/api/rx.h: descriptor structures and bit definitions ====="
        awk '/^(enum|struct) iwl_rx_mpdu_/,/^}/' "$d/fw/api/rx.h" 2>>"$INFO"
        echo "===== FH_RSCSR definitions (receive buffer framing) ====="
        grep -rh 'FH_RSCSR' "$d"/*.h 2>>"$INFO"
        echo "===== pcie/gen1_2/rx.c: iwl_pcie_rx_handle_rb ====="
        awk '/^static void iwl_pcie_rx_handle_rb\(/,/^}/' \
            "$d/pcie/gen1_2/rx.c" 2>>"$INFO"
        echo "===== mvm/rxmq.c: receive functions ====="
        awk '/^[a-z].*iwl_mvm_(rx_mpdu_mq|rx_crypto|flip_address|reorder|rx_fill_status|create_skb)\(/,/^}/' \
            "$d/mvm/rxmq.c" 2>>"$INFO"
    } >> "$f"
    echo "wrote $f ($(wc -l < "$f") lines)" | tee -a "$INFO"
}
# cmp-7b: statistics after the traffic.  The cmp-7a run on kernel 7.3.4 held a
# single 0x9d sample (the clear at association), so no counters covered the
# traffic.  Assumption (not verified): iwlmvm answers "iw station dump" with a
# STATISTICS request only while beacon filtering, i.e. power save, is on.
# Power save is therefore switched on briefly after the traffic, station dumps
# are issued, and the previous setting is restored.  The counters were cleared
# at association, so the sample taken here covers association .. now.
stats_kick()
{
    local I="$1"
    local tag="$2"
    local was
    local n
    [ "${STATS_KICK:-1}" = "1" ] || return 0
    command -v iw >/dev/null || return 0
    was=$(iw dev "$I" get power_save 2>>"$INFO" | awk '{ print $NF }')
    mark "$tag stats kick $I"
    iw dev "$I" set power_save on 2>&1 |
        tee -a "$INFO"
    sleep 1
    for n in 1 2 3; do
        iw dev "$I" station dump \
            >> "$OUT_DIR/iw-station-kick-$tag.txt" 2>&1
        sleep 1
    done
    iw dev "$I" survey dump \
        >> "$OUT_DIR/iw-station-kick-$tag.txt" 2>&1
    if [ "$was" != "on" ]; then
        iw dev "$I" set power_save off 2>&1 |
            tee -a "$INFO"
    fi
}
# --------------------------------------------------------------------------
# cmp-7: statistics poll.  Each "iw station dump" on an associated station
# makes iwlmvm send STATISTICS_CMD (Linux #102-105 of the cmp-6 capture came
# from the "iw" process), so the 0x9d payloads land in the trace with the
# current mark.  The station counters go to iw-station-poll.txt.
# --------------------------------------------------------------------------
start_stats_poll()
{
    local I="$1"
    local tag="$2"
    [ "${STATS_POLL:-1}" = "1" ] || return 0
    command -v iw >/dev/null || return 0
    (
        while :; do
            echo "=== $tag $(date +%s.%N) ==="
            iw dev "$I" station dump 2>&1
            sleep "${STATS_INTERVAL:-1}"
        done
    ) >> "$OUT_DIR/iw-station-poll.txt" 2>&1 &
    STATS_PID=$!
}
stop_stats_poll()
{
    [ -n "$STATS_PID" ] || return 0
    kill -TERM "$STATS_PID" || true
    wait "$STATS_PID" || true
    STATS_PID=""
}
# --------------------------------------------------------------------------
# traffic : DHCP + ping on an associated link (shared by both exercises).
# --------------------------------------------------------------------------
stop_tcpdump()
{
    local i
    [ -n "$TCPDUMP_PID" ] || return 0
    kill -TERM "$TCPDUMP_PID" || true
    for i in 1 2 3 4 5; do
        [ -d "/proc/$TCPDUMP_PID" ] || break
        sleep 1
    done
    if [ -d "/proc/$TCPDUMP_PID" ]; then
        kill -KILL "$TCPDUMP_PID" || true
    fi
    wait "$TCPDUMP_PID" || true
    TCPDUMP_PID=""
}
run_dhcp()
{
    local I="$1"
    local secs="${DHCP_SECONDS:-15}"
    DHCP_KIND=""
    if [ -n "${DHCP_CMD:-}" ]; then
        DHCP_KIND=custom
        IF="$I" bash -c "$DHCP_CMD" 2>&1 |
            tee -a "$TRAFFIC_LOG"
    elif command -v dhcpcd >/dev/null; then
        DHCP_KIND=dhcpcd
        dhcpcd -1 -L -t "$secs" "$I" 2>&1 |
            tee -a "$TRAFFIC_LOG"
    elif command -v dhclient >/dev/null; then
        DHCP_KIND=dhclient
        dhclient -1 -v -timeout "$secs" "$I" 2>&1 |
            tee -a "$TRAFFIC_LOG"
    else
        echo "no DHCP client (dhcpcd/dhclient); set DHCP_CMD" |
            tee -a "$TRAFFIC_LOG"
    fi
    if ! have_ipv4 "$I"; then
        if [ -n "${STATIC_IP:-}" ]; then
            echo "no DHCP lease; using STATIC_IP $STATIC_IP" |
                tee -a "$TRAFFIC_LOG"
            ip addr add "$STATIC_IP" dev "$I" 2>&1 |
                tee -a "$TRAFFIC_LOG"
            if [ -n "${STATIC_GW:-}" ]; then
                ip route add default via "$STATIC_GW" dev "$I" 2>&1 |
                    tee -a "$TRAFFIC_LOG"
            fi
        else
            echo "no IPv4 address on $I (no lease, STATIC_IP not set)" |
                tee -a "$TRAFFIC_LOG"
        fi
    fi
}
stop_dhcp()
{
    case "$DHCP_KIND" in
        dhcpcd)
            dhcpcd -k "$1" 2>&1 |
                tee -a "$TRAFFIC_LOG"
            ;;
        dhclient)
            dhclient -r "$1" 2>&1 |
                tee -a "$TRAFFIC_LOG"
            ;;
    esac
    ip addr flush dev "$1" 2>&1 |
        tee -a "$TRAFFIC_LOG"
}
traffic_step()
{
    local I="$1"
    local tag="$2"
    local target
    TRAFFIC_LOG="$OUT_DIR/iwl-traffic-$tag.txt"
    : > "$TRAFFIC_LOG"
    if [ "${PCAP:-1}" = "1" ] &&
       command -v tcpdump >/dev/null
    then
        tcpdump \
            -i "$I" \
            -n \
            -e \
            -s 0 \
            -w "$OUT_DIR/iwl-$tag.pcap" \
            > "$OUT_DIR/iwl-tcpdump-$tag.txt" 2>&1 &
        TCPDUMP_PID=$!
        sleep 1
    fi
    ctx "$tag-pre-traffic"
    mark "$tag stats pre-dhcp $I"
    iw dev "$I" station dump >> "$TRAFFIC_LOG" 2>&1
    start_stats_poll "$I" "$tag"
    mark "$tag dhcp $I"
    run_dhcp "$I"
    ip -4 addr show dev "$I" |
        tee -a "$TRAFFIC_LOG"
    ip -4 route show \
        > "$OUT_DIR/ip-route-$tag.txt" 2>&1
    if [ "${PORTAL_WAIT:-0}" -gt 0 ] && have_ipv4 "$I"; then
        mark "$tag portal $I"
        echo "captive portal: log in from a browser now; continuing in ${PORTAL_WAIT}s" |
            tee -a "$TRAFFIC_LOG"
        sleep "$PORTAL_WAIT"
    fi
    target="${PING_TARGET:-}"
    if [ -z "$target" ]; then
        target=$(
            ip -4 route show default dev "$I" |
                awk '{print $3; exit}'
        )
    fi
    if [ -n "$target" ]; then
        mark "$tag ping $I"
        ping \
            -c "${PING_COUNT:-10}" \
            -W 2 \
            -I "$I" \
            "$target" 2>&1 |
            tee \
                -a "$OUT_DIR/iwl-ping-$tag.txt" \
                "$TRAFFIC_LOG"
    else
        echo "no ping target" |
            tee -a "$TRAFFIC_LOG"
    fi
    ba_exercise "$I" "$tag"
    sleep 2
    stop_stats_poll
    stats_kick "$I" "$tag"
    mark "$tag stats post-traffic $I"
    iw dev "$I" station dump >> "$TRAFFIC_LOG" 2>&1
    ctx "$tag-post-traffic"
    stop_dhcp "$I"
    if [ -n "$TCPDUMP_PID" ]; then
        stop_tcpdump
        tcpdump -nn -e -v -r "$OUT_DIR/iwl-$tag.pcap" \
            > "$OUT_DIR/iwl-$tag-pcap.txt" 2>&1
    fi
}
# --------------------------------------------------------------------------
# exercises
# --------------------------------------------------------------------------
start_iw_events()
{
    if command -v stdbuf >/dev/null; then
        stdbuf -oL iw event -t >> "$OUT_DIR/iw-events.txt" 2>&1 &
    else
        iw event -t >> "$OUT_DIR/iw-events.txt" 2>&1 &
    fi
    EVENT_PID=$!
}
stop_iw_events()
{
    [ -n "$EVENT_PID" ] || return 0
    kill -TERM "$EVENT_PID" || true
    wait "$EVENT_PID" || true
    EVENT_PID=""
}
open_exercise()
{
    local I="$1"
    local i
    if ! command -v iw >/dev/null; then
        echo "iw missing; open skipped" |
            tee -a "$INFO"
        return
    fi
    iw dev "$I" info \
        > "$OUT_DIR/iw-info.txt" 2>&1
    start_iw_events
    mark "open assoc $I"
    iw dev "$I" connect -w "$OPEN_SSID" ${OPEN_FREQ:-} 2>&1 |
        tee -a "$INFO" ||
        echo "WARNING: open connect failed" |
            tee -a "$INFO"
    for i in $(seq 1 "${ASSOC_WAIT:-25}"); do
        if iw dev "$I" link | grep -q '^Connected to'; then
            break
        fi
        sleep 1
    done
    ctx open-assoc
    if iw dev "$I" link | grep -q '^Connected to'; then
        echo "open associated" |
            tee -a "$INFO"
        save_ids "$I"
        sleep "${ASSOC_SECONDS:-8}"
        if [ "${TRAFFIC:-1}" = "1" ]; then
            traffic_step "$I" open
        fi
    else
        echo "WARNING: open not associated (see iw-events.txt, dmesg-tail.txt)" |
            tee -a "$INFO"
        dmesg | tail -n 60 > "$OUT_DIR/dmesg-tail.txt"
    fi
    stop_iw_events
    mark "open disconnect $I"
    iw dev "$I" disconnect || true
    sleep 3
}
wpa_exercise()
{
    local I="$1"
    local conf="$OUT_DIR/wpa-$I.conf"
    local drv="${WPA_DRIVER:-nl80211}"
    local i
    if ! command -v wpa_supplicant >/dev/null; then
        echo "wpa_supplicant missing; WPA2 skipped" |
            tee -a "$INFO"
        return
    fi
    if ! command -v wpa_passphrase >/dev/null; then
        echo "wpa_passphrase missing; WPA2 skipped" |
            tee -a "$INFO"
        return
    fi
    {
        echo "ctrl_interface=/run/wpa_supplicant"
        echo "update_config=0"
    } > "$conf"
    wpa_passphrase "$WPA_SSID" "$WPA_PSK" >> "$conf" || {
        echo "wpa_passphrase failed" |
            tee -a "$INFO"
        return
    }
    if [ -n "${WPA_BSSID:-}" ]; then
        sed -i "s/^}\$/\tbssid=$WPA_BSSID\n}/" "$conf"
        echo "wpa: BSSID pinned to $WPA_BSSID" | tee -a "$INFO"
    fi
    start_iw_events
    mark "wpa start $I"
    wpa_supplicant \
        -i "$I" \
        -c "$conf" \
        -D "$drv" \
        -d \
        -t \
        -f "$OUT_DIR/wpa-$I.log" \
        -B 2>&1 |
        tee -a "$INFO" || {
            echo "wpa_supplicant launch failed (driver $drv)" |
                tee -a "$INFO"
            stop_iw_events
            return
        }
    mark "wpa eapol $I"
    for i in $(seq 1 "${WPA_WAIT:-30}"); do
        if wpa_cli -i "$I" status \
            2>>"$OUT_DIR/wpa-cli.log" |
            grep -q '^wpa_state=COMPLETED'
        then
            break
        fi
        sleep 1
    done
    wpa_cli -i "$I" status \
        > "$OUT_DIR/wpa-status.txt" \
        2>>"$OUT_DIR/wpa-cli.log"
    ctx wpa-assoc
    if grep -q '^wpa_state=COMPLETED' \
        "$OUT_DIR/wpa-status.txt"
    then
        echo "wpa2 connected" |
            tee -a "$INFO"
        save_ids "$I"
        mark "wpa connected $I"
        sleep "${WPA_SECONDS:-8}"
        if [ "${TRAFFIC:-1}" = "1" ]; then
            traffic_step "$I" wpa
        fi
    else
        echo "WARNING: wpa2 handshake did not complete (see wpa-$I.log, dmesg-tail-wpa.txt)" |
            tee -a "$INFO"
        dmesg | tail -n 60 > "$OUT_DIR/dmesg-tail-wpa.txt"
    fi
    mark "wpa disconnect $I"
    wpa_cli -i "$I" terminate \
        2>>"$OUT_DIR/wpa-cli.log" || true
    stop_iw_events
    sleep 3
}
# --------------------------------------------------------------------------
# ba-1: block-ack reference (BA test plan L1-L4).  Needs IPERF_SERVER (an
# "iperf3 -s" host on the LAN) and an IPv4 address on the link (traffic_step
# runs DHCP first).  One capture per run; IPERF_MODES picks the run:
#   L1 / L2   IPERF_MODES=up   (L2: same, at -70..-75 dBm)
#   L3        IPERF_MODES=down
#   L4        IPERF_MODES=udp  (IPERF_UDP_RATE=200M)
# Each mode gets "ba MODE IF" / "ba MODE done IF" marks, so the decoder
# (iwl-ba-extract.sh, run on the raw trace at the end) splits by mode.
# Per run: iwl-ba-run.txt (iw link = BSSID, signal, bitrates; station dump
# and the mac80211/iwlmvm agg_status and rs_data debugfs files before and
# after each mode), iperf3-MODE.txt, iwl-src-ba.txt (the Linux structures
# and handlers the decoder assumes, when kernel-source is installed).
# Runs inside traffic_step (after the ping, before the lease is released), so
# TRAFFIC=1 is required.  iperf3 is bound to the wireless address and, when
# iperf3 supports it, to the device (--bind-dev), so a second interface on the
# same subnet cannot carry the test.
# Environment: IPERF_SERVER IPERF_MODES=up IPERF_SECONDS=30
#              IPERF_UDP_RATE=200M IPERF_EXTRA=""
# NAS file transfer instead of iperf3 (no TCP/UDP server needed):
#   IPERF_MODES="nasup nasdown"  (IPERF_MODES defaults to this when
#                                 IPERF_SERVER is unset and NAS_HOST is set)
#   NAS_HOST       NAS address (an IP; used for the route check only)
#   NAS_UP_CMD     shell command that uploads "$NAS_SRC" to the NAS
#   NAS_DOWN_CMD   shell command that writes the NAS file to stdout; the
#                  byte count comes from "| wc -c"
#   NAS_FILE_MB=1024 size of the generated upload file (NAS_SRC_FILE=path
#                  uses an existing file instead); NAS_TIMEOUT=300 seconds
# Marks are "ba nasup IF" / "ba nasdown IF"; results go to xfer-MODE.txt and
# the info file.  A transfer under NAS_MIN_SECONDS (default 20) is flagged.
# --------------------------------------------------------------------------
ba_snapshot()
{
    local I="$1"
    local tag="$2"
    local f="$OUT_DIR/iwl-ba-run.txt"
    local d
    {
        echo "===== $tag ($(date)) ====="
        iw dev "$I" link 2>&1
        iw dev "$I" station dump 2>&1
        grep -i "$I" /proc/net/wireless 2>&1
    } >> "$f"
    for d in $(find /sys/kernel/debug/ieee80211 -maxdepth 6 \
               \( -name agg_status -o -name rs_data -o -name aqm \
                  -o -name num_ps_buf_frames \) 2>>"$INFO"); do
        echo "--- $d ---" >> "$f"
        cat "$d" >> "$f" 2>&1
    done
}
ba_src()
{
    local d="${IWL_SRC:-/usr/src/linux/drivers/net/wireless/intel/iwlwifi}"
    local f="$OUT_DIR/iwl-src-ba.txt"
    : > "$f"
    if [ ! -d "$d" ]; then
        echo "no iwlwifi source at $d (install kernel-source or set IWL_SRC)" |
            tee -a "$INFO" "$f"
        return 0
    fi
    {
        echo "===== kernel $(uname -r) ====="
        echo "===== fw/api/tx.h: BA notification, TX response, AGG_TX_STATE ====="
        awk '/^(struct|enum) iwl_(mvm_ba_notif|mvm_compressed_ba|compressed_ba|mvm_tx_resp|tx_resp|agg_tx_status)/,/^}/' \
            "$d/fw/api/tx.h" 2>>"$INFO"
        echo "===== mvm/ops.c: iwl_mvm_rx_common (BA and TX response dispatch) ====="
        awk '/^(static )?(inline )?void iwl_mvm_rx_common\(/,/^}/' \
            "$d/mvm/ops.c" 2>>"$INFO"
        grep -n 'AGG_TX_STATE\|BA_NOTIF\|COMPRESSED_BA\|TX_STATUS_' \
            "$d/fw/api/tx.h" "$d/fw/api/commands.h" 2>>"$INFO"
        echo "===== mvm/tx.c: BA and aggregation handlers ====="
        awk '/^[a-z].*iwl_mvm_(rx_ba_notif|rx_tx_cmd_agg|rx_tx_cmd_agg_dbg|get_scd_ssn|rx_tx_cmd|tx_reclaim)\(/,/^}/' \
            "$d/mvm/tx.c" 2>>"$INFO"
        echo "===== iwl-debug.h: debug level masks (iwlwifi debug=MASK) ====="
        grep -n 'define IWL_DL_\|define IWL_DEBUG_TX_REPLY\|define IWL_DEBUG_TX_QUEUES' \
            "$d/iwl-debug.h" 2>>"$INFO"
        echo "===== mvm/rs.c: what rate scaling takes from a BA ====="
        grep -n 'ampdu_ack_len\|ampdu_len\|IEEE80211_TX_STAT_AMPDU\|rs_drv_mac80211_tx_status\|iwl_mvm_rs_tx_status' \
            "$d/mvm/rs.c" "$d/mvm/tx.c" 2>>"$INFO"
    } >> "$f"
    echo "wrote $f ($(wc -l < "$f") lines)" | tee -a "$INFO"
}
ba_route_dev()
{
    # $1 = target host, $2 = local address; prints the egress device
    ip -4 route get "$1" from "$2" 2>>"$INFO" |
        awk '{ for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit } }'
}
ba_nas_xfer()
{
    local m="$1"
    local f="$OUT_DIR/xfer-$m.txt"
    local to="${NAS_TIMEOUT:-300}"
    local t0
    local t1
    local rc
    local bytes
    sync
    echo 3 > /proc/sys/vm/drop_caches || true
    t0=$(date +%s.%N)
    if [ "$m" = "nasup" ]; then
        bytes=$(stat -c %s "$NAS_SRC")
        timeout "$to" bash -c "$NAS_UP_CMD" > "$f" 2>&1
        rc=$?
    else
        timeout "$to" bash -c "$NAS_DOWN_CMD" 2> "$f" |
            wc -c > "$f.bytes"
        rc=${PIPESTATUS[0]}
        bytes=$(cat "$f.bytes")
    fi
    t1=$(date +%s.%N)
    cat "$f" >> "$OUT_DIR/iwl-ba-run.txt"
    awk -v m="$m" -v b="$bytes" -v a="$t0" -v c="$t1" -v rc="$rc" \
        -v min="${NAS_MIN_SECONDS:-20}" 'BEGIN {
        d = c - a
        if (d <= 0) d = 0.001
        if (rc == 124)
            printf "%s: TIMED OUT after %.1f s, no valid throughput (raise NAS_TIMEOUT or lower NAS_FILE_MB)\n", m, d
        else if (rc != 0)
            printf "%s: FAILED (exit %d after %.1f s), no throughput; see xfer-%s.txt\n", m, rc, d, m
        else {
            printf "%s: %.1f Mbit/s  (%d bytes in %.1f s)\n", m, b * 8 / d / 1e6, b, d
            if (d < min)
                printf "%s: NOTE transfer %.1f s is under NAS_MIN_SECONDS=%d; check iwl-tx-seq.txt for a steady plateau (raise NAS_FILE_MB, or lower NAS_MIN_SECONDS)\n", m, d, min
        }
    }' | tee -a "$INFO" "$OUT_DIR/iwl-ba-run.txt"
    if [ "$rc" -ne 0 ]; then
        head -n 3 "$f" | sed "s/^/$m output: /" | tee -a "$INFO"
    fi
}
ba_exercise()
{
    local I="$1"
    local tag="$2"
    local m
    local args
    local ip4
    local bind=""
    local rdev
    local sig
    local modes
    local made=""
    local nas_ok=""
    local secs="${IPERF_SECONDS:-30}"
    if [ -z "${IPERF_SERVER:-}" ] && [ -z "${NAS_HOST:-}" ]; then
        echo "neither IPERF_SERVER nor NAS_HOST set; BA exercise skipped" |
            tee -a "$INFO"
        return 0
    fi
    if ! have_ipv4 "$I"; then
        echo "no IPv4 address on $I; BA exercise skipped" | tee -a "$INFO"
        return 0
    fi
    modes="${IPERF_MODES:-}"
    if [ -z "$modes" ]; then
        if [ -n "${IPERF_SERVER:-}" ]; then
            modes="up"
        else
            modes="nasup nasdown"
        fi
    fi
    ip4=$(ip -4 -o addr show dev "$I" scope global |
        awk '{ split($4, a, "/"); print a[1]; exit }')
    if [ -n "${IPERF_SERVER:-}" ] && command -v iperf3 >/dev/null; then
        bind="-B $ip4"
        if iperf3 --help 2>&1 | grep -q -- '--bind-dev'; then
            bind="$bind --bind-dev $I"
        fi
        rdev=$(ba_route_dev "$IPERF_SERVER" "$ip4")
        echo "BA exercise $tag: route to $IPERF_SERVER via ${rdev:-?}, bind '$bind'" |
            tee -a "$INFO"
        case "$bind" in
            *--bind-dev*) ;;
            *)
                if [ "$rdev" != "$I" ]; then
                    echo "WARNING: route to $IPERF_SERVER is not $I and iperf3 has no --bind-dev; traffic would not use the wireless link (unplug other interfaces)" |
                        tee -a "$INFO"
                fi
                ;;
        esac
    fi
    if [ -n "${NAS_HOST:-}" ]; then
        rdev=$(ba_route_dev "$NAS_HOST" "$ip4")
        echo "BA exercise $tag: route to NAS $NAS_HOST via ${rdev:-?}" |
            tee -a "$INFO"
        if [ "$rdev" = "$I" ]; then
            nas_ok=1
        else
            echo "WARNING: route to NAS $NAS_HOST is not $I; NAS modes skipped (unplug other interfaces, use the NAS IP not a name)" |
                tee -a "$INFO"
        fi
    fi
    sig=$(iw dev "$I" link 2>>"$INFO" | awk '/signal:/ { print $2; exit }')
    echo "BA exercise $tag: signal ${sig:-?} dBm" | tee -a "$INFO"
    case " $modes " in
        *" nasup "*)
            if [ -n "$nas_ok" ] && [ -n "${NAS_UP_CMD:-}" ]; then
                NAS_SRC="${NAS_SRC_FILE:-}"
                if [ -z "$NAS_SRC" ]; then
                    NAS_SRC=$(mktemp "${TMPDIR:-/var/tmp}/ba-src.XXXXXX")
                    made=1
                    echo "creating ${NAS_FILE_MB:-1024} MB upload file $NAS_SRC" |
                        tee -a "$INFO"
                    dd if=/dev/urandom of="$NAS_SRC" bs=1M \
                        count="${NAS_FILE_MB:-1024}" status=none ||
                        echo "WARNING: upload file creation failed" |
                            tee -a "$INFO"
                fi
                export NAS_SRC
            fi
            ;;
    esac
    ba_src
    ba_snapshot "$I" "$tag before"
    for m in $modes; do
        case "$m" in
            up) args="" ;;
            down) args="-R" ;;
            udp) args="-u -b ${IPERF_UDP_RATE:-200M}" ;;
            nasup)
                if [ -z "$nas_ok" ] || [ -z "${NAS_UP_CMD:-}" ] ||
                    [ ! -s "${NAS_SRC:-}" ]; then
                    echo "nasup skipped (needs NAS_HOST, NAS_UP_CMD, source file)" |
                        tee -a "$INFO"
                    continue
                fi
                ;;
            nasdown)
                if [ -z "$nas_ok" ] || [ -z "${NAS_DOWN_CMD:-}" ]; then
                    echo "nasdown skipped (needs NAS_HOST, NAS_DOWN_CMD)" |
                        tee -a "$INFO"
                    continue
                fi
                ;;
            *)
                echo "unknown IPERF_MODES entry '$m'" | tee -a "$INFO"
                continue
                ;;
        esac
        case "$m" in
            nasup|nasdown)
                mark "ba $m $I"
                echo "===== NAS $m $(date) =====" >> "$OUT_DIR/iwl-ba-run.txt"
                ba_nas_xfer "$m"
                mark "ba $m done $I"
                ba_snapshot "$I" "$tag after $m"
                continue
                ;;
        esac
        if [ -z "${IPERF_SERVER:-}" ] || [ -z "$bind" ]; then
            echo "$m skipped (needs IPERF_SERVER and iperf3)" |
                tee -a "$INFO"
            continue
        fi
        mark "ba $m $I"
        echo "===== iperf3 $m $(date) =====" >> "$OUT_DIR/iwl-ba-run.txt"
        timeout $((secs + 20)) iperf3 -c "$IPERF_SERVER" -t "$secs" \
            $bind $args ${IPERF_EXTRA:-} 2>&1 |
            tee "$OUT_DIR/iperf3-$m.txt" |
            tee -a "$OUT_DIR/iwl-ba-run.txt"
        mark "ba $m done $I"
        echo "iperf3 $m result:" | tee -a "$INFO"
        tail -n 4 "$OUT_DIR/iperf3-$m.txt" | tee -a "$INFO"
        ba_snapshot "$I" "$tag after $m"
    done
    [ -n "$made" ] && rm -f "$NAS_SRC"
    return 0
}
pm_exercise()
{
    local I="$1"
    command -v iw >/dev/null || return
    mark "pm save_on $I"
    iw dev "$I" set power_save on 2>&1 |
        tee -a "$INFO"
    sleep 2
    mark "pm save_off $I"
    iw dev "$I" set power_save off 2>&1 |
        tee -a "$INFO"
    sleep 2
}
suspend_exercise()
{
    if ! command -v rtcwake >/dev/null; then
        echo "rtcwake missing; suspend skipped" |
            tee -a "$INFO"
        return
    fi
    mark "suspend mem"
    echo "suspending ${SUSPEND_SECONDS:-15}s via rtcwake (may not resume on every machine)" |
        tee -a "$INFO"
    rtcwake \
        -m mem \
        -s "${SUSPEND_SECONDS:-15}" 2>&1 |
        tee -a "$INFO" || true
    mark "resume"
    sleep 3
}
cleanup()
{
    local ev
    stop_tcpdump
    stop_iw_events
    stop_stats_poll
    stop_fw_error
    if [ -n "$WPA_PID" ]; then
        kill -TERM "$WPA_PID" 2>>"$INFO" || true
    fi
    [ -d "$T" ] || return
    echo 0 > "$T/tracing_on" 2>>"$INFO" || true
    if [ -e "$T/options/fields" ]; then
        echo 0 > "$T/options/fields" 2>>"$INFO" || true
    fi
    if [ -d "$T/events/$GROUP" ]; then
        echo 0 > "$T/events/$GROUP/enable"
    fi
    for ev in iwlwifi iwlwifi_io iwlwifi_msg iwlwifi_ucode iwlwifi_data mac80211 cfg80211; do
        if [ -d "$T/events/$ev" ]; then
            echo 0 > "$T/events/$ev/enable" 2>>"$INFO" || true
        fi
    done
    for ev in w32 prph mem cmd tx notif stat rxf rxd rxe rxpkt rxpkr; do
        if grep -q "^p:$GROUP/$ev " \
            "$T/kprobe_events" 2>>"$INFO"
        then
            echo "-:$GROUP/$ev" >> "$T/kprobe_events"
        fi
    done
}
# --------------------------------------------------------------------------
# cmp-7 decoders (also available offline: "extract RAW outdir [FIELDS]").
#
# iwl-notif.txt      every notif/stat kprobe line: mark, cmd, group, seq,
#                    payload length, payload bytes (hex, little-endian order
#                    as in memory, i.e. directly comparable with OS/2 dumps)
# iwl-stats.txt      the 0x9c/0x9d (group 0) and group 0x10 payloads as
#                    offset-labelled hex dumps
# iwl-stats-delta.txt  le32 words that changed: first vs last sample, and
#                    across the traffic window (last sample before the first
#                    "dhcp" mark .. last sample before the next "disconnect")
# iwl-rxframes.txt   ieee80211_rx_napi: frame control, addresses, length,
#                    rx_status bytes, header bytes
# iwl-rx-mpdu.txt    native iwlwifi_dev_rx (fields option): RX MPDU
#                    descriptor decoded with the OS/2 "rxdesc" layout
# iwl-rx-notif-native.txt  native iwlwifi_dev_rx non-MPDU packets as hex
# --------------------------------------------------------------------------
extract_cmp7()
{
    local raw="$1"
    local out="$2"
    local fields="${3:-$out/iwl-native-fields.txt}"
    [ -r "$raw" ] || die "cannot read $raw"
    mkdir -p "$out" || die "cannot create $out"
    gawk -v OUT="$out" -v IDS="$out/iwl-ids.txt" '
    function hv(s) {
        if (s == "" || s ~ /fault/)
            return 0
        return strtonum(s)
    }
    function arg(name, i, n, f) {
        n = split($0, f, /[ \t]+/)
        for (i = 1; i <= n; i++)
            if (index(f[i], name "=") == 1)
                return substr(f[i], length(name) + 2)
        return ""
    }
    # kprobe x32 array "{0x1,0x2,...}" -> appended to global bytes B[0..NB-1]
    function words(s, w, n, i, v) {
        if (s == "" || s ~ /fault/)
            return 0
        gsub(/[{}]/, "", s)
        n = split(s, w, ",")
        for (i = 1; i <= n; i++) {
            v = strtonum(w[i])
            B[NB++] = and(v, 0xff)
            B[NB++] = and(rshift(v, 8), 0xff)
            B[NB++] = and(rshift(v, 16), 0xff)
            B[NB++] = and(rshift(v, 24), 0xff)
        }
        return n
    }
    function hexrange(from, cnt, s, i) {
        s = ""
        for (i = from; i < from + cnt && i < NB; i++)
            s = s sprintf("%02x", B[i])
        return s
    }
    function le32(i) {
        return B[i] + B[i + 1] * 256 + B[i + 2] * 65536 + B[i + 3] * 16777216
    }
    function mac(i) {
        return sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
                       B[i], B[i + 1], B[i + 2], B[i + 3], B[i + 4], B[i + 5])
    }
    function sbyte(v) {
        return v > 127 ? v - 256 : v
    }
    function encname(e) {
        return e == 0 ? "legacy" : e == 1 ? "ht" : e == 2 ? "vht" : e == 3 ? "he" : "enc" e
    }
    # struct ieee80211_rx_status at B[c ..], layout from iwl-structs.txt (BTF of
    # the running kernel): mactime 0, boottime 8, device_timestamp 16,
    # ampdu_reference 20, flag 24, freq:13 28, enc_flags 30, encoding:3 + bw:4
    # 31, rate_idx 33, nss 34, rx_flags 35, band 36, antenna 37, signal 38,
    # chains 39, chain_signal[4] 40.
    function rxstatus(c, n, ty, st, ln, sta) {
        if (c + 48 > NB) {
            printf "rxs %d ts %s mark %s short cb\n", n, ts, lastmark > RXS
            return
        }
        enc = and(B[c + 31], 7)
        agg = le32(c + 20) != 0 ? 1 : 0
        printf "rxs %d ts %s mark %s type %d sub %d len %d sta %s mactime %.0f devts %u ampref %u agg %d flag %08x freq %d encflags %02x enc %s bw %d rate_idx %d nss %d rxflags %02x band %d ant %d signal %d chains %d chain_sig %d/%d\n",
               n, ts, lastmark, ty, st, ln, sta, le32(c) + le32(c + 4) * 4294967296,
               le32(c + 16), le32(c + 20), agg, le32(c + 24),
               and(B[c + 28] + B[c + 29] * 256, 8191), B[c + 30], encname(enc),
               and(rshift(B[c + 31], 3), 15), B[c + 33], B[c + 34], B[c + 35],
               B[c + 36], B[c + 37], sbyte(B[c + 38]), B[c + 39],
               sbyte(B[c + 40]), sbyte(B[c + 41]) > RXS
        key = lastmark " type " ty " sub " st " " encname(enc) (agg ? " ampdu" : " single") " sta " sta
        ++RXN[key]
    }
    function le16(i) {
        return B[i] + B[i + 1] * 256
    }
    # close the receive buffer being collected from rxpkt/rxpkr lines
    function rb_close() {
        if (rb_n == 0)
            return
        ++nrb
        npk += rb_n
        RBH[rb_n > 9 ? 10 : rb_n]++
        if (rb_n > 1)
            ++nrb_multi
        if (rb_unal)
            ++nrb_unal
        if (rb_last > rb_maxoff)
            rb_maxoff = rb_last
        printf "rb %d ts %s mark %s page %s packets %d offsets %s%s\n",
               nrb, rb_ts, rb_mark, rb_pg, rb_n, rb_list,
               rb_unal ? " NOT-64-ALIGNED" : "" > RXBF
        rb_n = 0
    }
    # The verdict OS/2 iwm_data_rx() (core/iwm_data.c) would give this frame,
    # same checks in the same order.  Uses globals: B, hb, nh, ml, status,
    # mf2, own, bss.
    function os2verdict(   fc0, fc1, h, b) {
        fc0 = B[hb]
        fc1 = B[hb + 1]
        if (and(status, 3) != 3)
            return "EIO-status"
        if (ml < 24)
            return "EFORMAT-short"
        if (and(fc0, 12) != 8)
            return "not-data"
        if (and(fc1, 3) != 2 || (bss != "" && mac(hb + 10) != bss) ||
            (own != "" && mac(hb + 4) != own && !and(B[hb + 4], 1)))
            return "other-bss"
        if (and(fc1, 64))
            return "protected"
        if (and(fc0, 64))
            return "null"
        if (own != "" && mac(hb + 16) == own)
            return "echo"
        h = and(fc0, 128) ? 26 : 24
        if (and(fc0, 128) && and(fc1, 128))
            h += 4
        if (and(fc0, 128) && and(B[hb + 24], 128))
            return "amsdu"
        if (and(mf2, 32))
            h += 2
        if (nh < h + 8)
            return (ml < h + 8) ? "EFORMAT-short" : "capture-too-short"
        b = hb + h
        if (B[b] != 170 || B[b + 1] != 170 || B[b + 2] != 3 ||
            B[b + 3] != 0 || B[b + 4] != 0 || (B[b + 5] != 0 && B[b + 5] != 248))
            return "non-snap"
        return "OK"
    }
    BEGIN {
        NOTIF = OUT "/iwl-notif.txt"
        STATS = OUT "/iwl-stats.txt"
        DELTA = OUT "/iwl-stats-delta.txt"
        RXF = OUT "/iwl-rxframes.txt"
        RXS = OUT "/iwl-rx-status.txt"
        RXSUM = OUT "/iwl-rx-status-summary.txt"
        RXDF = OUT "/iwl-rxdesc.txt"
        RXDS = OUT "/iwl-rxdesc-summary.txt"
        RXBF = OUT "/iwl-rxrb.txt"
        RXBS = OUT "/iwl-rxrb-summary.txt"
        printf "" > RXDF
        printf "" > RXBF
        own = ""
        bss = ""
        while ((getline idl < IDS) > 0)
            if (split(idl, idf, " ") >= 4 && idf[1] == "own") {
                own = tolower(idf[2])
                bss = tolower(idf[4])
            }
        close(IDS)
        printf "" > RXS
        printf "" > NOTIF
        printf "" > STATS
        printf "" > DELTA
        printf "" > RXF
        lastmark = "start"
        nstat = 0
        wstart = -1
        wend = -1
    }
    {
        tsf = ""
        for (i = 1; i <= NF; i++)
            if ($i ~ /^[0-9]+\.[0-9]+:$/) {
                tsf = $i
                break
            }
        if (tsf == "")
            next
        ts = substr(tsf, 1, length(tsf) - 1)
    }
    / tracing_mark_write: / {
        m = $0
        sub(/^.*tracing_mark_write: */, "", m)
        sub(/^IWLCAP /, "", m)
        gsub(/[ \t]+/, "_", m)
        lastmark = m
        if (m ~ /dhcp/ && wstart < 0)
            wstart = nstat
        if (m ~ /disconnect/ && wstart >= 0 && wend < 0)
            wend = nstat
        next
    }
    / (notif|stat): / {
        NB = 0
        for (k = 0; k < 16; k++)
            if (words(arg("n" k)) == 0)
                break
        lnf = hv(arg("lnf"))
        cmd = hv(arg("cmd"))
        grp = hv(arg("grp"))
        seq = hv(arg("seq"))
        plen = and(lnf, 0x3fff) - 4
        if (plen < 0)
            plen = 0
        shown = plen < NB ? plen : NB
        ++nnot
        printf "notif %d ts %s mark %s cmd 0x%02x grp 0x%02x seq 0x%04x len %d captured %d bytes %s\n",
               nnot, ts, lastmark, cmd, grp, seq, plen, NB, hexrange(0, shown) > NOTIF
        if ((grp == 0 && (cmd == 0x9c || cmd == 0x9d)) || grp == 0x10) {
            ++nstat
            printf "stats %d notif %d ts %s mark %s cmd 0x%02x grp 0x%02x len %d captured %d\n",
                   nstat, nnot, ts, lastmark, cmd, grp, plen, NB > STATS
            for (o = 0; o < shown; o += 16)
                printf "  %04x: %s\n", o, hexrange(o, (shown - o) < 16 ? shown - o : 16) > STATS
            if (grp == 0 && cmd == 0x9d) {
                ++n9d
                S_idx[n9d] = nstat
                S_ts[n9d] = ts
                S_mark[n9d] = lastmark
                S_len[n9d] = shown
                for (o = 0; o + 4 <= shown; o += 4)
                    S_w[n9d, o] = le32(o)
                S_of_stat[nstat] = n9d
            }
        }
        next
    }
    / rxf: / {
        NB = 0
        for (k = 0; k < 16; k++)
            if (words(arg("f" k)) == 0)
                break
        nf = NB
        cbs = ""
        if (words(arg("cb")) > 0)
            cbs = hexrange(nf, NB - nf)
        if (nf < 24) {
            printf "rxf ts %s mark %s short/fault len %s\n", ts, lastmark, arg("skblen") > RXF
            next
        }
        fc = B[0] + B[1] * 256
        type = and(rshift(fc, 2), 3)
        sub_ = and(rshift(fc, 4), 15)
        printf "rxf %d ts %s mark %s len %d fc %04x type %d sub %d a1 %s a2 %s a3 %s hdr %s cb %s\n",
               ++nrxf, ts, lastmark, hv(arg("skblen")), fc, type, sub_, mac(4), mac(10), mac(16),
               hexrange(0, nf < 64 ? nf : 64), cbs > RXF
        ++RXF_N[lastmark]
        sv = arg("sta")
        rxstatus(nf, nrxf, type, sub_, hv(arg("skblen")),
                 sv == "" ? "-" : (sv ~ /^(0x)?0+$/ ? "0" : "1"))
        next
    }
    / rxe: / {
        ++nrxe
        ++RXE_N[lastmark]
        next
    }
    / (rxpkt|rxpkr): / {
        pg = arg("pg")
        po = hv(arg("off"))
        ++nrxp
        if (nrxp == 1 || pg != rb_pg || po <= rb_last) {
            rb_close()
            rb_pg = pg
            rb_list = ""
            rb_mark = lastmark
            rb_ts = ts
            rb_unal = 0
        }
        ++rb_n
        rb_last = po
        rb_list = rb_list (rb_list == "" ? "" : ",") po
        if (po % 64)
            rb_unal = 1
        next
    }
    / rxd: / {
        ++nrxd
        ++RXD_N[lastmark]
        NB = 0
        if (words(arg("d0")) == 0) {
            ++rxd_null
            printf "rxd %d ts %s mark %s queue %s no-descriptor (monitor no-data, or the read faulted)\n",
                   nrxd, ts, lastmark, arg("q") > RXDF
            next
        }
        words(arg("ph0"))
        hb = NB
        for (k = 0; k < 16; k++)
            if (words(arg("h" k)) == 0)
                break
        nh = NB - hb
        ml = le16(0)
        mf1 = B[2]
        mf2 = B[3]
        ainfo = B[4]
        phyinfo = le16(5)
        mpb = B[7]
        status = le32(12)
        reorder = le32(16)
        fc0 = B[hb]
        fc1 = B[hb + 1]
        ftype = and(rshift(fc0, 2), 3)
        fsub = and(rshift(fc0, 4), 15)
        tods = and(fc1, 1)
        fromds = and(rshift(fc1, 1), 1)
        qosflag = (ftype == 2 && and(fsub, 8)) ? 1 : 0
        qoff = (tods && fromds) ? 30 : 24
        tid = qosflag ? sprintf("%d", and(B[hb + qoff], 15)) : "-"
        amh = qosflag ? and(rshift(B[hb + qoff], 7), 1) : 0
        verdict = os2verdict()
        if (ftype == 2)
            cls = (and(fsub, 4) ? "null" : "data") (qosflag ? "-qos" : "")
        else if (ftype == 0)
            cls = "mgmt" fsub
        else if (ftype == 1)
            cls = "ctl" fsub
        else
            cls = "ext"
        pad = and(rshift(mf2, 5), 1)
        bd = hb + (qosflag ? ((fc1 >= 128) ? 30 : 26) : 24) + (pad ? 2 : 0)
        llc = "-"
        eth = 0
        ipp = 0
        sp = 0
        dp = 0
        if (ftype == 2 && !and(fsub, 4) && bd + 8 <= hb + nh &&
            B[bd] == 170 && B[bd + 1] == 170 && B[bd + 2] == 3) {
            llc = "snap"
            eth = B[bd + 6] * 256 + B[bd + 7]
            if (eth == 2048 && bd + 8 + 20 + 4 <= hb + nh) {
                ipp = B[bd + 8 + 9]
                ihl = and(B[bd + 8], 15) * 4
                if (ipp == 17 && bd + 8 + ihl + 4 <= hb + nh) {
                    sp = B[bd + 8 + ihl] * 256 + B[bd + 8 + ihl + 1]
                    dp = B[bd + 8 + ihl + 2] * 256 + B[bd + 8 + ihl + 3]
                }
            }
        }
        printf "rxd %d ts %s mark %s queue %s | len %d mf1 %02x mf2 %02x amsdu %02x phy %04x band %02x status %08x [crc %d ovr %d src %d sta %d sec %d] reorder %08x [baid %d sn %d nssn %d] rss %08x filter %08x rate %08x energy %d/%d ch %d ctx %d gp2 %u | fc %02x%02x %s ds %d%d prot %d ord %d tid %s amsdu-hdr %d pad %d a1 %s a2 %s a3 %s | %s eth %04x proto %d ports %d/%d | os2 %s\n",
               nrxd, ts, lastmark, arg("q"), ml, mf1, mf2, ainfo, phyinfo, mpb,
               status, and(status, 1), and(rshift(status, 1), 1),
               and(rshift(status, 2), 1), and(rshift(status, 24), 31),
               and(rshift(status, 8), 7), reorder, and(rshift(reorder, 24), 127),
               and(rshift(reorder, 12), 4095), and(reorder, 4095),
               le32(20), le32(24), le32(28), B[32], B[33], B[34], B[35], le32(36),
               fc0, fc1, cls, tods, fromds, and(rshift(fc1, 6), 1),
               and(rshift(fc1, 7), 1), tid, amh, pad,
               mac(hb + 4), mac(hb + 10), mac(hb + 16), llc, eth, ipp, sp, dp,
               verdict > RXDF
        RXV[lastmark " " cls " os2=" verdict]++
        RXSTA[and(rshift(status, 24), 31) " src=" and(rshift(status, 2), 1)]++
        RXBAID[and(rshift(reorder, 24), 127) == 127 ? "none(0x7f)" : and(rshift(reorder, 24), 127)]++
        RXFL["pad=" pad " mf2-amsdu=" (and(mf2, 64) ? 1 : 0) " ampdu=" (and(phyinfo, 32) ? 1 : 0) " qos-amsdu-hdr=" amh]++
        RXCTX["mac_context " B[35] " channel " B[34]]++
        next
    }
    function delta(title, a, b, o, n, x, y) {
        if (a < 1 || b < 1 || a == b) {
            printf "%s: not enough samples\n\n", title > DELTA
            return
        }
        printf "%s: sample %d (stats %d ts %s mark %s) -> sample %d (stats %d ts %s mark %s)\n",
               title, a, S_idx[a], S_ts[a], S_mark[a], b, S_idx[b], S_ts[b], S_mark[b] > DELTA
        printf "  %-6s %-10s %-10s %s\n", "offset", "from", "to", "delta" > DELTA
        n = 0
        for (o = 0; o + 4 <= S_len[a] && o + 4 <= S_len[b]; o += 4) {
            x = S_w[a, o]
            y = S_w[b, o]
            if (x != y) {
                printf "  0x%04x %10u %10u %+d\n", o, x, y, y - x > DELTA
                ++n
            }
        }
        printf "  changed words: %d\n\n", n > DELTA
    }
    # map a stats-file index (count of stats lines so far) to the last 0x9d
    # sample at or before it
    function last9d(si, s) {
        for (s = si; s >= 1; s--)
            if (s in S_of_stat)
                return S_of_stat[s]
        return 0
    }
    function nonzero(title, a, o, n) {
        if (a < 1) {
            printf "%s: no sample\n\n", title > DELTA
            return
        }
        printf "%s: sample %d (stats %d ts %s mark %s) nonzero le32 words\n",
               title, a, S_idx[a], S_ts[a], S_mark[a] > DELTA
        n = 0
        for (o = 0; o + 4 <= S_len[a]; o += 4)
            if (S_w[a, o] != 0) {
                printf "  0x%04x %10u (0x%08x)\n", o, S_w[a, o], S_w[a, o] > DELTA
                ++n
            }
        printf "  nonzero words: %d\n\n", n > DELTA
    }
    END {
        SORTCMD = "sort -k2 > \047" RXSUM "\047"
        for (key in RXN)
            printf "%6d %s\n", RXN[key], key | SORTCMD
        close(SORTCMD)
        printf "0x9d samples: %d\n\n", n9d > DELTA
        nonzero("first sample", 1)
        if (n9d > 1)
            nonzero("last sample", n9d)
        delta("whole run", 1, n9d)
        if (wstart >= 0) {
            a = last9d(wstart)
            if (a == 0)
                a = 1
            b = last9d(wend >= 0 ? wend : nstat)
            delta("traffic window", a, b)
        } else {
            printf "traffic window: no dhcp mark\n\n" > DELTA
        }
        printf "notifications %d stats %d (0x9d %d) rx frames %d\n", nnot, nstat, n9d, nrxf
        rb_close()
        printf "rx descriptors %d (without descriptor %d), mpdu entries %d, packets %d in %d receive buffers\n",
               nrxd, rxd_null, nrxe, npk, nrb
        SC = "sort > \047" RXDS "\047"
        printf "# RX descriptors (rxd), mpdu entries (rxe) and mac80211 hand-offs (rxf) per mark\n" | SC
        for (key in RXE_N)
            printf "entries    %6d %s\n", RXE_N[key], key | SC
        for (key in RXD_N)
            printf "descriptor %6d %s\n", RXD_N[key], key | SC
        for (key in RXF_N)
            printf "to-mac80211 %5d %s\n", RXF_N[key], key | SC
        for (key in RXV)
            printf "verdict    %6d %s\n", RXV[key], key | SC
        for (key in RXSTA)
            printf "sta-id     %6d %s\n", RXSTA[key], key | SC
        for (key in RXBAID)
            printf "baid       %6d %s\n", RXBAID[key], key | SC
        for (key in RXFL)
            printf "flags      %6d %s\n", RXFL[key], key | SC
        for (key in RXCTX)
            printf "context    %6d %s\n", RXCTX[key], key | SC
        close(SC)
        printf "receive buffers %d, packets %d\n", nrb, npk > RXBS
        printf "buffers carrying more than one packet: %d\n", nrb_multi > RXBS
        printf "packets beyond the first of their buffer: %d (not seen by a reader that takes one packet per buffer)\n",
               npk - nrb > RXBS
        printf "buffers with a packet offset that is not a multiple of 64: %d\n", nrb_unal > RXBS
        printf "largest packet offset in a buffer: %d\n", rb_maxoff > RXBS
        for (i = 1; i <= 10; i++)
            if (i in RBH)
                printf "buffers with %s packets: %d\n", (i == 10 ? "10 or more" : i), RBH[i] > RXBS
    }' "$raw" | tee -a "$out/iwl-extract-summary.txt"
    NOTE="# iwl-rx-mpdu.txt: no native iwlwifi_dev_rx events were captured. Either the iwlwifi trace events were not enabled in time (module trace events exist only while the module is loaded; see the 'native trace' lines in iwl-probe-info.txt) or the kernel is built without CONFIG_IWLWIFI_DEVICE_TRACING. The RX MPDU descriptors (sta_id, filter_match, mac_context) are therefore not available from this run. Per-frame receive status as given to mac80211 is in iwl-rx-status.txt, summarised in iwl-rx-status-summary.txt."
    if [ -r "$fields" ]; then
        gawk -v OUT="$out" '
        function le16(i) {
            return B[i] + B[i + 1] * 256
        }
        function le32(i) {
            return B[i] + B[i + 1] * 256 + B[i + 2] * 65536 + B[i + 3] * 16777216
        }
        function mac(i) {
            return sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
                           B[i], B[i + 1], B[i + 2], B[i + 3], B[i + 4], B[i + 5])
        }
        function hexrange(from, cnt, s, i) {
            s = ""
            for (i = from; i < from + cnt && i < NB; i++)
                s = s sprintf("%02x", B[i])
            return s
        }
        BEGIN {
            MPDU = OUT "/iwl-rx-mpdu.txt"
            NN = OUT "/iwl-rx-notif-native.txt"
            printf "" > MPDU
            printf "" > NN
            lastmark = "start"
        }
        / tracing_mark_write: / {
            m = $0
            sub(/^.*tracing_mark_write: */, "", m)
            sub(/^IWLCAP /, "", m)
            gsub(/[ \t]+/, "_", m)
            lastmark = m
            next
        }
        / iwlwifi_dev_rx: / {
            ts = ""
            for (i = 1; i <= NF; i++)
                if ($i ~ /^[0-9]+\.[0-9]+:$/) {
                    ts = substr($i, 1, length($i) - 1)
                    break
                }
            p = index($0, "rxbuf=")
            if (p == 0) {
                ++nofield
                next
            }
            s = substr($0, p + 6)
            q = index(s, "]")
            if (q)
                s = substr(s, 1, q)
            sub(/^[^[]*\[/, "", s)
            sub(/\].*$/, "", s)
            n = split(s, tok, /[ ,]+/)
            NB = 0
            for (i = 1; i <= n; i++) {
                if (tok[i] == "")
                    continue
                t = tok[i]
                sub(/^0x/, "", t)
                B[NB++] = strtonum("0x" t)
            }
            if (NB < 8)
                next
            cmd = B[4]
            grp = B[5]
            if (cmd == 0xc1 && grp <= 1) {
                if (NB < 8 + 48 + 24) {
                    printf "mpdu ts %s mark %s short %d\n", ts, lastmark, NB > MPDU
                    next
                }
                d = 8
                f = d + 48
                fc = B[f] + B[f + 1] * 256
                printf "mpdu %d ts %s mark %s type %d sub %d len %u mf1 %02x mf2 %02x amsdu %02x phy %04x status %04x hash %02x sta %u staflg %u reorder %08x filter %08x rate %08x energy %u/%u ch %u macctx %u fc %04x a1 %s a2 %s a3 %s\n",
                       ++nm, ts, lastmark, and(rshift(fc, 2), 3), and(rshift(fc, 4), 15),
                       le16(d), B[d + 2], B[d + 3], B[d + 4], le16(d + 5), le16(d + 12),
                       B[d + 14], and(B[d + 15], 0x1f), rshift(B[d + 15], 5), le32(d + 16),
                       le32(d + 24), le32(d + 28), B[d + 32], B[d + 33], B[d + 34], B[d + 35],
                       fc, mac(f + 4), mac(f + 10), mac(f + 16) > MPDU
            } else {
                printf "rx %d ts %s mark %s cmd 0x%02x grp 0x%02x seq 0x%04x len %d bytes %s\n",
                       ++nn, ts, lastmark, cmd, grp, le16(6), and(le32(0), 0x3fff),
                       hexrange(8, NB - 8) > NN
            }
            next
        }
        END {
            printf "native rx: mpdu %d other %d without-rxbuf %d\n", nm, nn, nofield
            if (nm == 0 && nn == 0) {
                print NOTE > MPDU
                print "# no native RX notifications: CONFIG_IWLWIFI_DEVICE_TRACING is unavailable; use iwl-notif.txt and iwl-rxdesc.txt" > NN
            }
        }' NOTE="$NOTE" "$fields" | tee -a "$out/iwl-extract-summary.txt"
    else
        echo "no fields file ($fields); RX descriptors not decoded" |
            tee -a "$out/iwl-extract-summary.txt"
        echo "$NOTE" > "$out/iwl-rx-mpdu.txt"
    fi
}
# cmp-8a: no text result should silently remain zero bytes.  Known optional
# sources get specific notes above; this is a last-resort audit for any future
# text artifact that was created but received no records.
audit_text_outputs()
{
    local f
    local n=0
    for f in "$OUT_DIR"/*.txt; do
        [ -e "$f" ] || continue
        if [ ! -s "$f" ]; then
            printf '# no records were produced for this optional artifact; see iwl-probe-info.txt and iwl-extract-summary.txt\n' > "$f"
            echo "zero-byte text artifact annotated: $(basename "$f")" | tee -a "$INFO"
            n=$((n + 1))
        fi
    done
    echo "zero-byte text artifact audit: annotated $n file(s)" | tee -a "$INFO"
}
# --------------------------------------------------------------------------
# capture
# --------------------------------------------------------------------------
capture()
{
    OUT_DIR="${1:-$PWD}"
    RAW="$OUT_DIR/iwl-w32.txt"
    INFO="$OUT_DIR/iwl-probe-info.txt"
    local fn
    local W32_FN=""
    local PRPH_FN=""
    local MEM_FN=""
    local CMD_FN=""
    local TX_FN=""
    local NOTIF_FN=""
    local BA_FN=""
    local STAT_FN=""
    local RXF_FN=""
    local RXD_FN=""
    local RXE_FN=""
    local RXPKT_FN=""
    local RXPKR_FN=""
    local HARGS=""
    local OFFS=""
    local SKBO=""
    local i
    local PARGS
    local TARGS
    local FARGS
    local NARGS
    local RARGS
    local SKB_LEN
    local SKB_DATA
    local SKB_CB=""
    local DBG
    local KO
    local missing=""
    trap cleanup EXIT INT TERM
    # cmp-5 environment names
    if [ -z "${OPEN_SSID:-}" ] && [ -n "${ASSOC_SSID:-}" ]; then
        OPEN_SSID="$ASSOC_SSID"
    fi
    if [ -z "${OPEN_FREQ:-}" ] && [ -n "${ASSOC_FREQ:-}" ]; then
        OPEN_FREQ="$ASSOC_FREQ"
    fi
    [ "$(id -u)" -eq 0 ] ||
        die "run as root (sudo)"
    [ "$(uname -m)" = "x86_64" ] ||
        die "register argument mapping assumes x86_64"
    if [ ! -e "$T/kprobe_events" ]; then
        if [ -e /sys/kernel/debug/tracing/kprobe_events ]; then
            T=/sys/kernel/debug/tracing
        else
            mount -t tracefs nodev /sys/kernel/tracing ||
                die "cannot mount tracefs"
            [ -e "$T/kprobe_events" ] ||
                die "kernel lacks CONFIG_KPROBE_EVENTS"
        fi
    fi
    mkdir -p "$OUT_DIR" ||
        die "cannot create $OUT_DIR"
    : > "$INFO"
    modprobe iwlwifi ${IWL_DEBUG:+debug=$IWL_DEBUG} ||
        die "modprobe iwlwifi failed"
    sleep 3
    for fn in \
        iwl_trans_pcie_write32 \
        iwl_write32
    do
        if has_fn "$fn"; then
            W32_FN="$fn"
            break
        fi
    done
    for fn in \
        iwl_trans_pcie_write_prph \
        iwl_write_prph_no_grab
    do
        if has_fn "$fn"; then
            PRPH_FN="$fn"
            break
        fi
    done
    if has_fn iwl_trans_pcie_write_mem; then
        MEM_FN=iwl_trans_pcie_write_mem
    fi
    for fn in \
        iwl_trans_send_cmd \
        iwl_trans_pcie_send_hcmd \
        iwl_pcie_enqueue_hcmd
    do
        if has_fn "$fn"; then
            CMD_FN="$fn"
            break
        fi
    done
    if has_fn iwl_trans_pcie_tx; then
        TX_FN=iwl_trans_pcie_tx
    fi
    # cmp-7: (notif_wait, pkt): every response/notification but RX MPDUs.
    if [ "${NOTIF:-1}" = "1" ]; then
        if has_fn iwl_notification_wait_notify; then
            NOTIF_FN=iwl_notification_wait_notify
        fi
        # (mvm, pkt): statistics only; used when the general one is absent
        if [ -z "$NOTIF_FN" ] && has_fn iwl_mvm_handle_rx_statistics; then
            STAT_FN=iwl_mvm_handle_rx_statistics
        fi
        # cmp-8e: BA notifications and TX responses without the notif_wait
        # hook: (mvm, rxb, pkt) dispatcher every non-MPDU notification passes.
        if [ -z "$NOTIF_FN" ] && [ "${BA_PROBE:-1}" = "1" ] &&
            has_fn iwl_mvm_rx_common; then
            BA_FN=iwl_mvm_rx_common
        fi
    fi
    # cmp-7: (hw, pubsta, skb, napi): frames iwlmvm hands to mac80211.
    if [ "${RXFRAME:-1}" = "1" ] && has_fn ieee80211_rx_napi; then
        RXF_FN=ieee80211_rx_napi
    fi
    # cmp-8: RX descriptor path, named iwlmvm functions only.
    if [ "${RXD:-1}" = "1" ]; then
        if has_fn iwl_mvm_rx_fill_status; then
            RXD_FN=iwl_mvm_rx_fill_status
        fi
        if has_fn iwl_mvm_rx_mpdu_mq; then
            RXE_FN=iwl_mvm_rx_mpdu_mq
        fi
        if has_fn iwl_mvm_rx_mq; then
            RXPKT_FN=iwl_mvm_rx_mq
        fi
        if has_fn iwl_mvm_rx_mq_rss; then
            RXPKR_FN=iwl_mvm_rx_mq_rss
        fi
    fi
    {
        echo "script revision: $SCRIPT_REV"
        echo "kernel: $(uname -r)"
        echo "w32 probe:   ${W32_FN:-<none>}"
        echo "prph probe:  ${PRPH_FN:-<none>}"
        echo "mem probe:   ${MEM_FN:-<none>}"
        echo "cmd probe:   ${CMD_FN:-<none>}"
        echo "tx probe:    ${TX_FN:-<none>}"
        echo "notif probe: ${NOTIF_FN:-${STAT_FN:-<none>}}"
        echo "ba probe:    ${BA_FN:-<none>}"
        echo "rxf probe:   ${RXF_FN:-<none>}"
        echo "iwlwifi debug mask: $(cat /sys/module/iwlwifi/parameters/debug 2>&1)"
        echo "BA-related symbols in available_filter_functions:"
        for fn in iwl_notification_wait_notify iwl_mvm_rx_common \
            iwl_mvm_rx_ba_notif iwl_mvm_rx_tx_cmd iwl_mvm_tx_reclaim \
            iwl_mvm_rx_tx_cmd_agg iwl_mvm_rx_tx_cmd_agg_dbg \
            iwl_mvm_rx_tx_cmd_single iwl_mvm_rs_tx_status \
            iwl_mvm_sta_tx_agg_oper iwl_mvm_sta_tx_agg_start
        do
            if has_fn "$fn"; then
                echo "  $fn: present"
            else
                echo "  $fn: absent"
            fi
        done
    } >> "$INFO"
    cat "$INFO"
    [ -n "$W32_FN" ] ||
        die "no probe-able write32 function"
    [ -n "$CMD_FN" ] ||
        die "no probe-able host-command function"
    # Tool preflight.
    command -v iw >/dev/null ||
        missing="$missing iw"
    command -v gawk >/dev/null ||
        missing="$missing gawk"
    if [ -n "${WPA_SSID:-}" ]; then
        command -v wpa_supplicant >/dev/null ||
            missing="$missing wpa_supplicant"
        command -v wpa_passphrase >/dev/null ||
            missing="$missing wpa_passphrase"
    fi
    if [ "${TRAFFIC:-1}" = "1" ]; then
        command -v ping >/dev/null ||
            missing="$missing ping"
        if [ -z "${DHCP_CMD:-}" ]; then
            command -v dhcpcd >/dev/null ||
                command -v dhclient >/dev/null ||
                missing="$missing dhcpcd/dhclient"
        fi
        if [ "${PCAP:-1}" = "1" ]; then
            command -v tcpdump >/dev/null ||
                missing="$missing tcpdump"
        fi
    fi
    if [ -n "$missing" ]; then
        echo "preflight missing:$missing" |
            tee -a "$INFO"
        [ "${ALLOW_MISSING:-0}" = "1" ] ||
            die "install them (zypper in iw wpa_supplicant tcpdump dhcpcd gawk) or ALLOW_MISSING=1"
    fi
    # Command / skb offsets.
    if [ -n "${CMD_OFFSETS:-}" ]; then
        OFFS="$CMD_OFFSETS"
    else
        command -v pahole >/dev/null ||
            die "pahole not installed (zypper in dwarves) or set CMD_OFFSETS"
        DBG=$(
            find \
                /usr/lib/debug/lib/modules/"$(uname -r)" \
                -name 'iwlwifi.ko*.debug' \
                -print \
                -quit \
                2>>"$INFO"
        )
        echo "debuginfo file: ${DBG:-<none>}" |
            tee -a "$INFO"
        if [ -n "$DBG" ]; then
            OFFS=$(offsets_from_pahole -F dwarf "$DBG")
        fi
        # Module BTF (the kernel's own type info; no debuginfo package needed).
        if [ -z "$OFFS" ] && [ -r /sys/kernel/btf/iwlwifi ]; then
            OFFS=$(offsets_from_pahole --btf_base /sys/kernel/btf/vmlinux \
                /sys/kernel/btf/iwlwifi)
            if [ -n "$OFFS" ]; then
                echo "cmd offsets from module BTF" | tee -a "$INFO"
            fi
        fi
        if [ -z "$OFFS" ]; then
            KO=$(modinfo -n iwlwifi)
            case "$KO" in
                *.zst)
                    zstd -dcf "$KO" > "$OUT_DIR/iwlwifi.ko" &&
                        KO="$OUT_DIR/iwlwifi.ko"
                    ;;
                *.xz)
                    xz -dcf "$KO" > "$OUT_DIR/iwlwifi.ko" &&
                        KO="$OUT_DIR/iwlwifi.ko"
                    ;;
                *.gz)
                    gzip -dcf "$KO" > "$OUT_DIR/iwlwifi.ko" &&
                        KO="$OUT_DIR/iwlwifi.ko"
                    ;;
            esac
            OFFS=$(offsets_from_pahole -F dwarf "$KO")
        fi
        [ -n "$OFFS" ] ||
            die "no DWARF for iwlwifi; rerun with CMD_OFFSETS=\"id flags len\""
    fi
    echo "cmd offsets: $OFFS" |
        tee -a "$INFO"
    set -- $OFFS
    if [ -n "$TX_FN" ] || [ -n "$RXF_FN" ]; then
        if [ -n "${SKB_OFFSETS:-}" ]; then
            SKBO="$SKB_OFFSETS"
        elif command -v pahole >/dev/null; then
            SKBO=$(skb_offsets)
        fi
        if [ -n "$SKBO" ]; then
            echo "sk_buff len/data/cb: $SKBO" |
                tee -a "$INFO"
        else
            echo "WARNING: sk_buff offsets unavailable; TX and RX frames not captured" |
                tee -a "$INFO"
            TX_FN=""
            RXF_FN=""
        fi
    fi
    snapshot_static
    dump_structs
    modprobe -r iwlmvm iwlwifi ||
        die "cannot unload iwlmvm/iwlwifi (stop NetworkManager and wpa_supplicant first: systemctl stop NetworkManager wpa_supplicant)"
    echo 0 > "$T/tracing_on"
    echo > "$T/trace"
    echo "${BUF_KB:-65536}" > "$T/buffer_size_kb" || {
        echo "WARNING: BUF_KB=${BUF_KB:-65536} rejected (per-CPU size; not enough memory?); using 65536" |
            tee -a "$INFO"
        echo 65536 > "$T/buffer_size_kb" ||
            die "cannot set trace buffer size"
    }
    cleanup
    trap cleanup EXIT INT TERM
    try_probe \
        "p:$GROUP/w32 iwlwifi:$W32_FN ofs=%si:x32 val=%dx:x32" ||
        die "w32 probe rejected"
    if [ -n "$PRPH_FN" ]; then
        try_probe \
            "p:$GROUP/prph iwlwifi:$PRPH_FN addr=%si:x32 val=%dx:x32"
    fi
    if [ -n "$MEM_FN" ]; then
        try_probe \
            "p:$GROUP/mem iwlwifi:$MEM_FN addr=%si:x32 dwords=%cx:u32 v0=+0(%dx):x32"
    fi
    PARGS=""
    for i in $(seq 0 $(( ${PAYLOAD_CHUNKS:-8} - 1 ))); do
        PARGS="$PARGS p$i=+$((i * 224))(+0(%si)):x32[56]"
    done
    try_probe \
        "p:$GROUP/cmd iwlwifi:$CMD_FN id=+$1(%si):x32 flags=+$2(%si):x32 len=+$3(%si):u16 d0=+0(+0(%si)):x32 d1=+4(+0(%si)):x32$PARGS" ||
    try_probe \
        "p:$GROUP/cmd iwlwifi:$CMD_FN id=+$1(%si):x32 flags=+$2(%si):x32 len=+$3(%si):u16 d0=+0(+0(%si)):x32 d1=+4(+0(%si)):x32" ||
        die "cmd probe rejected with offsets $OFFS"
    if [ -n "$SKBO" ]; then
        set -- $SKBO
        SKB_LEN="$1"
        SKB_DATA="$2"
        SKB_CB="${3:-}"
    fi
    if [ -n "$TX_FN" ]; then
        TARGS=""
        for i in $(seq 0 $(( ${TX_PAYLOAD_CHUNKS:-1} - 1 ))); do
            TARGS="$TARGS t$i=+$((4 + i * 224))(%dx):x32[56]"
        done
        FARGS=""
        for i in $(seq 0 $(( ${TX_FRAME_CHUNKS:-2} - 1 ))); do
            FARGS="$FARGS f$i=+$((i * 224))(+$SKB_DATA(%si)):x32[56]"
        done
        try_probe \
            "p:$GROUP/tx iwlwifi:$TX_FN txq=%cx:s32 cmd=+0(%dx):u8 grp=+1(%dx):u8 seq=+2(%dx):u16 skblen=+$SKB_LEN(%si):u32$TARGS$FARGS" ||
            echo "WARNING: tx probe rejected; TX frames not captured" |
                tee -a "$INFO"
    fi
    # cmp-7: struct iwl_rx_packet { le32 len_n_flags; iwl_cmd_header hdr
    # (u8 cmd, u8 group_id, le16 sequence); u8 data[] } -> payload at +8.
    NARGS=""
    for i in $(seq 0 $(( ${NOTIF_CHUNKS:-5} - 1 ))); do
        NARGS="$NARGS n$i=+$((8 + i * 224))(%si):x32[56]"
    done
    if [ -n "$NOTIF_FN" ]; then
        try_probe \
            "p:$GROUP/notif iwlwifi:$NOTIF_FN lnf=+0(%si):x32 cmd=+4(%si):x8 grp=+5(%si):x8 seq=+6(%si):x16$NARGS" ||
            echo "WARNING: notif probe rejected; notifications not captured" |
                tee -a "$INFO"
    elif [ -n "$STAT_FN" ]; then
        try_probe \
            "p:$GROUP/stat iwlmvm:$STAT_FN lnf=+0(%si):x32 cmd=+4(%si):x8 grp=+5(%si):x8 seq=+6(%si):x16$NARGS" ||
            echo "WARNING: stat probe rejected; statistics not captured" |
                tee -a "$INFO"
    else
        echo "WARNING: no notification probe target; statistics only via native fields" |
            tee -a "$INFO"
    fi
    # cmp-8e: BA notifications (0xc5) and optionally TX responses (0x1c) as
    # "notif" events (the name the BA decoders read).  pkt is the third
    # argument of iwl_mvm_rx_common; its register comes from the prototype in
    # the kernel source when that is installed.  The event filter keeps
    # everything else out; if the filter cannot be set the probe is removed
    # again rather than recording every notification.
    if [ -n "$BA_FN" ]; then
        BAPR=$(ba_pkt_reg)
        BAREG="${BAPR%% *}"
        BAARGS=""
        for i in $(seq 0 $(( (${BA_WORDS:-32} + 55) / 56 - 1 ))); do
            BAW=$(( ${BA_WORDS:-32} - i * 56 ))
            [ "$BAW" -gt 56 ] && BAW=56
            BAARGS="$BAARGS n$i=+$((8 + i * 224))($BAREG):x32[$BAW]"
        done
        BAFILT="cmd == 197 && grp == 0"
        if [ "${BA_TXRESP:-0}" = "1" ]; then
            BAFILT="grp == 0 && (cmd == 197 || cmd == 28)"
        fi
        if try_probe \
            "p:$GROUP/notif iwlmvm:$BA_FN lnf=+0($BAREG):x32 cmd=+4($BAREG):x8 grp=+5($BAREG):x8 seq=+6($BAREG):x16$BAARGS"
        then
            if echo "$BAFILT" > "$T/events/$GROUP/notif/filter"; then
                echo "ba probe: $BA_FN pkt in $BAREG (${BAPR#* }), filter '$BAFILT', ${BA_WORDS:-32} words" |
                    tee -a "$INFO"
            else
                echo "WARNING: cannot set filter '$BAFILT' on the BA probe; probe removed" |
                    tee -a "$INFO"
                echo "-:$GROUP/notif" >> "$T/kprobe_events"
            fi
        else
            echo "WARNING: BA probe rejected; BA notifications not captured" |
                tee -a "$INFO"
        fi
    fi
    if [ -n "$RXF_FN" ]; then
        RARGS=""
        for i in $(seq 0 $(( ${RXFRAME_CHUNKS:-1} - 1 ))); do
            RARGS="$RARGS f$i=+$((i * 224))(+$SKB_DATA(%dx)):x32[56]"
        done
        if [ -n "$SKB_CB" ]; then
            RARGS="$RARGS cb=+$SKB_CB(%dx):x32[12]"
        fi
        try_probe \
            "p:$GROUP/rxf mac80211:$RXF_FN sta=%si:x64 skblen=+$SKB_LEN(%dx):u32$RARGS" ||
            echo "WARNING: rxf probe rejected; RX frames not captured" |
                tee -a "$INFO"
    fi
    # cmp-8: x86-64 argument registers at function entry: %di %si %dx %cx
    # %r8 %r9.  iwl_mvm_rx_fill_status(mvm, desc, hdr, skb, phy_data, queue):
    # desc = %si, hdr = %dx, phy_data = %r8, queue = %r9 (NULL desc and hdr on
    # the monitor no-data path, recorded as fault).  The other probes take
    # rxb = %dx, a struct iwl_rx_cmd_buffer { page, offset, ... }.
    for i in $(seq 0 $(( ${RXD_HDR_CHUNKS:-1} - 1 ))); do
        HARGS="$HARGS h$i=+$((i * 224))(%dx):x32[56]"
    done
    if [ -n "$RXD_FN" ]; then
        try_probe \
            "p:$GROUP/rxd iwlmvm:$RXD_FN q=%r9:s32 d0=+0(%si):x32[12] ph0=+0(%r8):x32[12]$HARGS" ||
            echo "WARNING: rxd probe rejected; RX descriptors not captured" |
                tee -a "$INFO"
    fi
    if [ -n "$RXE_FN" ]; then
        try_probe \
            "p:$GROUP/rxe iwlmvm:$RXE_FN rxb=%dx:x64 off=+8(%dx):s32 queue=%cx:s32" ||
            echo "WARNING: rxe probe rejected" |
                tee -a "$INFO"
    fi
    if [ -n "$RXPKT_FN" ]; then
        try_probe \
            "p:$GROUP/rxpkt iwlmvm:$RXPKT_FN pg=+0(%dx):x64 off=+8(%dx):s32" ||
            echo "WARNING: rxpkt probe rejected" |
                tee -a "$INFO"
    fi
    if [ -n "$RXPKR_FN" ]; then
        try_probe \
            "p:$GROUP/rxpkr iwlmvm:$RXPKR_FN pg=+0(%dx):x64 off=+8(%dx):s32 queue=%cx:s32" ||
            echo "WARNING: rxpkr probe rejected" |
                tee -a "$INFO"
    fi
    echo "rx probes: rxd ${RXD_FN:-none} rxe ${RXE_FN:-none} rxpkt ${RXPKT_FN:-none} rxpkr ${RXPKR_FN:-none}" |
        tee -a "$INFO"
    echo 1 > "$T/events/$GROUP/enable" ||
        die "cannot enable $GROUP events"
    arm_native_modules
    enable_native
    arm_fw_error
    echo 1 > "$T/tracing_on"
    mark "modprobe"
    modprobe iwlwifi ${IWL_DEBUG:+debug=$IWL_DEBUG} ||
        echo "WARNING: modprobe iwlwifi returned an error; trace kept" >&2
    sleep "${INIT_SECONDS:-5}"
    enable_native
    IF="${IFACE:-}"
    for i in $(seq 1 10); do
        [ -n "$IF" ] && break
        if IF=$(find_iface); then
            break
        fi
        sleep 1
    done
    if [ -z "$IF" ]; then
        echo "WARNING: no iwlwifi interface found; runtime load not triggered" |
            tee -a "$INFO"
    else
        echo "interface: $IF" |
            tee -a "$INFO"
        collect_metadata
        if command -v rfkill >/dev/null; then
            rfkill list |
                tee -a "$INFO"
        fi
        mark "linkup $IF"
        ip link set "$IF" up ||
            echo "WARNING: ip link up failed (rfkill/NM?)" |
                tee -a "$INFO"
        sleep "${RT_SECONDS:-8}"
        snapshot_phy
        if [ "${SCAN:-1}" = "1" ] &&
           command -v iw >/dev/null
        then
            mark "scan $IF"
            iw dev "$IF" scan trigger ||
                echo "WARNING: scan trigger failed" |
                    tee -a "$INFO"
            sleep "${SCAN_SECONDS:-8}"
            iw dev "$IF" scan dump -u \
                > "$OUT_DIR/iw-scan-dump.txt" 2>&1
        fi
        if [ -n "${OPEN_SSID:-}" ]; then
            open_exercise "$IF"
        fi
        if [ -n "${WPA_SSID:-}" ] &&
           [ -n "${WPA_PSK:-}" ]
        then
            wpa_exercise "$IF"
        fi
        if [ "${PM:-0}" = "1" ]; then
            pm_exercise "$IF"
        fi
        if [ "${SUSPEND:-0}" = "1" ]; then
            suspend_exercise
        fi
        mark "end"
    fi
    echo 0 > "$T/tracing_on"
    cat "$T/trace" > "$RAW"
    dmesg > "$OUT_DIR/dmesg-full.txt" 2>&1
    collect_debugfs
    stop_fw_error
    render_fields
    echo "lost events (per CPU):" |
        tee -a "$INFO"
    grep -H . "$T"/per_cpu/cpu*/stats |
        grep -E 'overrun|dropped' |
        grep -v ' 0$' |
        tee -a "$INFO" || true
    echo "kprobe events captured: $(grep -cE ' (w32|prph|mem|cmd|tx|notif|stat|rxf|rxd|rxe|rxpkt|rxpkr): ' "$RAW")" |
        tee -a "$INFO"
    echo "native rx/irq/hcmd/tx events: $(grep -cE 'iwlwifi_dev_(rx|irq|hcmd|tx):' "$RAW")" |
        tee -a "$INFO"
    grep ' cmd: ' "$RAW" \
        > "$OUT_DIR/iwl-cmd-payloads.txt" || true
    grep ' tx: ' "$RAW" \
        > "$OUT_DIR/iwl-tx-payloads.txt" || true
    split_native "$RAW" "$OUT_DIR"
    ctx final
    dump_src
    extract_cmp7 "$RAW" "$OUT_DIR" ||
        echo "WARNING: cmp-7 extract failed" |
            tee -a "$INFO"
    ba_decode "$OUT_DIR" ||
        echo "WARNING: BA notification decode failed" |
            tee -a "$INFO"
    # ba-1: block-ack decode (iwl-ba.txt, iwl-agg-txresp.txt, iwl-tx-seq.txt,
    # iwl-ba-summary.txt); the decoder sits next to this script.
    if [ -x "$(dirname "$0")/iwl-ba-extract.sh" ]; then
        "$(dirname "$0")/iwl-ba-extract.sh" "$RAW" "$OUT_DIR" ||
            echo "WARNING: BA extract failed" |
                tee -a "$INFO"
    else
        echo "NOTE: iwl-ba-extract.sh not found next to $0; run it on $RAW later" |
            tee -a "$INFO"
    fi
    # Fold register/command/tx stream into OS/2-comparable tables via cmp-5.
    if find_legacy >/dev/null; then
        delegate process "$RAW" "$OUT_DIR" ||
            echo "WARNING: legacy process failed" |
                tee -a "$INFO"
    else
        echo "NOTE: cmp-5 not found; raw trace + native extracts are in $OUT_DIR." |
            tee -a "$INFO"
        echo "      Fold later: IWL_LEGACY=... ./iwl-capture.sh process $RAW $OUT_DIR" |
            tee -a "$INFO"
    fi
    audit_text_outputs
    echo "command payload lines: $(wc -l < "$OUT_DIR/iwl-cmd-payloads.txt")" |
        tee -a "$INFO"
    echo "tx payload lines: $(wc -l < "$OUT_DIR/iwl-tx-payloads.txt")" |
        tee -a "$INFO"
    echo "capture complete -> $OUT_DIR"
}
# cmp-8e: register holding "struct iwl_rx_packet *pkt" at entry of
# iwl_mvm_rx_common (x86-64 argument order %di %si %dx %cx %r8 %r9), taken
# from the prototype in the kernel source.  Prints "REG verified", or
# "%dx assumed" when the source is not installed or the prototype has no
# iwl_rx_packet parameter.
ba_pkt_reg()
{
    local d="${IWL_SRC:-/usr/src/linux/drivers/net/wireless/intel/iwlwifi}"
    local r
    r=$(awk '
        /^(static )?(inline )?void iwl_mvm_rx_common\(/ { p = 1 }
        p { s = s $0 }
        p && /\)/ { exit }
        END {
            sub(/^[^(]*\(/, "", s)
            sub(/\).*$/, "", s)
            n = split(s, a, ",")
            split("%di %si %dx %cx %r8 %r9", r, " ")
            for (i = 1; i <= n; i++)
                if (a[i] ~ /iwl_rx_packet/) {
                    print r[i]
                    exit
                }
        }' "$d/mvm/ops.c" 2>/dev/null)
    if [ -n "$r" ]; then
        echo "$r verified"
    else
        echo "%dx assumed"
    fi
}
# cmp-8f: decode the BA notifications (cmd 0xc5, group 0) in iwl-notif.txt.
# The 9560 (old TX API) sends the 28-byte struct iwl_mvm_ba_notif, not the
# compressed form: +0 u8 sta_addr[6], +6 le16 reserved, +8 u8 sta_id, +9 u8 tid,
# +10 le16 seq_ctl (SN = seq_ctl >> 4), +12 le64 bitmap (bit n = SN+n acked),
# +20 le16 scd_flow (TX queue), +22 le16 scd_ssn, +24 u8 txed, +25 u8 txed_2_done,
# +26 le16 reserved1.  Checked against the first 20 notifications of the L1 and
# L3 captures: sta_addr = BSSID, scd_flow = 10, popcount(bitmap) = txed_2_done,
# scd_ssn = SN + bitmap span.  Notifications of any other length are counted,
# not decoded.  Re-run on a finished capture with: iwl-capture.sh badecode DIR
ba_decode()
{
    local out="$1"
    local n
    n=$(grep -c ' cmd 0xc5 grp 0x00 ' "$out/iwl-notif.txt" 2>/dev/null)
    if [ "${n:-0}" -eq 0 ]; then
        echo "BA decode: no BA notifications (cmd 0xc5) in iwl-notif.txt" |
            tee -a "$INFO"
        return 0
    fi
    grep ' cmd 0xc5 grp 0x00 ' "$out/iwl-notif.txt" |
        awk -v OUT="$out" '
        function h(o, w, i, v) {
            v = 0
            for (i = w - 1; i >= 0; i--)
                v = v * 256 + strtonum("0x" substr(X, (o + i) * 2 + 1, 2))
            return v
        }
        function pop(o, i, b, k, c) {
            c = 0
            for (i = 0; i < 8; i++) {
                b = h(o + i, 1)
                for (k = 0; k < 8; k++)
                    if (and(rshift(b, k), 1))
                        c++
            }
            return c
        }
        function span(o, i, k, b, r) {
            r = 0
            for (i = 0; i < 8; i++) {
                b = h(o + i, 1)
                for (k = 0; k < 8; k++)
                    if (and(rshift(b, k), 1))
                        r = i * 8 + k + 1
            }
            return r
        }
        function hex64(o, i, s) {
            s = ""
            for (i = 7; i >= 0; i--)
                s = s substr(X, (o + i) * 2 + 1, 2)
            return s
        }
        BEGIN {
            T = OUT "/iwl-ba-notif.txt"
            S = OUT "/iwl-ba-notif-summary.txt"
            print "# ts mark sta tid sn bitmap txq ssn txed done span" > T
            PROCINFO["sorted_in"] = "@ind_str_asc"
        }
        {
            ts = ""
            mk = ""
            X = ""
            len = -1
            for (i = 1; i <= NF; i++) {
                if ($i == "ts") ts = $(i + 1)
                if ($i == "mark") mk = $(i + 1)
                if ($i == "len") len = $(i + 1)
                if ($i == "bytes") X = $(i + 1)
            }
            if (len != 28 || length(X) < 56) {
                other[len]++
                next
            }
            nn++
            sn = int(h(10, 2) / 16)
            txed = h(24, 1)
            done = h(25, 1)
            ssn = h(22, 2)
            sp = span(12)
            printf "%s %s sta=%d tid=%d sn=%d bitmap=0x%s txq=%d ssn=%d txed=%d done=%d span=%d\n",
                ts, mk, h(8, 1), h(9, 1), sn, hex64(12), h(20, 2), ssn, txed, done, sp > T
            if (done > txed)
                bad++
            if (pop(12) != done)
                badpop++
            if (((ssn - sn - sp) % 256 + 256) % 256 != 0)
                badssn++
            ov[1] = (((ssn - sn - sp) % 256) + 256) % 256
            ov[2] = (((ssn - sn - txed) % 256) + 256) % 256
            for (kd = 1; kd <= 2; kd++) {
                offs[mk " ssn-sn-" (kd == 1 ? "span" : "txed") "=" ov[kd]]++
                if (!((mk, kd) in ol) || ov[kd] != ol[mk, kd])
                    if (++nch[mk, kd] <= 8)
                        chg[mk, kd, nch[mk, kd]] = sprintf("%s: line %d notif %s ts %s: %s %s -> %d (sn %d ssn %d txed %d done %d span %d)",
                            mk, nn + 1, $2, ts, kd == 1 ? "ssn-sn-span" : "ssn-sn-txed",
                            ((mk, kd) in ol) ? ol[mk, kd] : "start",
                            ov[kd], sn, ssn, txed, done, sp)
                ol[mk, kd] = ov[kd]
            }
            n[mk]++
            tx[mk] += txed
            dn[mk] += done
            if (done == 0 && txed > 0)
                lost[mk]++
            else if (done < txed)
                part[mk]++
            if (!(mk in t0) || ts + 0 < t0[mk])
                t0[mk] = ts + 0
            if (ts + 0 > t1[mk])
                t1[mk] = ts + 0
            hist[txed]++
            if (txed > mx)
                mx = txed
            q[h(20, 2)]++
            td[h(9, 1)]++
            st[h(8, 1)]++
        }
        END {
            print "# BA notifications decoded from iwl-notif.txt (struct iwl_mvm_ba_notif, 28 bytes; see ba_decode in iwl-capture.sh)" > S
            printf "notifications decoded %d; other lengths:", nn > S
            no = 0
            for (l in other) {
                printf " len %s x%d", l, other[l] > S
                no++
            }
            if (!no)
                printf " none" > S
            printf "\n" > S
            printf "inconsistent: done>txed %d, popcount(bitmap)!=done %d, ssn!=sn+span %d\n", bad, badpop, badssn > S
            print "per mark: BAs, MPDUs sent (txed), acked (done), mean MPDUs per BA, ack ratio, all-lost BAs, partial BAs, BA/s, MPDU/s" > S
            for (k in n) {
                d = t1[k] - t0[k]
                printf "  %-36s %7d %9d %9d %6.2f %6.4f %6d %6d", k, n[k], tx[k], dn[k],
                    tx[k] / n[k], tx[k] ? dn[k] / tx[k] : 0, lost[k], part[k] > S
                if (d > 0)
                    printf " %8.1f %9.1f\n", n[k] / d, tx[k] / d > S
                else
                    printf "      n/a       n/a\n" > S
            }
            print "txed (MPDUs per BA) histogram:" > S
            for (v = 0; v <= mx; v++)
                if (hist[v])
                    printf "  %3d: %d\n", v, hist[v] > S
            print "TX queue (scd_flow) counts:" > S
            for (v in q)
                printf "  %s: %d\n", v, q[v] > S
            print "TID counts:" > S
            for (v in td)
                printf "  %s: %d\n", v, td[v] > S
            print "sta_id counts:" > S
            for (v in st)
                printf "  %s: %d\n", v, st[v] > S
            print "offset (ssn - sn - span and ssn - sn - txed, mod 256): value counts per mark" > S
            for (k in offs)
                printf "  %s: %d\n", k, offs[k] > S
            print "first changes of each offset, up to 8 per mark (line = row in iwl-ba-notif.txt, notif = record in iwl-notif.txt)" > S
            for (k in n)
                for (kd = 1; kd <= 2; kd++)
                    for (j = 1; j <= nch[k, kd] && j <= 8; j++)
                        print "  " chg[k, kd, j] > S
        }'
    echo "BA decode: $n BA notification lines -> iwl-ba-notif.txt, iwl-ba-notif-summary.txt" |
        tee -a "$INFO"
    sed '/^txed (MPDUs per BA) histogram/q' "$out/iwl-ba-notif-summary.txt" |
        tee -a "$INFO"
}
# cmp-8d: check the NAS hooks before a capture.  Runs over whatever route the
# host has (wired is fine) and needs no driver, trace or root, but run it with
# sudo when the hooks use root's ssh key or credentials.  Uploads
# NAS_CHECK_MB (default 50) of random data with NAS_UP_CMD, downloads it with
# NAS_DOWN_CMD and compares size and sha256.
nascheck()
{
    local mb="${NAS_CHECK_MB:-50}"
    local to="${NAS_TIMEOUT:-300}"
    local src
    local rc
    local want
    local got
    local t0
    local t1
    local p
    local open=""
    [ -n "${NAS_UP_CMD:-}" ] || die "NAS_UP_CMD not set"
    [ -n "${NAS_DOWN_CMD:-}" ] || die "NAS_DOWN_CMD not set"
    if [ -n "${NAS_HOST:-}" ]; then
        echo "route to $NAS_HOST: $(ip -4 route get "$NAS_HOST" 2>&1 | head -n 1)"
        for p in ${NAS_PORTS:-21 22 80 139 443 445 548 873 2049 5000 5001 5005 5006 8080 8443}; do
            if timeout 1 bash -c "exec 3<>/dev/tcp/$NAS_HOST/$p" 2>&-; then
                open="$open $p"
            fi
        done
        echo "open TCP ports on $NAS_HOST:${open:- none of ${NAS_PORTS:-the default list}}"
    fi
    src=$(mktemp "${TMPDIR:-/var/tmp}/nascheck.XXXXXX")
    dd if=/dev/urandom of="$src" bs=1M count="$mb" status=none ||
        die "cannot create $mb MB test file"
    want=$(sha256sum < "$src" | cut -d' ' -f1)
    export NAS_SRC="$src"
    t0=$(date +%s.%N)
    timeout "$to" bash -c "$NAS_UP_CMD"
    rc=$?
    t1=$(date +%s.%N)
    if [ "$rc" -ne 0 ]; then
        rm -f "$src"
        die "upload failed (exit $rc); fix NAS_UP_CMD before a capture"
    fi
    echo "upload: $(awk -v b="$((mb * 1048576))" -v a="$t0" -v c="$t1" 'BEGIN { d = c - a; if (d <= 0) d = 0.001; printf "%.1f Mbit/s in %.1f s", b * 8 / d / 1e6, d }')"
    t0=$(date +%s.%N)
    got=$(timeout "$to" bash -c "$NAS_DOWN_CMD" | tee >(wc -c > "$src.bytes") |
        sha256sum | cut -d' ' -f1)
    t1=$(date +%s.%N)
    sleep 1
    echo "download: $(cat "$src.bytes") bytes (want $((mb * 1048576))), $(awk -v b="$(cat "$src.bytes")" -v a="$t0" -v c="$t1" 'BEGIN { d = c - a; if (d <= 0) d = 0.001; printf "%.1f Mbit/s in %.1f s", b * 8 / d / 1e6, d }')"
    rm -f "$src" "$src.bytes"
    if [ "$got" = "$want" ]; then
        echo "nascheck PASS: round trip matches"
    else
        die "nascheck FAIL: downloaded data differs (download command failed, status text on stdout, or wrong remote file)"
    fi
}
echo "iwl-capture.sh revision $SCRIPT_REV"
case "${1:-capture}" in
    badecode)
        [ $# -ge 2 ] || die "usage: $0 badecode OUTDIR"
        [ -f "$2/iwl-notif.txt" ] || die "$2/iwl-notif.txt not found"
        INFO="$2/iwl-probe-info.txt"
        ba_decode "$2"
        ;;
    nascheck)
        nascheck
        ;;
    capture)
        shift || true
        capture "${1:-$PWD}"
        ;;
    process)
        [ $# -ge 3 ] ||
            die "usage: $0 process RAW_TRACE outdir"
        delegate process "$2" "$3"
        ;;
    compare)
        [ $# -ge 3 ] ||
            die "usage: $0 compare WRND32_LOG outdir [load]"
        delegate compare "$2" "$3" "${4:-}"
        ;;
    extract)
        [ $# -ge 3 ] ||
            die "usage: $0 extract RAW_TRACE outdir [FIELDS_FILE]"
        extract_cmp7 "$2" "$3" "${4:-}"
        ;;
    *)
        capture "$1"
        ;;
esac
