#!/bin/bash
# ============================================
# collect-telemetry.sh — real host telemetry
# ============================================
# Dipanggil oleh Wazuh logcollector melalui <localfile> dengan
# <log_format>command</log_format> pada interval tertentu.
# Output satu baris per entri agar cocok dengan decoder kustom:
#   linux-process         : PROC pid=... ppid=... user=... comm=... args="..."
#   outbound-established  : OUTBOUND user=... srcip=... srcport=... dstip=...
#                           dstport=... state=ESTABLISHED pid=... comm=...
#
# Penggunaan: collect-telemetry.sh processes | outbound

set -u

mode="${1:-}"

case "$mode" in
    processes)
        command -v ps >/dev/null 2>&1 || exit 0
        ps -eo pid=,ppid=,user=,comm=,args= --no-headers 2>/dev/null | \
        while read -r pid ppid user comm args; do
            [ -n "${pid:-}" ] || continue
            # Kutipan ganda dalam args dipecah agar tidak merusak args="..." decoder
            args="${args//\"/ }"
            printf 'PROC pid=%s ppid=%s user=%s comm=%s args="%s"\n' \
                "$pid" "$ppid" "$user" "$comm" "$args"
        done
        ;;

    outbound)
        command -v ss >/dev/null 2>&1 || exit 0
        re_pid='pid=([0-9]+)'
        re_comm='\(\("([^"]+)"'
        ss -tnH state established 2>/dev/null | \
        while read -r _recv _send local peer rest; do
            [ -n "${local:-}" ] && [ -n "${peer:-}" ] || continue

            local_ip="${local%:*}"
            local_port="${local##*:}"
            dst_ip="${peer%:*}"
            dst_port="${peer##*:}"
            # IPv6 / IPv4-mapped memakai tanda kurung siku: [::1]:443
            local_ip="${local_ip#[}"
            local_ip="${local_ip%]}"
            dst_ip="${dst_ip#[}"
            dst_ip="${dst_ip%]}"

            pid="0"
            comm="unknown"
            if [[ "${rest:-}" =~ $re_pid ]]; then
                pid="${BASH_REMATCH[1]}"
            fi
            if [[ "${rest:-}" =~ $re_comm ]]; then
                comm="${BASH_REMATCH[1]}"
            fi
            user="unknown"
            if [ "$pid" != "0" ] && command -v ps >/dev/null 2>&1; then
                user="$(ps -o user= -p "$pid" 2>/dev/null | head -n 1 | tr -d '[:space:]')"
                [ -n "$user" ] || user="unknown"
            fi

            printf 'OUTBOUND user=%s srcip=%s srcport=%s dstip=%s dstport=%s state=ESTABLISHED pid=%s comm=%s\n' \
                "$user" "$local_ip" "$local_port" "$dst_ip" "$dst_port" "$pid" "$comm"
        done
        ;;

    *)
        echo "usage: $0 {processes|outbound}" >&2
        exit 1
        ;;
esac
