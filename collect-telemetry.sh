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
#   host-artifact          : HOSTART type=... pid=... user=... comm=... path=...
#
# Penggunaan: collect-telemetry.sh {processes|outbound|artifacts}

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

    artifacts)
        # Indikator fileless & masquerading dari /proc dan webroot.
        # Satu baris per artefak, path dibersihkan agar tidak merusak format decoder.
        emit_artifact() {
            local path="$1" kind="$2" pid="$3" user="$4" comm="$5"
            path="${path//[[:space:]]/_}"
            printf 'HOSTART type=%s pid=%s user=%s comm=%s path=%s\n' \
                "$kind" "$pid" "$user" "$comm" "$path"
        }

        legit_comm='^(systemd|sshd|nginx|apache2|cron|rsyslogd|mariadbd|mysqld|init|kworker.*|ksoftirqd.*)$'
        writable_dir='^(/tmp/|/var/tmp/|/dev/shm/|/home/|/www/)'

        for proc_dir in /proc/[0-9]*; do
            [ -d "$proc_dir" ] || continue
            pid="${proc_dir##*/}"
            comm="$(tr -d '\0\n' < "$proc_dir/comm" 2>/dev/null)"
            [ -n "$comm" ] || continue
            user="$(stat -c '%U' "$proc_dir" 2>/dev/null || echo unknown)"
            exe="$(readlink "$proc_dir/exe" 2>/dev/null)"

            # Fileless: binary sudah di-unlink tapi proses tetap jalan
            if [[ "$exe" == *" (deleted)" ]]; then
                emit_artifact "$exe" deleted_exe "$pid" "$user" "$comm"
            fi

            # Fileless: eksekusi dari anonymous memfd / shared memory ber-exe
            maps_entry="$(grep -m1 -E '(memfd:|/dev/shm/).* [r-][w-]x' "$proc_dir/maps" 2>/dev/null)"
            if [ -n "$maps_entry" ]; then
                if [[ "$maps_entry" == *memfd:* ]]; then
                    emit_artifact "memfd" memfd "$pid" "$user" "$comm"
                else
                    emit_artifact "${maps_entry##* }" shm_exec "$pid" "$user" "$comm"
                fi
            fi

            # Masquerading: nama proses legit berjalan dari direktori user/writable
            if [[ "$comm" =~ $legit_comm ]] && [[ "$exe" =~ $writable_dir ]]; then
                emit_artifact "$exe" confusable_name "$pid" "$user" "$comm"
            fi
        done

        # Masquerading: file di webroot dengan ekstensi ganda / tersembunyi / ELF
        for web_file in /home/*/public_html/wp-content/uploads/* \
                        /home/*/public_html/wp-content/uploads/.[!.]* \
                        /home/*/public_html/.*.php; do
            [ -f "$web_file" ] || continue
            base_name="${web_file##*/}"
            case "$base_name" in
                *.php.jpg|*.php.jpeg|*.php.png|*.php.gif|*.php.pdf|\
                *.jpg.php|*.jpeg.php|*.png.php|*.gif.php|*.pdf.php|*.txt.php)
                    emit_artifact "$web_file" double_ext 0 unknown webfile
                    ;;
                .*.php|.*.sh|.*.elf|.*.bin)
                    emit_artifact "$web_file" hidden_exec 0 unknown webfile
                    ;;
            esac
            magic="$(od -An -tx1 -N4 "$web_file" 2>/dev/null | tr -d ' \n')"
            if [ "$magic" = "7f454c46" ]; then
                emit_artifact "$web_file" elf_masquerade 0 unknown webfile
            fi
        done
        ;;

    *)
        echo "usage: $0 {processes|outbound|artifacts}" >&2
        exit 1
        ;;
esac
