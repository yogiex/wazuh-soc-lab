#!/bin/bash
# ============================================
# Fileless & Masquerading Malware Simulation
# ============================================
# Mensimulasikan indikator malware yang tidak meninggalkan binary di disk
# (memfd, /dev/shm, deleted executable, interpreter + base64, LD_PRELOAD)
# dan malware yang menyamar sebagai file/proses legit:
#   - HOSTART -> decoder host-artifact
#   - 100090 / 100094 : fileless artifact & korelasi
#   - 100091–100093   : fileless proses & outbound interpreter
#   - 100100–100101   : masquerading artifact (nama proses & file webroot)
#   - 100102–100105   : masquerading proses, web request & korelasi
# Inventori nyata juga dikumpulkan collect-telemetry.sh artifacts tiap 60 detik.

SCRIPT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
source "$SCRIPT_DIR/orchestrator.conf"
source "$SCRIPT_DIR/inject-common.sh"

ATTACKER_IP="203.0.113.88"
COUNT=$(get_attack_lines)

log_orch "scenario=FILELESS-MASQUERADE attacker=${ATTACKER_IP} targets=${AGENTS_SHARED},${AGENTS_MULTI}"

for agent in "$AGENTS_SHARED" "$AGENTS_MULTI"; do
    LOCAL_IP="172.23.0.10"
    DOMAIN="domain1.ac.id"
    WEB_ROOT="/home/${DOMAIN}/public_html"
    if [[ "$agent" == "$AGENTS_MULTI" ]]; then
        LOCAL_IP="172.23.0.11"
        DOMAIN="labs.ac.id"
        WEB_ROOT="/home/${DOMAIN}/public_html"
    fi

    # ---- Artefak fileless: executable di-unlink, memfd, shared memory ----
    inject_soc_telemetry "$agent" \
        'HOSTART type=deleted_exe pid=4401 user=www-data comm=php path=/usr/bin/php (deleted)'
    inject_soc_telemetry "$agent" \
        'HOSTART type=memfd pid=4402 user=www-data comm=python3 path=memfd'
    inject_soc_telemetry "$agent" \
        'HOSTART type=shm_exec pid=4403 user=www-data comm=perl path=/dev/shm/.loader'

    # ---- Artefak masquerading: nama proses legit & file tampak normal ----
    inject_soc_telemetry "$agent" \
        'HOSTART type=confusable_name pid=4404 user=root comm=kworker path=/tmp/.kworker/elf'
    inject_soc_telemetry "$agent" \
        'HOSTART type=confusable_name pid=4405 user=root comm=sshd path=/dev/shm/.sshd'
    inject_soc_telemetry "$agent" \
        "HOSTART type=double_ext pid=0 user=unknown comm=webfile path=${WEB_ROOT}/wp-content/uploads/logo.jpg.php"
    inject_soc_telemetry "$agent" \
        "HOSTART type=elf_masquerade pid=0 user=unknown comm=webfile path=${WEB_ROOT}/wp-content/uploads/avatar.png"
    inject_soc_telemetry "$agent" \
        "HOSTART type=hidden_exec pid=0 user=unknown comm=webfile path=${WEB_ROOT}/.wp-cache.php"

    # ---- Proses fileless: interpreter in-memory & LD_PRELOAD ----
    inject_soc_telemetry "$agent" \
        'PROC pid=4401 ppid=4199 user=www-data comm=php args="php -r eval(base64_decode(cGF5bG9hZA))"'
    inject_soc_telemetry "$agent" \
        'PROC pid=4402 ppid=4199 user=www-data comm=python3 args="python3 -c import base64,socket; exec(base64.b64decode(cGF5bG9hZA))"'
    inject_soc_telemetry "$agent" \
        'PROC pid=4403 ppid=4199 user=www-data comm=perl args="perl -e exec(/dev/shm/.loader)"'
    inject_soc_telemetry "$agent" \
        'PROC pid=4406 ppid=1 user=root comm=apache2 args="LD_PRELOAD=/tmp/.cache/libsock.so /usr/sbin/apache2 -k start"'

    # ---- Proses masquerading: nama sistem dari path writable / ekstensi ganda ----
    inject_soc_telemetry "$agent" \
        'PROC pid=4404 ppid=1 user=root comm=kworker args="/tmp/.kworker/elf --config /etc/httpd.conf"'
    inject_soc_telemetry "$agent" \
        'PROC pid=4405 ppid=1 user=root comm=sshd args="/dev/shm/.sshd -D"'
    inject_soc_telemetry "$agent" \
        "PROC pid=4407 ppid=4199 user=www-data comm=php args=\"${WEB_ROOT}/wp-content/uploads/logo.jpg.php\""

    # ---- Outbound ESTABLISHED dari interpreter fileless ----
    for ((i=0; i<COUNT/8; i++)); do
        inject_soc_telemetry "$agent" \
            "OUTBOUND user=www-data srcip=${LOCAL_IP} srcport=48322 dstip=${ATTACKER_IP} dstport=443 state=ESTABLISHED pid=4402 comm=python3"
    done

    # ---- Request web ke payload tersamarkan (.jpg.php) ----
    for ((i=0; i<COUNT/10; i++)); do
        inject_apache_access "$agent" "$DOMAIN" "$ATTACKER_IP" "GET" \
            "/wp-content/uploads/logo.jpg.php?c=id" "200" "curl/7.88.1"
    done
done

log_orch "scenario=FILELESS-MASQUERADE phase=DONE attacker=${ATTACKER_IP}"
