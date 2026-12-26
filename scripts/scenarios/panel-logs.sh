#!/bin/bash
# ============================================
# Panel Hosting Logs — CyberPanel & aaPanel
# ============================================
# Mensimulasikan aktivitas login & perubahan konfigurasi pada panel hosting:
#   - brute force login panel -> rule 100060/100062/100064
#   - aksi sensitif (plugin_install, file_write, config_edit, shell_exec,
#     task_create) -> rule 100061/100063
# Log ditulis ke /var/log/panels/{cyberpanel,aapanel}.log pada kedua agent.

SCRIPT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
source "$SCRIPT_DIR/orchestrator.conf"
source "$SCRIPT_DIR/inject-common.sh"

ATTACKER_IP="10.0.0.150"
COUNT=$(get_attack_lines)

log_orch "scenario=PANEL-LOGS attacker=${ATTACKER_IP} panels=cyberpanel,aapanel"

for agent in "$AGENTS_SHARED" "$AGENTS_MULTI"; do
    # Baseline: login sukses & aksi rutin
    inject_panel_log "$agent" "cyberpanel" \
        "CyberPanel [panel_event=login_success] src=10.0.0.20 user=admin action=login target=/login status=200"
    inject_panel_log "$agent" "aapanel" \
        "aaPanel [panel_event=login_success] src=10.0.0.21 user=admin action=login target=/login status=200"

    # Brute force login panel (memicu korelasi 100064 pada IP yang sama)
    for ((i=0; i<COUNT/4; i++)); do
        inject_panel_log "$agent" "cyberpanel" \
            "CyberPanel [panel_event=login_failed] src=${ATTACKER_IP} user=admin action=login target=/login status=401"
        inject_panel_log "$agent" "aapanel" \
            "aaPanel [panel_event=auth_failed] src=${ATTACKER_IP} user=root action=login target=/login status=403"
    done

    # Aksi sensitif setelah kompromi panel
    CP_ACTIONS=("plugin_install" "file_write" "config_edit" "shell_exec")
    AA_ACTIONS=("plugin_install" "file_write" "config_edit" "shell_exec" "task_create")
    for ((i=0; i<COUNT/8; i++)); do
        cp_action="${CP_ACTIONS[$((RANDOM % ${#CP_ACTIONS[@]}))]}"
        aa_action="${AA_ACTIONS[$((RANDOM % ${#AA_ACTIONS[@]}))]}"
        inject_panel_log "$agent" "cyberpanel" \
            "CyberPanel [panel_event=config_change] src=${ATTACKER_IP} user=admin action=${cp_action} target=/home/domain1.ac.id/public_html status=200"
        inject_panel_log "$agent" "aapanel" \
            "aaPanel [panel_event=config_change] src=${ATTACKER_IP} user=admin action=${aa_action} target=/www/wwwlogs/access.log status=200"
    done
done

log_orch "scenario=PANEL-LOGS phase=DONE attacker=${ATTACKER_IP}"
