#!/bin/bash
# ============================================
# Nginx2Root — nginx exploit / misconfig → root
# ============================================
# Mensimulasikan eksploitasi nginx (CVE-2013-2028 chunked overflow,
# alias/path traversal, fastcgi misconfig) yang berujung pada
# privilege escalation www-data → root (sudo/setuid/cron).
# Artefak: syslog nginx, Apache/nginx access log, auth.log, FIM.

SCRIPT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
source "$SCRIPT_DIR/orchestrator.conf"
source "$SCRIPT_DIR/inject-common.sh"

ATTACKER_IP="10.0.0.130"
DOMAIN="labs.ac.id"
COUNT=$(get_attack_lines)

log_orch "scenario=NGINX2ROOT target=${DOMAIN} attacker=${ATTACKER_IP}"

# ---- Phase 1: nginx vulnerability probing (CVE-2013-2028, alias traversal) ----
for ((i=0; i<COUNT/3; i++)); do
    case $((RANDOM % 5)) in
        0) inject_syslog "134" "nginx" "[error] 1842#0: *923 open() \"/etc/passwd\" failed (2: No such file or directory), client: ${ATTACKER_IP}, server: labs.ac.id, request: \"GET /..%2f..%2f..%2fetc%2fpasswd HTTP/1.1\", upstream: \"fastcgi://127.0.0.1:9000\"" ;;
        1) inject_syslog "134" "nginx" "[warn] 1842#0: *924 chunked encoding buffer overflow detected (CVE-2013-2028), client: ${ATTACKER_IP}, server: labs.ac.id" ;;
        2) inject_syslog "134" "nginx" "[alert] 1842#0: *925 fastcgi_param SCRIPT_FILENAME bypass attempt, client: ${ATTACKER_IP}, request: \"GET /uploads/..%00.php HTTP/1.1\"" ;;
        3) inject_syslog "134" "nginx" "[error] 1842#0: *926 alias traversal denied: \"/etc/nginx/nginx.conf\", client: ${ATTACKER_IP}, request: \"GET /static../nginx.conf HTTP/1.1\"" ;;
        4) inject_syslog "134" "nginx" "[notice] 1842#0: *927 worker process exited on signal 11 (SIGSEGV) from ${ATTACKER_IP}, core dumped" ;;
    esac
done

# Access log dengan pola traversal / nginx probing (decoder apache-vhost)
for ((i=0; i<COUNT/4; i++)); do
    case $((RANDOM % 4)) in
        0) uri="/..%2f..%2f..%2fetc%2fpasswd" ;;
        1) uri="/static../nginx.conf" ;;
        2) uri="/uploads/%00.php" ;;
        3) uri="/cgi-bin/../../bin/sh" ;;
    esac
    inject_apache_access "$AGENTS_MULTI" "$DOMAIN" "$ATTACKER_IP" "GET" "$uri" "403" "Mozilla/5.0 (Nmap Scripting Engine)"
done

# ---- Phase 2: Privilege escalation www-data → root (auth.log) ----
for ((i=0; i<COUNT/5; i++)); do
    inject_auth "$AGENTS_MULTI" "sudo:     www-data : TTY=pts/1 ; PWD=/home/labs.ac.id ; USER=root ; COMMAND=/bin/bash -c 'id'"
    inject_auth "$AGENTS_MULTI" "su[${i}]: pam_unix(su:session): session opened for user root by www-data(uid=33)"
    inject_auth "$AGENTS_MULTI" "sudo:     www-data : TTY=pts/1 ; PWD=/home/labs.ac.id ; USER=root ; COMMAND=/usr/bin/chmod 4755 /tmp/nginx_helper"
done

# Persistence: cron root & systemd service (syslog)
inject_syslog "13" "CROND" "[system] (root) CMD (/tmp/nginx_helper --restore)"
inject_syslog "13" "systemd" "Started nginx-cache-optimizer.service."

log_orch "scenario=NGINX2ROOT phase=DONE attacker=${ATTACKER_IP}"
