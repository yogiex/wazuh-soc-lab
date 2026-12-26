#!/bin/bash
set -euo pipefail

MANAGER_IP="${WAZUH_MANAGER:-wazuh-manager}"
API_USER="${WAZUH_API_USER:-wazuh}"
API_PASS="${WAZUH_API_PASS:-MyS3cur3P@ss!}"

AGENT_NAME="$(hostname)"

TOKEN="$(curl -s -u "${API_USER}:${API_PASS}" -k \
    "https://${MANAGER_IP}:55000/security/user/authenticate" \
    | python3 -c 'import sys,json; print(json.load(sys.stdin)["data"]["token"])' 2>/dev/null || true)"

if [ -s /var/ossec/etc/client.keys ]; then
    echo "register-agent: Agent already registered, skipping registration..."
    AGENT_ID="$(awk '{print $1}' /var/ossec/etc/client.keys)"
else
    echo "register-agent: Registering agent '${AGENT_NAME}' with ${MANAGER_IP}..."

    if [ -z "$TOKEN" ]; then
        echo "register-agent: FAILED to authenticate with Wazuh API" >&2
        exit 1
    fi

    RESP="$(curl -s -k -X POST "https://${MANAGER_IP}:55000/agents" \
        -H "Authorization: Bearer ${TOKEN}" \
        -H "Content-Type: application/json" \
        -d "{\"name\":\"${AGENT_NAME}\",\"force\":true}")"

    AGENT_KEY="$(printf '%s' "$RESP" \
        | python3 -c 'import sys,json; print(json.load(sys.stdin)["data"]["key"])' 2>/dev/null || true)"

    if [ -z "$AGENT_KEY" ]; then
        echo "register-agent: FAILED to register: ${RESP}" >&2
        exit 1
    fi

    printf '%s' "$AGENT_KEY" | base64 -d > /var/ossec/etc/client.keys
    AGENT_ID="$(awk '{print $1}' /var/ossec/etc/client.keys)"
    echo "register-agent: Registered successfully (ID ${AGENT_ID})"
fi

# Assign group config (FIM + SCA) secara idempoten setiap startup agar group
# tetap sinkron meski registrasi pertama gagal meng-assign atau manager di-reset.
# Hanya agent shared hosting yang masuk group ini; multi-site memakai config lokal.
if [ "${AGENT_NAME}" = "shared-hosting" ]; then
    if [ -z "$TOKEN" ]; then
        echo "register-agent: WARNING: cannot verify group without API token" >&2
        exit 0
    fi
    AGENT_GROUPS="$(curl -s -k "https://${MANAGER_IP}:55000/agents/${AGENT_ID}?pretty=true" \
        -H "Authorization: Bearer ${TOKEN}" \
        | python3 -c 'import sys,json; print(",".join(json.load(sys.stdin)["data"].get("group", [])))' 2>/dev/null || true)"

    if [[ ",${AGENT_GROUPS}," == *",wordpress-hosting,"* ]]; then
        echo "register-agent: Agent already in group wordpress-hosting"
    else
        STATUS="$(curl -s -k -o /dev/null -w '%{http_code}' -X PUT \
            "https://${MANAGER_IP}:55000/agents/${AGENT_ID}/group/wordpress-hosting" \
            -H "Authorization: Bearer ${TOKEN}")"
        if [ "$STATUS" = "200" ]; then
            echo "register-agent: Assigned agent ${AGENT_ID} to group wordpress-hosting"
        else
            echo "register-agent: WARNING: failed to assign group wordpress-hosting (HTTP ${STATUS})" >&2
        fi
    fi
fi
