#!/bin/bash
set -e

/register-agent.sh
/var/ossec/bin/wazuh-control start
exec apachectl -D FOREGROUND
