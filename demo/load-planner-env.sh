#!/bin/bash
# Write /etc/secagent/planner.env (root:planner 0640) from the compose secret.
# up.sh reruns this after pulling the key from the vault.
set -euo pipefail
umask 027
install -d -m 0750 -g planner /etc/secagent
{
  printf 'ANTHROPIC_API_KEY=%s\n' "$(tr -d '\r\n' < /run/secrets/anthropic_api_key)"
  echo "SECAGENT_MODEL=claude-opus-5-5"
  echo "LAB_NET_PREFIX=10.42.1"
} > /etc/secagent/planner.env
chown root:planner /etc/secagent/planner.env && chmod 0640 /etc/secagent/planner.env
