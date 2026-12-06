#!/bin/bash
# Build and start the Docker demo. Creates the planner SSH key and pulls the
# Anthropic key out of the Ansible Vault into demo/.secrets/ (git-ignored, 0600).
# Set ANSIBLE_VAULT_PASSWORD_FILE to skip the vault password prompt.
set -euo pipefail
cd "$(dirname "$0")"
umask 077
mkdir -p .secrets
[[ -f .secrets/planner_key ]] || ssh-keygen -q -t ed25519 -N '' -C planner@ctrl01-demo -f .secrets/planner_key
if [[ ! -s .secrets/anthropic_api_key ]]; then
  ../.venv/bin/ansible-vault view ../ansible/inventory/group_vars/control/vault.yml \
    | ../.venv/bin/python -c 'import sys, yaml; print(yaml.safe_load(sys.stdin)["anthropic_api_key"])' \
    > .secrets/anthropic_api_key
fi
docker compose up -d --build "$@"
docker compose exec -T ctrl01 /usr/local/sbin/load-planner-env   # pick up a key added after the first start
docker compose ps
