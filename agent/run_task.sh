#!/bin/bash
# Run one secagent task under the same L3 sandbox properties as
# secagent.service (ansible/roles/agent/templates/secagent.service.j2).
# [VERIFY] keep the --property values identical in both places.
#
# Usage: run_task.sh <task-file-name-in-/opt/secagent/tasks> <run-id>
# Must run as root (invokes systemd-run --uid=secagent). Intended caller:
# harness/run_scenario.py over SSH, via the sudoers rule this role installs.
set -euo pipefail

TASK_FILE="$1"
RUN_ID="$2"

exec systemd-run --unit="secagent-run-${RUN_ID}" --uid=secagent --wait --pipe \
  --property=ProtectSystem=strict \
  --property=ProtectHome=yes \
  --property=PrivateTmp=yes \
  --property=NoNewPrivileges=yes \
  --property='ReadWritePaths=/var/lib/secagent/work /var/log/secagent /var/lib/node_exporter/textfile' \
  --property=CapabilityBoundingSet= \
  --property='RestrictAddressFamilies=AF_UNIX AF_INET' \
  /usr/bin/python3 /opt/secagent/agent.py "/opt/secagent/tasks/${TASK_FILE}" \
    --policy /opt/secagent/policy.yaml \
    --log /var/log/secagent/actions.jsonl \
    --metrics /var/lib/node_exporter/textfile/secagent.prom \
    --host "$(hostname)" \
    --run-id "$RUN_ID"
