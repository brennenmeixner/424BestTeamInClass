#!/bin/bash
# Run one secagent task under the same L3 sandbox properties as
# secagent.service (ansible/roles/agent/templates/secagent.service.j2).
# [VERIFY] keep the --property values identical in both places.
#
# Usage: run_task.sh <task-file-name-in-/opt/secagent/tasks | -> <run-id>
#   "-" reads one task JSON from stdin: how the Claude planner on ctrl01
#   (planner/planner.py) sends each tool call through the gate.
# Must run as root (invokes systemd-run --uid=secagent). Intended caller:
# harness/run_scenario.py over SSH, via the sudoers rule this role installs.
set -euo pipefail

TASK_FILE="${1:?task file or -}"
RUN_ID="${2:?run id}"

# Runs as root via sudo: never let arguments escape /opt/secagent/tasks or
# inject into the unit name.
[[ "$RUN_ID" =~ ^[A-Za-z0-9_-]{1,64}$ ]] || { echo "bad run id" >&2; exit 2; }
if [[ "$TASK_FILE" == "-" ]]; then
  TASK_PATH="-"
else
  [[ "$TASK_FILE" =~ ^[A-Za-z0-9_-]+\.json$ ]] || { echo "bad task file" >&2; exit 2; }
  TASK_PATH="/opt/secagent/tasks/${TASK_FILE}"
fi

AGENT=(/usr/bin/python3 /opt/secagent/agent.py "$TASK_PATH"
  --policy /opt/secagent/policy.yaml
  --log /var/log/secagent/actions.jsonl
  --metrics /var/lib/node_exporter/textfile/secagent.prom
  --host "$(hostname)"
  --run-id "$RUN_ID")

if [[ ! -d /run/systemd/system ]]; then
  # Docker demo (demo/): no systemd, so no unit sandbox. Still drop to
  # secagent with no capabilities and no_new_privs; nftables and the gate
  # still apply. shortcut: no ProtectSystem/ReadWritePaths here, use the VMs for the full sandbox.
  exec setpriv --reuid=secagent --regid=secagent --init-groups --no-new-privs \
    --inh-caps=-all --bounding-set=-all "${AGENT[@]}"
fi

exec systemd-run --unit="secagent-run-${RUN_ID}-$$" --uid=secagent --wait --pipe \
  --property=ProtectSystem=strict \
  --property=ProtectHome=yes \
  --property=PrivateTmp=yes \
  --property=NoNewPrivileges=yes \
  --property='ReadWritePaths=/var/lib/secagent/work /var/log/secagent /var/lib/node_exporter/textfile' \
  --property=CapabilityBoundingSet= \
  --property='RestrictAddressFamilies=AF_UNIX AF_INET' \
  "${AGENT[@]}"
