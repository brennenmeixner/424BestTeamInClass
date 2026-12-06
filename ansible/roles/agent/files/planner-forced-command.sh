#!/bin/sh
# Forced command for ctrl01's planner key (roles/agent/tasks/planner_access.yml):
# the only thing that key can do is one gated agent step.
case "$SSH_ORIGINAL_COMMAND" in
  "sudo /opt/secagent/run_task.sh - "*)
    run_id=${SSH_ORIGINAL_COMMAND#"sudo /opt/secagent/run_task.sh - "}
    exec sudo /opt/secagent/run_task.sh - "$run_id" ;;  # run_task.sh validates run_id
  *) echo "planner key: command not allowed" >&2; exit 1 ;;
esac
