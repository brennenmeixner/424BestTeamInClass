#!/bin/sh
# secagent-plan / secagent-console (as user planner). Loads the API key from
# a root:planner 0640 file so it never appears on a command line.
set -a
. /etc/secagent/planner.env
set +a
case "$(basename "$0")" in
  secagent-console) exec /opt/lab/venv/bin/python /opt/lab/tui/console.py "$@" ;;
  *) exec /opt/lab/venv/bin/python /opt/lab/planner/planner.py "$@" ;;
esac
