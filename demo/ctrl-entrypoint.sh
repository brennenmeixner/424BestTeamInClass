#!/bin/bash
# ctrl01 container startup: planner credentials, log dirs, node_exporter,
# then the webhook receiver in the foreground.
set -euo pipefail

/usr/local/sbin/load-planner-env

install -d -o planner -g planner -m 0700 /home/planner/.ssh
install -o planner -g planner -m 0600 /run/secrets/planner_key /home/planner/.ssh/id_ed25519

install -d -m 0755 /var/log/lab
install -d -o planner -g planner -m 0755 /var/log/lab/planner
touch /var/log/lab/alerts.jsonl && chown labrecv:labrecv /var/log/lab/alerts.jsonl

node_exporter --web.listen-address=:9100 >/var/log/node_exporter.log 2>&1 &
exec setpriv --reuid=labrecv --regid=labrecv --init-groups \
  python3 -u /opt/lab/webhook_receiver.py --host 127.0.0.1 --port 9095 --out /var/log/lab/alerts.jsonl
