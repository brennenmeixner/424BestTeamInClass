#!/bin/bash
# Client container startup: firewall, log files shared with ctrl01, planner
# key, node_exporter, snortlite, then sshd in the foreground.
set -euo pipefail
ip=$(hostname -i | awk '{print $1}')

nft -f /etc/nftables.d/lab.nft

# /var/log/labshare is a volume ctrl01 (TUI, CrowdSec) mounts at /var/log/lab/<ip>/.
install -d -m 0755 /var/log/labshare
touch /var/log/labshare/secagent-actions.log /var/log/labshare/sshd.log /var/log/labshare/fwchange.log
chown secagent:secagent /var/log/labshare/secagent-actions.log
install -d -o labids -g labids -m 0755 /var/log/labshare/snortlite
ln -sf /var/log/labshare/secagent-actions.log /var/log/secagent/actions.jsonl

install -d -o planner -g planner -m 0700 /home/planner/.ssh
echo "command=\"/opt/secagent/planner-forced-command.sh\",from=\"10.42.1.10\",restrict $(cat /run/secrets/planner_key_pub)" \
  > /home/planner/.ssh/authorized_keys
chown planner:planner /home/planner/.ssh/authorized_keys && chmod 0600 /home/planner/.ssh/authorized_keys

ssh-keygen -A >/dev/null
rm -f /run/rsyslogd.pid && rsyslogd
setpriv --reuid=nobody --regid=nobody --clear-groups node_exporter \
  --collector.textfile.directory=/var/lib/node_exporter/textfile --web.listen-address=:9100 \
  >/var/log/node_exporter.log 2>&1 &

# T4 in the demo: report ruleset changes made after startup (no auditd in containers).
(stdbuf -oL nft monitor ruleset | logger -t nft-monitor) &

sed "s/@HOST_IP@/$ip/" /etc/snortlite/snortlite.yaml.in > /etc/snortlite/snortlite.yaml
python3 /opt/snortlite/ids.py -T -c /etc/snortlite/snortlite.yaml
setpriv --reuid=labids --regid=labids --init-groups \
  --inh-caps=+net_raw,+net_admin --ambient-caps=+net_raw,+net_admin \
  python3 -u /opt/snortlite/ids.py -c /etc/snortlite/snortlite.yaml &

exec /usr/sbin/sshd -D
