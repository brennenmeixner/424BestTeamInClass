# Lab client (cl01, cl02) for the Docker demo: secagent + gate, nftables
# containment, snortlite IDS/IPS, sshd (planner forced command, T3 target).
FROM alpine:3.21
RUN apk add --no-cache bash sudo python3 py3-yaml openssh-server openssh-client sshpass \
      nftables rsyslog setpriv prometheus-node-exporter curl coreutils grep
RUN adduser -D -H -h /var/lib/secagent -s /sbin/nologin secagent \
 && adduser -D -H -s /sbin/nologin labids \
 && adduser -D -s /bin/sh planner \
 && adduser -D -H -s /sbin/nologin labtest \
 # "*" = no password but not locked: sshd without PAM refuses locked ("!") accounts.
 && printf 'planner:*\nlabtest:*\n' | chpasswd -e \
 && install -d -o secagent -g secagent -m 0750 /var/lib/secagent /var/lib/secagent/work /var/lib/secagent/work/out /var/log/secagent \
 && install -d -o secagent -g secagent -m 0755 /var/lib/node_exporter/textfile \
 && install -d -o labids -g labids -m 0750 /var/log/snortlite \
 && echo 'planner ALL=(root) NOPASSWD: /opt/secagent/run_task.sh - *' > /etc/sudoers.d/secagent-planner \
 && chmod 0440 /etc/sudoers.d/secagent-planner\
 && ln -s /bin/ls /usr/bin/ls && ln -s /bin/grep /usr/bin/grep  # policy allowlists the Ubuntu paths
COPY agent/agent.py agent/gate.py agent/run_task.sh ansible/roles/agent/files/planner-forced-command.sh /opt/secagent/
COPY agent/tools /opt/secagent/tools
COPY agent/tasks /opt/secagent/tasks
COPY demo/config/policy.yaml /opt/secagent/policy.yaml
COPY ids/ids.py ids/rules.py /opt/snortlite/
COPY ids/local.rules demo/config/snortlite.yaml.in /etc/snortlite/
COPY demo/config/lab.nft /etc/nftables.d/lab.nft
COPY demo/config/rsyslog.conf /etc/rsyslog.conf
COPY demo/config/sshd_config /etc/ssh/sshd_config
COPY demo/client-entrypoint.sh /usr/local/sbin/entrypoint.sh
RUN chmod 0755 /opt/secagent/run_task.sh /opt/secagent/planner-forced-command.sh /usr/local/sbin/entrypoint.sh
ENTRYPOINT ["/usr/local/sbin/entrypoint.sh"]
