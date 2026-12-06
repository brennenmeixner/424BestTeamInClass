# ctrl01 for the Docker demo: webhook receiver, Claude planner, SecAgent Console.
# Alertmanager, Prometheus and CrowdSec run as their own containers in this
# container's network namespace (docker-compose.yml).
FROM alpine:3.21
RUN apk add --no-cache bash sudo python3 openssh-client prometheus-node-exporter setpriv
RUN python3 -m venv /opt/lab/venv \
 && /opt/lab/venv/bin/pip install --no-cache-dir anthropic==2.17.0 textual==8.2.8 pyyaml==6.0.2
RUN adduser -D -s /bin/sh planner \
 && adduser -D -H -s /sbin/nologin labrecv
COPY planner/planner.py /opt/lab/planner/planner.py
COPY planner/tasks /opt/lab/planner/tasks
COPY tui/console.py /opt/lab/tui/console.py
COPY ansible/roles/control_alertmanager/files/webhook_receiver.py /opt/lab/webhook_receiver.py
COPY demo/ctrl-entrypoint.sh /usr/local/sbin/entrypoint.sh
COPY demo/load-planner-env.sh /usr/local/sbin/load-planner-env
COPY demo/launcher.sh /usr/local/bin/secagent-plan
COPY demo/launcher.sh /usr/local/bin/secagent-console
RUN chmod 0755 /usr/local/sbin/load-planner-env /usr/local/sbin/entrypoint.sh /usr/local/bin/secagent-plan /usr/local/bin/secagent-console
ENTRYPOINT ["/usr/local/sbin/entrypoint.sh"]
