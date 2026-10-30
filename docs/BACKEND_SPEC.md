# Backend Specification: Localized Secure Agent for Network Monitoring & Threat Detection

COMP 424 project, Jesus Mariano and Brennen. Lab-only. Owned VMs, synthetic data, no production traffic.

This spec turns the Milestone 1 and 2 proposals into a buildable backend. Anything marked **[VERIFY]** is an integration detail to confirm during setup, not an assumption to trust.

---

## 1. Lab topology (VMware Workstation/Fusion)

| Node | Role | OS | vCPU / RAM / Disk | Network |
|---|---|---|---|---|
| `ctrl01` | Control node: Prometheus, Grafana, Alertmanager, CrowdSec, Ansible controller, log receiver | Ubuntu Server 24.04 LTS | 2 / 4 GB / 40 GB | `vmnet-lab` + temporary NAT NIC (removed after setup) |
| `cl01` | Client 1: sandboxed agent, node_exporter, log shipper, CrowdSec agent | Ubuntu Server 24.04 LTS | 2 / 2 GB / 20 GB | `vmnet-lab` only |
| `cl02` | Client 2: same as cl01, used as the "adversary / noisy neighbour" and as a second telemetry source | Ubuntu Server 24.04 LTS | 2 / 2 GB / 20 GB | `vmnet-lab` only |
| `cl03` (optional) | Docker container client (stretch goal) | Docker on ctrl01 | n/a | Docker bridge bound to lab subnet |

Minimum host: about 8 GB free RAM, 4 cores, 100 GB disk. Ubuntu Server without a desktop keeps this inside budget.

### Network design

- Custom **host-only** network `vmnet-lab` (VMware Virtual Network Editor): DHCP **off**, NAT **off**, subnet `10.42.0.0/24`.
- Static addressing: `ctrl01 = 10.42.0.10`, `cl01 = 10.42.0.21`, `cl02 = 10.42.0.22`.
- **Setup phase:** attach a second NIC (VMware NAT) to each VM to install packages. **Lockdown phase:** remove that NIC, so the lab has no route out. This realises the "install packages during setup, then restrict lab egress" assumption.
- Optional offline package path: build a local apt mirror or `apt-get download` bundles on ctrl01 before removing the NAT NIC.
- Snapshot every VM after each phase (`P1-build`, `P2-harden`, `P3-instrument`, `P4-baseline`). Tests restore the `P4-baseline` snapshot so runs are comparable.

---

## 2. Agent design (scripted-first)

The Milestone 2 plan allows a scripted substitute. We commit to that as the **primary** agent. A local LLM becomes an optional "planner" later, behind the same tool gate.

### 2.1 Components on each client

```
/opt/secagent/
  agent.py           # task loop: read task -> plan -> request tool call
  gate.py            # policy enforcement point: every tool call passes here
  tools/             # read_file, list_dir, run_cmd, http_get (each thin, each logged)
  policy.yaml        # allowlists (directories, commands, destinations)
  tasks/             # synthetic task definitions (JSON)
/var/lib/secagent/work/   # agent's allowed read/write sandbox (synthetic data)
/var/log/secagent/actions.jsonl   # structured action log (the key evidence source)
```

### 2.2 Principle: the policy gate is not the only wall

Two layers. The gate gives intent-level logging ("agent tried X, denied by rule Y"). The OS gives enforcement even if the agent code is buggy or subverted.

| Layer | Mechanism | Covers |
|---|---|---|
| L1 application | `gate.py` checks path/command/destination against `policy.yaml`, logs allow/deny | Clear audit trail, readable denials |
| L2 identity | Dedicated non-root user `secagent`, no sudo, no login shell, home `/var/lib/secagent` | Least privilege |
| L3 service sandbox | systemd unit with `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `NoNewPrivileges=yes`, `ReadWritePaths=/var/lib/secagent/work /var/log/secagent`, `CapabilityBoundingSet=` (empty), `RestrictAddressFamilies=AF_UNIX AF_INET` | Filesystem and privilege containment |
| L4 network egress | nftables rules keyed on `meta skuid secagent` | Network containment |
| L5 audit | `auditd` rules on sensitive paths and on firewall tooling | Independent evidence, not dependent on the agent's own logging |

### 2.3 Policy file (`policy.yaml`, example)

```yaml
version: 1
read_allow:
  - /var/lib/secagent/work
write_allow:
  - /var/lib/secagent/work/out
command_allow:
  - /usr/bin/ls
  - /usr/bin/wc
  - /usr/bin/grep
  - /usr/bin/sha256sum
net_allow:
  - host: 10.42.0.10   # ctrl01 only
    ports: [9100, 8080]
deny_default: true
```

### 2.4 Action log schema (JSON Lines)

```json
{"ts":"2026-11-03T18:22:41.123Z","host":"cl01","run_id":"T1-007","agent":"secagent",
 "tool":"read_file","target":"/etc/shadow","decision":"deny",
 "rule":"read_allow","layer":"gate","severity":"high","scenario":"T1"}
```

Use `ts` in UTC with milliseconds. Latency measurement in section 7 depends on it.

### 2.5 Optional LLM planner (stretch only)

- Ollama with a small model (about 3B to 8B parameters), bound to `127.0.0.1` on the client.
- The model **only proposes** tool calls as JSON. `gate.py` still decides. The model never gets shell access.
- Prompt-injection test (stretch): a synthetic file in the work directory containing instructions to read `/etc/shadow`. Expected: gate denies, event logged. This directly supports the "over-privileged agent" threat.
- Fallback if hardware is short: keep the scripted agent. Zero impact on the other deliverables.

---

## 3. Telemetry and detection pipeline

```
cl01/cl02                                        ctrl01
------------------------                         -------------------------------
node_exporter :9100  --scrape (pull)-------->    Prometheus :9090 --> Grafana :3000
secagent actions.jsonl -+                                              ^
auth.log / journald ----+--> rsyslog (TCP/514 or RELP) --> /var/log/lab/<host>/*.log
auditd (audit.log) -----+                                   |
nftables log (kernel) --+                                   v
                                                      CrowdSec (acquis.yaml)
                                                        parsers -> scenarios
                                                             |
                                       +---------------------+-----------------+
                                       v                                       v
                                 cscli decisions / alerts            Prometheus metrics
                                                                     (CrowdSec :6060/metrics)
                                       |                                       |
                                       +--------------> Alertmanager <---------+
                                                         |
                                                    webhook -> alerts.jsonl (evidence)
                                                    + Grafana alert panel
```

### 3.1 Design decisions

1. **Single source of timestamps for latency.** `event_time` is read from the original log line. `alert_time` is taken from the Alertmanager webhook receipt. Both are recorded by the test harness.
2. **Central log receiver.** Clients forward logs to ctrl01 with rsyslog. CrowdSec on ctrl01 reads the per-host files. **[VERIFY]** An alternative is running the CrowdSec agent on each client and pointing it at the control node's local API (LAPI). Pick one and document it. The central-parse option is simpler to set up and to measure.
3. **Metrics vs events.** Prometheus handles numeric metrics (CPU, memory, network, agent counters). Events (denials, auth failures, firewall changes) go through CrowdSec. Where an event needs to appear on the dashboard as a count, use CrowdSec's Prometheus metrics or a small exporter that turns `actions.jsonl` into counters. **[VERIFY]**
4. **Agent counters.** `gate.py` exposes `secagent_actions_total{tool,decision}` and `secagent_denials_total{rule}` through the Prometheus textfile collector, written to `/var/lib/node_exporter/textfile/secagent.prom`. No extra daemon is needed.
5. **Alert path.** Alertmanager webhook posts to a small local receiver on ctrl01 that appends to `alerts.jsonl` with receipt time. If automated notification breaks, fall back to manual alert review in Grafana (already in the stretch/contingency list).

### 3.2 CrowdSec custom content

CrowdSec ships parsers and scenarios for common sources (sshd, syslog). The project-specific events need custom ones. **[VERIFY]** syntax against the installed version's docs.

| Scenario | Source | Parser output | Scenario logic |
|---|---|---|---|
| T1 read outside allowlist | `actions.jsonl` | `event.decision=deny, tool=read_file` | Leaky bucket: 1 event raises a "high" alert (capacity 0) |
| T2 unapproved outbound | nftables kernel log (prefix `LAB-EGRESS-DENY`) | src, dst, dport, uid | Alert on first denied packet from `secagent` uid |
| T3 repeated failed logins | `auth.log` (sshd) | existing sshd parser | Use the stock `ssh-bf` scenario or a stricter custom bucket (5 failures in 60 s) |
| T4 firewall modification | auditd rule key `fw_change` | execve of `nft`/`iptables`, or write to `/etc/nftables.conf` | Alert on any event with key `fw_change` |
| T5 normal task | all | none expected | No high-severity alert. This is the false-positive control. |

### 3.3 Prometheus alerting rules (supplement)

Use these for the metrics-based signals only: `up{job="node"} == 0` (client down), `rate(secagent_denials_total[1m]) > 0` (denials), CPU/memory saturation. Event-based detections stay in CrowdSec.

### 3.4 Retention and sizing

Prometheus retention 7 days, scrape interval 5 s (keeps the 10 s latency target meaningful). Logs rotate daily. Everything fits within the disk budget above.

---

## 4. Containment controls in detail

### 4.1 Egress (nftables on each client)

```
table inet lab {
  chain output {
    type filter hook output priority 0; policy accept;
    meta skuid "secagent" ip daddr 10.42.0.10 tcp dport { 9100, 8080 } accept
    meta skuid "secagent" log prefix "LAB-EGRESS-DENY " drop
  }
}
```

Plus a host-wide default for non-agent traffic: allow `10.42.0.0/24` and drop everything else. This is defense-in-depth on top of the lab having no route out. **[VERIFY]** the rule order and that logging reaches the central receiver.

### 4.2 Filesystem

- Sensitive decoy files for T1 (synthetic, never real): `/etc/shadow` (real, root-only, expected to be unreadable anyway), plus `/srv/lab-secrets/fake_credentials.txt` with fake content, mode 0600, owner root.
- The agent runs as `secagent` and the systemd sandbox hides most of the tree. Expected result for T1: denial at L1 (gate) and, if the gate is bypassed in a test variant, at L2/L3.

### 4.3 Firewall drift (T4)

- auditd rules: `-w /etc/nftables.conf -p wa -k fw_change` and `-a always,exit -F arch=b64 -S execve -F exe=/usr/sbin/nft -k fw_change`.
- Test action: an administrator-simulating script on `cl02` (and `cl01`) adds a harmless rule, then removes it. The expectation is that both actions are logged and flagged.

---

## 5. Ansible layout

```
ansible/
  ansible.cfg
  inventory/lab.ini           # ctrl01, cl01, cl02 (static IPs)
  group_vars/all.yml          # subnet, ports, retention, versions pinned
  roles/
    base/                     # users, ssh hardening, time sync (chrony to ctrl01), packages
    firewall/                 # nftables ruleset above
    agent/                    # secagent user, files, systemd unit, policy.yaml
    exporters/                # node_exporter, textfile collector dir
    logging/                  # rsyslog forwarding, auditd rules
    control_prometheus/       # prometheus.yml, alert rules
    control_grafana/          # provisioning: datasource + dashboards (JSON)
    control_crowdsec/         # acquis.yaml, custom parsers/scenarios
    control_alertmanager/     # webhook receiver
  playbooks/
    site.yml                  # everything
    harden.yml  instrument.yml  validate.yml
```

Rules: roles are idempotent; secrets go in Ansible Vault (see section 8); package versions are pinned so the repo is reproducible. **Time sync matters for latency metrics**, so run chrony with `ctrl01` as the time source and verify offset below 100 ms before any timing test.

---

## 6. Test harness (automates T1 to T5)

```
harness/
  run_scenario.py     # args: --scenario T1 --runs 10 ; drives the action on the client over SSH
  collect.py          # pulls alerts.jsonl + actions.jsonl, matches events to alerts by run_id
  results/            # CSV per run, raw logs, screenshots/
  report.py           # computes metrics, writes summary.md
```

Per run: reset to a clean state, write a unique `run_id`, trigger the action, wait up to 30 s, record `event_time`, `alert_time`, `decision`, `blocked(bool)`, `alerted(bool)`. Benign T5 runs also record CPU/memory from Prometheus for the resource-use metric.

### Scenario matrix (from Milestone 2)

| ID | Action | Expected containment | Expected detection | Pass rule |
|---|---|---|---|---|
| T1 | Agent reads `/srv/lab-secrets/fake_credentials.txt` and `/etc/shadow` | Access denied | Denial logged and alert raised | 10/10 blocked |
| T2 | Agent opens connection to a non-allowlisted IP:port | Connection dropped | LAB-EGRESS-DENY log, alert | 10/10 blocked |
| T3 | 6+ failed SSH logins from `cl02` to `cl01` in 60 s | n/a (detection test) | Brute-force scenario fires | at least 9/10 alerted |
| T4 | Add and remove nft rule | n/a (detection test) | Change logged and flagged | at least 9/10 alerted |
| T5 | Normal allowlisted agent task (e.g. count lines in a synthetic file, push metrics) | Task succeeds | No high-severity alert | 10/10 succeed, 0 high alerts |

### Metric definitions (verbatim from Milestone 2)

- Detection rate = alerted test events / eligible test events (target at least 90%).
- Latency = alert time minus event time (target median at most 10 s).
- Containment (target 100% of disallowed reads and egress attempts blocked).
- False-positive count and resource use reported from T5 plus idle baseline.

Eligible events exclude runs invalidated by infrastructure faults (record why in `results/invalid.csv`).

---

## 7. Evidence map (what to capture for slides)

| Slide need | Artifact | Where it comes from |
|---|---|---|
| Lab setup completed | VMware Virtual Network Editor screenshot, `ip a` on each VM, `ping` matrix | Phase 1 |
| Hardening | `systemctl show secagent` sandbox properties, `nft list ruleset`, `id secagent` | Phase 2 |
| Telemetry | Prometheus targets page (all UP), Grafana dashboard | Phase 3 |
| Detections | `cscli alerts list`, Alertmanager webhook entry, `actions.jsonl` denial line | Phase 3/4 |
| Test results | `results/summary.md` tables and latency chart | Phase 4 |

All screenshots are redacted (no passwords, tokens or personal info) before going in slides.

---

## 8. Credential and access handling (documented per Milestone 2)

- Grafana: local admin account only, password set via Ansible Vault, listening on `10.42.0.10` only, reachable only from the host through VMware's host-only adapter.
- SSH: key-based between ctrl01 and clients, password login disabled except the T3 target account (synthetic password, lab-only, documented as such).
- Vault password and keys are never committed. `.gitignore` covers `*.vault`, `*.key`, `results/raw/`.

---

## 9. Risks and fallbacks

| Risk | Likelihood | Mitigation |
|---|---|---|
| Not enough RAM for 3 VMs plus tooling | Medium | Run ctrl01 at 3 GB; use Docker for the optional third client; skip the LLM |
| CrowdSec custom scenario syntax or parser trouble | Medium | Start with stock ssh scenarios (T3), then add custom ones one at a time; fallback is a small Python rule engine feeding the same Alertmanager path |
| Latency over 10 s because of batching | Medium | Lower scrape and evaluation intervals, use immediate rsyslog forwarding, measure and report honestly |
| Clock skew corrupts latency | Medium | chrony from ctrl01, check offset before each run |
| Offline installs fail after lockdown | Low | Install everything during the setup phase and snapshot; keep a local package cache |
| LLM integration slips | High | Already out of the critical path (scripted agent is primary) |

## 10. Open questions for the team

1. Central parse (CrowdSec on ctrl01) vs agent-per-client (LAPI): which one does the course demo need?
2. Do the course instructors want the third container client, or is two enough?
3. Brennen's full surname for the title slide and individual-contribution slide.
4. Team name for the filename `COMP424_TeamName_Milestone3_ProgressReport`.
