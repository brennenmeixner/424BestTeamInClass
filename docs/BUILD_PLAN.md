# Build plan

Phases follow Milestone 2: Build, Harden, Instrument, Validate. Owners are the preliminary roles from the proposal. Weeks are relative; map them to real dates.

## Phase 0: Repo bootstrap (Both, day 1)

- [ ] Create repo layout from CLAUDE.md, `.gitignore`, README with lab warning.
- [ ] `ansible.cfg`, `inventory/lab.ini` (ctrl01 10.42.0.10, cl01 10.42.0.21, cl02 10.42.0.22), `group_vars/all.yml` with pinned versions.
- Acceptance: `ansible-inventory --list` works; `ansible-lint` passes on empty roles.

## Phase 1: Build (Jesus, Week 1)

Manual (VMware): create host-only network `vmnet-lab` 10.42.0.0/24, DHCP off; three Ubuntu 24.04 Server VMs with static IPs; temporary NAT NIC for package install.
Automated: `base` role (users, ssh key auth, chrony with ctrl01 as source, package cache).
- Acceptance: `ansible all -m ping` OK; ping matrix between all three; clock offset < 100 ms; snapshots `P1-build` taken.
- Evidence: Virtual Network Editor screenshot, `ip a` per VM, ping matrix, `chronyc tracking`.

## Phase 2: Harden (Jesus, Week 2)

- [ ] `agent` role: user `secagent`, `/opt/secagent`, `/var/lib/secagent/work`, `/var/log/secagent`, systemd unit with sandbox options (spec 2.2 L3).
- [ ] `agent/gate.py` + `policy.yaml` + tools + unit tests; `actions.jsonl` logging.
- [ ] `firewall` role: nftables per spec 4.1 incl. `LAB-EGRESS-DENY` log prefix.
- [ ] `logging` role: auditd rules (spec 4.3), rsyslog forwarding to ctrl01.
- [ ] Remove the NAT NIC after all packages are installed; snapshot `P2-harden`.
- Acceptance: as `secagent`, reading `/etc/shadow` fails and logs a deny; connection to a non-allowlisted IP is dropped and logged; allowlisted task succeeds; `systemctl show secagent` shows the sandbox properties; VM has no route to the internet.
- Evidence: `nft list ruleset`, `id secagent`, `systemctl show`, a deny line from `actions.jsonl`.

## Phase 3: Instrument (Brennen, Weeks 3 to 4)

- [ ] `exporters` role: node_exporter + textfile collector; gate writes `secagent_*` counters.
- [ ] `control_prometheus`: scrape every 5 s, retention 7 d, basic alert rules.
- [ ] `control_grafana`: provisioned datasource and dashboards implementing the design screens (Overview first; see `CLAUDE_DESIGN_HANDOFF.md`). Grafana panels approximate the design; match tokens where the Grafana theme allows.
- [ ] `control_crowdsec`: acquisition of per-host logs; stock ssh scenarios for T3; custom parser and scenarios for T1, T2, T4 (**[VERIFY]** syntax, test with `cscli explain` / `cscli alerts list`).
- [ ] `control_alertmanager`: webhook to local receiver writing `alerts.jsonl` with receipt time.
- Acceptance: all Prometheus targets UP; a synthetic denied read produces a CrowdSec alert and a webhook entry; dashboard shows allowed vs denied counts.
- Evidence: targets page, `cscli alerts list`, `alerts.jsonl` entry, dashboard screenshot. Snapshot `P3-instrument`.

## Phase 4: Validate (Both, Weeks 5 to 6)

- [ ] `harness/` per spec section 6; restore `P4-baseline` snapshot (take it first) before each batch.
- [ ] Run T1 to T5, 10 runs each where practical; keep raw logs and timestamps.
- [ ] `report.py`: detection rate, containment rate, median latency, false positives, CPU/memory for T5 vs idle. Invalid runs listed in `invalid.csv` with a reason.
- Acceptance targets: containment 100%, detection at least 90%, median latency at most 10 s, T5 with zero high-severity alerts. If a target is missed, report it honestly and analyse why.
- Deliverables: `harness/results/summary.md`, latency chart, final security recommendations.

## Stretch (only if everything above is green)

Third client as a Docker container; Ollama planner behind `gate.py` with a prompt-injection test file. Both are optional and must not delay the main deliverables.

## Handoff points to the team

Where Claude Code cannot reach the VMs, it should output exact commands and ask the team to run them and paste output back. Save pasted output as evidence. Keep a running `docs/evidence/INDEX.md` listing each artifact and what it demonstrates, since every screenshot on the slides must be explained.
