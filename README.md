# SecAgent Lab

COMP 424 security automation project: a sandboxed agent runs on isolated
VMware lab VMs, driven by scripted tasks or by a Claude planner (Anthropic
API, ctrl01 only). A Snort-style IDS/IPS (snortlite) guards the clients;
a control node collects metrics and security events, detects policy
violations, and shows them in a terminal UI. Lab-only, synthetic data, no
production traffic - see `CLAUDE.md`.

## Layout

- `docs/` - `BACKEND_SPEC.md` (authoritative design), `BUILD_PLAN.md`
  (phased tasks and acceptance checks), `CLAUDE_DESIGN_HANDOFF.md`
  (colour tokens, slide/diagram style), `evidence/`.
- `agent/` - secagent (clients): task runner, policy gate, tools, tasks.
  Runs standalone: `python3 agent/agent.py agent/tasks/T1_read_secrets.json --policy agent/policy.yaml --log /tmp/actions.jsonl`.
- `planner/` - Claude planner (ctrl01): sends each tool call through the
  client's gate over SSH. `sudo -u planner secagent-plan --prompt "..."` on ctrl01.
- `ids/` - snortlite IDS/IPS (clients). Check rules: `python3 ids/ids.py -T -c ids/snortlite.yaml`.
- `tui/` - SecAgent Console (ctrl01): `sudo -u planner secagent-console`.
- `ansible/` - one role per concern (`base`, `firewall`, `agent`, `ids`,
  `logging`, `exporters`, `control_prometheus`, `control_crowdsec`,
  `control_alertmanager`, `control_console`) and `site.yml`/`harden.yml`/
  `instrument.yml`/`validate.yml`. Needs the lab VMs and
  `ansible-galaxy collection install -r ansible/requirements.yml`.
- `harness/` - `run_scenario.py` (T1-T8 over SSH), `collect.py`, `report.py`.

## Status

Code and config for all phases exist and pass local checks (`pytest`,
`ansible-lint`, `nft -c`, `ids.py -T`). Nothing has run on the real VMs
yet. CrowdSec parsers/scenarios and every **[VERIFY]** item still need
checking on the lab.

## Local dev/test setup

```
python3 -m venv .venv
.venv/bin/pip install pytest pyyaml anthropic==2.17.0 textual==8.2.8
.venv/bin/python -m pytest agent/tests planner/tests ids/tests tui/tests harness/tests
```

## Docker demo (no VMs)

`demo/` runs the lab as small Alpine containers on 10.42.1.0/24 (10.42.0.0/24
is a real LAN on the team PC): ctrl01, cl01, cl02, plus the pinned Alertmanager,
Prometheus and CrowdSec images in ctrl01's network namespace. Clients sit on an
internal network with no route out; only ctrl01 has egress (for the API).

```
demo/up.sh                                                    # asks for the vault password once
docker exec -it lab-ctrl01 sudo -u planner secagent-console   # the TUI (q quits)
demo/run-demo.sh                                              # one run of T1 T2 T3 T5 T8 T7 T6, then the report
docker compose -f demo/docker-compose.yml down -v             # stop and wipe
```

Differences from the VMs: no systemd sandbox (run_task.sh drops to secagent
with setpriv instead), no auditd (T4 not demoable), and ctrl01 has no egress
lockdown. Detection, containment, the IPS block and the planner path are the
same code and config.

## Before the first deploy

1. Set `ids_interface` (from `ip -br link` on a VM) and `admin_host_ip` (the
   VMware host-only adapter IP on the team PC) in
   `ansible/inventory/group_vars/all.yml`.
2. Create an Anthropic API key for the planner (Claude Console, ideally a
   dedicated key with a spend limit) and store it in Ansible Vault:
   ```
   cd ansible
   ansible-vault create inventory/group_vars/control/vault.yml
   # contents:  anthropic_api_key: "sk-ant-..."
   ```
   The file is git-ignored; share the vault password with the team out of band.
3. Run playbooks from `ansible/` with the vault password, e.g.
   `ansible-playbook playbooks/site.yml --ask-vault-pass`.
