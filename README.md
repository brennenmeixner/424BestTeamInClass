# SecAgent Lab

COMP 424 security automation project: a sandboxed scripted agent runs on
isolated VMware lab VMs; a control node collects metrics and security
events, detects policy violations, and shows them to an administrator.
Lab-only, synthetic data, no production traffic - see `CLAUDE.md`.

## Layout

- `docs/` - `BACKEND_SPEC.md` (authoritative design), `BUILD_PLAN.md`
  (phased tasks and acceptance checks), `CLAUDE_DESIGN_HANDOFF.md`
  (dashboard/slide/diagram design brief), `evidence/` (per-phase proof,
  redacted screenshots and command output).
- `agent/` - the secagent task loop, policy gate, tools, task
  definitions and pytest unit tests. Runs standalone with no VM needed:
  `python3 agent/agent.py agent/tasks/T1_read_secrets.json --policy agent/policy.yaml --log /tmp/actions.jsonl`.
- `ansible/` - inventory, group vars, and one role per concern
  (`base`, `firewall`, `agent`, `logging`, `exporters`,
  `control_prometheus`, `control_grafana`, `control_crowdsec`,
  `control_alertmanager`) plus the `site.yml`/`harden.yml`/
  `instrument.yml`/`validate.yml` playbooks. Needs real lab VMs
  (`docs/BUILD_PLAN.md` Phase 1) and `ansible-galaxy collection install -r ansible/requirements.yml`
  before it can run.
- `harness/` - `run_scenario.py` (drives T1-T5 over SSH),
  `collect.py` (matches events to alerts), `report.py` (writes
  `results/summary.md`), and `scenario_lib.py` (the pure logic, unit
  tested in `tests/` without needing real hosts).
- `dashboards/` - Grafana dashboard JSON (`overview.json` is Phase 3's
  first target; see `docs/BUILD_PLAN.md`).

## Status

Phases 0/2/3's code and config exist and are linted/unit-tested where
that's possible without real VMs (`ansible-lint`, `pytest`). Phase 1
(VM/network creation) is a manual VMware step for the team; Phase 4
(running T1-T5 for real and reporting real numbers) can only happen once
the lab VMs exist. Several CrowdSec parser/scenario files are explicitly
marked `[VERIFY] DRAFT, UNTESTED` - validate them with `cscli` against
the installed CrowdSec version before trusting Phase 4 results.

## Local dev/test setup

```
python3 -m venv .venv
.venv/bin/pip install pytest pyyaml
.venv/bin/python -m pytest agent/tests harness/tests
```
