# CLAUDE.md: SecAgent lab repository

Project: COMP 424 security automation. A sandboxed scripted agent runs on isolated VMware lab VMs; a control node collects metrics and security events, detects policy violations and shows them to an administrator. Team: Jesus Mariano, Brennen [Surname].

Read first: `docs/BACKEND_SPEC.md` (authoritative design), `docs/BUILD_PLAN.md` (what to build, in order), `docs/CLAUDE_DESIGN_HANDOFF.md` (dashboard look, only if you build UI).

## Ground rules (non-negotiable)

1. **Lab only.** Owned VMs, synthetic data, no production traffic. Never add real credentials, real personal data or code that targets anything outside `10.42.0.0/24`.
2. **Defensive scope only.** Tests (T1 to T5) generate *benign simulations* of suspicious events (a denied file read, a blocked connection, failed SSH logins to a lab account with a synthetic password, a harmless nft rule add/remove). Do not write exploits, malware or anything that evades the controls under test.
3. **Least privilege everywhere.** The agent runs as non-root `secagent`. Deny by default. Never give the agent sudo, a shell, or write access outside `/var/lib/secagent/work/out`.
4. **No secrets in git.** Use Ansible Vault. `.gitignore` covers `*.vault`, `*.key`, `results/raw/`. Never print or commit passwords or tokens.
5. **Reproducible.** Everything is configured by Ansible roles; pin package versions; roles must be idempotent.
6. **Mark unknowns.** Spec items tagged **[VERIFY]** need checking against the installed tool version's docs. Do not guess syntax for CrowdSec parsers/scenarios; check docs.crowdsec.net and test with `cscli`.
7. **Do not invent results.** Test results, screenshots and metrics come only from real runs saved in `harness/results/`. Never fabricate numbers for the report or slides.
8. **Ask before** anything destructive on a VM, changes to the network layout, or adding a dependency not in the spec.

## Repo layout (create as you go)

```
ansible/        inventory, group_vars, roles, playbooks (see spec section 5)
agent/          secagent: agent.py, gate.py, tools/, policy.yaml, tasks/
harness/        run_scenario.py, collect.py, report.py, results/
dashboards/     Grafana provisioning JSON
docs/           BACKEND_SPEC.md, BUILD_PLAN.md, CLAUDE_DESIGN_HANDOFF.md
```

## Conventions

- Python 3.12, standard library first, `pytest` for unit tests of `gate.py` and the harness. Type hints, small functions.
- Log format: JSON Lines, UTC timestamps with milliseconds and `Z` suffix, schema in spec section 2.4. Every agent tool call must produce exactly one log line, allow or deny.
- Ansible: one role per concern, `ansible-lint` clean, variables in `group_vars/all.yml`.
- Commit small, one phase task per commit, message format `phase<N>: <what>`.

## Definition of done per phase

See `docs/BUILD_PLAN.md`. A phase is done only when its acceptance checks pass **and** the evidence listed for it is saved (command output or screenshot, redacted) for the progress slides.

## How to work

Work phase by phase. Before each phase: state the plan in a few lines, then execute. After each phase: run the acceptance checks, save evidence under `docs/evidence/phaseN/`, and summarise what passed, what failed and what is still **[VERIFY]**. Since the VMs live in VMware on the team's PC, produce scripts, playbooks and exact commands for the team to run where you cannot reach the VMs directly, and ask them to paste output back.
