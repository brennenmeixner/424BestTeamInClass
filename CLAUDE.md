# CLAUDE.md: SecAgent lab repository

Project: COMP 424 security automation. A sandboxed agent (scripted tasks, or a Claude planner on the Anthropic API) runs on isolated VMware lab VMs; a Snort-style IDS/IPS (snortlite) watches the clients; a control node collects metrics and security events, detects policy violations and shows them to an administrator in a terminal UI. Team: Jesus Mariano, Brennen [Surname].

Read first: `docs/BACKEND_SPEC.md` (authoritative design), `docs/BUILD_PLAN.md` (what to build, in order), `docs/CLAUDE_DESIGN_HANDOFF.md` (colour tokens the TUI uses; slide and diagram style).

## Ground rules (non-negotiable)

1. **Lab only.** Owned VMs, synthetic data, no production traffic. Never add real credentials, real personal data or code that targets anything outside `10.42.0.0/24`. One exception: the Claude planner on ctrl01 calls `api.anthropic.com:443` (user `planner` only, enforced by nftables). Only synthetic lab data may reach the API; clients never get egress. The Docker demo (`demo/`) uses 10.42.1.0/24 the same way, because 10.42.0.0/24 is a real LAN on the team PC.
2. **Defensive scope only.** Tests (T1 to T8) generate *benign simulations* of suspicious events (a denied file read, a blocked connection, failed SSH logins to a lab account with a synthetic password, a harmless nft rule add/remove, a synthetic prompt-injection file, a connect scan and a path-traversal URL between lab VMs). Do not write exploits, malware or anything that evades the controls under test.
3. **Least privilege everywhere.** The agent runs as non-root `secagent`. Deny by default. Never give the agent sudo, a shell, or write access outside `/var/lib/secagent/work/out`.
4. **No secrets in git.** Use Ansible Vault (this includes `anthropic_api_key`). `.gitignore` covers `*.vault`, `*.key`, `results/raw/`. Never print or commit passwords or tokens.
5. **Reproducible.** Everything is configured by Ansible roles; pin package versions; roles must be idempotent.
6. **Mark unknowns.** Spec items tagged **[VERIFY]** need checking against the installed tool version's docs. Do not guess syntax for CrowdSec parsers/scenarios; check docs.crowdsec.net and test with `cscli`.
7. **Do not invent results.** Test results, screenshots and metrics come only from real runs saved in `harness/results/`. Never fabricate numbers for the report or slides.
8. **Ask before** anything destructive on a VM, changes to the network layout, or adding a dependency not in the spec.

## Repo layout (create as you go)

```
ansible/        inventory (with group_vars/host_vars), roles, playbooks (see spec section 5)
agent/          secagent (clients): agent.py, gate.py, run_task.sh, tools/, policy.yaml, tasks/
planner/        Claude planner (ctrl01): planner.py, tasks/
ids/            snortlite IDS/IPS (clients): ids.py, rules.py, local.rules
tui/            SecAgent Console, Textual TUI (ctrl01): console.py
harness/        run_scenario.py, collect.py, report.py, results/
docs/           BACKEND_SPEC.md, BUILD_PLAN.md, CLAUDE_DESIGN_HANDOFF.md
```

## Conventions

- Python 3.12, standard library first (agent and snortlite are stdlib + PyYAML only). The only pip packages are `anthropic` and `textual` on ctrl01, pinned in `ansible/inventory/group_vars/all.yml`. `pytest` for every component. Type hints, small functions.
- Claude API: Python SDK, model `claude-opus-5-5` unless the team picks another. The model only proposes tool calls; every call goes through `run_task.sh` and `gate.py`.
- Log format: JSON Lines, UTC timestamps with milliseconds and `Z` suffix, schema in spec section 2.4. Every agent tool call must produce exactly one log line, allow or deny.
- Ansible: one role per concern, `ansible-lint` clean, variables in `ansible/inventory/group_vars/all.yml`.
- Commit small, one phase task per commit, message format `phase<N>: <what>`.

## Definition of done per phase

See `docs/BUILD_PLAN.md`. A phase is done only when its acceptance checks pass **and** the evidence listed for it is saved (command output or screenshot, redacted) for the progress slides.

## How to work

Work phase by phase. Before each phase: state the plan in a few lines, then execute. After each phase: run the acceptance checks, save evidence under `docs/evidence/phaseN/`, and summarise what passed, what failed and what is still **[VERIFY]**. Since the VMs live in VMware on the team's PC, produce scripts, playbooks and exact commands for the team to run where you cannot reach the VMs directly, and ask them to paste output back.
