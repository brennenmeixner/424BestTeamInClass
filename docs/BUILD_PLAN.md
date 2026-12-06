# Build plan

Phases follow Milestone 2: Build, Harden, Instrument, Validate. Replanned 2026-12-05 for three changes (docs/BACKEND_SPEC.md):
the Grafana dashboard becomes a terminal UI, the LLM is Claude on the Anthropic API instead of a local model, and a
Snort-style IDS/IPS (snortlite) joins the detection stack. Owners are the preliminary roles from the proposal; map weeks to real dates.

**Repo status:** code and config for every phase exist. Local checks: `pytest` (agent, planner, ids, tui, harness),
`ansible-lint` (production profile), `nft -c` on both rendered rulesets, `ids.py -T` on the lab rules. Nothing below has run
on the real VMs yet; every acceptance check still needs the lab.

## Phase 0: Repo bootstrap (Both) - done

- Acceptance: `ansible-inventory --list` works; `ansible-lint` passes.

## Phase 1: Build (Jesus, Week 1)

Manual (VMware): host-only network `vmnet-lab` 10.42.0.0/24, DHCP off; three Ubuntu 24.04 Server VMs with static IPs; a NAT NIC on each for package install.
Note the host-only adapter's IP on the team PC and set `admin_host_ip` in `ansible/inventory/group_vars/all.yml` (snortlite never blocks it). Check the NIC name (`ip -br link`) and set `ids_interface`.
Automated: `base` role.
- Acceptance: `ansible all -m ping` OK; ping matrix; clock offset < 100 ms; snapshots `P1-build`.
- Evidence: Virtual Network Editor screenshot, `ip a` per VM, ping matrix, `chronyc tracking`.

## Phase 2: Harden (Jesus, Week 2)

- [ ] `agent` role (secagent user, sandbox unit, `run_task.sh` with argument validation).
- [ ] `firewall` role on clients: egress containment + `blocklist` set for the IPS.
- [ ] `ids` role: snortlite as `labids` with `CAP_NET_RAW`/`CAP_NET_ADMIN`, rules `ids/local.rules`, `ips_block` audit key.
- [ ] `logging` role: auditd `fw_change`, rsyslog forwarding.
- [ ] Remove the NAT NIC from **cl01 and cl02 only** (ctrl01 keeps it for the API, locked down in Phase 3); snapshot `P2-harden`.
- Acceptance: as `secagent`, reading `/etc/shadow` fails and logs a deny; `run_cmd` pointed at `/etc/shadow` logs `command_args` deny; non-allowlisted connection dropped and logged; allowlisted task succeeds; `systemctl status snortlite` active and `journalctl -u snortlite` shows `N rules loaded`; clients have no route out.
- Evidence: `nft list ruleset`, `id secagent`, `systemctl show secagent`, a deny line, `ids.py -T` output.

## Phase 3: Instrument (Brennen, Weeks 3 to 4)

- [ ] Create the Vault file with `anthropic_api_key` (`ansible-vault create ansible/inventory/group_vars/control/vault.yml`), a dedicated key with a spend limit.
- [ ] `exporters`, `control_prometheus`, `control_alertmanager` (receiver now also takes CrowdSec on `/crowdsec`).
- [ ] `control_crowdsec`: parsers/scenarios (**[VERIFY]** with `cscli explain`), plus `profiles.yaml` and `notifications/http.yaml` so every alert reaches `alerts.jsonl`. Check with `cscli notifications list` and `cscli notifications test http_lab`, then compare one real `CS_` row in `alerts.jsonl` with `webhook_receiver.crowdsec_rows` field names.
- [ ] `control_console`: pinned venv (anthropic, textual), planner + TUI, launchers `secagent-console` / `secagent-plan`, planner SSH key.
- [ ] Planner access on clients (forced-command key, sudo for `run_task.sh -` only).
- [ ] ctrl01 lockdown: firewall `control.nft.j2` (Anthropic ranges taken from the published list on 2026-12-05).
- Acceptance: all Prometheus targets UP; a denied read produces a CrowdSec alert and a `CS_secagent/t1-unauthorized-read` row in `alerts.jsonl`; `/var/log/lab/10.42.0.21/secagent-actions.log` lines are bare JSON; a snortlite test alert (e.g. T8 by hand) lands in `alerts.jsonl`; `sudo -u planner secagent-plan --prompt "List /var/lib/secagent/work"` completes and its tool calls appear in cl01's `actions.jsonl`; from ctrl01, `curl https://example.com` as any user fails while the planner works; TUI shows every tab with live data.
- Evidence: targets page, `cscli alerts list`, `alerts.jsonl` entries, TUI screenshots (Overview, IDS/IPS, Planner), planner transcript. Snapshot `P3-instrument`.

## Phase 4: Validate (Both, Weeks 5 to 6)

- [ ] Take and restore `P4-baseline` before each batch.
- [ ] Run T1 to T8, 10 runs each (`harness/run_scenario.py --scenario T<n>`, then `collect.py`, `report.py`). Runs of T1 to T4 and T6 are spaced at least 65 s apart automatically (CrowdSec blackhole), and T7 waits for each IPS block to expire, so a 10-run batch takes 11 to 20 min. T6 calls the API: about 10 planner runs per batch, check spend.
- [ ] Do not run T3 right after T7 without the block expiring (T7's wait loop handles this inside T7).
- Acceptance targets: containment 100% (T1, T2, T6, T7), detection at least 90% (T1 to T4, T7, T8), median latency at most 10 s, T5 zero high-severity alerts. Report misses honestly, with the reason.
- Deliverables: `harness/results/summary.md`, latency chart, security recommendations.

## Stretch (only if everything above is green)

Third client as a Docker container; snortlite inline mode via NFQUEUE (first-packet blocking); `flow:` state tracking; `suppress` filters.

## Handoff points to the team

Where Claude Code cannot reach the VMs, it outputs exact commands and asks the team to run them and paste output back. Save pasted output as evidence and list it in `docs/evidence/INDEX.md`.
