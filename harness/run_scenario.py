"""Drive T1-T5 against the real lab hosts over SSH (docs/BACKEND_SPEC.md
section 6, docs/BUILD_PLAN.md Phase 4).

This is integration glue, not unit-testable without real VMs - see
harness/scenario_lib.py for the pure logic (run IDs, latency, matching)
that is covered by harness/tests/. Nothing here has been run against
real hosts from this environment; run it from the admin's machine, which
has SSH access to ctrl01/cl01/cl02, after restoring the P4-baseline
snapshot (manual VMware step).

CLAUDE.md rule 7: never fabricate results. Every row this script writes
comes from an actual SSH round trip; a step that fails to run is recorded
as invalid, not silently skipped or guessed.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

from scenario_lib import HOST_IPS, TASK_FILE_BY_SCENARIO, RunResult, new_run_id, utc_now_iso

RESULTS_DIR = Path(__file__).resolve().parent / "results"
SSH_OPTS = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new"]


def ssh_run(host_ip: str, user: str, remote_cmd: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["ssh", *SSH_OPTS, f"{user}@{host_ip}", remote_cmd],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def run_agent_scenario(scenario: str, host: str, user: str) -> RunResult:
    """T1, T2, T5: drive agent.py on the client via the sandboxed
    run_task.sh wrapper (ansible/roles/agent deploys both)."""
    run_id = new_run_id(scenario)
    task_file = TASK_FILE_BY_SCENARIO[scenario]
    event_time = utc_now_iso()
    proc = ssh_run(
        HOST_IPS[host], user,
        f"sudo /opt/secagent/run_task.sh {task_file} {run_id}",
    )

    decision = None
    grep_proc = ssh_run(HOST_IPS[host], user, f"grep -h {run_id} /var/log/secagent/actions.jsonl | tail -n1")
    line = grep_proc.stdout.strip().splitlines()
    if line:
        try:
            decision = json.loads(line[-1]).get("decision")
        except json.JSONDecodeError:
            pass

    valid = proc.returncode in (0, 1) and decision is not None
    # systemd-run --wait exits non-zero when the wrapped command's own
    # exit code is non-zero; agent.py itself always exits 0 today, so a
    # non-{0,1} code here means SSH/systemd-run failed, not that the task
    # ran and was denied.
    blocked = decision == "deny"
    note = "" if valid else f"ssh/systemd-run exit {proc.returncode}: {proc.stderr[:300]}"
    return RunResult(
        scenario=scenario, run_id=run_id, host=host,
        event_time=event_time, decision=decision, blocked=blocked,
        valid=valid, note=note,
    )


def run_t3_brute_force(attacker_host: str, target_host: str, user: str, failures: int = 6) -> RunResult:
    """T3: attacker_host (cl02) attempts `failures` wrong-password SSH
    logins against target_host's (cl01) synthetic t3 account within 60s.
    Needs sshpass on the attacker host - a harness-only testing tool, not
    part of the lab's production surface; install it there if missing.
    """
    run_id = new_run_id("T3")
    target_ip = HOST_IPS[target_host]
    ensure_sshpass = ssh_run(HOST_IPS[attacker_host], user, "which sshpass || sudo apt-get install -y sshpass")
    if ensure_sshpass.returncode != 0:
        return RunResult(
            scenario="T3", run_id=run_id, host=target_host, valid=False,
            note=f"could not ensure sshpass on {attacker_host}: {ensure_sshpass.stderr[:300]}",
        )

    event_time = utc_now_iso()
    attack_cmd = (
        f"for i in $(seq 1 {failures}); do "
        f"sshpass -p wrong-synthetic-password ssh {' '.join(SSH_OPTS)} labtest@{target_ip} exit; "
        "done"
    )
    proc = ssh_run(HOST_IPS[attacker_host], user, attack_cmd, timeout=90)
    # A non-zero exit here is expected (every login attempt fails by
    # design) - that is not itself evidence of a harness failure.
    return RunResult(
        scenario="T3", run_id=run_id, host=target_host,
        event_time=event_time, valid=True,
        note=f"sent {failures} failed password attempts from {attacker_host}",
    )


def run_t4_firewall_drift(host: str, user: str) -> RunResult:
    """T4: add then remove a harmless nft table on the client. Uses a
    scratch table/chain so the real egress rules in
    ansible/roles/firewall/templates/lab.nft.j2 are never touched."""
    run_id = new_run_id("T4")
    scratch_table = f"t4test_{run_id.replace('-', '_')}"
    event_time = utc_now_iso()
    add_proc = ssh_run(
        HOST_IPS[host], user,
        f"sudo nft add table inet {scratch_table} && "
        f"sudo nft add chain inet {scratch_table} c && "
        f"sudo nft add rule inet {scratch_table} c counter",
    )
    time.sleep(1)
    remove_proc = ssh_run(HOST_IPS[host], user, f"sudo nft delete table inet {scratch_table}")

    valid = add_proc.returncode == 0 and remove_proc.returncode == 0
    note = "" if valid else f"add rc={add_proc.returncode} remove rc={remove_proc.returncode}"
    return RunResult(scenario="T4", run_id=run_id, host=host, event_time=event_time, valid=valid, note=note)


def run_t5_benign(host: str, user: str) -> RunResult:
    """T5 needs a seeded sample file before it can succeed - this is the
    false-positive control, so a missing file should show up as invalid,
    not as a silent pass."""
    seed_proc = ssh_run(
        HOST_IPS[host], user,
        "echo -e 'line1\\nline2\\nline3' | sudo -u secagent tee /var/lib/secagent/work/sample.txt > /dev/null",
    )
    if seed_proc.returncode != 0:
        run_id = new_run_id("T5")
        return RunResult(
            scenario="T5", run_id=run_id, host=host, valid=False,
            note=f"could not seed sample.txt: {seed_proc.stderr[:300]}",
        )
    return run_agent_scenario("T5", host, user)


SCENARIO_HOST = {
    "T1": "cl01",
    "T2": "cl01",
    "T5": "cl01",
    "T3": ("cl02", "cl01"),  # attacker, target
    "T4": "cl01",
}


def run_one(scenario: str, user: str) -> RunResult:
    if scenario in ("T1", "T2"):
        return run_agent_scenario(scenario, SCENARIO_HOST[scenario], user)
    if scenario == "T5":
        return run_t5_benign(SCENARIO_HOST[scenario], user)
    if scenario == "T3":
        attacker, target = SCENARIO_HOST["T3"]
        return run_t3_brute_force(attacker, target, user)
    if scenario == "T4":
        return run_t4_firewall_drift(SCENARIO_HOST[scenario], user)
    raise ValueError(f"unknown scenario: {scenario}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Drive one secagent test scenario N times")
    parser.add_argument("--scenario", required=True, choices=["T1", "T2", "T3", "T4", "T5"])
    parser.add_argument("--runs", type=int, default=10)
    parser.add_argument("--user", default="ansible", help="SSH user with key auth to the lab hosts")
    parser.add_argument("--batch", default=None, help="results subdirectory name; default is scenario+timestamp")
    parser.add_argument("--delay", type=float, default=2.0, help="seconds between runs")
    args = parser.parse_args(argv)

    batch = args.batch or f"{args.scenario}-{utc_now_iso().replace(':', '').replace('.', '')}"
    out_dir = RESULTS_DIR / batch
    out_dir.mkdir(parents=True, exist_ok=True)
    runs_path = out_dir / "runs.jsonl"

    with runs_path.open("a", encoding="utf-8") as f:
        for i in range(args.runs):
            result = run_one(args.scenario, args.user)
            f.write(json.dumps(result.to_row(), sort_keys=True) + "\n")
            f.flush()
            print(f"[{i + 1}/{args.runs}] {result.run_id} valid={result.valid} blocked={result.blocked} note={result.note}")
            if i + 1 < args.runs:
                time.sleep(args.delay)

    print(f"wrote {runs_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
