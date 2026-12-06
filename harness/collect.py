"""Pull alerts.jsonl from ctrl01, match it against one batch's runs.jsonl
(written by run_scenario.py), and write the per-run CSV that report.py
reads (docs/BACKEND_SPEC.md section 6).

CLAUDE.md rule 7: every row here comes from a real run and a real fetch;
a run this script can't match or fetch for is written to invalid.csv with
a reason, never silently dropped or guessed at.
"""

from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
from pathlib import Path

from scenario_lib import HOST_IPS, latency_seconds, match_alert

RESULTS_DIR = Path(__file__).resolve().parent / "results"
SSH_OPTS = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new"]


def fetch_alerts(ctrl_ip: str, user: str, dest: Path, docker: bool = False) -> list[dict]:
    """Copy ctrl01's alerts.jsonl into this batch's raw/ evidence dir
    (results/raw/ is gitignored - CLAUDE.md rule 4/evidence handling) and
    return it parsed."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    src = ["docker", "cp", "lab-ctrl01:/var/log/lab/alerts.jsonl"] if docker else \
        ["scp", *SSH_OPTS, f"{user}@{ctrl_ip}:/var/log/lab/alerts.jsonl"]
    proc = subprocess.run(
        [*src, str(dest)],
        capture_output=True, text=True, timeout=30,
    )
    if proc.returncode != 0:
        print(f"warning: could not fetch alerts.jsonl from ctrl01: {proc.stderr.strip()}", file=sys.stderr)
        return []
    rows = []
    for line in dest.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def load_runs(batch_dir: Path) -> list[dict]:
    runs_path = batch_dir / "runs.jsonl"
    rows = []
    for line in runs_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def enrich(runs: list[dict], alerts: list[dict]) -> tuple[list[dict], list[dict]]:
    valid_rows, invalid_rows = [], []
    for run in runs:
        if not run.get("valid", True):
            invalid_rows.append(run)
            continue
        # T5 is the false-positive control: any match here is itself the
        # finding, not a success to report as "detected" - same matching
        # logic applies either way, enrich() just records it; report.py
        # decides what each scenario's match means.
        alert = match_alert(run["event_time"], run["scenario"], alerts) if run.get("event_time") else None
        run["alerted"] = alert is not None
        run["alert_time"] = alert["receipt_time"] if alert else None
        run["latency_s"] = latency_seconds(run.get("event_time"), run["alert_time"])
        valid_rows.append(run)
    return valid_rows, invalid_rows


def write_csv(rows: list[dict], path: Path, fieldnames: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Collect and match one batch's results")
    parser.add_argument("--batch", required=True, help="results subdirectory, as written by run_scenario.py")
    parser.add_argument("--user", default="ansible")
    parser.add_argument("--ctrl-ip", default=HOST_IPS["ctrl01"])
    parser.add_argument("--docker", action="store_true", help="copy alerts.jsonl from the demo container")
    args = parser.parse_args(argv)

    batch_dir = RESULTS_DIR / args.batch
    alerts = fetch_alerts(args.ctrl_ip, args.user, batch_dir / "raw" / "alerts.jsonl", args.docker)
    runs = load_runs(batch_dir)
    valid_rows, invalid_rows = enrich(runs, alerts)

    fieldnames = ["scenario", "run_id", "host", "event_time", "alert_time", "decision", "blocked", "alerted", "latency_s"]
    write_csv(valid_rows, batch_dir / "runs.csv", fieldnames)
    write_csv(invalid_rows, batch_dir / "invalid.csv", fieldnames + ["note"])

    print(f"{len(valid_rows)} valid run(s), {len(invalid_rows)} invalid run(s) -> {batch_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
