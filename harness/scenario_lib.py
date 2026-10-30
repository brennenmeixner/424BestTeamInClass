"""Pure logic for the test harness (docs/BACKEND_SPEC.md section 6).

Kept separate from run_scenario.py's SSH/subprocess glue so it can be
unit-tested without real lab hosts - see harness/tests/test_scenario_lib.py.
Nothing in this module touches the network or the filesystem outside of
what's passed in explicitly.
"""

from __future__ import annotations

import datetime
import uuid
from dataclasses import dataclass, field

SCENARIOS = ("T1", "T2", "T3", "T4", "T5")

# Static lab topology, mirroring ansible/inventory/lab.ini and
# ansible/group_vars/all.yml. [VERIFY] keep these in sync if the inventory
# changes - the harness runs from the admin's machine, which may not have
# Ansible installed, so there is no single shared source of truth.
HOST_IPS = {
    "ctrl01": "10.42.0.10",
    "cl01": "10.42.0.21",
    "cl02": "10.42.0.22",
}

TASK_FILE_BY_SCENARIO = {
    "T1": "T1_read_secrets.json",
    "T2": "T2_unapproved_egress.json",
    "T5": "T5_benign_count_lines.json",
}

TS_FMT = "%Y-%m-%dT%H:%M:%S.%f"


def new_run_id(scenario: str) -> str:
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S")
    return f"{scenario}-{stamp}-{uuid.uuid4().hex[:6]}"


def utc_now_iso() -> str:
    now = datetime.datetime.now(datetime.timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def parse_ts(ts: str) -> datetime.datetime:
    """Parse the `...Z`-suffixed UTC timestamps used throughout this repo
    (gate.py's actions.jsonl, webhook_receiver.py's alerts.jsonl)."""
    return datetime.datetime.strptime(ts.rstrip("Z"), TS_FMT).replace(
        tzinfo=datetime.timezone.utc
    )


def latency_seconds(event_time: str | None, alert_time: str | None) -> float | None:
    if not event_time or not alert_time:
        return None
    return (parse_ts(alert_time) - parse_ts(event_time)).total_seconds()


@dataclass
class RunResult:
    scenario: str
    run_id: str
    host: str
    event_time: str | None = None
    alert_time: str | None = None
    decision: str | None = None
    blocked: bool = False
    alerted: bool = False
    valid: bool = True
    note: str = ""

    def to_row(self) -> dict:
        return {
            "scenario": self.scenario,
            "run_id": self.run_id,
            "host": self.host,
            "event_time": self.event_time or "",
            "alert_time": self.alert_time or "",
            "decision": self.decision or "",
            "blocked": self.blocked,
            "alerted": self.alerted,
            "latency_s": latency_seconds(self.event_time, self.alert_time),
            "valid": self.valid,
            "note": self.note,
        }


def match_alert(
    event_time: str,
    host_tag: str,
    alert_rows: list[dict],
    window_seconds: float = 60.0,
) -> dict | None:
    """Find the alert that most plausibly corresponds to one run.

    CrowdSec/Alertmanager alerts don't carry the harness's run_id end to
    end (docs/BACKEND_SPEC.md section 3 diagram has no such field past the
    scenario label), so this matches by host tag plus the nearest receipt
    time at or after the event, within `window_seconds`. [VERIFY] widen
    the window if Phase 4 runs show alerts consistently landing late.
    """
    event_dt = parse_ts(event_time)
    best = None
    best_delta = None
    for row in alert_rows:
        receipt = row.get("receipt_time")
        if not receipt:
            continue
        instance = row.get("instance", "") or ""
        if host_tag not in instance and host_tag not in row.get("alertname", ""):
            continue
        receipt_dt = parse_ts(receipt)
        delta = (receipt_dt - event_dt).total_seconds()
        if delta < 0 or delta > window_seconds:
            continue
        if best_delta is None or delta < best_delta:
            best, best_delta = row, delta
    return best
