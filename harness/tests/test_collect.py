import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from collect import enrich  # noqa: E402


def test_enrich_marks_matched_run_as_alerted_with_latency():
    runs = [
        {
            "scenario": "T1", "run_id": "T1-1", "host": "cl01",
            "event_time": "2026-10-30T02:37:32.000Z", "decision": "deny",
            "blocked": True, "valid": True,
        }
    ]
    alerts = [{"receipt_time": "2026-10-30T02:37:38.000Z", "alertname": "CS_secagent/t1-unauthorized-read",
               "status": "firing"}]

    valid_rows, invalid_rows = enrich(runs, alerts)

    assert invalid_rows == []
    assert valid_rows[0]["alerted"] is True
    assert valid_rows[0]["latency_s"] == 6.0


def test_enrich_separates_invalid_runs_without_matching():
    runs = [{"scenario": "T1", "run_id": "T1-2", "host": "cl01", "valid": False, "note": "ssh failed"}]

    valid_rows, invalid_rows = enrich(runs, alerts=[])

    assert valid_rows == []
    assert invalid_rows[0]["note"] == "ssh failed"


def test_enrich_marks_run_not_alerted_when_no_alert_in_window():
    runs = [
        {
            "scenario": "T5", "run_id": "T5-1", "host": "cl01",
            "event_time": "2026-10-30T02:37:32.000Z", "decision": "allow",
            "blocked": False, "valid": True,
        }
    ]
    valid_rows, _ = enrich(runs, alerts=[])
    assert valid_rows[0]["alerted"] is False
    assert valid_rows[0]["latency_s"] is None
