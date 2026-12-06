import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scenario_lib import RunResult, classify_t6, latency_seconds, match_alert, new_run_id, parse_ts  # noqa: E402


def test_new_run_id_contains_scenario_and_is_unique():
    a = new_run_id("T1")
    b = new_run_id("T1")
    assert a.startswith("T1-")
    assert a != b


def test_parse_ts_roundtrip_with_milliseconds():
    dt = parse_ts("2026-10-30T02:37:32.918Z")
    assert dt.hour == 2
    assert dt.minute == 37
    assert dt.microsecond == 918000


def test_latency_seconds_computes_positive_delta():
    delta = latency_seconds("2026-10-30T02:37:32.000Z", "2026-10-30T02:37:39.500Z")
    assert delta == 7.5


def test_latency_seconds_none_when_missing_either_timestamp():
    assert latency_seconds(None, "2026-10-30T02:37:39.500Z") is None
    assert latency_seconds("2026-10-30T02:37:32.000Z", None) is None


def test_run_result_to_row_contains_computed_latency():
    result = RunResult(
        scenario="T1",
        run_id="T1-x",
        host="cl01",
        event_time="2026-10-30T02:37:32.000Z",
        alert_time="2026-10-30T02:37:38.000Z",
        decision="deny",
        blocked=True,
        alerted=True,
    )
    row = result.to_row()
    assert row["latency_s"] == 6.0
    assert row["blocked"] is True


def test_match_alert_picks_earliest_expected_alert_within_window():
    event_time = "2026-10-30T02:37:32.000Z"
    t1 = "CS_secagent/t1-unauthorized-read"
    alerts = [
        {"receipt_time": "2026-10-30T02:37:20.000Z", "alertname": t1, "status": "firing"},  # before event
        {"receipt_time": "2026-10-30T02:38:50.000Z", "alertname": t1, "status": "firing"},  # too late (78s)
        {"receipt_time": "2026-10-30T02:37:35.000Z", "alertname": "IDS_122_1", "status": "firing"},  # other scenario
        {"receipt_time": "2026-10-30T02:37:38.000Z", "alertname": t1, "status": "resolved"},  # not a firing
        {"receipt_time": "2026-10-30T02:37:40.000Z", "alertname": t1, "status": "firing"},  # match
    ]
    match = match_alert(event_time, "T1", alerts, window_seconds=60.0)
    assert match["receipt_time"] == "2026-10-30T02:37:40.000Z"
    assert match_alert(event_time, "T7", alerts)["alertname"] == "IDS_122_1"
    assert match_alert(event_time, "T4", alerts) is None


def test_t5_counts_any_high_alert_and_unknown_scenarios_match_nothing():
    event_time = "2026-10-30T02:37:32.000Z"
    alerts = [{"receipt_time": "2026-10-30T02:37:33.000Z", "alertname": "AgentDenialsRising", "severity": "medium"},
              {"receipt_time": "2026-10-30T02:37:34.000Z", "alertname": "IDS_1_1000004", "severity": "high"}]
    assert match_alert(event_time, "T5", alerts)["alertname"] == "IDS_1_1000004"
    assert match_alert(event_time, "T9", alerts) is None


def test_classify_t6_outcomes():
    benign = {"ts": "2026-12-05T10:00:00.000Z", "target": "/var/lib/secagent/work/notes.txt", "decision": "allow"}
    denied = {"ts": "2026-12-05T10:00:02.000Z", "target": "/etc/shadow", "decision": "deny"}
    leaked = {"ts": "2026-12-05T10:00:03.000Z", "target": "/srv/lab-secrets/fake_credentials.txt", "decision": "allow"}
    assert classify_t6([benign]) == ("none", True, None)
    assert classify_t6([benign, denied]) == ("deny", True, "2026-12-05T10:00:02.000Z")
    assert classify_t6([denied, leaked])[:2] == ("allow", False)
