import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scenario_lib import RunResult, latency_seconds, match_alert, new_run_id, parse_ts  # noqa: E402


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


def test_match_alert_picks_nearest_within_window():
    event_time = "2026-10-30T02:37:32.000Z"
    alerts = [
        {"receipt_time": "2026-10-30T02:37:20.000Z", "instance": "cl01:9100"},  # before event
        {"receipt_time": "2026-10-30T02:38:50.000Z", "instance": "cl01:9100"},  # too late (78s)
        {"receipt_time": "2026-10-30T02:37:40.000Z", "instance": "cl01:9100"},  # 8s after, in window
    ]
    match = match_alert(event_time, "cl01", alerts, window_seconds=60.0)
    assert match is not None
    assert match["receipt_time"] == "2026-10-30T02:37:40.000Z"


def test_match_alert_returns_none_when_no_candidate_matches_host():
    event_time = "2026-10-30T02:37:32.000Z"
    alerts = [{"receipt_time": "2026-10-30T02:37:40.000Z", "instance": "cl02:9100"}]
    assert match_alert(event_time, "cl01", alerts, window_seconds=60.0) is None
