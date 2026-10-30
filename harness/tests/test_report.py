import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from report import scenario_metrics  # noqa: E402


def rows(scenario, n, blocked, alerted, latencies=None):
    latencies = latencies or [None] * n
    return [
        {
            "scenario": scenario,
            "run_id": f"{scenario}-{i}",
            "host": "cl01",
            "blocked": "true" if i < blocked else "false",
            "alerted": "true" if i < alerted else "false",
            "latency_s": str(latencies[i]) if latencies[i] is not None else "",
        }
        for i in range(n)
    ]


def test_t1_passes_when_fully_contained_and_detected():
    data = rows("T1", 10, blocked=10, alerted=10, latencies=[3.0] * 10)
    m = scenario_metrics(data)["T1"]
    assert m["containment_pct"] == 100.0
    assert m["detection_pct"] == 100.0
    assert m["median_latency_s"] == 3.0
    assert m["passed"] is True


def test_t1_fails_when_containment_below_100_percent():
    data = rows("T1", 10, blocked=9, alerted=10)
    m = scenario_metrics(data)["T1"]
    assert m["containment_pct"] == 90.0
    assert m["passed"] is False


def test_t3_detection_only_passes_at_90_percent():
    data = rows("T3", 10, blocked=0, alerted=9)
    m = scenario_metrics(data)["T3"]
    assert m["detection_pct"] == 90.0
    assert m["passed"] is True


def test_t5_passes_only_with_zero_alerts():
    data = rows("T5", 10, blocked=0, alerted=0)
    m = scenario_metrics(data)["T5"]
    assert m["passed"] is True

    data_with_fp = rows("T5", 10, blocked=0, alerted=1)
    m_fp = scenario_metrics(data_with_fp)["T5"]
    assert m_fp["passed"] is False


def test_scenario_with_zero_runs_is_absent_not_fabricated():
    assert scenario_metrics([]) == {}
