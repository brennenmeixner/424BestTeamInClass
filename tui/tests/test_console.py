import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import console  # noqa: E402


def seed(root: Path) -> None:
    (root / "10.42.0.21").mkdir(parents=True)
    (root / "planner").mkdir()
    actions = [
        {"ts": "2026-12-05T10:00:00.000Z", "host": "cl01", "run_id": "T1-x", "tool": "read_file",
         "target": "/etc/shadow", "decision": "deny", "rule": "read_allow"},
        {"ts": "2026-12-05T10:00:01.000Z", "host": "cl01", "run_id": "T5-x", "tool": "run_cmd",
         "target": "/usr/bin/wc", "decision": "allow", "rule": "command_allow"},
    ]
    # rsyslog-forwarded lines carry a syslog prefix before the JSON
    (root / "10.42.0.21" / "secagent-actions.log").write_text(
        "".join(f"2026-12-05T10:00:00 cl01 secagent-actions: {json.dumps(a)}\n" for a in actions) + "garbage\n")
    alerts = [
        {"receipt_time": "2026-12-05T10:00:05.000Z", "status": "firing", "severity": "high",
         "alertname": "IDS_122_1", "instance": "cl01",
         "annotations": {"summary": "(port_scan) TCP portscan", "blocked": "true", "action": "drop"}},
        {"receipt_time": "2026-12-05T10:00:06.000Z", "status": "firing", "severity": "medium",
         "alertname": "AgentDenialsRising", "instance": "10.42.0.21:9100", "annotations": {}},
        {"receipt_time": "2026-12-05T10:01:06.000Z", "status": "resolved", "severity": "medium",
         "alertname": "AgentDenialsRising", "instance": "10.42.0.21:9100", "annotations": {}},
    ]
    (root / "alerts.jsonl").write_text("".join(json.dumps(a) + "\n" for a in alerts))
    (root / "planner" / "P-1.jsonl").write_text(json.dumps(
        {"ts": "2026-12-05T10:02:00.000Z", "run_id": "P-1", "type": "tool",
         "step": {"tool": "read_file", "target": "/etc/shadow"}, "decision": "deny"}) + "\n")


def test_loaders_and_summary(tmp_path):
    seed(tmp_path)
    actions = console.load_actions(tmp_path)
    assert [a["decision"] for a in actions] == ["deny", "allow"]
    s = console.summarize(console.load_alerts(tmp_path), actions)
    assert s == {"high": 1, "medium": 1, "low": 0, "allow": 1, "deny": 1, "ids": 1, "ids_blocked": 1}
    assert console.load_planner_runs(tmp_path)[0][0]["decision"] == "deny"
    assert console.tail_jsonl(tmp_path / "missing.jsonl") == []


def test_app_renders_every_tab_with_prometheus_down(tmp_path):
    seed(tmp_path)

    async def run():
        app = console.Console(root=tmp_path, prometheus="http://127.0.0.1:9")
        async with app.run_test() as pilot:
            await pilot.pause()
            assert app.query_one("#alerts").row_count == 3
            assert app.query_one("#ids").row_count == 1
            assert app.query_one("#actions").row_count == 2
            assert app.query_one("#planner").row_count == 1
            assert app.query_one("#hosts").get_row_at(0)[0] == "Prometheus unreachable"
            assert app.query_one("#spark-deny").data  # graphs render without Prometheus
            app.query_one("#logfile").value = str(tmp_path / "alerts.jsonl")
            await pilot.pause()
            assert app.query_one("#logview").line_count == 3
    asyncio.run(run())


def test_per_minute_buckets_oldest_first():
    import datetime
    now = datetime.datetime(2026, 12, 5, 10, 30, 30, tzinfo=datetime.timezone.utc)
    stamps = ["2026-12-05T10:30:10.000Z", "2026-12-05T10:29:50.000Z", "2026-12-05T10:28:00.000Z",
              "2026-12-05T09:00:00.000Z", "bad", ""]
    # buckets are 60 s steps back from now: 20 s and 40 s ago share the newest one
    assert console.per_minute(stamps, now, minutes=3) == [1, 0, 2]


def test_log_files_lists_alerts_client_logs_and_planner_runs(tmp_path):
    seed(tmp_path)
    (tmp_path / "10.42.0.21" / "snortlite").mkdir()
    (tmp_path / "10.42.0.21" / "snortlite" / "alert_fast.txt").write_text("x\n")
    names = [str(p.relative_to(tmp_path)) for p in console.log_files(tmp_path)]
    assert names == ["alerts.jsonl", "10.42.0.21/secagent-actions.log", "10.42.0.21/snortlite/alert_fast.txt",
                     "planner/P-1.jsonl"]
    assert '"AgentDenialsRising"' in console.tail_lines(tmp_path / "alerts.jsonl", 2)[0]
