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
    asyncio.run(run())
