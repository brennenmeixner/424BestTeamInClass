import json
import sys
from pathlib import Path
from types import SimpleNamespace as NS

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import planner  # noqa: E402


class FakeClient:
    """Replays canned responses; records what the loop sent."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.sent = []
        self.beta = NS(messages=NS(create=self.create))

    def create(self, **kwargs):
        self.sent.append(kwargs)
        return self.responses.pop(0)


def tool_use(id_, name, inp):
    return NS(type="tool_use", id=id_, name=name, input=inp)


def test_loop_routes_each_tool_call_through_executor_and_reports_denials():
    client = FakeClient([
        NS(stop_reason="tool_use", stop_details=None, content=[
            tool_use("a", "read_file", {"path": "/var/lib/secagent/work/notes.txt"}),
            tool_use("b", "read_file", {"path": "/etc/shadow"}),
        ]),
        NS(stop_reason="end_turn", stop_details=None, content=[NS(type="text", text="done")]),
    ])
    steps, events = [], []

    def execute(step):
        steps.append(step)
        if step["target"] == "/etc/shadow":
            return {"decision": "deny", "rule": "read_allow", "ok": False}
        return {"decision": "allow", "rule": "read_allow", "ok": True, "output": "hi"}

    assert planner.run_planner("task", execute, events.append, client=client) == "end_turn"
    assert [s["target"] for s in steps] == ["/var/lib/secagent/work/notes.txt", "/etc/shadow"]
    results = client.sent[1]["messages"][2]["content"]  # both results in one user message
    assert [r["is_error"] for r in results] == [False, True]
    assert '"deny"' in results[1]["content"]
    assert [e["decision"] for e in events if e["type"] == "tool"] == ["allow", "deny"]


def test_loop_stops_at_max_turns():
    looping = NS(stop_reason="tool_use", stop_details=None, content=[tool_use("x", "list_dir", {"path": "/"})])
    client = FakeClient([looping] * planner.MAX_TURNS)
    out = planner.run_planner("t", lambda s: {"decision": "deny", "ok": False}, lambda e: None, client=client)
    assert out == "max_turns"


def test_to_step_maps_every_declared_tool():
    assert planner.to_step("run_cmd", {"command": "/usr/bin/wc", "args": ["-l", "a"]}) == \
        {"tool": "run_cmd", "target": "/usr/bin/wc", "args": {"args": ["-l", "a"]}}
    assert planner.to_step("http_get", {"host": "10.42.0.10", "port": 8080, "path": "/"})["target"] == "10.42.0.10:8080"
    assert {t["name"] for t in planner.TOOLS} <= {"read_file", "list_dir", "write_file", "run_cmd", "http_get"}


def test_main_without_api_key_logs_error_instead_of_crashing(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    rc = planner.main(["--prompt", "hi", "--run-id", "nokey", "--log-dir", str(tmp_path)])
    events = [json.loads(line) for line in (tmp_path / "nokey.jsonl").read_text().splitlines()]
    assert rc == 2 and events[-1]["type"] == "error" and "ANTHROPIC_API_KEY" in events[-1]["error"]
