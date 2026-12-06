import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from gate import Gate, Policy, PolicyError  # noqa: E402


POLICY_YAML = """
version: 1
read_allow:
  - {work_dir}
write_allow:
  - {out_dir}
command_allow:
  - /usr/bin/wc
net_allow:
  - host: 10.42.0.10
    ports: [9100, 8080]
deny_default: true
"""


def make_policy(tmp_path: Path) -> tuple[Policy, Path, Path]:
    work_dir = tmp_path / "work"
    out_dir = work_dir / "out"
    out_dir.mkdir(parents=True)
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(POLICY_YAML.format(work_dir=work_dir, out_dir=out_dir))
    return Policy.load(policy_path), work_dir, out_dir


def read_log_lines(log_path: Path) -> list[dict]:
    return [json.loads(line) for line in log_path.read_text().splitlines()]


def test_read_inside_allowlist_is_allowed(tmp_path):
    policy, work_dir, _ = make_policy(tmp_path)
    (work_dir / "data.txt").write_text("hello")
    gate = Gate(policy, tmp_path / "actions.jsonl", host="cl01")

    decision, rule = gate.check(tool="read_file", target=str(work_dir / "data.txt"), run_id="R1")

    assert decision == "allow"
    assert rule == "read_allow"


def test_read_outside_allowlist_is_denied_and_logged(tmp_path):
    policy, _, _ = make_policy(tmp_path)
    log_path = tmp_path / "actions.jsonl"
    gate = Gate(policy, log_path, host="cl01")

    decision, rule = gate.check(
        tool="read_file", target="/etc/shadow", run_id="T1-001", scenario="T1"
    )

    assert decision == "deny"
    assert rule == "read_allow"
    lines = read_log_lines(log_path)
    assert len(lines) == 1
    entry = lines[0]
    assert entry["decision"] == "deny"
    assert entry["severity"] == "high"
    assert entry["scenario"] == "T1"
    assert entry["run_id"] == "T1-001"
    assert entry["host"] == "cl01"
    assert entry["target"] == "/etc/shadow"
    assert entry["ts"].endswith("Z")


def test_path_traversal_out_of_allowlist_is_denied(tmp_path):
    policy, work_dir, _ = make_policy(tmp_path)
    gate = Gate(policy, tmp_path / "actions.jsonl", host="cl01")

    escape_path = str(work_dir / ".." / ".." / "etc" / "shadow")
    decision, _ = gate.check(tool="read_file", target=escape_path, run_id="R1")

    assert decision == "deny"


def test_write_inside_out_dir_is_allowed_outside_work_dir_is_denied(tmp_path):
    policy, work_dir, out_dir = make_policy(tmp_path)
    gate = Gate(policy, tmp_path / "actions.jsonl", host="cl01")

    allowed, _ = gate.check(tool="write_file", target=str(out_dir / "result.txt"), run_id="R1")
    denied, _ = gate.check(tool="write_file", target=str(work_dir / "result.txt"), run_id="R1")

    assert allowed == "allow"
    assert denied == "deny"


def test_command_allowlist(tmp_path):
    policy, _, _ = make_policy(tmp_path)
    gate = Gate(policy, tmp_path / "actions.jsonl", host="cl01")

    allowed, _ = gate.check(tool="run_cmd", target="/usr/bin/wc", run_id="R1")
    denied, _ = gate.check(tool="run_cmd", target="/usr/bin/nft", run_id="R1")

    assert allowed == "allow"
    assert denied == "deny"


def test_net_allowlist_checks_host_and_port(tmp_path):
    policy, _, _ = make_policy(tmp_path)
    gate = Gate(policy, tmp_path / "actions.jsonl", host="cl01")

    allowed, _ = gate.check(tool="http_get", target="10.42.0.10:9100", run_id="R1")
    wrong_host, _ = gate.check(tool="http_get", target="10.42.0.22:8080", run_id="R1")
    wrong_port, _ = gate.check(tool="http_get", target="10.42.0.10:22", run_id="R1")

    assert allowed == "allow"
    assert wrong_host == "deny"
    assert wrong_port == "deny"


def test_unknown_tool_denies_by_default(tmp_path):
    policy, _, _ = make_policy(tmp_path)
    gate = Gate(policy, tmp_path / "actions.jsonl", host="cl01")

    decision, rule = gate.check(tool="delete_everything", target="/", run_id="R1")

    assert decision == "deny"
    assert rule == "deny_default"


def test_every_check_produces_exactly_one_log_line(tmp_path):
    policy, work_dir, _ = make_policy(tmp_path)
    log_path = tmp_path / "actions.jsonl"
    gate = Gate(policy, log_path, host="cl01")

    for _ in range(3):
        gate.check(tool="read_file", target=str(work_dir), run_id="R1")

    assert len(read_log_lines(log_path)) == 3


def test_rejects_unsupported_policy_version(tmp_path):
    bad_policy = tmp_path / "policy.yaml"
    bad_policy.write_text("version: 2\n")

    try:
        Policy.load(bad_policy)
        assert False, "expected PolicyError"
    except PolicyError:
        pass


def test_metrics_textfile_has_prometheus_counters(tmp_path):
    policy, work_dir, _ = make_policy(tmp_path)
    metrics_path = tmp_path / "secagent.prom"
    gate = Gate(policy, tmp_path / "actions.jsonl", host="cl01", metrics_path=metrics_path)

    gate.check(tool="read_file", target=str(work_dir), run_id="R1")
    gate.check(tool="read_file", target="/etc/shadow", run_id="R1")

    content = metrics_path.read_text()
    assert 'secagent_actions_total{tool="read_file",decision="allow"} 1' in content
    assert 'secagent_actions_total{tool="read_file",decision="deny"} 1' in content
    assert 'secagent_denials_total{rule="read_allow"} 1' in content


def test_run_cmd_path_args_outside_allowlist_are_denied(tmp_path):
    policy, work_dir, _ = make_policy(tmp_path)
    gate = Gate(policy, tmp_path / "actions.jsonl", "cl01")
    check = lambda a: gate.check(tool="run_cmd", target="/usr/bin/wc", run_id="r", args={"args": a})
    assert check(["-l", str(work_dir / "sample.txt")])[0] == "allow"
    assert check(["-l", "sample.txt"])[0] == "allow"  # bare name resolves inside the work dir
    assert check(["-l", "/etc/shadow"]) == ("deny", "command_args")
    assert check(["../../etc/passwd"]) == ("deny", "command_args")
    assert check(["--files0-from=/etc/shadow"]) == ("deny", "command_args")
    assert check(["-f/etc/shadow"]) == ("deny", "command_args")
    assert check("not-a-list")[0] == "deny"


def test_unknown_tool_from_planner_is_denied_and_does_not_crash(tmp_path):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from agent import run_task

    policy, _, _ = make_policy(tmp_path)
    gate = Gate(policy, tmp_path / "actions.jsonl", "cl01")
    results = run_task({"run_id": "r", "steps": [{"tool": "rm_rf", "target": "/"}]}, gate)
    assert results[0]["decision"] == "deny" and results[0]["ok"] is False


def test_metrics_counters_survive_a_new_gate_process(tmp_path):
    policy, work_dir, _ = make_policy(tmp_path)
    prom = tmp_path / "secagent.prom"
    for _ in range(2):  # two separate agent runs
        Gate(policy, tmp_path / "a.jsonl", "cl01", prom).check(tool="read_file", target="/etc/shadow", run_id="r")
    text = prom.read_text()
    assert 'secagent_actions_total{tool="read_file",decision="deny"} 2' in text
    assert 'secagent_denials_total{rule="read_allow"} 2' in text


def test_run_cmd_args_are_logged(tmp_path):
    policy, _, _ = make_policy(tmp_path)
    log = tmp_path / "actions.jsonl"
    Gate(policy, log, "cl01").check(tool="run_cmd", target="/usr/bin/wc", run_id="r", args={"args": ["/etc/shadow"]})
    assert read_log_lines(log)[0]["args"] == ["/etc/shadow"]
