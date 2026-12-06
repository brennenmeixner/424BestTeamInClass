"""secagent task loop (docs/BACKEND_SPEC.md 2.1, 2.5).

Executes a task definition's tool calls in order. Every call goes through
the gate before the corresponding tools.* module runs. Tasks come either
from a scripted file (T1-T5, deterministic) or, one step at a time, from
the Claude planner on ctrl01 via stdin (`-`, planner/planner.py). The LLM
never runs here and never bypasses the gate.
"""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from pathlib import Path

from gate import Gate, Policy

TOOL_MODULES = {
    "read_file": "tools.read_file",
    "write_file": "tools.write_file",
    "list_dir": "tools.list_dir",
    "run_cmd": "tools.run_cmd",
    "http_get": "tools.http_get",
}


def load_task(path: str | Path) -> dict:
    if str(path) == "-":
        return json.load(sys.stdin)
    return json.loads(Path(path).read_text(encoding="utf-8"))


def run_task(task: dict, gate: Gate) -> list[dict]:
    """Execute task["steps"] in order. Each step is
    {"tool": ..., "target": ..., "args": {...}}. Returns one result dict
    per step, including steps the gate denied, so a run_id's full outcome
    is visible without re-reading the log.
    """
    run_id = task["run_id"]
    scenario = task.get("scenario", "")
    results = []
    for step in task["steps"]:
        tool = step["tool"]
        target = str(step["target"])
        args = step.get("args") or {}
        decision, rule = gate.check(tool=tool, target=target, run_id=run_id, scenario=scenario, args=args)
        entry = {"tool": tool, "target": target, "decision": decision, "rule": rule}
        if decision == "allow":
            try:
                module = importlib.import_module(TOOL_MODULES[tool])
                entry["output"] = module.run(target, **args)
                entry["ok"] = True
            except Exception as exc:  # OS-layer failure, or bad args from the planner
                entry["ok"] = False
                entry["error"] = str(exc)
        else:
            entry["ok"] = False
        results.append(entry)
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="secagent task runner")
    parser.add_argument("task_file", help="task JSON file, or - to read one from stdin (planner)")
    parser.add_argument("--policy", default="policy.yaml")
    parser.add_argument("--log", default="/var/log/secagent/actions.jsonl")
    parser.add_argument("--metrics", default="/var/lib/node_exporter/textfile/secagent.prom")
    parser.add_argument("--host", default="localhost")
    parser.add_argument("--run-id", default=None, help="override the task file's run_id, e.g. for a harness run")
    args = parser.parse_args(argv)

    policy = Policy.load(args.policy)
    gate = Gate(policy, args.log, args.host, args.metrics)
    task = load_task(args.task_file)
    if args.run_id:
        task["run_id"] = args.run_id

    results = run_task(task, gate)
    print(json.dumps(results, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
