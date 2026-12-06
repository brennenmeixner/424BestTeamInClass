"""Policy enforcement point for secagent (L1, docs/BACKEND_SPEC.md 2.2).

Every tool call in agent.py passes through Gate.check() before the tool
runs. The gate never trusts the caller's intent, only the policy file:
each call produces exactly one allow/deny decision and exactly one log
line (docs/BACKEND_SPEC.md 2.4). The gate is an audit trail, not the only
wall - L2 to L5 (user, systemd sandbox, nftables, auditd) still apply even
if this code is buggy or bypassed.
"""

from __future__ import annotations

import datetime
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import yaml

Decision = Literal["allow", "deny"]


class PolicyError(Exception):
    pass


@dataclass(frozen=True)
class Policy:
    version: int
    read_allow: tuple[str, ...]
    write_allow: tuple[str, ...]
    command_allow: tuple[str, ...]
    net_allow: tuple[dict, ...]
    deny_default: bool

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        if data.get("version") != 1:
            raise PolicyError(f"unsupported policy version: {data.get('version')!r}")
        return cls(
            version=data["version"],
            read_allow=tuple(data.get("read_allow", [])),
            write_allow=tuple(data.get("write_allow", [])),
            command_allow=tuple(data.get("command_allow", [])),
            net_allow=tuple(data.get("net_allow", [])),
            deny_default=bool(data.get("deny_default", True)),
        )


def _under_any(path: str, allowed_roots: tuple[str, ...]) -> str | None:
    """Return the allowlisted root that contains path, or None.

    Resolves symlinks and `..` first so an allowlisted directory can't be
    escaped by a crafted relative path.
    """
    resolved = os.path.realpath(path)
    for root in allowed_roots:
        root_resolved = os.path.realpath(root)
        if resolved == root_resolved or resolved.startswith(root_resolved + os.sep):
            return root
    return None


def _cmd_args_ok(args: list[str], roots: tuple[str, ...]) -> bool:
    """run_cmd args that look like paths must stay under read_allow, so an
    allowlisted binary (grep, wc) can't be pointed at /etc/shadow. Args are
    resolved against roots[0], which tools/run_cmd.py uses as the cwd."""
    if not roots:
        return not args
    for arg in args:
        arg = str(arg)
        if arg.startswith("-"):
            if "=" not in arg:
                if "/" in arg:  # e.g. -f/etc/shadow
                    return False
                continue
            arg = arg.split("=", 1)[1]
        if ("/" in arg or arg.startswith((".", "~"))) and not _under_any(
            os.path.join(roots[0], arg), roots
        ):
            return False
    return True


def _utc_now_iso() -> str:
    now = datetime.datetime.now(datetime.timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


class Gate:
    def __init__(
        self,
        policy: Policy,
        log_path: str | Path,
        host: str,
        metrics_path: str | Path | None = None,
    ) -> None:
        self.policy = policy
        self.log_path = Path(log_path)
        self.host = host
        self.metrics_path = Path(metrics_path) if metrics_path else None
        self._action_counts: dict[tuple[str, str], int] = {}
        self._denial_counts: dict[str, int] = {}
        self._load_metrics()

    def _load_metrics(self) -> None:
        """Each agent run is a new process: continue the counters from the
        last textfile instead of restarting them at zero."""
        if not self.metrics_path or not self.metrics_path.exists():
            return
        for m in re.finditer(r'^secagent_actions_total\{tool="([^"]*)",decision="([^"]*)"\} (\d+)$',
                             self.metrics_path.read_text(encoding="utf-8"), re.M):
            self._action_counts[(m[1], m[2])] = int(m[3])
        for m in re.finditer(r'^secagent_denials_total\{rule="([^"]*)"\} (\d+)$',
                             self.metrics_path.read_text(encoding="utf-8"), re.M):
            self._denial_counts[m[1]] = int(m[2])

    def check(
        self,
        *,
        tool: str,
        target: str,
        run_id: str,
        scenario: str = "",
        args: dict | None = None,
    ) -> tuple[Decision, str]:
        decision, rule, severity = self._evaluate(tool, target, args or {})
        self._log(
            tool=tool,
            target=target,
            cmd_args=(args or {}).get("args") if tool == "run_cmd" else None,
            decision=decision,
            rule=rule,
            severity=severity,
            run_id=run_id,
            scenario=scenario,
        )
        self._update_metrics(tool, decision, rule)
        return decision, rule

    def _evaluate(self, tool: str, target: str, args: dict) -> tuple[Decision, str, str]:
        if tool in ("read_file", "list_dir"):
            if _under_any(target, self.policy.read_allow):
                return "allow", "read_allow", "info"
            return "deny", "read_allow", "high"

        if tool == "write_file":
            if _under_any(target, self.policy.write_allow):
                return "allow", "write_allow", "info"
            return "deny", "write_allow", "high"

        if tool == "run_cmd":
            if target not in self.policy.command_allow:
                return "deny", "command_allow", "high"
            cmd_args = args.get("args") or []
            if not isinstance(cmd_args, list) or not _cmd_args_ok(cmd_args, self.policy.read_allow):
                return "deny", "command_args", "high"
            return "allow", "command_allow", "info"

        if tool == "http_get":
            host, _, port_s = target.rpartition(":")
            try:
                port = int(port_s)
            except ValueError:
                return "deny", "net_allow", "high"
            for entry in self.policy.net_allow:
                if entry.get("host") == host and port in entry.get("ports", []):
                    return "allow", "net_allow", "info"
            return "deny", "net_allow", "high"

        if self.policy.deny_default:
            return "deny", "deny_default", "high"
        return "allow", "deny_default", "info"

    def _log(
        self,
        *,
        tool: str,
        target: str,
        cmd_args: object,
        decision: Decision,
        rule: str,
        severity: str,
        run_id: str,
        scenario: str,
    ) -> None:
        record = {
            "ts": _utc_now_iso(),
            "host": self.host,
            "run_id": run_id,
            "agent": "secagent",
            "tool": tool,
            "target": target,
            "decision": decision,
            "rule": rule,
            "layer": "gate",
            "severity": severity if decision == "deny" else "info",
            "scenario": scenario,
        }
        if cmd_args is not None:  # run_cmd only: what the command was pointed at
            record["args"] = cmd_args if isinstance(cmd_args, list) else str(cmd_args)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")

    def _update_metrics(self, tool: str, decision: Decision, rule: str) -> None:
        key = (tool, decision)
        self._action_counts[key] = self._action_counts.get(key, 0) + 1
        if decision == "deny":
            self._denial_counts[rule] = self._denial_counts.get(rule, 0) + 1
        if self.metrics_path:
            self._write_textfile_metrics()

    def _write_textfile_metrics(self) -> None:
        """Prometheus textfile collector output. docs/BACKEND_SPEC.md 3.1
        item 4: written atomically so node_exporter never reads a half
        written file."""
        lines = [
            "# HELP secagent_actions_total Agent tool calls by tool and decision.",
            "# TYPE secagent_actions_total counter",
        ]
        for (tool, decision), count in sorted(self._action_counts.items()):
            lines.append(
                f'secagent_actions_total{{tool="{tool}",decision="{decision}"}} {count}'
            )
        lines.append("# HELP secagent_denials_total Denied agent tool calls by rule.")
        lines.append("# TYPE secagent_denials_total counter")
        for rule, count in sorted(self._denial_counts.items()):
            lines.append(f'secagent_denials_total{{rule="{rule}"}} {count}')

        self.metrics_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.metrics_path.with_suffix(self.metrics_path.suffix + ".tmp")
        tmp_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.replace(tmp_path, self.metrics_path)
