"""SecAgent Console: the administrator's terminal UI on ctrl01
(docs/BACKEND_SPEC.md 3.6). Replaces the Grafana dashboards.

Reads only what the pipeline already writes on ctrl01:
  /var/log/lab/alerts.jsonl                 webhook receiver (CrowdSec, Prometheus and snortlite alerts)
  /var/log/lab/<client-ip>/secagent-actions.log   gate decisions forwarded by rsyslog
  /var/log/lab/planner/<run>.jsonl          Claude planner transcripts
  Prometheus HTTP API                       host up / CPU / memory
and can start a Claude planner run. Run: python3 console.py  (q quits)
"""

from __future__ import annotations

import collections
import datetime
import json
import os
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path

from textual.app import App, ComposeResult
from textual.containers import VerticalScroll
from textual.widgets import (DataTable, Footer, Header, Input, Log, Select, Sparkline, Static, TabbedContent,
                             TabPane)

LAB_LOG = Path("/var/log/lab")
PROMETHEUS = "http://127.0.0.1:9090"
PLANNER = Path(__file__).resolve().parent.parent / "planner" / "planner.py"
SEV_STYLE = {"high": "bold #FF5C6C", "medium": "#F5A524", "low": "#8FA1AF", "info": "#8FA1AF"}
DECISION_STYLE = {"allow": "#3DDC97", "deny": "bold #FF5C6C"}


# --- data (pure, unit-tested) ----------------------------------------------------

def tail_jsonl(path: Path, n: int = 500) -> list[dict]:
    """Last n JSON objects of a file. Lines forwarded by rsyslog carry a
    syslog prefix, so parse from the first '{'. Bad lines are skipped."""
    if not path.exists():
        return []
    with path.open(encoding="utf-8", errors="replace") as f:
        lines = collections.deque(f, maxlen=n)
    rows = []
    for line in lines:
        i = line.find("{")
        if i < 0:
            continue
        try:
            rows.append(json.loads(line[i:]))
        except json.JSONDecodeError:
            continue
    return rows


def load_alerts(root: Path) -> list[dict]:
    return tail_jsonl(root / "alerts.jsonl")


def load_actions(root: Path) -> list[dict]:
    rows = [r for p in sorted(root.glob("*/secagent-actions.log")) for r in tail_jsonl(p)]
    return sorted(rows, key=lambda r: r.get("ts", ""))


def load_planner_runs(root: Path) -> list[list[dict]]:
    runs = [tail_jsonl(p, 1000) for p in (root / "planner").glob("*.jsonl")]
    return sorted((r for r in runs if r), key=lambda r: r[0].get("ts", ""))


def summarize(alerts: list[dict], actions: list[dict]) -> dict:
    firing = [a for a in alerts if a.get("status") == "firing"]
    sev = collections.Counter(a.get("severity") or "low" for a in firing)
    dec = collections.Counter(a.get("decision") for a in actions)
    ids = [a for a in firing if (a.get("alertname") or "").startswith("IDS_")]
    return {
        "high": sev["high"], "medium": sev["medium"], "low": sev["low"],
        "allow": dec["allow"], "deny": dec["deny"],
        "ids": len(ids),
        "ids_blocked": sum(1 for a in ids if (a.get("annotations") or {}).get("blocked") == "true"),
    }


def per_minute(stamps: list[str], now: datetime.datetime, minutes: int = 30) -> list[int]:
    """Events per minute over the last `minutes` minutes, oldest first.
    Stamps are the repo's `...Z` UTC format; unparsable ones are skipped."""
    counts = [0] * minutes
    for s in stamps:
        try:
            t = datetime.datetime.strptime(s.rstrip("Z"), "%Y-%m-%dT%H:%M:%S.%f").replace(tzinfo=datetime.timezone.utc)
        except (AttributeError, ValueError):
            continue
        age = int((now - t).total_seconds() // 60)
        if 0 <= age < minutes:
            counts[minutes - 1 - age] += 1
    return counts


def log_files(root: Path) -> list[Path]:
    """Every log ctrl01 holds: alerts, per-client logs, snortlite (Docker demo), latest planner runs."""
    files = [root / "alerts.jsonl"] if (root / "alerts.jsonl").exists() else []
    files += sorted(root.glob("*/*.log")) + sorted(root.glob("*/snortlite/alert_fast.txt"))
    files += sorted((root / "planner").glob("*.jsonl"), key=lambda p: p.stat().st_mtime)[-10:]
    return files


def tail_lines(path: Path, n: int = 300) -> list[str]:
    try:
        with path.open(encoding="utf-8", errors="replace") as f:
            return [line.rstrip("\n") for line in collections.deque(f, maxlen=n)]
    except OSError:
        return []


def prom_range(expr: str, base: str = PROMETHEUS, minutes: int = 15, step: int = 30) -> dict[str, list[float]] | None:
    """instance -> values over the last `minutes`, or None if Prometheus is unreachable."""
    end = datetime.datetime.now(datetime.timezone.utc).timestamp()
    url = f"{base}/api/v1/query_range?" + urllib.parse.urlencode(
        {"query": expr, "start": end - minutes * 60, "end": end, "step": step})
    try:
        with urllib.request.urlopen(url, timeout=2) as resp:  # noqa: S310 - local Prometheus
            data = json.load(resp)
    except (OSError, ValueError):
        return None
    return {r["metric"].get("instance", "?"): [float(v) for _, v in r["values"]]
            for r in data.get("data", {}).get("result", [])}


def prom_query(expr: str, base: str = PROMETHEUS) -> dict[str, float] | None:
    """instance -> value, or None if Prometheus is unreachable."""
    url = f"{base}/api/v1/query?" + urllib.parse.urlencode({"query": expr})
    try:
        with urllib.request.urlopen(url, timeout=2) as resp:  # noqa: S310 - local Prometheus
            data = json.load(resp)
    except (OSError, ValueError):
        return None
    return {r["metric"].get("instance", "?"): float(r["value"][1]) for r in data.get("data", {}).get("result", [])}


# --- UI ----------------------------------------------------------------------------

GRAPHS = [  # sparkline id, label (per-minute series over the last 30 min)
    ("alerts", "Alerts per minute (firing)"),
    ("high", "High-severity alerts per minute"),
    ("deny", "Gate denials per minute"),
    ("allow", "Gate allows per minute"),
]


class Console(App):
    TITLE = "SecAgent Console"
    SUB_TITLE = f"lab {os.environ.get('LAB_NET_PREFIX', '10.42.0')}.0/24 (synthetic data)"
    BINDINGS = [("q", "quit", "Quit"), ("r", "refresh", "Refresh")]
    CSS = """
    Screen { background: #0B1014; color: #E6EDF2; }
    #stats { height: 3; padding: 1 2; background: #121A21; }
    DataTable { background: #121A21; }
    DataTable > .datatable--header { background: #18232C; color: #8FA1AF; }
    DataTable > .datatable--cursor { background: #2DD4BF 30%; }
    Input { border: tall #243340; }
    Input:focus { border: tall #2DD4BF; }
    .graph-label { padding: 1 2 0 2; color: #8FA1AF; }
    Sparkline { height: 3; margin: 0 2; }
    Log { background: #121A21; }
    """

    def __init__(self, root: Path = LAB_LOG, prometheus: str = PROMETHEUS) -> None:
        super().__init__()
        self.root, self.prometheus = root, prometheus
        self._log_files: list[str] = []
        self._log_shown: tuple = ()  # (path, size) currently in the Log widget

    def compose(self) -> ComposeResult:
        yield Header()
        with TabbedContent():
            with TabPane("Overview", id="overview"):
                yield Static(id="stats")
                yield DataTable(id="recent")
            with TabPane("Alerts", id="alerts-tab"):
                yield DataTable(id="alerts")
            with TabPane("IDS/IPS", id="ids-tab"):
                yield DataTable(id="ids")
            with TabPane("Agent", id="agent-tab"):
                yield DataTable(id="actions")
            with TabPane("Planner", id="planner-tab"):
                yield Input(placeholder="Task for the Claude planner on cl01, Enter to run", id="prompt")
                yield DataTable(id="planner")
            with TabPane("Hosts", id="hosts-tab"):
                yield DataTable(id="hosts")
            with TabPane("Graphs", id="graphs-tab"):
                with VerticalScroll(id="graphs"):
                    for key, _ in GRAPHS:
                        yield Static(classes="graph-label", id=f"lbl-{key}")
                        yield Sparkline([0], id=f"spark-{key}", summary_function=max)
            with TabPane("Logs", id="logs-tab"):
                yield Select([], prompt="Choose a log", id="logfile")
                yield Log(id="logview", max_lines=2000)
        yield Footer()

    def on_mount(self) -> None:
        cols = {
            "recent": ("Received", "Severity", "Alert", "Host", "Summary"),
            "alerts": ("Received", "Status", "Severity", "Alert", "Host", "Summary"),
            "ids": ("Event time", "Action", "Blocked", "Rule", "Message", "Src", "Dst"),
            "actions": ("Time", "Host", "Run", "Tool", "Target", "Decision", "Rule"),
            "planner": ("Time", "Run", "Event", "Detail"),
            "hosts": ("Instance", "Up", "CPU %", "Mem %"),
        }
        for table_id, names in cols.items():
            table = self.query_one(f"#{table_id}", DataTable)
            table.cursor_type = "row"
            table.zebra_stripes = True
            table.add_columns(*names)
        self.action_refresh()
        self.set_interval(2, self.action_refresh)

    def _fill(self, table_id: str, rows: list[tuple]) -> None:
        table = self.query_one(f"#{table_id}", DataTable)
        table.clear()
        for row in reversed(rows[-300:]):  # newest first
            table.add_row(*row)

    def action_refresh(self) -> None:
        alerts, actions = load_alerts(self.root), load_actions(self.root)
        s = summarize(alerts, actions)
        self.query_one("#stats", Static).update(
            f"[bold #FF5C6C]{s['high']} high[/]  [#F5A524]{s['medium']} medium[/]  {s['low']} low alerts"
            f"     gate [#3DDC97]{s['allow']} allowed[/] / [bold #FF5C6C]{s['deny']} denied[/]"
            f"     IDS {s['ids']} events, {s['ids_blocked']} blocked"
        )

        def sev(a):
            v = a.get("severity") or "low"
            return f"[{SEV_STYLE.get(v, '')}]{v}[/]"

        alert_rows = [(a.get("receipt_time", ""), a.get("status", ""), sev(a), a.get("alertname", ""),
                       a.get("instance", ""), (a.get("annotations") or {}).get("summary", "")) for a in alerts]
        self._fill("alerts", alert_rows)
        self._fill("recent", [(r[0], r[2], r[3], r[4], r[5]) for r in alert_rows if r[1] == "firing"][-10:])

        ids_rows = []
        for a in alerts:
            if not (a.get("alertname") or "").startswith("IDS_") or a.get("status") != "firing":
                continue
            ann = a.get("annotations") or {}
            blocked = "[bold #FF5C6C]yes[/]" if ann.get("blocked") == "true" else "no"
            ids_rows.append((ann.get("event_time", ""), ann.get("action", ""), blocked,
                             a.get("alertname", ""), ann.get("summary", ""), ann.get("src", ""), ann.get("dst", "")))
        self._fill("ids", ids_rows)

        self._fill("actions", [
            (r.get("ts", ""), r.get("host", ""), r.get("run_id", ""), r.get("tool", ""), r.get("target", ""),
             f"[{DECISION_STYLE.get(r.get('decision'), '')}]{r.get('decision', '')}[/]", r.get("rule", ""))
            for r in actions])

        plan_rows = []
        for run in load_planner_runs(self.root):
            for e in run:
                if e.get("type") == "tool":
                    d = e.get("decision", "")
                    detail = f"{e['step'].get('tool')} {e['step'].get('target')} -> [{DECISION_STYLE.get(d, '')}]{d}[/]"
                else:
                    detail = str(e.get("text") or e.get("stop_reason") or e.get("error") or e.get("category") or "")
                plan_rows.append((e.get("ts", ""), e.get("run_id", ""), e.get("type", ""), detail[:200]))
        self._fill("planner", plan_rows)

        up = prom_query('up{job="node"}', self.prometheus)
        if up is None:
            self._fill("hosts", [("Prometheus unreachable", "", "", "")])
        else:
            cpu = prom_query('100 - avg by (instance) (rate(node_cpu_seconds_total{mode="idle"}[1m])) * 100', self.prometheus) or {}
            mem = prom_query("(1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes) * 100", self.prometheus) or {}
            self._fill("hosts", [
                (inst, "[#3DDC97]UP[/]" if v == 1 else "[bold #FF5C6C]DOWN[/]",
                 f"{cpu[inst]:.1f}" if inst in cpu else "-", f"{mem[inst]:.1f}" if inst in mem else "-")
                for inst, v in sorted(up.items(), reverse=True)])

        self._refresh_graphs(alerts, actions)
        self._refresh_logs()

    def _set_graph(self, key: str, label: str, data: list[float], unit: str = "") -> None:
        self.query_one(f"#spark-{key}", Sparkline).data = data or [0]
        now, peak = (data[-1], max(data)) if data else (0, 0)
        self.query_one(f"#lbl-{key}", Static).update(f"{label}   now [bold]{now:g}{unit}[/]   peak {peak:g}{unit}")

    def _refresh_graphs(self, alerts: list[dict], actions: list[dict]) -> None:
        now = datetime.datetime.now(datetime.timezone.utc)
        firing = [a for a in alerts if a.get("status") == "firing"]
        series = {
            "alerts": per_minute([a.get("receipt_time", "") for a in firing], now),
            "high": per_minute([a.get("receipt_time", "") for a in firing if a.get("severity") == "high"], now),
            "deny": per_minute([r.get("ts", "") for r in actions if r.get("decision") == "deny"], now),
            "allow": per_minute([r.get("ts", "") for r in actions if r.get("decision") == "allow"], now),
        }
        for key, label in GRAPHS:
            self._set_graph(key, f"{label} (last 30 min)", series[key])
        cpu = prom_range('100 - avg by (instance) (rate(node_cpu_seconds_total{mode="idle"}[1m])) * 100',
                         self.prometheus) or {}
        box = self.query_one("#graphs", VerticalScroll)
        for inst, values in sorted(cpu.items()):
            key = "cpu-" + "".join(c if c.isalnum() else "-" for c in inst)
            if not self.query(f"#spark-{key}"):  # first time this host reports: add its graph
                box.mount(Static(classes="graph-label", id=f"lbl-{key}"), Sparkline([0], id=f"spark-{key}"))
                continue  # widgets mount after this refresh; fill them on the next one
            self._set_graph(key, f"CPU {inst} (last 15 min)", [round(v, 1) for v in values], "%")

    def _refresh_logs(self) -> None:
        files = [str(p) for p in log_files(self.root)]
        select = self.query_one("#logfile", Select)
        if files != self._log_files:
            self._log_files = files
            current = select.value
            select.set_options([(str(Path(f).relative_to(self.root)), f) for f in files])
            if current in files:
                select.value = current
        if select.value in (Select.BLANK, None) or not isinstance(select.value, str):
            return
        path = Path(select.value)
        state = (select.value, path.stat().st_size if path.exists() else -1)
        if state != self._log_shown:  # only redraw when the file changed, so scrolling is not reset
            self._log_shown = state
            view = self.query_one("#logview", Log)
            view.clear()
            view.write_lines(tail_lines(path))

    def on_select_changed(self, event: Select.Changed) -> None:
        self._log_shown = ()
        self._refresh_logs()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        prompt = event.value.strip()
        if not prompt:
            return
        event.input.value = ""
        # Detached: the run writes its transcript under /var/log/lab/planner, which refresh shows.
        subprocess.Popen(  # noqa: S603 - fixed argv, prompt passed as one argument, no shell
            [sys.executable, str(PLANNER), "--prompt", prompt, "--log-dir", str(self.root / "planner")],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
        )
        self.notify("Planner run started")


if __name__ == "__main__":
    Console().run()
