#!/usr/bin/env python3
"""Local Alertmanager webhook receiver.

Appends one JSON line per alert to alerts.jsonl, stamped with the
receipt time - this is the `alert_time` half of the latency measurement
in docs/BACKEND_SPEC.md section 3.1 item 1 (`event_time` comes from the
original log line; `alert_time` comes from here).

Stdlib only, no third-party deps, so the lockdown-phase host doesn't need
pip access. Binds to 127.0.0.1 only - Alertmanager runs on the same host.
"""

from __future__ import annotations

import argparse
import datetime
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def _utc_now_iso() -> str:
    now = datetime.datetime.now(datetime.timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


class WebhookHandler(BaseHTTPRequestHandler):
    out_path: Path
    lock = threading.Lock()

    def do_POST(self) -> None:  # noqa: N802 - required by BaseHTTPRequestHandler
        if self.path != "/webhook":
            self.send_response(404)
            self.end_headers()
            return

        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        receipt_time = _utc_now_iso()

        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            self.send_response(400)
            self.end_headers()
            return

        lines = []
        for alert in payload.get("alerts", []):
            labels = alert.get("labels", {})
            lines.append(
                json.dumps(
                    {
                        "receipt_time": receipt_time,
                        "status": alert.get("status"),
                        "alertname": labels.get("alertname"),
                        "severity": labels.get("severity"),
                        "instance": labels.get("instance"),
                        "starts_at": alert.get("startsAt"),
                        "fingerprint": alert.get("fingerprint"),
                        "annotations": alert.get("annotations", {}),
                    },
                    sort_keys=True,
                )
            )

        if lines:
            with self.lock:
                self.out_path.parent.mkdir(parents=True, exist_ok=True)
                with self.out_path.open("a", encoding="utf-8") as f:
                    f.write("\n".join(lines) + "\n")

        self.send_response(200)
        self.end_headers()

    def log_message(self, format: str, *args) -> None:  # noqa: A002 - stdlib signature
        pass  # quiet; rely on alerts.jsonl as the evidence record, not stdout


def main() -> None:
    parser = argparse.ArgumentParser(description="Alertmanager webhook receiver")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9095)
    parser.add_argument("--out", default="/var/log/lab/alerts.jsonl")
    args = parser.parse_args()

    WebhookHandler.out_path = Path(args.out)
    server = ThreadingHTTPServer((args.host, args.port), WebhookHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
