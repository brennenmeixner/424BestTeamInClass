"""The receiver lives in the Ansible role (deployed to ctrl01); its output
is what collect.py matches, so it is tested here."""
import json
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "ansible/roles/control_alertmanager/files"))

import webhook_receiver  # noqa: E402


@pytest.fixture
def server(tmp_path):
    webhook_receiver.WebhookHandler.out_path = tmp_path / "alerts.jsonl"
    srv = ThreadingHTTPServer(("127.0.0.1", 0), webhook_receiver.WebhookHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", tmp_path / "alerts.jsonl"
    srv.shutdown()


def post(url, body):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST")
    try:
        return urllib.request.urlopen(req, timeout=5).status
    except urllib.error.HTTPError as e:
        return e.code


def test_both_sources_land_in_one_file(server):
    base, out = server
    am = {"alerts": [{"status": "firing", "labels": {"alertname": "IDS_122_1", "severity": "medium", "instance": "cl01"},
                      "annotations": {"summary": "portscan"}}]}
    cs = [{"scenario": "secagent/t1-unauthorized-read", "message": "t1 fired", "uuid": "u1",
           "source": {"scope": "file", "value": "/var/log/lab/10.42.0.21/secagent-actions.log"}},
          {"scenario": "crowdsecurity/ssh-bf", "source": {"ip": "10.42.0.22"}}]
    assert post(f"{base}/webhook", am) == 200
    assert post(f"{base}/crowdsec", cs) == 200
    rows = [json.loads(line) for line in out.read_text().splitlines()]
    assert [r["alertname"] for r in rows] == ["IDS_122_1", "CS_secagent/t1-unauthorized-read", "CS_crowdsecurity/ssh-bf"]
    assert rows[2]["instance"] == "10.42.0.22" and all(r["receipt_time"].endswith("Z") for r in rows)


def test_bad_input_is_rejected(server):
    base, out = server
    assert post(f"{base}/crowdsec", {"not": "a list"}) == 400
    assert post(f"{base}/other", []) == 404
    assert not out.exists()
