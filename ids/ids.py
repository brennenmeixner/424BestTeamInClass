"""snortlite: a Snort-inspired network IDS/IPS for the lab clients
(docs/BACKEND_SPEC.md 3.5). Stdlib only.

Features modelled on Snort: rule language (rules.py), variables, rule
action ordering (pass > drop > reject > alert > log), threshold/event
filtering, an sfPortscan-like preprocessor (gid 122), alert_fast and
alert_json outputs, and IPS mode.

IPS here is reactive, not inline: a drop/reject rule adds the source to an
nftables set with a timeout, so the packet that fired the rule has already
been delivered, but everything after it is dropped. In IDS mode drop/reject
only alert, as in Snort. shortcut: no NFQUEUE inline mode, add it if the
course needs first-packet blocking.
"""

from __future__ import annotations

import argparse
import collections
import datetime
import ipaddress
import json
import socket
import struct
import subprocess
import sys
import time
import urllib.request
import uuid
from pathlib import Path

import yaml

from rules import Packet, Rule, load_rules

ETH_P_ALL = 0x0003
PROTO_NAMES = {1: "icmp", 6: "tcp", 17: "udp"}
SEVERITY = {1: "high", 2: "medium"}  # anything else: low
PORTSCAN_SID = 1  # gid 122, like Snort's sfPortscan


def decode(frame: bytes) -> Packet | None:
    """Ethernet II -> IPv4 -> TCP/UDP/ICMP. Anything else is ignored."""
    if len(frame) < 34 or frame[12:14] != b"\x08\x00":
        return None
    ip = frame[14:]
    ihl = (ip[0] & 0x0F) * 4
    if ip[0] >> 4 != 4 or ihl < 20 or len(ip) < ihl:
        return None
    total = struct.unpack("!H", ip[2:4])[0]
    ip = ip[:total] if 0 < total <= len(ip) else ip  # drop ethernet padding
    p = Packet(proto=PROTO_NAMES.get(ip[9], "ip"), src=socket.inet_ntoa(ip[12:16]), dst=socket.inet_ntoa(ip[16:20]))
    l4 = ip[ihl:]
    if p.proto == "tcp" and len(l4) >= 20:
        p.sport, p.dport = struct.unpack("!HH", l4[:4])
        p.flags = l4[13]
        p.payload = l4[(l4[12] >> 4) * 4:]
    elif p.proto == "udp" and len(l4) >= 8:
        p.sport, p.dport = struct.unpack("!HH", l4[:4])
        p.payload = l4[8:]
    elif p.proto == "icmp" and len(l4) >= 4:
        p.itype, p.icode = l4[0], l4[1]
        p.payload = l4[8:]
    return p


def _utc_iso(t: float) -> str:
    d = datetime.datetime.fromtimestamp(t, datetime.timezone.utc)
    return d.strftime("%Y-%m-%dT%H:%M:%S.") + f"{d.microsecond // 1000:03d}Z"


class Engine:
    def __init__(self, cfg: dict, rules: list[Rule], host: str, block=None, emit=None) -> None:
        self.cfg = cfg
        self.rules = rules
        self.host = host
        self.ips = cfg.get("mode") == "ips"
        self.never_block = [ipaddress.ip_network(n, strict=False) for n in cfg.get("never_block", [])]
        self.block = block or self._nft_block
        self.emit = emit or self._emit
        self._windows: dict = {}  # (sid, tracked ip) -> (window start, count)
        ps = cfg.get("portscan", {})
        self.ps_on = ps.get("enabled", True)
        self.ps_ports, self.ps_secs = ps.get("ports", 15), ps.get("seconds", 10)
        self.ps_action = ps.get("action", "alert")
        self._scan: dict = collections.defaultdict(dict)  # src -> {(dst, dport): t}
        self._scan_alerted: dict = {}
        self._blocked_until: dict[str, float] = {}  # src -> when its nft block expires

    # --- detection -------------------------------------------------------------
    def process(self, p: Packet, now: float) -> list[dict]:
        # AF_PACKET sees frames before nftables drops them: a source we already
        # blocked would keep alerting, which an inline Snort never would.
        if self._blocked_until.get(p.src, 0.0) > now:
            return []
        events = []
        for rule in self.rules:  # already in action order
            if not rule.matches(p):
                continue
            if rule.action == "pass":
                return []  # pass wins over everything, preprocessors included
            if self._threshold_ok(rule, p, now):
                events.append(self._event(rule.gid, rule.sid, rule.rev, rule.msg, rule.action,
                                          rule.classtype, rule.priority, p, now))
        scan = self._portscan(p, now)
        if scan:
            events.append(scan)
        for e in events:
            if self.ips and e["action"] in ("drop", "reject"):
                e["blocked"] = self._try_block(p.src)
                if e["blocked"]:
                    self._blocked_until[p.src] = now + int(self.cfg.get("block_seconds", 60))
            self.emit(e)
        return events

    def _threshold_ok(self, rule: Rule, p: Packet, now: float) -> bool:
        """Snort event filter semantics, fixed window from the first event:
        limit = first `count` per window, threshold = every count-th,
        both = once per window when the count is reached."""
        t = rule.threshold
        if not t:
            return True
        key = (rule.sid, p.src if t["track"] == "by_src" else p.dst)
        start, n = self._windows.get(key, (None, 0))
        if start is None or now - start >= t["seconds"]:
            start, n = now, 0
        n += 1
        self._windows[key] = (start, n)
        if t["type"] == "limit":
            return n <= t["count"]
        if t["type"] == "threshold":
            return n % t["count"] == 0
        return n == t["count"]  # both

    def _portscan(self, p: Packet, now: float) -> dict | None:
        """Many distinct dst ports from one source in a short window: TCP
        SYN without ACK (connection attempts) and UDP."""
        if not self.ps_on or not (p.proto == "udp" or (p.proto == "tcp" and p.flags & 0x12 == 0x02)):
            return None
        seen = self._scan[p.src]
        seen[(p.dst, p.dport)] = now
        for k in [k for k, t in seen.items() if t <= now - self.ps_secs]:
            del seen[k]
        if len(seen) < self.ps_ports or now - self._scan_alerted.get(p.src, -1e9) < self.ps_secs:
            return None
        self._scan_alerted[p.src] = now
        seen.clear()
        return self._event(122, PORTSCAN_SID, 1, f"(port_scan) {p.proto.upper()} portscan",
                           self.ps_action, "attempted-recon", 2, p, now)

    def _event(self, gid, sid, rev, msg, action, classtype, priority, p: Packet, now: float) -> dict:
        # alert_json field names follow Snort 3's alert_json logger
        return {
            "ts": _utc_iso(now), "host": self.host, "event_id": uuid.uuid4().hex[:12],
            "gid": gid, "sid": sid, "rev": rev, "rule": f"{gid}:{sid}:{rev}", "msg": msg,
            "action": action, "class": classtype, "priority": priority,
            "severity": SEVERITY.get(priority, "low"), "proto": p.proto.upper(),
            "src_addr": p.src, "src_port": p.sport, "dst_addr": p.dst, "dst_port": p.dport,
            "blocked": False,
        }

    # --- IPS -------------------------------------------------------------------
    def _try_block(self, src: str) -> bool:
        addr = ipaddress.ip_address(src)
        if any(addr in n for n in self.never_block):
            return False  # never lock out ctrl01 or the admin host
        return self.block(src)

    def _nft_block(self, src: str) -> bool:
        secs = int(self.cfg.get("block_seconds", 60))
        proc = subprocess.run(
            ["nft", "add", "element", "inet", "lab", "blocklist", "{", f"{src} timeout {secs}s", "}"],
            capture_output=True, text=True, timeout=5,
        )
        return proc.returncode == 0

    # --- outputs ---------------------------------------------------------------
    def _emit(self, e: dict) -> None:
        out = Path(self.cfg.get("log_dir", "/var/log/snortlite"))
        out.mkdir(parents=True, exist_ok=True)
        with (out / "alert_json.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(e, sort_keys=True) + "\n")
        with (out / "alert_fast.txt").open("a", encoding="utf-8") as f:
            f.write(fast_line(e) + "\n")
        if e["action"] == "log":
            return  # log rules record, they do not alert
        url = self.cfg.get("alertmanager_url")
        if url:
            post_alertmanager(url, e)


def fast_line(e: dict) -> str:
    ports = e["proto"] in ("TCP", "UDP")
    src = f"{e['src_addr']}:{e['src_port']}" if ports else e["src_addr"]
    dst = f"{e['dst_addr']}:{e['dst_port']}" if ports else e["dst_addr"]
    tag = " [Blocked]" if e["blocked"] else ""
    return (f"{e['ts']} [{e['action'].capitalize()}]{tag} [**] [{e['rule']}] \"{e['msg']}\" [**] "
            f"[Classification: {e['class']}] [Priority: {e['priority']}] {{{e['proto']}}} {src} -> {dst}")


def post_alertmanager(url: str, e: dict) -> None:
    """Alertmanager v2 API. event_id is a label so repeated hits of the same
    sid stay separate alerts instead of being deduplicated (harness needs one
    alert per run). shortcut: synchronous 2 s post in the packet loop, move to
    a queue thread if the lab ever sees real traffic volumes."""
    end = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=5)
    body = [{
        "labels": {"alertname": f"IDS_{e['gid']}_{e['sid']}", "severity": e["severity"],
                   "instance": e["host"], "source": "snortlite", "event_id": e["event_id"]},
        "annotations": {"summary": e["msg"], "src": f"{e['src_addr']}:{e['src_port']}",
                        "dst": f"{e['dst_addr']}:{e['dst_port']}", "action": e["action"],
                        "blocked": str(e["blocked"]).lower(), "event_time": e["ts"]},
        "startsAt": e["ts"], "endsAt": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }]
    req = urllib.request.Request(f"{url}/api/v2/alerts", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        urllib.request.urlopen(req, timeout=2).close()  # noqa: S310 - lab-internal URL from config
    except OSError as exc:
        print(f"alertmanager post failed: {exc}", file=sys.stderr)


def load(config_path: Path) -> tuple[dict, list[Rule]]:
    cfg = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    rules_path = config_path.parent / cfg.get("rules", "local.rules")
    return cfg, load_rules(rules_path.read_text(encoding="utf-8"), cfg.get("vars", {}))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="snortlite IDS/IPS")
    ap.add_argument("-c", "--config", type=Path, default=Path("/etc/snortlite/snortlite.yaml"))
    ap.add_argument("-T", "--test", action="store_true", help="validate config and rules, then exit (like snort -T)")
    ap.add_argument("--host", default=socket.gethostname())
    args = ap.parse_args(argv)

    cfg, rules = load(args.config)
    if args.test:
        print(f"{len(rules)} rules loaded, mode={cfg.get('mode', 'ids')}: OK")
        return 0
    engine = Engine(cfg, rules, args.host)
    PACKET_OUTGOING = 4  # linux/if_packet.h sll_pkttype
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(ETH_P_ALL))
    sock.bind((cfg["interface"], 0))
    print(f"snortlite on {cfg['interface']}: {len(rules)} rules, mode={cfg.get('mode', 'ids')}", flush=True)
    while True:
        frame, addr = sock.recvfrom(65535)
        if addr[2] == PACKET_OUTGOING:  # own traffic: a host sensor watches what it receives
            continue
        p = decode(frame)
        if p:
            engine.process(p, time.time())


if __name__ == "__main__":
    sys.exit(main())
