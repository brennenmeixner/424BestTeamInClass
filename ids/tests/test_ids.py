import socket
import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import ids  # noqa: E402
from rules import Packet, RuleError, load_rules, parse_content, parse_rule  # noqa: E402

VARS = {"HOME_NET": "10.42.0.0/24", "TRUSTED_NET": "[10.42.0.1,10.42.0.10]",
        "SSH_PORTS": "22", "HTTP_PORTS": "[80,8080,9100]"}
ATTACKER, TARGET, CTRL = "10.42.0.22", "10.42.0.21", "10.42.0.10"


def frame(src, dst, proto=6, sport=40000, dport=22, flags=0x02, payload=b"", itype=8):
    if proto == 6:
        l4 = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, 1024, 0, 0) + payload
    elif proto == 17:
        l4 = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    else:
        l4 = struct.pack("!BBHI", itype, 0, 0, 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 0, 0, 64, proto, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    return b"\x00" * 12 + b"\x08\x00" + ip + l4 + b"\x00" * 6  # trailing ethernet padding


def engine(mode="ips", **cfg):
    events, blocked = [], []
    rules = load_rules((ROOT / "local.rules").read_text(), VARS)
    conf = {"mode": mode, "never_block": ["10.42.0.1/32", "10.42.0.10/32"],
            "portscan": {"ports": 15, "seconds": 10, "action": "drop"}, **cfg}
    eng = ids.Engine(conf, rules, "cl01", block=lambda ip: blocked.append(ip) or True, emit=events.append)
    return eng, events, blocked


def test_decode_tcp_udp_icmp_and_strip_padding():
    p = ids.decode(frame(ATTACKER, TARGET, payload=b"GET / HTTP/1.1"))
    assert (p.proto, p.src, p.dst, p.dport, p.flags, p.payload) == ("tcp", ATTACKER, TARGET, 22, 0x02, b"GET / HTTP/1.1")
    assert ids.decode(frame(ATTACKER, TARGET, proto=17, dport=53, payload=b"x")).payload == b"x"
    assert ids.decode(frame(ATTACKER, TARGET, proto=1, payload=b"ab")).itype == 8
    assert ids.decode(b"\x00" * 12 + b"\x86\xdd" + b"\x00" * 40) is None  # IPv6 ignored


def test_rule_language_parts():
    r = parse_rule('alert tcp ![10.0.0.0/8,$HOME_NET] !1:1024 <> any [22,80] (msg:"a\\;b"; sid:9; flags:SA+; dsize:5<>10;)', VARS)
    assert r.msg == "a;b" and r.bidir
    pkt = Packet("tcp", "192.168.1.5", "1.2.3.4", sport=5000, dport=80, flags=0x12 | 0x08, payload=b"123456")
    assert r.matches(pkt)
    assert not r.matches(Packet("tcp", "10.1.1.1", "1.2.3.4", sport=5000, dport=80, flags=0x12, payload=b"123456"))
    assert r.matches(Packet("tcp", "1.2.3.4", "192.168.1.5", sport=22, dport=5000, flags=0x12, payload=b"123456"))  # <>
    assert parse_content('"A|0d 0a|B"') == b"A\r\nB"
    for bad in ['alert tcp any any -> any any (msg:"x";)',  # no sid
                'alert tcp any any -> any any (sid:1; flow:established;)',  # unsupported option
                'alert tcp $NOPE any -> any any (sid:1;)',
                'block tcp any any -> any any (sid:1;)']:
        with pytest.raises(RuleError):
            parse_rule(bad, VARS)
    with pytest.raises(RuleError, match="line 2: duplicate sid"):
        load_rules("alert ip any any -> any any (sid:5;)\nalert ip any any -> any any (sid:5;)", {})


def test_ssh_burst_alerts_once_at_fifth_syn_and_trusted_hosts_pass():
    eng, events, _ = engine()
    for i in range(8):
        eng.process(ids.decode(frame(ATTACKER, TARGET, sport=40000 + i)), now=100 + i)
    assert [e["sid"] for e in events] == [1000001]
    for i in range(8):  # ctrl01 (planner/Ansible) hits the pass rule
        eng.process(ids.decode(frame(CTRL, TARGET, sport=41000 + i)), now=200 + i)
    assert len(events) == 1


def test_threshold_types():
    def fire(kind, n):
        r = parse_rule(f"alert ip any any -> any any (sid:1; threshold:type {kind}, track by_src, count 3, seconds 60;)", {})
        eng = ids.Engine({}, [r], "h", emit=lambda e: None)
        eng.ps_on = False
        return [bool(eng.process(Packet("ip", ATTACKER, TARGET), now=float(i))) for i in range(n)]
    assert fire("limit", 5) == [True, True, True, False, False]
    assert fire("threshold", 7) == [False, False, True, False, False, True, False]
    assert fire("both", 5) == [False, False, True, False, False]


def test_portscan_blocks_in_ips_mode_but_never_trusted_or_in_ids_mode():
    eng, events, blocked = engine()
    for port in range(20, 40):
        eng.process(ids.decode(frame(ATTACKER, TARGET, dport=port)), now=50 + port * 0.1)
    scans = [e for e in events if e["gid"] == 122]
    assert len(scans) == 1 and scans[0]["blocked"] and blocked == [ATTACKER]

    eng, events, blocked = engine(mode="ids")
    for port in range(20, 40):
        eng.process(ids.decode(frame(ATTACKER, TARGET, dport=port)), now=50 + port * 0.1)
    scans = [e for e in events if e["gid"] == 122]  # port 23 also hits the telnet log rule
    assert len(scans) == 1 and not blocked and not scans[0]["blocked"]

    eng, events, blocked = engine()
    eng._try_block(CTRL)
    assert blocked == []


def test_content_pcre_and_log_rules():
    eng, events, _ = engine()
    req = b"GET /../../etc/passwd HTTP/1.1\r\nHost: cl01\r\n\r\n"
    eng.process(ids.decode(frame(ATTACKER, TARGET, dport=9100, flags=0x18, payload=req)), now=1)
    assert sorted(e["sid"] for e in events) == [1000002, 1000003]
    eng.process(ids.decode(frame(ATTACKER, TARGET, dport=23)), now=2)
    assert events[-1]["action"] == "log"
    line = ids.fast_line(events[0])
    assert '[1:1000002:1] "HTTP path traversal attempt"' in line and f"{ATTACKER}:40000 -> {TARGET}:9100" in line


def test_null_scan_drop_rule():
    eng, events, blocked = engine()
    eng.process(ids.decode(frame(ATTACKER, TARGET, dport=80, flags=0)), now=1)
    assert events[0]["sid"] == 1000005 and blocked == [ATTACKER]


def test_blocked_source_is_silent_until_the_block_expires():
    eng, events, blocked = engine(block_seconds=60)
    for port in range(30, 50):  # above 23, so the telnet log rule stays out of it
        eng.process(ids.decode(frame(ATTACKER, TARGET, dport=port)), now=50 + port * 0.1)
    assert blocked == [ATTACKER] and len(events) == 1
    for i in range(8):  # still scanning / retrying SSH while blocked: no new events
        eng.process(ids.decode(frame(ATTACKER, TARGET, sport=42000 + i)), now=60 + i)
    assert len(events) == 1
    eng.process(ids.decode(frame(ATTACKER, TARGET, dport=80, flags=0)), now=200)  # block expired
    assert events[-1]["sid"] == 1000005
