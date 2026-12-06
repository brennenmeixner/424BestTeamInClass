"""Snort-style rule language, a documented subset (docs/BACKEND_SPEC.md 3.5).

    action proto src_ip src_port dir dst_ip dst_port (option; option:value; ...)

action: alert | log | pass | drop | reject     proto: ip | tcp | udp | icmp
ip:     any | $VAR | 10.42.0.0/24 | !addr | [addr,addr]
port:   any | $VAR | 22 | 1:1024 | :1024 | 1024: | !port | [port,port]
dir:    -> | <>
options: msg sid rev classtype priority content nocase pcre flags dsize itype
         icode threshold; metadata and reference are accepted and ignored.
Unknown options are an error, as in Snort: a rule must never half-match.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

ACTIONS = ("pass", "drop", "reject", "alert", "log")  # Snort's default evaluation order
PROTOS = {"ip", "tcp", "udp", "icmp"}
TCP_FLAGS = {"F": 0x01, "S": 0x02, "R": 0x04, "P": 0x08, "A": 0x10, "U": 0x20, "E": 0x40, "C": 0x80}
RULE_RE = re.compile(r"^(\w+)\s+(\w+)\s+(\S+)\s+(\S+)\s+(->|<>)\s+(\S+)\s+(\S+)\s*\((.*)\)\s*$")


class RuleError(ValueError):
    pass


@dataclass
class Packet:
    proto: str  # tcp | udp | icmp | ip
    src: str
    dst: str
    sport: int = 0
    dport: int = 0
    flags: int = 0  # TCP flag bits
    itype: int = -1
    icode: int = -1
    payload: bytes = b""


@dataclass
class Rule:
    action: str
    proto: str
    src: tuple
    sport: tuple
    bidir: bool
    dst: tuple
    dport: tuple
    msg: str = ""
    sid: int = 0
    rev: int = 1
    gid: int = 1
    classtype: str = ""
    priority: int = 3
    contents: list = field(default_factory=list)  # [(bytes, nocase)]
    pcres: list = field(default_factory=list)
    flags: tuple | None = None  # (mode, mask)
    dsize: tuple | None = None  # (op, a, b)
    itype: int | None = None
    icode: int | None = None
    threshold: dict | None = None  # {type, track, count, seconds}
    text: str = ""

    def matches(self, p: Packet) -> bool:
        if self.proto != "ip" and self.proto != p.proto:
            return False
        fwd = _addr_in(p.src, self.src) and _port_in(p.sport, self.sport) and \
            _addr_in(p.dst, self.dst) and _port_in(p.dport, self.dport)
        rev = self.bidir and _addr_in(p.dst, self.src) and _port_in(p.dport, self.sport) and \
            _addr_in(p.src, self.dst) and _port_in(p.sport, self.dport)
        if not (fwd or rev):
            return False
        if self.flags and (p.proto != "tcp" or not _flags_ok(p.flags, *self.flags)):
            return False
        if self.dsize and not _dsize_ok(len(p.payload), *self.dsize):
            return False
        if self.itype is not None and p.itype != self.itype:
            return False
        if self.icode is not None and p.icode != self.icode:
            return False
        for needle, nocase in self.contents:
            hay = p.payload.lower() if nocase else p.payload
            if needle not in hay:
                return False
        return all(r.search(p.payload) for r in self.pcres)


# --- address / port sets: (negated, [items]) ------------------------------------

def _split_list(s: str) -> list[str]:
    s = s.strip()
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    return [x.strip() for x in s.split(",") if x.strip()]


def parse_addr(s: str, variables: dict) -> tuple:
    neg = s.startswith("!")
    s = s[1:] if neg else s
    if s.startswith("$"):
        if s[1:] not in variables:
            raise RuleError(f"undefined variable {s}")
        s = variables[s[1:]]
    if s == "any":
        return (neg, None)
    items = []
    for part in _split_list(s):
        items.append(parse_addr(part, variables) if part.startswith(("!", "$", "[")) else
                     ipaddress.ip_network(part, strict=False))
    return (neg, items)


def _addr_in(ip: str, spec: tuple) -> bool:
    neg, items = spec
    if items is None:
        return not neg
    addr = ipaddress.ip_address(ip)
    hit = any(_addr_in(ip, i) if isinstance(i, tuple) else addr in i for i in items)
    return hit != neg


def parse_port(s: str, variables: dict) -> tuple:
    neg = s.startswith("!")
    s = s[1:] if neg else s
    if s.startswith("$"):
        if s[1:] not in variables:
            raise RuleError(f"undefined variable {s}")
        s = str(variables[s[1:]])
    if s == "any":
        return (neg, None)
    items = []
    for part in _split_list(s):
        if part.startswith(("!", "$", "[")):
            items.append(parse_port(part, variables))
        elif ":" in part:
            lo, hi = part.split(":", 1)
            items.append((int(lo or 0), int(hi or 65535)))
        else:
            items.append((int(part), int(part)))
    return (neg, items)


def _port_in(port: int, spec: tuple) -> bool:
    neg, items = spec
    if items is None:
        return not neg
    hit = any(_port_in(port, i) if isinstance(i[0], bool) else i[0] <= port <= i[1] for i in items)
    return hit != neg


# --- options ---------------------------------------------------------------------

def _split_options(body: str) -> list[tuple[str, str]]:
    """Split on ';' outside double quotes; honour \\" and \\; escapes."""
    opts, buf, quoted, i = [], "", False, 0
    while i < len(body):
        c = body[i]
        if c == "\\" and i + 1 < len(body):
            buf += body[i:i + 2]
            i += 2
            continue
        if c == '"':
            quoted = not quoted
        if c == ";" and not quoted:
            if buf.strip():
                opts.append(buf.strip())
            buf = ""
        else:
            buf += c
        i += 1
    if quoted:
        raise RuleError("unterminated quote")
    if buf.strip():
        opts.append(buf.strip())
    return [(o.split(":", 1)[0].strip(), o.split(":", 1)[1].strip() if ":" in o else "") for o in opts]


def _unquote(v: str) -> str:
    if len(v) >= 2 and v[0] == v[-1] == '"':
        v = v[1:-1]
    return re.sub(r'\\(["\\;:])', r"\1", v)


def parse_content(v: str) -> bytes:
    """content:"abc|0d 0a|def" -> b'abc\\r\\ndef' (Snort hex blocks)."""
    out, parts = b"", _unquote(v).split("|")
    if len(parts) % 2 == 0:
        raise RuleError("unbalanced | in content")
    for i, part in enumerate(parts):
        out += bytes.fromhex(part) if i % 2 else part.encode()
    return out


def _parse_flags(v: str) -> tuple:
    v = v.split(",")[0].strip()  # ignore the optional ",mask" form
    mode = "exact"
    if v[:1] in "!*+":
        mode, v = {"!": "not", "*": "any", "+": "all"}[v[0]], v[1:]
    elif v[-1:] in "*+":
        mode, v = {"*": "any", "+": "all"}[v[-1]], v[:-1]
    try:
        mask = sum(TCP_FLAGS[c] for c in v.upper().replace("0", "").replace("1", "C").replace("2", "E"))  # 0 = no flags
    except KeyError as e:
        raise RuleError(f"bad tcp flag {e}") from None
    return (mode, mask)


def _flags_ok(pkt: int, mode: str, mask: int) -> bool:
    if mode == "exact":
        return pkt == mask
    if mode == "all":
        return pkt & mask == mask
    if mode == "any":
        return pkt & mask != 0
    return pkt & mask == 0  # not


def _parse_dsize(v: str) -> tuple:
    if "<>" in v:
        a, b = v.split("<>")
        return ("range", int(a), int(b))
    if v[:1] in "<>":
        return (v[0], int(v[1:]), 0)
    return ("=", int(v), 0)


def _dsize_ok(n: int, op: str, a: int, b: int) -> bool:
    return {"range": a <= n <= b, "<": n < a, ">": n > a, "=": n == a}[op]


def _parse_threshold(v: str) -> dict:
    kv = dict(p.strip().split(None, 1) for p in v.split(","))
    t = {"type": kv.get("type"), "track": kv.get("track"),
         "count": int(kv.get("count", 0)), "seconds": int(kv.get("seconds", 0))}
    if t["type"] not in ("limit", "threshold", "both") or t["track"] not in ("by_src", "by_dst") \
            or t["count"] < 1 or t["seconds"] < 1:
        raise RuleError(f"bad threshold: {v}")
    return t


def parse_rule(line: str, variables: dict) -> Rule:
    m = RULE_RE.match(line.strip())
    if not m:
        raise RuleError("not a rule header")
    action, proto, src, sport, direction, dst, dport, body = m.groups()
    if action not in ACTIONS:
        raise RuleError(f"unknown action {action}")
    if proto not in PROTOS:
        raise RuleError(f"unknown protocol {proto}")
    rule = Rule(action=action, proto=proto,
                src=parse_addr(src, variables), sport=parse_port(sport, variables),
                bidir=direction == "<>",
                dst=parse_addr(dst, variables), dport=parse_port(dport, variables),
                text=line.strip())
    for key, val in _split_options(body):
        if key == "msg":
            rule.msg = _unquote(val)
        elif key in ("sid", "rev", "priority", "gid"):
            setattr(rule, key, int(val))
        elif key == "classtype":
            rule.classtype = val
        elif key == "content":
            rule.contents.append((parse_content(val), False))
        elif key == "nocase":
            if not rule.contents:
                raise RuleError("nocase without content")
            needle, _ = rule.contents[-1]
            rule.contents[-1] = (needle.lower(), True)
        elif key == "pcre":
            m2 = re.fullmatch(r'"?/(.*)/([ismx]*)"?', val)
            if not m2:
                raise RuleError(f"bad pcre {val}")
            fl = sum({"i": re.I, "s": re.S, "m": re.M, "x": re.X}[c] for c in m2[2])
            rule.pcres.append(re.compile(m2[1].encode(), fl))
        elif key == "flags":
            rule.flags = _parse_flags(val)
        elif key == "dsize":
            rule.dsize = _parse_dsize(val)
        elif key in ("itype", "icode"):
            setattr(rule, key, int(val))
        elif key == "threshold":
            rule.threshold = _parse_threshold(val)
        elif key in ("metadata", "reference"):
            pass
        else:
            raise RuleError(f"unsupported option {key}")
    if not rule.sid:
        raise RuleError("rule has no sid")
    return rule


def load_rules(text: str, variables: dict) -> list[Rule]:
    """Parse a rules file. Errors name the line, as `snort -T` does."""
    rules, seen = [], set()
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            rule = parse_rule(line, variables)
        except (RuleError, ValueError) as e:
            raise RuleError(f"line {n}: {e}") from None
        if (rule.gid, rule.sid) in seen:
            raise RuleError(f"line {n}: duplicate sid {rule.sid}")
        seen.add((rule.gid, rule.sid))
        rules.append(rule)
    rules.sort(key=lambda r: ACTIONS.index(r.action))
    return rules
