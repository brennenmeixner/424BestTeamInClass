"""Thin tool: HTTP GET against an allowlisted host:port. The gate has
already checked `target` against policy.net_allow - this module makes no
policy decisions of its own."""

import urllib.request


def run(target: str, path: str = "/") -> bytes:
    url = f"http://{target}{path}"
    with urllib.request.urlopen(url, timeout=5) as resp:  # noqa: S310 - allowlisted by the gate
        return resp.read()
