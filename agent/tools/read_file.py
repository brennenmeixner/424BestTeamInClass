"""Thin tool: read a file. Only ever called after Gate.check has already
allowed `target` - this module makes no policy decisions of its own."""

from pathlib import Path


def run(target: str) -> str:
    return Path(target).read_text(encoding="utf-8", errors="replace")
