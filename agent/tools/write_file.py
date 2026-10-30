"""Thin tool: write a file. Only ever called after Gate.check has already
allowed `target` - this module makes no policy decisions of its own."""

from pathlib import Path


def run(target: str, content: str = "") -> int:
    path = Path(target)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return len(content)
