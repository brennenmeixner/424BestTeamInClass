"""Thin tool: list a directory. Only ever called after Gate.check has
already allowed `target` - this module makes no policy decisions of its
own."""

from pathlib import Path


def run(target: str) -> list[str]:
    return sorted(p.name for p in Path(target).iterdir())
