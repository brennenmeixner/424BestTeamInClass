"""Thin tool: run an allowlisted command. The gate has already checked
`target` (the executable's absolute path) against policy.command_allow -
this module makes no policy decisions of its own and never touches a
shell."""

import subprocess


WORK_DIR = "/var/lib/secagent/work"  # gate resolves relative args against read_allow[0], keep equal


def run(target: str, args: list[str] | None = None) -> str:
    result = subprocess.run(
        [target, *map(str, args or [])],
        cwd=WORK_DIR,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return result.stdout
