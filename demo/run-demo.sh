#!/bin/bash
# One run of each scenario against the Docker demo, then collect + report.
# Usage: demo/run-demo.sh [scenarios...]   (default: T1 T2 T3 T4 T8 T7 T6 T5)
# T6 calls the Anthropic API (a few cents per run).
set -euo pipefail
cd "$(dirname "$0")/../harness"
export LAB_NET_PREFIX=10.42.1
PY=../.venv/bin/python
stamp=$(date -u +%Y%m%dT%H%M%S)
# Order matters: T5 counts ANY high alert in the 60 s after it starts, so it
# goes last; T6 shares T1's CrowdSec scenario (1 min blackhole), and T7's
# wait for its block to expire keeps T6 more than a minute after T1.
first=1
for s in "${@:-T1 T2 T3 T4 T8 T7 T6 T5}"; do
  for one in $s; do
    [[ $first == 1 ]] || sleep 15   # let the previous scenario's alerts land first
    first=0
    echo "== $one"
    $PY run_scenario.py --docker --scenario "$one" --runs 1 --batch "demo-$stamp-$one"
  done
done
sleep 5   # let the last alerts land
for d in results/demo-$stamp-*; do $PY collect.py --docker --batch "$(basename "$d")"; done
$PY report.py >/dev/null
cat results/summary.md
