Real `run_scenario.py` output lands here, one subdirectory per batch
(`runs.jsonl`, `runs.csv`, `invalid.csv`). `raw/` subdirectories are
gitignored (`.gitignore`: `results/raw/`) since they hold full fetched
logs, not just the matched summary. `summary.md` (from `report.py`) is
the only thing written straight to `harness/results/`.

Nothing here yet - no scenario has been run against real VMs
(CLAUDE.md rule 7: never fabricate results).
