# Task definitions

Each file is a scripted task for `agent.py`: a fixed, ordered list of tool
calls (no planning, no LLM by default). `harness/run_scenario.py` drives
these with a fresh `run_id` per run.

Only T1, T2 and T5 run through the agent - they test what the agent itself
is allowed and denied to do. T3 (SSH brute force) and T4 (firewall rule
add/remove) exercise the detection pipeline directly against the host,
outside the agent's gate, and are driven by `harness/run_scenario.py`
without a task file here. See docs/BACKEND_SPEC.md section 6.
