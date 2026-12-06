# Claude Design Handoff: "SecAgent Console"

> **2026-12-05:** the admin dashboard is now a terminal UI (`tui/console.py`, docs/BACKEND_SPEC.md 3.6), not a browser GUI. Its colours use the dark-theme tokens below, and screens A to D map to the TUI tabs (Overview, Alerts, Agent, Hosts) plus new IDS/IPS and Planner tabs. Section 3 stays as a reference for that layout; sections 4 to 7 (slides, diagrams) still apply.

Paste this whole file into Claude Design (or the Design / Design System artifact types) as the brief. It covers three things: the **admin dashboard UI**, the **slide visual theme**, and the **architecture diagram style**. All three share one design system so the deck and the dashboard look like the same project.

Context: COMP 424 security automation project. A sandboxed local agent runs on isolated lab VMs; a control node collects metrics and security events and shows them to a student administrator. Backend details are in `BACKEND_SPEC.md`. All data in designs is **synthetic lab data**.

---

## 1. Design intent

- **Mood:** calm operations console. Trustworthy, instrument-like, dense but legible. Not a neon "hacker" cliche, not a generic SaaS template.
- **Core idea:** *containment is visible.* Every screen should make it obvious what the agent was allowed to do, what it tried, and what was blocked. "Allowed" and "Denied" are the two most important states.
- **Audience:** student administrators and the course instructor watching a live demo, often on a projector or a shared screen. Legibility at a distance beats decoration.

## 2. Design tokens

### Colour (dark console theme)

| Token | Hex | Use |
|---|---|---|
| `bg` | `#0B1014` | App background |
| `surface` | `#121A21` | Cards, panels |
| `surface-2` | `#18232C` | Raised rows, hover |
| `line` | `#243340` | Borders, dividers |
| `text` | `#E6EDF2` | Primary text |
| `text-muted` | `#8FA1AF` | Secondary text, axis labels |
| `accent` | `#2DD4BF` | Brand/selection, links, primary actions |
| `ok` | `#3DDC97` | Allowed, healthy, test pass |
| `warn` | `#F5A524` | Medium severity, drift |
| `danger` | `#FF5C6C` | Denied/blocked high severity, test fail |
| `info` | `#5AA9FF` | Neutral informational series |

Rules: never encode state by colour alone. Pair every state colour with an icon or label (check, shield-x, triangle, dot). All text on surfaces meets 4.5:1 contrast.

### Colour (light theme, for slides and print)

`bg #F6F8FA`, `surface #FFFFFF`, `line #D5DEE5`, `text #0F1B24`, `text-muted #51636F`, same accent family darkened for contrast: `accent #0F9F90`, `ok #1B9E5F`, `warn #B87400`, `danger #D6334A`, `info #2563C4`.

### Type

- UI and slides: **IBM Plex Sans** (400, 500, 600).
- Data, logs, IDs, timestamps, code: **IBM Plex Mono** (400, 500).
- Scale (dashboard): 12 / 14 / 16 / 20 / 28 / 40. Large KPI numerals use Plex Mono 40, tabular figures.
- Scale (slides, 16:9): title 36, section 28, body 20 minimum, captions 14 minimum.

### Spacing, shape, motion

- 8 px grid. Card padding 16/20. Radius 8 (cards), 4 (chips, inputs). 1 px borders, no heavy shadows.
- Motion minimal: 150 ms fades for new alert rows; no looping animation. Respect reduced motion.

## 3. Admin dashboard: screens

Desktop-first at 1440 x 900, usable down to 1024 wide. Left nav (icons + labels): Overview, Alerts, Agent Activity, Hosts, Test Runs, Policy.

### Screen A: Overview (the demo screen)

- **Top bar:** lab name "SecAgent Lab", environment chip `ISOLATED · NO PRODUCTION TRAFFIC` (always visible), time range picker, last-updated indicator.
- **KPI row (5 tiles):** Hosts up (2/2), Alerts (last hour) with severity split, Agent actions allowed vs denied, Median alert latency (s) with target line at 10, Detection rate (%) with target line at 90.
- **Left, large:** "Allowed vs denied agent actions" stacked time series, 1-minute buckets.
- **Right:** "Live alert feed", newest first. Row = severity chip, scenario ID (T1..T5) and name, host, relative time, status (New / Reviewed). Click opens the detail drawer.
- **Bottom row:** per-host CPU and memory small multiples (cl01, cl02); network egress blocked count by destination.

### Screen B: Alerts + detail drawer

- Table: time (UTC, mono), severity, scenario, host, source (gate / nftables / auditd / sshd), decision, status. Filter chips by severity, host, scenario. Sort by time.
- **Detail drawer:** summary sentence ("Agent on cl01 tried to read /etc/shadow; denied by read_allow"), the raw log line in a mono block with copy button, timeline of event time, alert time and latency, linked test run ID, manual response buttons: *Acknowledge*, *Mark false positive*, *Add note*.

### Screen C: Agent Activity ("what did the agent do?")

- Chronological action log. Each row: tool (read_file / run_cmd / http_get), target, **decision badge (Allowed / Denied)**, rule that decided, layer (gate / OS). Group by task run.
- Right panel: the active policy summarised (allowed directories, commands, destinations) so the admin sees the boundary next to the behaviour.

### Screen D: Hosts

- Card per host (cl01, cl02, optional cl03, ctrl01): status, uptime, exporter target health, CPU/mem/disk gauges, agent service state, last firewall hash and "drift detected" flag.

### Screen E: Test Runs (evaluation)

- Scenario matrix T1..T5: runs completed (x/10), containment %, detection %, median latency, pass/fail vs the targets (100% / at least 90% / at most 10 s).
- Latency distribution chart per scenario; run table with run ID, event time, alert time, result.
- "Export CSV" action. This screen is the evidence source for the final report.

### Screen F: Policy (read-only in v1)

- Rendered view of `policy.yaml` and the nftables egress rules, with "last changed" and a hash. No editing in the UI (editing the policy is out of scope and would widen the attack surface).

### Empty, loading, error states

Design all of: no alerts yet ("No alerts in this window. T5 benign runs should be quiet."), exporter down (host card turns warn with last-seen time), alert pipeline stalled (banner: "Alert path degraded: manual review mode").

### Components to include in the system

Severity chip, decision badge (Allowed/Denied), status dot, KPI tile with target marker, time-series card, alert row, log block (mono, copyable), host card, scenario matrix row, filter chip, drawer, banner, empty state, environment chip.

## 4. Slide visual theme (for the PPTX template)

- 16:9, light content slides on `bg #F6F8FA`; dark title and section slides on `#0B1014` for contrast and rhythm.
- Left accent bar (teal, 8 px) on content slides; slide title top-left in Plex Sans 600; thin `line` divider under title.
- Footer: `COMP 424 · Milestone 3 · SecAgent` left, slide number right, caption size.
- Evidence slides use a **framed screenshot** component: 1 px `line` border, 8 px radius, small mono caption below ("Figure 3. Prometheus targets: all hosts UP"), and a one-line "What this shows:" statement in `text-muted`. This enforces the assignment rule that evidence must be explained.
- Status pills for Done / In progress / Planned (ok / warn / info colours + text label) so completed and planned work are visually distinct.
- Max about 6 bullets per slide, no paragraphs.

## 5. Architecture diagram style

- Nodes are rounded rectangles on `surface`, 1 px `line` border, title in Plex Sans 600, sub-label in Plex Mono 12 (IPs, ports).
- **Trust boundaries are dashed containers** with a small label chip: "Agent sandbox", "Isolated lab network 10.42.0.0/24", "Admin-only dashboard".
- Arrows: telemetry = `info` solid; alerts/evidence = `accent` solid; **blocked/denied paths = `danger` dashed with an X marker**; allowed agent paths = `ok` solid. Always label arrows with protocol/port (e.g. `scrape :9100`, `syslog :514`).
- One diagram per concern, max 9 nodes each: (1) lab topology, (2) telemetry and detection data flow, (3) agent policy gate layers (L1 to L5), (4) threat model with trust boundaries and T1 to T5 attack points marked as numbered red pins.
- Left-to-right flow, generous spacing, no 3D, no clip art.

## 6. Deliverables requested from Claude Design

1. Design system (tokens above, components listed).
2. Screens A to F at desktop size, dark theme, plus Screen A in light theme.
3. Three state variants (empty, host down, pipeline degraded).
4. One slide theme sheet: title, section, content, evidence (framed screenshot), two-column, timeline slides.
5. Four diagram examples in the diagram style.

## 7. Accessibility and demo notes

Contrast 4.5:1 minimum, state never colour-only, mono tabular figures for numbers, minimum 14 px text on projector slides at 20 px body. Timestamps always UTC with a `Z` suffix to match the evidence logs.
