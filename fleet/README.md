# Fleet orchestrator (BF5)

The planner that **deploys** the analyst's worker roles against a *mission* and
writes the results back through the governed surfaces — so a whole mission runs
with one call and shows up in the dual graph and the cockpit.

```
mission ──▶ Orchestrator.run
             │
             ├─ open_case            (orchestrator-only: seeds the scope)
             ├─ triage | hunt        (analyst/service workers, inside the case)
             ├─ record_findings      (broker /findings — BF2 receipts)
             ├─ submit_proposals     (action broker — ONLY if tier permits; a
             │                         human/quorum still gates execution, BF4/4.1)
             └─ follow-on hunt        (on escalation, within the same scope)
```

## What it is, and is not

- The **only** component that opens a case. Workers run inside that case and can
  never widen scope — the query broker enforces that in code.
- Dispatch is by **mission kind**: `triage` / `respond` run `run_triage`;
  `hunt` runs `run_hunt`. Findings are persisted via the broker.
- The **governance tier** gates the responder: `read-only` triages and hunts but
  never proposes; `propose-response` hands proposed actions to the action broker,
  which still requires a human (and a two-person quorum for irreversible ones).
- **Fleet coordination:** when triage escalates, the orchestrator deploys a
  follow-on hunt to corroborate — within the same scope, no widening.

Every dependency is injectable, so the orchestration is testable offline; in
production they default to the real broker client + analyst service + action
broker. A mission is a plain `Mission` dataclass with a JSON form, so a rule
engine, a test, or another agent (over MCP) can produce one.

## Example

```python
from fleet.mission import Mission
from fleet.orchestrator import Orchestrator

mission = Mission(
    id="CASE-2026-1207", kind="respond", goal="leaked IAM key",
    entities=[{"type": "ip", "value": "203.0.113.42"}, {"type": "user", "value": "svc-deploy"}],
    window={"start": "2026-12-18T14:00:00", "end": "2026-12-18T15:00:00"},
    indices=["aws-*"], governance_tier="propose-response", alert={...},
)
result = Orchestrator().run(mission)   # opens the case, triages, records findings,
                                       # proposes response, hunts on escalation
```
