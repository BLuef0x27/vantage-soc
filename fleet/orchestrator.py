"""The fleet orchestrator (DESIGN-blue-fusion.md §3 / BF5).

The planner that *deploys* the analyst's worker roles against a mission and
writes the results back through the governed surfaces - so a whole mission runs
with one call and shows up in the dual graph and the cockpit.

What it does, and deliberately what it does NOT:

  * It is the ONLY component that opens a case (seeds scope from the mission).
    Workers run inside that case and can never widen it - the broker enforces
    that in code, exactly as before.
  * It dispatches role workers by mission kind: triage and respond run
    `run_triage`; hunt runs `run_hunt`. Findings are persisted via the broker
    (`record_findings`, BF2). Response proposals go to the action broker ONLY
    when the mission's governance tier permits it - the orchestrator gates the
    tier, the action broker still requires a human (BF4) to execute.
  * Fleet coordination: when triage escalates, the orchestrator deploys a
    follow-on hunt WITHIN THE SAME SCOPE to corroborate - coordination without
    scope-widening.

Every dependency is injectable, so the whole orchestration is testable offline
with fakes; in production they default to the real broker client + analyst
service + action broker.
"""
from __future__ import annotations

from typing import Any, Callable

from .mission import Mission, MissionResult

_ESCALATING = frozenset({"escalate", "true_positive"})


class Orchestrator:
    def __init__(
        self,
        *,
        open_case_fn: Callable[..., Any] | None = None,
        triage_fn: Callable[..., Any] | None = None,
        hunt_fn: Callable[..., Any] | None = None,
        record_findings_fn: Callable[..., Any] | None = None,
        submit_proposals_fn: Callable[..., Any] | None = None,
        deception_fn: Callable[..., Any] | None = None,
        follow_on: bool = True,
    ) -> None:
        self._open_case = open_case_fn
        self._triage = triage_fn
        self._hunt = hunt_fn
        self._record = record_findings_fn
        self._submit = submit_proposals_fn
        self._deception = deception_fn
        self._follow_on = follow_on

    # -- default (production) dependencies, resolved lazily --------------------

    def _resolve(self) -> None:
        if self._triage is None or self._hunt is None or self._record is None or self._submit is None:
            from analyst import service  # noqa: PLC0415

            self._triage = self._triage or service.run_triage
            self._hunt = self._hunt or service.run_hunt
            self._record = self._record or service.record_findings
            self._submit = self._submit or service.submit_proposals
        if self._deception is None:
            from analyst import deception  # noqa: PLC0415

            self._deception = deception.run_deception
        if self._open_case is None:
            from agent import vantage_client  # noqa: PLC0415

            self._open_case = vantage_client.open_case

    # -- run ------------------------------------------------------------------

    def run(self, mission: Mission) -> dict[str, Any]:
        mission.validate()
        self._resolve()
        res = MissionResult(
            mission_id=mission.id, kind=mission.kind, governance_tier=mission.governance_tier
        )

        # 1. Open the case (orchestrator-only): seed the scope every worker inherits.
        self._open_case(
            case_id=mission.id, entities=mission.entities,
            window=mission.window, indices=mission.indices,
        )
        res.steps.append({"role": "orchestrator", "action": "open_case",
                          "entities": len(mission.entities)})

        # 2. Dispatch role workers by mission kind.
        if mission.kind in ("triage", "respond"):
            self._do_triage(mission, res)
        elif mission.kind == "hunt":
            self._do_hunt(mission, res, mission.hypothesis, trigger="mission")
        elif mission.kind == "deception":
            self._do_deception(mission, res)

        return res.to_dict()

    # -- role dispatch --------------------------------------------------------

    def _do_triage(self, mission: Mission, res: MissionResult) -> None:
        result = self._triage(case_id=mission.id, alert=mission.alert)
        res.worker_results["triage"] = result
        res.steps.append({"role": "triage", "disposition": _disposition(result)})
        res.findings_recorded += self._persist_findings(mission.id, result)
        self._maybe_respond(mission, res, result)

        # Fleet coordination: an escalation deploys a follow-on hunt in-scope.
        if self._follow_on and _disposition(result) in _ESCALATING:
            self._do_hunt(mission, res, f"corroborate: {mission.goal}", trigger="escalation")

    def _do_deception(self, mission: Mission, res: MissionResult) -> None:
        # Deterministic: a canary has no legitimate use, so interaction = compromise.
        result = self._deception(case_id=mission.id, canary=mission.canary)
        res.worker_results["deception"] = result
        res.steps.append({"role": "deception-operator", "disposition": _disposition(result)})
        res.findings_recorded += self._persist_findings(mission.id, result)
        self._maybe_respond(mission, res, result)

    def _maybe_respond(self, mission: Mission, res: MissionResult, result: dict[str, Any]) -> None:
        # Responder: only when the tier permits it; the action broker still gates
        # execution on a human (BF4) / a two-person quorum (BF4.1).
        if mission.governance_tier == "propose-response":
            if (result.get("verdict") or {}).get("proposed_actions"):
                res.proposals = self._submit(case_id=mission.id, result=result)
                res.steps.append({"role": "responder", "proposed": True})
        else:
            res.steps.append({"role": "responder", "withheld": "governance_tier=read-only"})

    def _do_hunt(self, mission: Mission, res: MissionResult, hypothesis: str, *, trigger: str) -> None:
        result = self._hunt(
            case_id=mission.id, hypothesis=hypothesis,
            scope_entities=mission.entities, window=mission.window,
        )
        res.worker_results.setdefault("hunt", result)
        res.steps.append({"role": "threat-hunter", "trigger": trigger,
                          "findings": len(result.get("findings") or [])})
        res.findings_recorded += self._persist_findings(mission.id, result)

    def _persist_findings(self, case_id: str, result: dict[str, Any]) -> int:
        if not (result.get("findings") or []):
            return 0
        written = self._record(case_id=case_id, result=result)
        return int(written.get("recorded", 0)) if isinstance(written, dict) else 0


def _disposition(result: dict[str, Any]) -> str | None:
    return (result.get("verdict") or {}).get("disposition")
