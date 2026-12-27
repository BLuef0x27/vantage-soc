"""The analyst engine — the triage, investigation and hunt loop.

Given a case the orchestrator has already scoped, the engine:

  1. recalls institutional memory for the alert's entities,
  2. asks the model for the next step, pivoting through the broker until the
     model is confident or the pivot budget is spent,
  3. renders a verdict (triage) or findings (hunt), re-validating every proposed
     response action against the allow-list catalog,

and returns the whole thing with a complete, replayable trace.

The engine holds no credential and seeds no scope: it receives a `case_id` the
orchestrator opened from the firing rule, and reaches evidence only through
`AnalystTools` → broker. If the model misbehaves (loops, asks out of scope,
returns junk), the broker and the budget bound it, and the result fails safe to
`escalate` rather than dropping the alert.
"""
from __future__ import annotations

from . import prompts, response
from .llm import Decision, LLMClient
from .schema import (
    Alert,
    AnalystResult,
    Entity,
    Finding,
    ReasoningStep,
    TimeWindow,
    Verdict,
)
from .tools import AnalystTools


class AnalystEngine:
    def __init__(self, llm: LLMClient, tools: AnalystTools) -> None:
        self.llm = llm
        self.tools = tools

    # ---- public entry points -------------------------------------------------

    def triage(self, alert: Alert) -> AnalystResult:
        system = prompts.build_system_prompt("triage")
        memory_summary = self._recall_for(alert.entities)
        evidence: list[dict] = []

        def user_prompt() -> str:
            return prompts.build_triage_user_prompt(
                alert, memory_summary, evidence, self.tools.budget_remaining
            )

        verdict = self._run_loop(system, user_prompt, evidence, mode="triage")
        verdict = self._finalize_verdict(verdict, inherit_mitre=alert.mitre)
        self._anchor_findings(verdict, evidence)
        return AnalystResult(
            case_id=self.tools.case_id,
            mode="triage",
            verdict=verdict,
            findings=verdict.findings,
            trace=self.tools.trace,
        )

    def hunt(
        self,
        hypothesis: str,
        *,
        scope_entities: list[Entity],
        window: TimeWindow,
    ) -> AnalystResult:
        system = prompts.build_system_prompt("hunt")
        evidence: list[dict] = []

        def user_prompt() -> str:
            return prompts.build_hunt_user_prompt(
                hypothesis,
                [e.to_dict() for e in scope_entities],
                window.to_dict(),
                evidence,
                self.tools.budget_remaining,
            )

        verdict = self._run_loop(system, user_prompt, evidence, mode="hunt")
        verdict = self._finalize_verdict(verdict, inherit_mitre=[])
        self._anchor_findings(verdict, evidence)
        return AnalystResult(
            case_id=self.tools.case_id,
            mode="hunt",
            verdict=None,
            findings=verdict.findings,
            trace=self.tools.trace,
        )

    # ---- internals -----------------------------------------------------------

    def _recall_for(self, entities: list[Entity]) -> list[dict]:
        summary: list[dict] = []
        for ent in entities:
            entries = self.tools.recall(ent.type, ent.value)
            summary.append(
                {"entity": ent.to_dict(), "prior_verdicts": entries}
            )
        return summary

    def _run_loop(self, system: str, user_prompt, evidence: list[dict], *, mode: str) -> Verdict:
        # One turn per pivot, plus two turns to let the model conclude after the
        # budget is spent or after its last pivot.
        max_turns = self.tools.max_pivots + 2
        for _ in range(max_turns):
            decision = self.llm.decide(system=system, user=user_prompt())

            if decision.kind == "verdict":
                v = decision.verdict or _escalate("model returned no verdict body")
                self.tools.trace.append(
                    ReasoningStep(
                        kind="verdict",
                        detail={
                            "disposition": v.disposition,
                            "confidence": v.confidence,
                            "pivots_used": self.tools.pivots_used,
                        },
                    )
                )
                return v

            # pivot
            if decision.pivot is None:
                return _escalate("model requested a pivot with no body")
            if self.tools.budget_remaining == 0:
                # Record and loop once more; the prompt now says budget is 0 and a
                # verdict is required. If the model still pivots, we exit below.
                self.tools.trace.append(
                    ReasoningStep(kind="error", detail={"reason": "pivot_requested_without_budget"})
                )
                continue
            payload = self.tools.pivot(decision.pivot)
            evidence.append(
                {
                    "request": decision.pivot.to_dict(),
                    "result": _evidence_view(payload),
                }
            )

        return _escalate("analyst did not converge within the turn budget")

    def _finalize_verdict(self, verdict: Verdict, *, inherit_mitre: list[str]) -> Verdict:
        """Re-validate proposed actions against the catalog (drop anything not
        allow-listed) and merge in the alert's own ATT&CK techniques."""
        clean_actions = []
        for a in verdict.proposed_actions:
            validated = response.validate_action(a.action, a.target, a.reason)
            if validated is not None:
                clean_actions.append(validated)
            else:
                self.tools.trace.append(
                    ReasoningStep(
                        kind="observation",
                        detail={"dropped_proposed_action": a.action, "reason": "not_in_catalog"},
                    )
                )
        merged_mitre = list(dict.fromkeys([*inherit_mitre, *verdict.mitre]))
        verdict.proposed_actions = clean_actions
        verdict.mitre = merged_mitre
        return verdict

    def _anchor_findings(self, verdict: Verdict, evidence: list[dict]) -> Verdict:
        """Bind each finding to evidence that was ACTUALLY gathered, not to what
        the model claims. The broker returns an `audit_id` for every pivot; those
        ids are the receipts. The model is not the authority on what evidence
        exists, so a cited id that was never gathered is dropped, and a finding
        that cites nothing real is anchored to the whole evidence set instead."""
        gathered = [
            e["result"]["audit_id"]
            for e in evidence
            if isinstance(e.get("result"), dict) and e["result"].get("audit_id")
        ]
        gathered_set = set(gathered)
        for f in verdict.findings:
            cited = [a for a in f.evidence_audit_ids if a in gathered_set]
            dropped = len(f.evidence_audit_ids) - len(cited)
            if dropped:
                self.tools.trace.append(
                    ReasoningStep(
                        kind="observation",
                        detail={"dropped_fabricated_evidence_refs": dropped},
                    )
                )
            f.evidence_audit_ids = cited or list(gathered)
        return verdict


def _evidence_view(payload: dict) -> dict:
    """What the model sees of a broker response: counts, audit id, redacted hits,
    or the structured denial. (The broker already redacted the hits.)"""
    if not isinstance(payload, dict):
        return {"error": "malformed_broker_response"}
    if "error" in payload:
        return {"error": payload["error"], "detail": payload.get("detail", "")}
    return {
        "audit_id": payload.get("audit_id", ""),
        "count": payload.get("count", 0),
        # The model reasons over the ECS contract only. `_unmapped` exists so the
        # operator can see coverage gaps (verify_mapping); for the model it is
        # noise (SOF-ELK log paths, ingest tags, parser internals) that inflates
        # the prompt and can carry identifiers the contract deliberately omits.
        "hits": [
            {k: v for k, v in hit.items() if k != "_unmapped"} if isinstance(hit, dict) else hit
            for hit in payload.get("hits", [])
        ],
    }


def _escalate(reason: str) -> Verdict:
    return Verdict(disposition="escalate", confidence=0.0, rationale=reason)
