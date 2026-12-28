"""The deception-operator worker (DESIGN-blue-fusion.md §3.2 / BF6).

A canary (a decoy credential, a lure file, a honeypot) has *no legitimate use*,
so any interaction with one is malicious by design. That removes the single
judgment a model would otherwise add — "is this benign?" — so this role is
**deterministic**: no LLM. It still runs through the same governed surfaces as
every other worker: it pulls the surrounding evidence through the query broker to
attach receipts, records a high-fidelity finding, and proposes containment from
the response catalog (propose-only; a human/quorum still gates execution).

Canary events are produced by the detection kit's canaries ([[detection-kits-intel]]
in the sibling `artex-detection-kit`). A canary event:

    {
      "canary_type": "aws_decoy_cred" | "lure_file" | "honeypot" | ...,
      "actor": {"type": "ip|user|account|domain", "value": "..."},
      "data_type": "aws_cloudtrail",         # where to pull corroborating evidence
      "window": {"start": "...", "end": "..."},
      "mitre": ["T1552.001", ...],           # optional, from the canary's kind
      "severity": "critical"                 # optional, default critical
    }
"""
from __future__ import annotations

from typing import Any, Callable

from .response import validate_action
from .schema import AnalystResult, Entity, Finding, ProposedAction, ReasoningStep, Verdict

# the primary containment action per actor type (all reversible, all propose-only)
_PRIMARY_ACTION = {
    "ip": "block_ip",
    "user": "disable_user",
    "account": "disable_user",
    "domain": "open_ticket",
}


def run_deception(
    *,
    case_id: str,
    canary: dict[str, Any],
    query_fn: Callable[..., Any] | None = None,
    recall_fn: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Investigate a canary interaction within an already-open case. Deterministic.

    Returns an AnalystResult dict (mode="deception") with a high-severity finding,
    its evidence receipts, and proposed containment.
    """
    if query_fn is None:
        from agent import vantage_client  # noqa: PLC0415

        query_fn = vantage_client.query_evidence
        if recall_fn is None:
            recall_fn = vantage_client.recall_memory

    actor = Entity(type=canary["actor"]["type"], value=canary["actor"]["value"])
    window = canary["window"]
    data_type = canary.get("data_type", "aws_cloudtrail")
    severity = canary.get("severity", "critical")
    mitre = list(canary.get("mitre", []))
    ctype = canary.get("canary_type", "canary")
    trace: list[ReasoningStep] = []

    if recall_fn is not None:
        prior = recall_fn(entity_type=actor.type, entity_value=actor.value)
        trace.append(ReasoningStep(kind="recall",
                                   detail={"entity": actor.to_dict(), "prior": len(prior or [])}))

    # Pull corroborating evidence through the broker to attach receipts. The
    # canary interaction stands on its own; this just enriches the case.
    evidence_ids: list[str] = []
    if query_fn is not None:
        payload = query_fn(case_id=case_id, data_type=data_type, entity=actor.to_dict(), window=window)
        if isinstance(payload, dict) and payload.get("audit_id"):
            evidence_ids.append(payload["audit_id"])
            trace.append(ReasoningStep(kind="pivot",
                                       detail={"audit_id": payload["audit_id"], "count": payload.get("count", 0)}))
        elif isinstance(payload, dict) and payload.get("error"):
            trace.append(ReasoningStep(kind="denied", detail={"error": payload["error"]}))

    finding = Finding(
        summary=f"Canary interaction: {ctype} touched by {actor.type}:{actor.value} (no legitimate use)",
        severity=severity, mitre=mitre, entities=[actor], evidence_audit_ids=evidence_ids,
    )

    # Propose containment; the catalog (not this code) is the authority on what is
    # valid for the actor's type, and every action stays propose-only.
    actions: list[ProposedAction] = []
    for name in (_PRIMARY_ACTION.get(actor.type), "open_ticket"):
        if not name:
            continue
        a = validate_action(name, actor, f"{ctype} canary interaction")
        if a is not None and a.action not in {x.action for x in actions}:
            actions.append(a)

    verdict = Verdict(
        disposition="true_positive", confidence=0.99,
        rationale=(f"A {ctype} canary has no legitimate use; interaction by "
                   f"{actor.type}:{actor.value} is a high-fidelity compromise signal."),
        mitre=mitre, findings=[finding], proposed_actions=actions,
    )
    trace.append(ReasoningStep(kind="verdict", detail={"disposition": "true_positive", "confidence": 0.99}))

    return AnalystResult(
        case_id=case_id, mode="deception", verdict=verdict, findings=[finding], trace=trace
    ).to_dict()
