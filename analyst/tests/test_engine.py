"""Engine loop tests with a scripted model and a fake broker — fully offline.

These prove the engine's own guarantees (independent of any real LLM or ES):
budget is bounded, denials are reported not routed around, proposed actions are
re-validated against the catalog, and ATT&CK is merged from the alert.
"""
from __future__ import annotations

from analyst.engine import AnalystEngine
from analyst.llm import Decision, ScriptedLLM
from analyst.schema import (
    Alert,
    Entity,
    Finding,
    PivotRequest,
    ProposedAction,
    TimeWindow,
    Verdict,
)
from analyst.tools import AnalystTools

WINDOW = TimeWindow("2026-12-18T14:00:00Z", "2026-12-18T14:10:00Z")


def _alert() -> Alert:
    return Alert(
        rule_id="aws-iam-create-access-key",
        severity="medium",
        data_type="aws_cloudtrail",
        entities=[Entity("user", "svc-deploy"), Entity("ip", "203.0.113.42")],
        window=WINDOW,
        mitre=["T1098.001"],
    )


def _hits_fn(error_for: str | None = None):
    def query_fn(*, case_id, data_type, entity, window, size):
        if error_for is not None and entity["value"] == error_for:
            return {"error": "out_of_scope", "detail": f"{entity['value']} not in scope"}
        return {
            "audit_id": "a1",
            "count": 1,
            "hits": [{"user": {"name": entity["value"]},
                      "user_agent": {"original": "aws-cli token=[REDACTED:aws_access_key_id]"}}],
        }

    return query_fn


def _no_memory(*, entity_type, entity_value):
    return []


def test_triage_happy_path_pivot_then_verdict():
    llm = ScriptedLLM(
        [
            Decision(
                kind="pivot",
                pivot=PivotRequest("aws_cloudtrail", Entity("user", "svc-deploy"), WINDOW,
                                   rationale="pull the actor's events"),
            ),
            Decision(
                kind="verdict",
                verdict=Verdict(
                    disposition="true_positive",
                    confidence=0.8,
                    rationale="new access key by svc-deploy from a fresh IP",
                    mitre=["T1078"],
                    proposed_actions=[
                        ProposedAction("tag_entity", Entity("user", "svc-deploy"), "watch"),
                        ProposedAction("launch_missiles", Entity("user", "svc-deploy"), "bogus"),
                    ],
                ),
            ),
        ]
    )
    tools = AnalystTools("case-1", query_fn=_hits_fn(), recall_fn=_no_memory, max_pivots=8)
    result = AnalystEngine(llm, tools).triage(_alert())

    assert result.verdict.disposition == "true_positive"
    assert tools.pivots_used == 1
    # bogus action dropped; only the allow-listed one survives
    assert [a.action for a in result.verdict.proposed_actions] == ["tag_entity"]
    assert result.verdict.proposed_actions[0].requires_human is True
    # alert ATT&CK merged with the model's
    assert "T1098.001" in result.verdict.mitre and "T1078" in result.verdict.mitre
    kinds = [s.kind for s in result.trace]
    assert kinds.count("recall") == 2  # one per alert entity
    assert "pivot" in kinds and "verdict" in kinds
    assert any(s.kind == "observation" and "dropped_proposed_action" in s.detail for s in result.trace)


def test_pivot_budget_is_bounded():
    # A model that only ever wants to pivot must still be stopped.
    always_pivot = [
        Decision(kind="pivot",
                 pivot=PivotRequest("aws_cloudtrail", Entity("user", "svc-deploy"), WINDOW))
        for _ in range(20)
    ]
    tools = AnalystTools("case-2", query_fn=_hits_fn(), recall_fn=_no_memory, max_pivots=2)
    result = AnalystEngine(ScriptedLLM(always_pivot), tools).triage(_alert())

    assert tools.pivots_used == 2  # never exceeds the budget
    assert result.verdict.disposition == "escalate"  # fails safe
    assert any(s.detail.get("reason") == "pivot_requested_without_budget" for s in result.trace)


def test_denied_pivot_is_reported_not_retried():
    llm = ScriptedLLM(
        [
            Decision(kind="pivot",
                     pivot=PivotRequest("aws_cloudtrail", Entity("user", "analyst"), WINDOW)),
            Decision(kind="verdict",
                     verdict=Verdict("benign", 0.6, "out-of-scope pivot denied; nothing actionable")),
        ]
    )
    tools = AnalystTools("case-3", query_fn=_hits_fn(error_for="analyst"),
                         recall_fn=_no_memory, max_pivots=8)
    result = AnalystEngine(llm, tools).triage(_alert())

    assert tools.pivots_used == 1
    assert any(s.kind == "denied" and s.detail["error"] == "out_of_scope" for s in result.trace)
    assert result.verdict.disposition == "benign"


def test_findings_are_anchored_to_real_evidence_not_model_claims():
    # The model is not the authority on what evidence exists: a fabricated
    # audit_id is dropped, and a finding citing nothing is anchored to the
    # evidence actually gathered (the query_fn returns audit_id "a1").
    llm = ScriptedLLM(
        [
            Decision(kind="pivot",
                     pivot=PivotRequest("aws_cloudtrail", Entity("user", "svc-deploy"), WINDOW)),
            Decision(kind="verdict", verdict=Verdict(
                "true_positive", 0.9, "key abuse",
                findings=[
                    Finding(summary="cites a real + a ghost ref", mitre=["T1098.001"],
                            entities=[Entity("user", "svc-deploy")],
                            evidence_audit_ids=["a1", "ghost-999"]),
                    Finding(summary="cites nothing", evidence_audit_ids=[]),
                ],
            )),
        ]
    )
    tools = AnalystTools("case-f", query_fn=_hits_fn(), recall_fn=_no_memory, max_pivots=8)
    result = AnalystEngine(llm, tools).triage(_alert())

    f_real, f_empty = result.findings
    assert f_real.evidence_audit_ids == ["a1"]       # ghost dropped
    assert f_empty.evidence_audit_ids == ["a1"]       # fell back to gathered
    assert any(s.detail.get("dropped_fabricated_evidence_refs") for s in result.trace)


def test_hunt_returns_findings_not_a_verdict():
    llm = ScriptedLLM(
        [
            Decision(kind="pivot",
                     pivot=PivotRequest("aws_cloudtrail", Entity("ip", "203.0.113.42"), WINDOW)),
            Decision(kind="verdict",
                     verdict=Verdict("escalate", 0.7, "hypothesis supported",
                                     findings=[])),
        ]
    )
    tools = AnalystTools("hunt-1", query_fn=_hits_fn(), recall_fn=_no_memory, max_pivots=4)
    result = AnalystEngine(llm, tools).hunt(
        "this IP created a key then logged in",
        scope_entities=[Entity("ip", "203.0.113.42")],
        window=WINDOW,
    )
    assert result.mode == "hunt"
    assert result.verdict is None
    assert isinstance(result.findings, list)
