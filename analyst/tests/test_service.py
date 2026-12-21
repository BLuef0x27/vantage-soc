"""The drivable entry points (analyst.service) the MCP server wraps.

Tested with a scripted model + fake broker so no `mcp`, model, or Elasticsearch
is needed — the same functions the MCP `triage`/`hunt` tools call. Asserts the
open-schema dict shape a remote caller receives, and that a case_id is honored.
"""
from __future__ import annotations

from analyst.llm import Decision, ScriptedLLM
from analyst.schema import Entity, PivotRequest, TimeWindow, Verdict
from analyst.service import run_hunt, run_triage

WINDOW = {"start": "2026-12-18T14:00:00Z", "end": "2026-12-18T14:10:00Z"}
TW = TimeWindow(WINDOW["start"], WINDOW["end"])


def _query_fn(*, case_id, data_type, entity, window, size):
    return {"audit_id": "a1", "count": 1, "hits": [{"user": {"name": entity["value"]}}]}


def _recall_fn(*, entity_type, entity_value):
    return []


def _alert() -> dict:
    return {
        "rule_id": "aws-iam-create-access-key",
        "severity": "medium",
        "data_type": "aws_cloudtrail",
        "entities": [{"type": "user", "value": "svc-deploy"}],
        "window": WINDOW,
        "mitre": ["T1098.001"],
    }


def test_run_triage_returns_open_result_dict():
    llm = ScriptedLLM(
        [
            Decision(kind="pivot",
                     pivot=PivotRequest("aws_cloudtrail", Entity("user", "svc-deploy"), TW)),
            Decision(kind="verdict",
                     verdict=Verdict("true_positive", 0.8, "key creation by svc-deploy")),
        ]
    )
    result = run_triage(
        case_id="case-1", alert=_alert(),
        llm_client=llm, query_fn=_query_fn, recall_fn=_recall_fn,
    )
    assert result["case_id"] == "case-1"
    assert result["mode"] == "triage"
    assert result["verdict"]["disposition"] == "true_positive"
    assert "T1098.001" in result["verdict"]["mitre"]  # merged from the alert
    assert any(s["kind"] == "pivot" for s in result["trace"])


def test_run_hunt_returns_findings_shape():
    llm = ScriptedLLM(
        [Decision(kind="verdict", verdict=Verdict("benign", 0.4, "no support for the hypothesis"))]
    )
    result = run_hunt(
        case_id="hunt-1",
        hypothesis="this user exfiltrated keys",
        scope_entities=[{"type": "user", "value": "svc-deploy"}],
        window=WINDOW,
        llm_client=llm, query_fn=_query_fn, recall_fn=_recall_fn,
    )
    assert result["case_id"] == "hunt-1"
    assert result["mode"] == "hunt"
    assert result["verdict"] is None
    assert isinstance(result["findings"], list)
