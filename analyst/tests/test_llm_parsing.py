"""The strict-JSON decision contract: parsing and fail-safe behavior.

This is what keeps the analyst model-agnostic — any endpoint that returns this
JSON shape works — and what makes a misbehaving model safe rather than silent.
"""
from __future__ import annotations

from analyst.llm import decision_from_json


def test_parses_a_pivot():
    d = decision_from_json(
        '{"action":"pivot","pivot":{"data_type":"aws_cloudtrail",'
        '"entity":{"type":"ip","value":"203.0.113.42"},'
        '"window":{"start":"2026-12-18T14:00:00Z","end":"2026-12-18T14:10:00Z"}}}'
    )
    assert d.kind == "pivot"
    assert d.pivot.entity.value == "203.0.113.42"


def test_parses_a_verdict_and_clamps_confidence():
    d = decision_from_json(
        '{"action":"verdict","verdict":{"disposition":"true_positive",'
        '"confidence":5,"rationale":"x"}}'
    )
    assert d.kind == "verdict"
    assert d.verdict.disposition == "true_positive"
    assert d.verdict.confidence == 1.0  # clamped into [0,1]


def test_unknown_disposition_becomes_escalate():
    d = decision_from_json('{"action":"verdict","verdict":{"disposition":"nuke","confidence":0.5}}')
    assert d.verdict.disposition == "escalate"


def test_tolerates_code_fences_and_prose():
    d = decision_from_json('here you go:\n```json\n{"action":"verdict",'
                           '"verdict":{"disposition":"benign","confidence":0.3}}\n```')
    assert d.verdict.disposition == "benign"


def test_garbage_fails_safe_to_escalate():
    d = decision_from_json("the model forgot to return json")
    assert d.kind == "verdict"
    assert d.verdict.disposition == "escalate"
    assert d.verdict.confidence == 0.0
