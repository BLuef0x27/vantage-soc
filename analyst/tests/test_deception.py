"""Deception-operator worker (DESIGN-blue-fusion.md §3.2 / BF6), fully offline.

A canary has no legitimate use, so these prove the role's guarantees with no
model and a fake broker: any interaction is a high-fidelity true_positive, the
finding carries receipts pulled through the broker, containment is proposed from
the catalog for the actor's type, and the finding stands even if the evidence
pull is denied.
"""
from __future__ import annotations

from analyst.deception import run_deception

WINDOW = {"start": "2026-12-18T14:00:00", "end": "2026-12-18T14:10:00"}


def _query(audit_id="a1", count=3):
    def q(*, case_id, data_type, entity, window):
        return {"audit_id": audit_id, "count": count, "hits": []}
    return q


def _no_memory(*, entity_type, entity_value):
    return []


def _canary(**kw):
    base = {"canary_type": "honeypot", "actor": {"type": "ip", "value": "203.0.113.42"},
            "data_type": "aws_cloudtrail", "window": WINDOW, "mitre": ["T1078"], "severity": "critical"}
    base.update(kw)
    return base


def test_canary_interaction_is_a_high_fidelity_true_positive():
    out = run_deception(case_id="D1", canary=_canary(), query_fn=_query(), recall_fn=_no_memory)
    assert out["mode"] == "deception"
    assert out["verdict"]["disposition"] == "true_positive"
    assert out["verdict"]["confidence"] >= 0.95

    f = out["findings"][0]
    assert f["severity"] == "critical"
    assert f["mitre"] == ["T1078"]
    assert f["evidence_audit_ids"] == ["a1"]  # receipts pulled through the broker
    assert f["entities"] == [{"type": "ip", "value": "203.0.113.42"}]


def test_ip_canary_proposes_block_and_ticket_all_human_gated():
    out = run_deception(case_id="D1", canary=_canary(), query_fn=_query(), recall_fn=_no_memory)
    actions = out["verdict"]["proposed_actions"]
    names = [a["action"] for a in actions]
    assert "block_ip" in names and "open_ticket" in names
    assert all(a["requires_human"] for a in actions)  # propose-only, always


def test_user_canary_proposes_disable_user():
    out = run_deception(case_id="D2",
                        canary=_canary(canary_type="aws_decoy_cred",
                                       actor={"type": "user", "value": "decoy-svc"}),
                        query_fn=_query(), recall_fn=_no_memory)
    names = [a["action"] for a in out["verdict"]["proposed_actions"]]
    assert "disable_user" in names


def test_finding_stands_even_when_evidence_pull_is_denied():
    def denied(*, case_id, data_type, entity, window):
        return {"error": "out_of_scope", "detail": "actor not in scope"}

    out = run_deception(case_id="D3", canary=_canary(), query_fn=denied, recall_fn=_no_memory)
    assert out["verdict"]["disposition"] == "true_positive"      # the canary is the evidence
    assert out["findings"][0]["evidence_audit_ids"] == []        # no corroboration, but it stands
    assert any(s["kind"] == "denied" for s in out["trace"])
