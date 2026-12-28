"""Fleet orchestrator (DESIGN-blue-fusion.md §3 / BF5), fully offline.

Every worker is a fake, so these prove the ORCHESTRATION guarantees independent
of any model or broker: the orchestrator is the only thing that opens a case,
it dispatches the right roles per mission kind, response proposals are gated by
the governance tier (never by a worker), and an escalation deploys a follow-on
hunt within the same scope.
"""
from __future__ import annotations

import pytest

from fleet.mission import Mission, MissionError
from fleet.orchestrator import Orchestrator

WINDOW = {"start": "2026-12-18T14:00:00", "end": "2026-12-18T15:00:00"}
ENTITIES = [{"type": "ip", "value": "203.0.113.42"}, {"type": "user", "value": "svc-deploy"}]
ALERT = {"rule_id": "r1", "severity": "medium", "data_type": "aws_cloudtrail",
         "entities": ENTITIES, "window": WINDOW}


def _triage(disposition="benign", actions=None, findings=None):
    return {"case_id": "M1", "mode": "triage", "findings": findings or [],
            "verdict": {"disposition": disposition, "confidence": 0.9, "rationale": "r",
                        "proposed_actions": actions or [], "findings": findings or []}}


def _hunt(findings=None):
    return {"case_id": "M1", "mode": "hunt", "verdict": None, "findings": findings or []}


def _deception(findings=None, actions=None):
    return {"case_id": "M1", "mode": "deception", "findings": findings or [],
            "verdict": {"disposition": "true_positive", "confidence": 0.99, "rationale": "r",
                        "proposed_actions": actions or [], "findings": findings or []}}


class Fakes:
    def __init__(self, triage=None, hunt=None, deception=None):
        self.opened, self.recorded, self.submitted = [], [], []
        self.last_hypothesis = self.last_canary = None
        self._triage, self._hunt = triage or _triage(), hunt or _hunt()
        self._deception = deception or _deception()

    def open_case(self, *, case_id, entities, window, indices):
        self.opened.append((case_id, entities, window, indices))
        return {"case_id": case_id}

    def triage(self, *, case_id, alert):
        return self._triage

    def hunt(self, *, case_id, hypothesis, scope_entities, window):
        self.last_hypothesis = hypothesis
        return self._hunt

    def deception(self, *, case_id, canary):
        self.last_canary = canary
        return self._deception

    def record(self, *, case_id, result):
        self.recorded.append(result)
        return {"recorded": len(result.get("findings") or [])}

    def submit(self, *, case_id, result):
        self.submitted.append(result)
        return {"proposals": [{"id": "P1"}]}


def _orch(f, follow_on=True):
    return Orchestrator(open_case_fn=f.open_case, triage_fn=f.triage, hunt_fn=f.hunt,
                        record_findings_fn=f.record, submit_proposals_fn=f.submit,
                        deception_fn=f.deception, follow_on=follow_on)


def _mission(**kw):
    base = dict(id="M1", kind="triage", goal="leaked key", entities=ENTITIES,
                window=WINDOW, indices=["aws-*"], alert=ALERT)
    base.update(kw)
    return Mission(**base)


def _roles(out):
    return [s["role"] for s in out["steps"]]


# ---- dispatch & scope -------------------------------------------------------

def test_orchestrator_opens_the_case_then_triages(f_finding=None):
    f = Fakes(triage=_triage("benign", findings=[{"summary": "x", "evidence_audit_ids": ["a1"]}]))
    out = _orch(f).run(_mission(governance_tier="read-only"))

    # the orchestrator is the ONLY thing that opens a case, from the mission scope
    assert len(f.opened) == 1
    cid, ents, win, idx = f.opened[0]
    assert cid == "M1" and ents == ENTITIES and win == WINDOW and idx == ["aws-*"]
    assert _roles(out)[:2] == ["orchestrator", "triage"]
    assert out["findings_recorded"] == 1


def test_hunt_mission_dispatches_only_the_hunter():
    f = Fakes(hunt=_hunt(findings=[{"summary": "h", "evidence_audit_ids": ["a1"]}]))
    out = _orch(f).run(_mission(kind="hunt", alert=None, hypothesis="lateral movement from this IP"))
    assert _roles(out) == ["orchestrator", "threat-hunter"]
    assert f.last_hypothesis == "lateral movement from this IP"
    assert out["findings_recorded"] == 1


# ---- governance tier gates the responder ------------------------------------

def test_read_only_tier_withholds_proposals():
    f = Fakes(triage=_triage("true_positive",
                             actions=[{"action": "disable_user",
                                       "target": {"type": "user", "value": "svc-deploy"}, "reason": "r"}],
                             findings=[{"summary": "f", "evidence_audit_ids": ["a1"]}]))
    out = _orch(f).run(_mission(governance_tier="read-only"))
    assert out["proposals"] is None
    assert f.submitted == []
    assert any(s.get("withheld") == "governance_tier=read-only" for s in out["steps"])


def test_propose_response_tier_submits_to_the_action_broker():
    f = Fakes(triage=_triage("true_positive",
                             actions=[{"action": "disable_user",
                                       "target": {"type": "user", "value": "svc-deploy"}, "reason": "r"}],
                             findings=[{"summary": "f", "evidence_audit_ids": ["a1"]}]),
              hunt=_hunt(findings=[{"summary": "h", "evidence_audit_ids": ["a2"]}]))
    out = _orch(f).run(_mission(kind="respond", governance_tier="propose-response"))
    assert out["proposals"] == {"proposals": [{"id": "P1"}]}
    assert len(f.submitted) == 1


# ---- fleet coordination: escalation -> follow-on hunt -----------------------

def test_escalation_deploys_a_follow_on_hunt_in_scope():
    f = Fakes(triage=_triage("true_positive", findings=[{"summary": "f", "evidence_audit_ids": ["a1"]}]),
              hunt=_hunt(findings=[{"summary": "h", "evidence_audit_ids": ["a2"]}]))
    out = _orch(f).run(_mission(kind="respond", governance_tier="propose-response"))
    hunter = [s for s in out["steps"] if s["role"] == "threat-hunter"]
    assert hunter and hunter[0]["trigger"] == "escalation"
    # the follow-on hunt stays within the mission's scope entities
    assert f.last_hypothesis.startswith("corroborate")
    assert out["findings_recorded"] == 2  # triage finding + hunt finding


def test_benign_triage_does_not_trigger_a_hunt():
    f = Fakes(triage=_triage("benign", findings=[{"summary": "f", "evidence_audit_ids": ["a1"]}]))
    out = _orch(f).run(_mission())
    assert not any(s["role"] == "threat-hunter" for s in out["steps"])


def test_follow_on_can_be_disabled():
    f = Fakes(triage=_triage("true_positive", findings=[{"summary": "f", "evidence_audit_ids": ["a1"]}]))
    out = _orch(f, follow_on=False).run(_mission(kind="respond", governance_tier="propose-response"))
    assert not any(s["role"] == "threat-hunter" for s in out["steps"])


# ---- deception missions (BF6) -----------------------------------------------

def test_deception_mission_dispatches_the_operator_and_can_respond():
    f = Fakes(deception=_deception(
        findings=[{"summary": "canary hit", "severity": "critical", "evidence_audit_ids": ["a1"]}],
        actions=[{"action": "block_ip", "target": {"type": "ip", "value": "203.0.113.42"}, "reason": "r"}]))
    canary = {"canary_type": "honeypot", "actor": {"type": "ip", "value": "203.0.113.42"}, "window": WINDOW}
    out = _orch(f).run(_mission(kind="deception", alert=None, canary=canary,
                                governance_tier="propose-response"))
    assert _roles(out)[:2] == ["orchestrator", "deception-operator"]
    assert out["findings_recorded"] == 1
    assert out["proposals"] == {"proposals": [{"id": "P1"}]}  # tier allows -> submitted
    assert f.last_canary["canary_type"] == "honeypot"


def test_deception_mission_read_only_withholds_response():
    f = Fakes(deception=_deception(findings=[{"summary": "canary hit", "evidence_audit_ids": ["a1"]}]))
    canary = {"canary_type": "aws_decoy_cred", "actor": {"type": "user", "value": "decoy"}, "window": WINDOW}
    out = _orch(f).run(_mission(kind="deception", alert=None, canary=canary, governance_tier="read-only"))
    assert out["proposals"] is None
    assert any(s.get("withheld") for s in out["steps"])


# ---- mission validation -----------------------------------------------------

@pytest.mark.parametrize("kw", [
    dict(kind="respond", alert=None),           # respond needs an alert
    dict(kind="hunt", alert=None, hypothesis=""),  # hunt needs a hypothesis
    dict(kind="deception", alert=None),         # deception needs a canary
    dict(kind="bogus"),                         # unknown kind
    dict(entities=[]),                          # must scope something
    dict(governance_tier="execute-everything"), # unknown tier
])
def test_malformed_missions_are_rejected(kw):
    with pytest.raises(MissionError):
        _mission(**kw).validate()
