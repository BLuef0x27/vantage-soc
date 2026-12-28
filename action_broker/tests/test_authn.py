"""Approver authN (DESIGN-blue-fusion.md section 6.2 / BF4).

With an approver registry configured, an approval must carry an Ed25519 signature
over the exact proposal_id + decision. Identity comes from the verified key, not
from a string the caller asserts, and a signature cannot be replayed onto another
proposal or decision.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import action_broker.main as main
from action_broker import authn, executors
from action_broker.scope_source import StaticScope

CASE = "CASE-1"
IN_SCOPE = [("user", "svc-deploy"), ("ip", "203.0.113.42")]


# ---- authn module ----------------------------------------------------------

def test_sign_and_verify_roundtrip():
    priv, pub = authn.generate_keypair()
    reg = authn.ApproverRegistry.from_dict({"k1": {"name": "soc-analyst-1", "public_key": pub}})
    assert reg.enforced
    sig = authn.sign(priv, "P1", authn.APPROVE)
    assert reg.verify("k1", sig, authn.approval_message("P1", authn.APPROVE)) == "soc-analyst-1"


def test_empty_registry_is_not_enforced():
    assert authn.ApproverRegistry.from_dict({}).enforced is False


def test_verify_rejects_tampering_replay_and_unknowns():
    priv, pub = authn.generate_keypair()
    reg = authn.ApproverRegistry.from_dict({"k1": {"name": "a", "public_key": pub}})
    sig = authn.sign(priv, "P1", authn.APPROVE)
    bad = [
        ("k1", sig, authn.approval_message("P2", authn.APPROVE)),   # different proposal
        ("k1", sig, authn.approval_message("P1", authn.REJECT)),    # different decision
        ("nope", sig, authn.approval_message("P1", authn.APPROVE)), # unknown key_id
        ("k1", "deadbeef", authn.approval_message("P1", authn.APPROVE)),  # garbage sig
        ("", "", b"x"),                                             # missing
    ]
    for key_id, s, msg in bad:
        with pytest.raises(authn.AuthnError):
            reg.verify(key_id, s, msg)


# ---- endpoint, with authN enforced -----------------------------------------

@pytest.fixture()
def keypair():
    return authn.generate_keypair()  # (private_hex, public_hex)


def _state(pub, approver_name="soc-analyst-1"):
    reg = authn.ApproverRegistry.from_dict({"k1": {"name": approver_name, "public_key": pub}})
    main.STATE = main._State(
        scope_source=StaticScope({CASE: IN_SCOPE}),
        executor=executors.DryRunExecutor(),
        ttl_s=3600,
        auto_approve=frozenset(),
        approvers=reg,
    )
    return TestClient(main.app)


def _submit(c, submitted_by="vantage-analyst"):
    r = c.post("/proposals", json={
        "case_id": CASE, "submitted_by": submitted_by,
        "actions": [{"action": "disable_user", "target": {"type": "user", "value": "svc-deploy"}, "reason": "t"}],
    })
    assert r.status_code == 200, r.text
    return r.json()["proposals"][0]["id"]


def test_signed_approval_executes_and_identity_comes_from_the_key(keypair):
    priv, pub = keypair
    c = _state(pub)
    pid = _submit(c)
    sig = authn.sign(priv, pid, authn.APPROVE)
    # the asserted `approver` is a lie and is IGNORED; identity is the verified key
    r = c.post(f"/proposals/{pid}/approve",
               json={"approver": "attacker-claims-admin", "key_id": "k1", "signature": sig})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "executed"
    assert body["decided_by"] == "soc-analyst-1"


def test_missing_or_replayed_signature_is_denied_and_stays_pending(keypair):
    priv, pub = keypair
    c = _state(pub)
    pid = _submit(c)
    # no signature at all
    assert c.post(f"/proposals/{pid}/approve", json={"approver": "soc-analyst-1"}).status_code == 403
    # a signature for a DIFFERENT proposal cannot be replayed here
    other = authn.sign(priv, "SOME-OTHER-PROPOSAL", authn.APPROVE)
    assert c.post(f"/proposals/{pid}/approve", json={"key_id": "k1", "signature": other}).status_code == 403
    # a reject signature cannot be used to approve
    rej = authn.sign(priv, pid, authn.REJECT)
    assert c.post(f"/proposals/{pid}/approve", json={"key_id": "k1", "signature": rej}).status_code == 403
    assert c.get(f"/proposals/{pid}").json()["status"] == "pending"


def test_two_person_rule_requires_two_distinct_signed_approvers():
    # an irreversible action (isolate_host) needs two distinct verified approvers
    p1_priv, p1_pub = authn.generate_keypair()
    p2_priv, p2_pub = authn.generate_keypair()
    reg = authn.ApproverRegistry.from_dict({
        "k1": {"name": "soc-1", "public_key": p1_pub},
        "k2": {"name": "soc-2", "public_key": p2_pub},
    })
    main.STATE = main._State(
        scope_source=StaticScope({CASE: IN_SCOPE}),
        executor=executors.DryRunExecutor(), ttl_s=3600,
        auto_approve=frozenset(), approvers=reg,
    )
    c = TestClient(main.app)
    r = c.post("/proposals", json={
        "case_id": CASE, "submitted_by": "vantage-analyst",
        "actions": [{"action": "isolate_host", "target": {"type": "ip", "value": "203.0.113.42"}, "reason": "t"}],
    })
    pid = r.json()["proposals"][0]["id"]

    s1 = authn.sign(p1_priv, pid, authn.APPROVE)
    b1 = c.post(f"/proposals/{pid}/approve", json={"key_id": "k1", "signature": s1}).json()
    assert b1["status"] == "pending" and len(b1["approvals"]) == 1
    # the same key cannot complete the quorum
    assert c.post(f"/proposals/{pid}/approve", json={"key_id": "k1", "signature": s1}).status_code == 403
    # a second distinct verified approver executes it
    s2 = authn.sign(p2_priv, pid, authn.APPROVE)
    b2 = c.post(f"/proposals/{pid}/approve", json={"key_id": "k2", "signature": s2}).json()
    assert b2["status"] == "executed" and len(b2["approvals"]) == 2


def test_signer_cannot_approve_its_own_submission(keypair):
    # the registered approver resolves to the same identity as the submitter
    priv, pub = keypair
    c = _state(pub, approver_name="vantage-analyst")
    pid = _submit(c, submitted_by="vantage-analyst")
    sig = authn.sign(priv, pid, authn.APPROVE)
    r = c.post(f"/proposals/{pid}/approve", json={"key_id": "k1", "signature": sig})
    assert r.status_code == 403
    assert c.get(f"/proposals/{pid}").json()["status"] == "pending"
