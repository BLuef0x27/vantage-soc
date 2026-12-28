"""Action broker: every rule that stands between a proposal and an action.

Scope comes from a StaticScope (standing in for the query broker) and execution
is dry-run, so nothing here has side effects.
"""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

import action_broker.main as main
from action_broker import executors, policy
from action_broker.scope_source import StaticScope

CASE = "CASE-1"
IN_SCOPE = [("user", "svc-deploy"), ("ip", "203.0.113.42")]


@pytest.fixture()
def client():
    main.STATE = main._State(
        scope_source=StaticScope({CASE: IN_SCOPE}),
        executor=executors.DryRunExecutor(),
        ttl_s=3600,
        auto_approve=frozenset(),
    )
    return TestClient(main.app)


def _submit(c, *actions, submitted_by="vantage-analyst", case=CASE):
    resp = c.post("/proposals", json={
        "case_id": case, "submitted_by": submitted_by,
        "actions": [{"action": a, "target": {"type": t, "value": v}, "reason": "test"}
                    for a, t, v in actions],
    })
    return resp


def _one(c, action, ttype, value):
    resp = _submit(c, (action, ttype, value))
    assert resp.status_code == 200, resp.text
    return resp.json()["proposals"][0]


# ---- submission -------------------------------------------------------------

def test_in_scope_proposal_is_pending_never_auto_run_by_default(client):
    p = _one(client, "disable_user", "user", "svc-deploy")
    assert p["status"] == "pending"
    assert p["out_of_scope"] is False
    assert p["result"] is None  # nothing ran


def test_out_of_scope_target_is_flagged(client):
    p = _one(client, "disable_user", "user", "backup-admin")
    assert p["status"] == "pending" and p["out_of_scope"] is True


@pytest.mark.parametrize("action,ttype,value", [
    ("launch_missiles", "user", "svc-deploy"),   # not in the catalog
    ("block_ip", "user", "svc-deploy"),          # wrong target type
])
def test_policy_violations_are_denied_at_submission(client, action, ttype, value):
    p = _one(client, action, ttype, value)
    assert p["status"] == "denied_policy"
    assert client.get("/proposals", params={"status": "pending"}).json()["proposals"] == []


def test_unknown_case_is_404(client):
    assert _submit(client, ("tag_entity", "user", "svc-deploy"), case="NOPE").status_code == 404


def test_duplicate_proposals_collapse(client):
    first = _one(client, "rotate_credential", "user", "svc-deploy")
    again = _one(client, "rotate_credential", "user", "svc-deploy")
    assert again["id"] == first["id"] and again["duplicate"] is True
    assert len(client.get("/proposals").json()["proposals"]) == 1


# ---- approval ---------------------------------------------------------------

def test_human_approval_executes_dry_run(client):
    p = _one(client, "disable_user", "user", "svc-deploy")
    r = client.post(f"/proposals/{p['id']}/approve", json={"approver": "soc-analyst-1"})
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "executed" and body["decided_by"] == "soc-analyst-1"
    assert body["result"]["dry_run"] is True
    assert "deny-all policy" in body["result"]["would"]


@pytest.mark.parametrize("approver,code", [
    ("vantage-analyst", 403),   # the submitter approving itself
    ("policy:auto", 403),       # reserved identity
    ("", 403),                  # anonymous: an audited policy denial (asserted mode)
])
def test_approver_rules(client, approver, code):
    p = _one(client, "disable_user", "user", "svc-deploy")
    r = client.post(f"/proposals/{p['id']}/approve", json={"approver": approver})
    assert r.status_code == code
    assert client.get(f"/proposals/{p['id']}").json()["status"] == "pending"


def test_out_of_scope_needs_acknowledgment_and_a_note(client):
    p = _one(client, "disable_user", "user", "backup-admin")
    url = f"/proposals/{p['id']}/approve"
    assert client.post(url, json={"approver": "soc-analyst-1"}).status_code == 403
    assert client.post(url, json={"approver": "soc-analyst-1",
                                  "acknowledge_out_of_scope": True}).status_code == 403
    assert client.post(url, json={"approver": "soc-analyst-1", "note": "created by attacker",
                                  "acknowledge_out_of_scope": False}).status_code == 403
    ok = client.post(url, json={"approver": "soc-analyst-1", "acknowledge_out_of_scope": True,
                                "note": "backdoor user created by the compromised principal"})
    assert ok.status_code == 200
    body = ok.json()
    assert body["status"] == "executed" and body["acknowledged_out_of_scope"] is True


# ---- two-person rule for irreversible actions (BF4.1) -----------------------

def test_reversible_action_needs_one_approver(client):
    p = _one(client, "disable_user", "user", "svc-deploy")  # reversible
    assert p["quorum"] == 1
    r = client.post(f"/proposals/{p['id']}/approve", json={"approver": "soc-analyst-1"})
    assert r.json()["status"] == "executed"  # single approval runs it


def test_irreversible_action_needs_two_distinct_approvers(client):
    p = _one(client, "isolate_host", "ip", "203.0.113.42")  # irreversible
    assert p["quorum"] == 2
    url = f"/proposals/{p['id']}/approve"

    first = client.post(url, json={"approver": "soc-analyst-1"}).json()
    assert first["status"] == "pending"          # one approval is not enough
    assert len(first["approvals"]) == 1
    assert first["result"] is None               # nothing executed yet

    # the SAME approver cannot make up the quorum
    assert client.post(url, json={"approver": "soc-analyst-1"}).status_code == 403

    second = client.post(url, json={"approver": "soc-analyst-2"}).json()
    assert second["status"] == "executed"        # two distinct approvers -> runs
    assert len(second["approvals"]) == 2


def test_scope_is_rechecked_at_approval_time(client):
    p = _one(client, "disable_user", "user", "backup-admin")
    assert p["out_of_scope"] is True
    # the orchestrator widens the case to include backup-admin before a human decides
    main.STATE.scope_source = StaticScope({CASE: IN_SCOPE + [("user", "backup-admin")]})
    r = client.post(f"/proposals/{p['id']}/approve", json={"approver": "soc-analyst-1"})
    assert r.status_code == 200 and r.json()["out_of_scope"] is False


def test_reject_is_final(client):
    p = _one(client, "block_ip", "ip", "203.0.113.42")
    r = client.post(f"/proposals/{p['id']}/reject", json={"approver": "soc-analyst-1",
                                                          "note": "shared NAT egress"})
    assert r.json()["status"] == "rejected"
    again = client.post(f"/proposals/{p['id']}/approve", json={"approver": "soc-analyst-2"})
    assert again.status_code == 409


def test_expired_proposal_cannot_be_approved(client):
    main.STATE.ttl_s = -1
    p = _one(client, "tag_entity", "user", "svc-deploy")
    r = client.post(f"/proposals/{p['id']}/approve", json={"approver": "soc-analyst-1"})
    assert r.status_code == 409 and "expired" in r.json()["detail"]


def test_executor_failure_is_recorded_not_hidden(client):
    class Boom:
        name = "boom"

        def execute(self, proposal):
            raise executors.ExecutorError("SOAR unreachable")

    main.STATE.executor = Boom()
    p = _one(client, "disable_user", "user", "svc-deploy")
    body = client.post(f"/proposals/{p['id']}/approve", json={"approver": "soc-analyst-1"}).json()
    assert body["status"] == "failed" and "SOAR unreachable" in body["error"]


# ---- rollback ---------------------------------------------------------------

def test_reversible_action_rolls_back(client):
    p = _one(client, "disable_user", "user", "svc-deploy")
    client.post(f"/proposals/{p['id']}/approve", json={"approver": "soc-analyst-1"})
    r = client.post(f"/proposals/{p['id']}/rollback", json={"approver": "soc-analyst-2",
                                                            "note": "false positive"})
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "rolled_back" and "re-enable" in body["rollback_result"]["would"]


def test_irreversible_action_cannot_roll_back(client):
    p = _one(client, "isolate_host", "ip", "203.0.113.42")
    client.post(f"/proposals/{p['id']}/approve", json={"approver": "soc-analyst-1"})
    r = client.post(f"/proposals/{p['id']}/rollback", json={"approver": "soc-analyst-1"})
    assert r.status_code == 409


def test_cannot_roll_back_what_never_ran(client):
    p = _one(client, "tag_entity", "user", "svc-deploy")
    assert client.post(f"/proposals/{p['id']}/rollback",
                       json={"approver": "soc-analyst-1"}).status_code == 409


# ---- auto-approve (opt-in, empty by default) ----------------------------------

def test_auto_approve_default_is_empty():
    assert policy.auto_approve_actions("") == frozenset()


def test_auto_approve_honors_only_reversible_catalog_actions():
    assert policy.auto_approve_actions("tag_entity, isolate_host, launch_missiles") == {"tag_entity"}


def test_auto_approve_runs_in_scope_only(client):
    main.STATE.auto_approve = frozenset({"tag_entity"})
    in_scope = _one(client, "tag_entity", "user", "svc-deploy")
    out_scope = _one(client, "tag_entity", "user", "backup-admin")
    other = _one(client, "disable_user", "user", "svc-deploy")
    assert in_scope["status"] == "executed" and in_scope["decided_by"] == "policy:auto"
    assert out_scope["status"] == "pending"
    assert other["status"] == "pending"


# ---- audit --------------------------------------------------------------------

def test_every_step_is_audited(client, tmp_path, monkeypatch):
    log = tmp_path / "actions.jsonl"
    monkeypatch.setenv("VANTAGE_ACTION_AUDIT_LOG", str(log))
    p = _one(client, "disable_user", "user", "svc-deploy")
    client.post(f"/proposals/{p['id']}/approve", json={"approver": "vantage-analyst"})  # denied
    client.post(f"/proposals/{p['id']}/approve", json={"approver": "soc-analyst-1"})
    client.post(f"/proposals/{p['id']}/rollback", json={"approver": "soc-analyst-1"})
    events = [json.loads(line)["event"] for line in log.read_text().splitlines()]
    assert events == ["proposal.submitted", "approval.denied", "proposal.approved",
                      "action.executed", "action.rolled_back"]
