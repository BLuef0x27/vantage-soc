"""Vantage action broker — HTTP API.

Lifecycle of a proposed action:

    submit ──► denied_policy                    (not in catalog / wrong target type)
       │
       └──► pending ──► executed ──► rolled_back (reversible actions only)
               │    └─► failed                  (executor error; nothing assumed to have run)
               ├──► rejected
               └──► expired                     (TTL; checked lazily)

Endpoints are for the orchestrator (submit) and for human approvers (decide,
roll back). None is exposed to the agent: the MCP server does not wrap this
service, and the agent never holds the executor's credentials.

Approver authentication (BF4): when an approver registry is configured
(VANTAGE_APPROVER_KEYS), an approval must carry an Ed25519 signature over the
exact proposal_id + decision, and the approver identity comes from the verified
key — the caller cannot name someone else (authn.py). With no registry, the
broker falls back to the v1 asserted-approver behavior, which is only safe on a
restricted network or behind an authenticating proxy.

Run (from the repo root):
    python -m uvicorn action_broker.main:app --port 8081
"""
from __future__ import annotations

import os
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from . import audit, authn, executors, policy
from .scope_source import QueryBrokerScope, ScopeSource

app = FastAPI(title="Vantage action broker", version="0.1")


@dataclass
class _State:
    """Swappable dependencies (tests replace scope_source / executor)."""

    scope_source: ScopeSource = field(default_factory=QueryBrokerScope)
    executor: Any = field(default_factory=executors.from_env)
    ttl_s: float = float(os.getenv("VANTAGE_PROPOSAL_TTL_S", "86400"))
    auto_approve: frozenset[str] = field(default_factory=policy.auto_approve_actions)
    approvers: authn.ApproverRegistry = field(default_factory=authn.ApproverRegistry.from_env)
    # BF4.1 two-person rule: how many DISTINCT approvers an irreversible action
    # (e.g. isolate_host) needs before it executes. Reversible actions need 1.
    irreversible_quorum: int = field(default_factory=lambda: max(1, int(os.getenv("VANTAGE_IRREVERSIBLE_QUORUM", "2"))))
    proposals: dict[str, dict[str, Any]] = field(default_factory=dict)


STATE = _State()

_ACTIVE = {"pending", "executed"}  # statuses that block a duplicate proposal


# ---- request models ---------------------------------------------------------

class TargetModel(BaseModel):
    type: str
    value: str


class ActionModel(BaseModel):
    action: str
    target: TargetModel
    reason: str = ""


class SubmitRequest(BaseModel):
    case_id: str
    submitted_by: str = Field(default="vantage-analyst", min_length=1)
    actions: list[ActionModel]
    source: dict[str, Any] = Field(default_factory=dict)  # e.g. verdict disposition/confidence


class DecisionRequest(BaseModel):
    # In asserted mode (no approver registry) `approver` names the human. When
    # an approver registry is configured, identity comes from a verified Ed25519
    # signature instead (key_id + signature over the proposal_id + decision), and
    # `approver` is ignored.
    approver: str = ""
    key_id: str = ""
    signature: str = ""
    note: str = ""
    acknowledge_out_of_scope: bool = False


# ---- helpers ----------------------------------------------------------------

def _now() -> float:
    return time.time()


def _required_quorum(reversible: bool) -> int:
    """Distinct approvers needed to execute: 1 for reversible actions, the
    configured two-person quorum for irreversible ones (BF4.1)."""
    return 1 if reversible else STATE.irreversible_quorum


def _scope(case_id: str) -> frozenset[tuple[str, str]]:
    ents = STATE.scope_source.entities(case_id)
    if ents is None:
        raise HTTPException(status_code=404, detail=f"unknown case {case_id}")
    return ents


def _get(pid: str) -> dict[str, Any]:
    p = STATE.proposals.get(pid)
    if p is None:
        raise HTTPException(status_code=404, detail=f"unknown proposal {pid}")
    if p["status"] == "pending" and _now() > p["expires_at"]:
        p["status"] = "expired"
        audit.record("proposal.expired", proposal_id=pid, case_id=p["case_id"])
    return p


def _deny(pid: str, exc: Exception, event: str) -> None:
    audit.record(event, proposal_id=pid, reason=str(exc))
    raise HTTPException(status_code=403, detail=str(exc)) from exc


def _resolve_approver(req: "DecisionRequest", pid: str, decision: str) -> str:
    """The verified approver identity for a decision.

    With an approver registry configured, identity comes from an Ed25519
    signature over (proposal_id, decision) - the caller cannot name someone else.
    Without one, the broker falls back to the asserted `approver` (localhost /
    proxied v1 only)."""
    if STATE.approvers.enforced:
        try:
            return STATE.approvers.verify(
                req.key_id, req.signature, authn.approval_message(pid, decision)
            )
        except authn.AuthnError as exc:
            _deny(pid, exc, "approval.denied_authn")
    return req.approver


def _execute(p: dict[str, Any], approver: str) -> None:
    try:
        p["result"] = STATE.executor.execute(_public(p))
        p["status"] = "executed"
        audit.record("action.executed", proposal_id=p["id"], case_id=p["case_id"],
                     action=p["action"], target=p["target"], approver=approver,
                     executor=getattr(STATE.executor, "name", "?"),
                     dry_run=p["result"].get("dry_run"))
    except Exception as exc:  # executor failure must never look like success
        p["status"] = "failed"
        p["error"] = f"{type(exc).__name__}: {exc}"
        audit.record("action.failed", proposal_id=p["id"], case_id=p["case_id"],
                     action=p["action"], target=p["target"], error=p["error"])


def _public(p: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in p.items() if not k.startswith("_")}


# ---- endpoints --------------------------------------------------------------

@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok", "executor": getattr(STATE.executor, "name", "?")}


@app.post("/proposals")
def submit(req: SubmitRequest) -> dict[str, Any]:
    in_scope = _scope(req.case_id)  # 404 if the query broker does not know the case
    out: list[dict[str, Any]] = []
    for a in req.actions:
        target = {"type": a.target.type, "value": a.target.value}
        pid = str(uuid.uuid4())
        try:
            spec = policy.check_action(a.action, target)
        except policy.PolicyError as exc:
            audit.record("proposal.denied_policy", proposal_id=pid, case_id=req.case_id,
                         action=a.action, target=target, reason=str(exc))
            out.append({"id": pid, "case_id": req.case_id, "action": a.action,
                        "target": target, "status": "denied_policy", "error": str(exc)})
            continue

        dupe = next((p for p in STATE.proposals.values()
                     if p["case_id"] == req.case_id and p["action"] == a.action
                     and p["target"] == target and p["status"] in _ACTIVE), None)
        if dupe is not None:
            out.append({**_public(dupe), "duplicate": True})
            continue

        now = _now()
        p = {
            "id": pid, "case_id": req.case_id, "action": a.action, "target": target,
            "reason": a.reason, "reversible": spec["reversible"],
            "out_of_scope": (target["type"], target["value"]) not in in_scope,
            "status": "pending", "submitted_by": req.submitted_by, "source": req.source,
            "submitted_at": now, "expires_at": now + STATE.ttl_s,
            "decided_by": None, "decided_at": None, "decision_note": "",
            "acknowledged_out_of_scope": False, "result": None, "error": None,
            "quorum": _required_quorum(spec["reversible"]), "approvals": [],
        }
        STATE.proposals[pid] = p
        audit.record("proposal.submitted", proposal_id=pid, case_id=req.case_id,
                     action=a.action, target=target, out_of_scope=p["out_of_scope"],
                     submitted_by=req.submitted_by)

        if a.action in STATE.auto_approve and not p["out_of_scope"]:
            p.update(decided_by=policy.AUTO_APPROVER, decided_at=now,
                     decision_note="auto-approved by VANTAGE_AUTO_APPROVE policy")
            _execute(p, policy.AUTO_APPROVER)
        out.append(_public(p))
    return {"case_id": req.case_id, "proposals": out}


@app.get("/proposals")
def list_proposals(case_id: str | None = None, status: str | None = None) -> dict[str, Any]:
    items = [_public(_get(pid)) for pid in list(STATE.proposals)]
    if case_id:
        items = [p for p in items if p["case_id"] == case_id]
    if status:
        items = [p for p in items if p["status"] == status]
    return {"proposals": items}


@app.get("/proposals/{pid}")
def get_proposal(pid: str) -> dict[str, Any]:
    return _public(_get(pid))


@app.post("/proposals/{pid}/approve")
def approve(pid: str, req: DecisionRequest) -> dict[str, Any]:
    p = _get(pid)
    if p["status"] != "pending":
        raise HTTPException(status_code=409, detail=f"proposal is {p['status']}, not pending")
    approver = _resolve_approver(req, pid, authn.APPROVE)  # verified identity (or asserted v1)
    try:
        policy.check_approver(approver, p["submitted_by"])
        policy.check_action(p["action"], p["target"])  # catalog may have changed since submit
    except policy.PolicyError as exc:
        _deny(pid, exc, "approval.denied")
    # scope re-checked NOW (the case scope may have changed since submission)
    p["out_of_scope"] = (p["target"]["type"], p["target"]["value"]) not in _scope(p["case_id"])
    try:
        policy.check_out_of_scope_ack(p["out_of_scope"], req.acknowledge_out_of_scope, req.note)
    except policy.PolicyError as exc:
        _deny(pid, exc, "approval.denied")

    # BF4.1 two-person rule: distinct approvers only, and an irreversible action
    # executes only once its quorum of distinct approvers is reached.
    name = approver.strip()
    if any(a["approver"] == name for a in p["approvals"]):
        _deny(pid, policy.PolicyError("this approver has already approved this proposal"),
              "approval.denied")
    p["approvals"].append({
        "approver": name, "note": req.note, "at": _now(),
        "acknowledged_out_of_scope": bool(p["out_of_scope"] and req.acknowledge_out_of_scope),
    })
    count = len(p["approvals"])
    met = count >= p["quorum"]
    p.update(decided_by=name, decided_at=_now(), decision_note=req.note,
             acknowledged_out_of_scope=bool(p["out_of_scope"] and req.acknowledge_out_of_scope))

    if not met:
        # record progress WITHOUT marking the action approved (the graph keeps it
        # pending), and wait for the next distinct approver.
        audit.record("proposal.approval_recorded", proposal_id=pid, case_id=p["case_id"],
                     approver=name, approvals=count, quorum=p["quorum"], out_of_scope=p["out_of_scope"])
        return _public(p)

    audit.record("proposal.approved", proposal_id=pid, case_id=p["case_id"],
                 approver=name, approvals=count, quorum=p["quorum"],
                 out_of_scope=p["out_of_scope"], note=req.note)
    _execute(p, name)
    return _public(p)


@app.post("/proposals/{pid}/reject")
def reject(pid: str, req: DecisionRequest) -> dict[str, Any]:
    p = _get(pid)
    if p["status"] != "pending":
        raise HTTPException(status_code=409, detail=f"proposal is {p['status']}, not pending")
    approver = _resolve_approver(req, pid, authn.REJECT)
    p.update(status="rejected", decided_by=approver.strip(), decided_at=_now(),
             decision_note=req.note)
    audit.record("proposal.rejected", proposal_id=pid, case_id=p["case_id"],
                 approver=p["decided_by"], note=req.note)
    return _public(p)


@app.post("/proposals/{pid}/rollback")
def rollback(pid: str, req: DecisionRequest) -> dict[str, Any]:
    p = _get(pid)
    if p["status"] != "executed":
        raise HTTPException(status_code=409, detail=f"proposal is {p['status']}, not executed")
    if not p["reversible"]:
        raise HTTPException(status_code=409, detail=f"action '{p['action']}' is not reversible")
    approver = _resolve_approver(req, pid, authn.ROLLBACK)
    try:
        policy.check_approver(approver, p["submitted_by"])
    except policy.PolicyError as exc:
        _deny(pid, exc, "rollback.denied")
    try:
        p["rollback_result"] = STATE.executor.rollback(_public(p))
    except Exception as exc:
        audit.record("action.rollback_failed", proposal_id=pid, error=f"{type(exc).__name__}: {exc}")
        raise HTTPException(status_code=502, detail=f"rollback failed: {exc}") from exc
    p.update(status="rolled_back", rolled_back_by=approver.strip(), rolled_back_at=_now(),
             rollback_note=req.note)
    audit.record("action.rolled_back", proposal_id=pid, case_id=p["case_id"],
                 approver=p["rolled_back_by"], note=req.note)
    return _public(p)
