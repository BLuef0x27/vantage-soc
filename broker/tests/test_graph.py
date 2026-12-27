"""The dual-graph spike (DESIGN-blue-fusion.md section 4 / BF1).

The claim under test: the entity and investigation graphs are not a new write
path - they fall out of the audit log and institutional memory Vantage already
keeps. So this test drives a REAL broker flow (open a mission, pivot twice,
disposition it) through the same TestClient the other tests use, then rebuilds
the graphs by replaying the resulting ``audit.jsonl`` + ``memory.jsonl`` and
asserts the structure, including the anchors that make findings carry receipts.
"""
import json

import pytest
from fastapi.testclient import TestClient

from app import graph

# A mission scoped to the source IP AND the actor behind it, so the entity graph
# has two nodes with a co-occurrence edge - and both appear in the fixture.
_CASE = {
    "case_id": "BF1",
    "entities": [
        {"type": "ip", "value": "203.0.113.42"},
        {"type": "user", "value": "svc-deploy"},
    ],
    "window": {"start": "2026-12-18T14:00:00", "end": "2026-12-18T15:00:00"},
    "indices": ["aws-*"],
}
_PIVOT_IP = {
    "case_id": "BF1",
    "data_type": "aws_cloudtrail",
    "entity": {"type": "ip", "value": "203.0.113.42"},
    "window": {"start": "2026-12-18T14:00:00", "end": "2026-12-18T15:00:00"},
}
_PIVOT_USER = dict(_PIVOT_IP, entity={"type": "user", "value": "svc-deploy"})


@pytest.fixture()
def flow(tmp_path, monkeypatch):
    """Run the broker flow with audit+memory logs isolated to this test."""
    from app import audit, memory

    audit_path = tmp_path / "audit.jsonl"
    mem_path = tmp_path / "memory.jsonl"
    monkeypatch.setattr(audit, "_AUDIT_PATH", audit_path)
    monkeypatch.setattr(memory, "_MEM_PATH", mem_path)

    from app.main import app

    c = TestClient(app)
    assert c.post("/cases", json=_CASE).status_code == 200
    assert c.post("/query_evidence", json=_PIVOT_IP).status_code == 200
    assert c.post("/query_evidence", json=_PIVOT_USER).status_code == 200
    assert (
        c.post(
            "/verdict",
            json={
                "case_id": "BF1",
                "disposition": "true_positive",
                "note": "key created from a known-bad IP by a service account",
                "analyst": "chris",
            },
        ).status_code
        == 200
    )
    return c, audit_path, mem_path


def test_graphs_are_reconstructed_from_the_audit_trail(flow):
    _, audit_path, mem_path = flow
    g = graph.from_logs(audit_path, mem_path)

    ip = graph.entity_id("ip", "203.0.113.42")
    user = graph.entity_id("user", "svc-deploy")
    nodes = {n.id: n for n in g.nodes}

    # --- entity graph: both actors, joined by co-occurrence in the mission ---
    assert ip in nodes and nodes[ip].graph == graph.ENTITY
    assert user in nodes and nodes[user].graph == graph.ENTITY
    entity_edges = graph.VantageGraphs.subgraph(g, graph.ENTITY)["edges"]
    assert any(e["rel"] == "co-in-case" for e in entity_edges)

    # --- investigation graph: the mission, its two pivots, their evidence, the finding ---
    assert "case:BF1" in nodes
    pivots = [n for n in g.nodes if n.kind == "pivot" and n.attrs.get("status") == "ok"]
    assert len(pivots) == 2  # one pivot per query_evidence call
    # each pivot found the in-window events for its entity (don't hard-code the
    # fixture's count; just require it saw evidence and that the evidence node agrees)
    assert all(p.attrs.get("result_count", 0) >= 1 for p in pivots)
    evidence = {n.attrs.get("audit_id"): n for n in g.nodes if n.kind == "evidence"}
    assert evidence
    for p in pivots:
        assert evidence[p.attrs["audit_id"]].attrs.get("count") == p.attrs.get("result_count")
    finding = nodes.get("finding:BF1")
    assert finding is not None and finding.attrs.get("disposition") == "true_positive"


def test_anchors_bind_findings_to_the_entities_and_receipts(flow):
    _, audit_path, mem_path = flow
    g = graph.from_logs(audit_path, mem_path)
    anchors = g.anchors()

    ip = graph.entity_id("ip", "203.0.113.42")

    # a pivot anchors to the entity it queried (the "queried" join)
    assert any(a.rel == "queried" and a.dst == ip for a in anchors)
    # the mission anchors to the entity it was scoped for
    assert any(a.rel == "scopes" and a.dst == ip for a in anchors)
    # the finding anchors to the entity it dispositions
    assert any(a.rel == "dispositions" and a.src == "finding:BF1" for a in anchors)

    # receipts: every evidence node carries the audit_id that dereferences to the
    # immutable broker call that produced it.
    evidence = [n for n in g.nodes if n.kind == "evidence"]
    assert evidence and all(n.attrs.get("audit_id") for n in evidence)


def test_action_broker_trail_extends_the_investigation_graph():
    """A proposed->approved->executed action from the action broker's own audit
    log becomes an investigation node, anchored to its target entity and tied
    back to the finding that recommended it - so receipts span both brakes."""
    audit_records = [
        {"event": "case.create", "case_id": "BF1", "indices": ["aws-*"]},
        {
            "event": "query.ok", "audit_id": "q1", "case_id": "BF1",
            "data_type": "aws_cloudtrail", "entity": "ip:203.0.113.42",
            "window": ["2026-12-18T14:00:00", "2026-12-18T15:00:00"], "result_count": 2,
        },
        {"event": "verdict", "case_id": "BF1", "disposition": "true_positive", "entities": 1},
    ]
    memory_records = [
        {"case_id": "BF1", "entity": {"type": "ip", "value": "203.0.113.42"},
         "disposition": "true_positive", "note": "known-bad", "analyst": "chris"},
    ]
    action_records = [
        {"event": "proposal.submitted", "proposal_id": "P1", "case_id": "BF1",
         "action": "block_ip", "target": {"type": "ip", "value": "203.0.113.42"},
         "out_of_scope": False, "submitted_by": "vantage-analyst"},
        {"event": "proposal.approved", "proposal_id": "P1", "case_id": "BF1",
         "approver": "chris", "out_of_scope": False, "note": "confirmed"},
        {"event": "action.executed", "proposal_id": "P1", "case_id": "BF1",
         "action": "block_ip", "target": {"type": "ip", "value": "203.0.113.42"},
         "approver": "chris"},
    ]

    g = graph.build(audit_records, memory_records, action_records)
    nodes = {n.id: n for n in g.nodes}

    action = nodes.get("action:P1")
    assert action is not None and action.graph == graph.INVESTIGATION
    assert action.attrs.get("status") == "executed"   # last event wins
    assert action.attrs.get("approver") == "chris"
    assert action.attrs.get("action") == "block_ip"

    rels = {(e.src, e.rel, e.dst) for e in g.edges}
    ip = graph.entity_id("ip", "203.0.113.42")
    assert ("case:BF1", "proposed-action", "action:P1") in rels
    assert ("action:P1", "acts-on", ip) in rels            # anchor to the target
    assert ("finding:BF1", "recommends", "action:P1") in rels  # receipts chain
    assert g.to_dict()["stats"]["actions"] == 1


def test_findings_enrich_the_graph_with_attack_and_receipts():
    """A persisted finding carries ATT&CK + severity onto the case's finding
    node and links it `supported-by` to the exact evidence that proves it."""
    w = ["2026-12-18T14:00:00", "2026-12-18T15:00:00"]
    audit_records = [
        {"event": "case.create", "case_id": "F1", "indices": ["aws-*"]},
        {"event": "query.ok", "audit_id": "q1", "case_id": "F1",
         "data_type": "aws_cloudtrail", "entity": "ip:203.0.113.42",
         "window": w, "result_count": 2},
        {"event": "query.ok", "audit_id": "q2", "case_id": "F1",
         "data_type": "aws_cloudtrail", "entity": "user:svc-deploy",
         "window": w, "result_count": 1},
        {"event": "verdict", "case_id": "F1", "disposition": "true_positive", "entities": 1},
    ]
    finding_records = [
        {"case_id": "F1", "summary": "IAM key abuse", "severity": "high",
         "mitre": ["T1098.001", "T1078"],
         "entities": [{"type": "ip", "value": "203.0.113.42"}],
         "evidence_audit_ids": ["q1", "q2"]},
    ]

    g = graph.build(audit_records, (), (), finding_records)
    f = {n.id: n for n in g.nodes}["finding:F1"]
    assert f.attrs.get("severity") == "high"
    assert set(f.attrs.get("technique", [])) == {"T1098.001", "T1078"}

    rels = {(e.src, e.rel, e.dst) for e in g.edges}
    assert ("finding:F1", "supported-by", "evid:q1") in rels   # receipts
    assert ("finding:F1", "supported-by", "evid:q2") in rels
    assert ("finding:F1", "dispositions", graph.entity_id("ip", "203.0.113.42")) in rels
    assert g.to_dict()["stats"]["findings"] == 1


def test_replay_is_pure_read_no_new_writes(flow):
    """Building the graph must not mutate the logs it reads."""
    _, audit_path, mem_path = flow
    before = audit_path.read_text(), mem_path.read_text()
    graph.from_logs(audit_path, mem_path)
    graph.from_logs(audit_path, mem_path)
    after = audit_path.read_text(), mem_path.read_text()
    assert before == after
    # sanity: the audit log really is the source (it has the pivot records)
    events = [json.loads(line)["event"] for line in audit_path.read_text().splitlines()]
    assert events.count("query.ok") == 2
