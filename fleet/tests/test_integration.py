"""BF5 headline: a fleet run writes back through the GOVERNED surfaces into the
dual graph. The orchestrator is wired to the real query broker (mock mode) for
open_case and record_findings; a fake triage stands in for the model. After the
run, the broker's /graph shows the mission's case and its ATT&CK-tagged finding
- i.e. the fleet's work is inspectable in the cockpit, with no special path."""
from __future__ import annotations

from fastapi.testclient import TestClient

from fleet.orchestrator import Orchestrator

WINDOW = {"start": "2026-12-18T14:00:00", "end": "2026-12-18T15:00:00"}
ENTITIES = [{"type": "ip", "value": "203.0.113.42"}]
ALERT = {"rule_id": "r1", "severity": "medium", "data_type": "aws_cloudtrail",
         "entities": ENTITIES, "window": WINDOW}


def _mission():
    from fleet.mission import Mission

    return Mission(id="FLEET-1", kind="triage", goal="leaked key", entities=ENTITIES,
                   window=WINDOW, indices=["aws-*"], governance_tier="read-only", alert=ALERT)


def test_fleet_run_is_visible_in_the_graph(tmp_path, monkeypatch):
    from app import audit, findings, memory

    monkeypatch.setattr(audit, "_AUDIT_PATH", tmp_path / "a.jsonl")
    monkeypatch.setattr(memory, "_MEM_PATH", tmp_path / "m.jsonl")
    monkeypatch.setattr(findings, "_FINDINGS_PATH", tmp_path / "f.jsonl")
    from app.main import app

    c = TestClient(app)

    def open_case(*, case_id, entities, window, indices):
        r = c.post("/cases", json={"case_id": case_id, "entities": entities,
                                   "window": window, "indices": indices})
        r.raise_for_status()
        return r.json()

    def record(*, case_id, result):
        r = c.post("/findings", json={"case_id": case_id, "findings": result["findings"]})
        r.raise_for_status()
        return r.json()

    def triage(*, case_id, alert):
        return {"case_id": case_id, "mode": "triage",
                "findings": [{"summary": "IAM key abuse from a known-bad IP", "severity": "high",
                              "mitre": ["T1098.001"],
                              "entities": [{"type": "ip", "value": "203.0.113.42"}],
                              "evidence_audit_ids": []}],
                "verdict": {"disposition": "true_positive", "confidence": 0.95,
                            "rationale": "r", "proposed_actions": [], "findings": []}}

    orch = Orchestrator(open_case_fn=open_case, triage_fn=triage,
                        hunt_fn=lambda **k: {"findings": []}, record_findings_fn=record,
                        submit_proposals_fn=lambda **k: {}, follow_on=False)

    out = orch.run(_mission())
    assert out["findings_recorded"] == 1

    # the mission is now in the graph the cockpit reads - no special path
    g = c.get("/graph").json()
    assert any(n["id"] == "case:FLEET-1" for n in g["nodes"])
    assert g["stats"]["findings"] >= 1
    fnode = next(n for n in g["nodes"] if n["kind"] == "finding")
    assert "T1098.001" in (fnode["attrs"].get("technique") or [])
