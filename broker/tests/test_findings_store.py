"""First-class findings persistence (DESIGN-blue-fusion.md section 5 / BF2).

Findings are written by the orchestrator/analyst after a run, append-only, and a
finding cannot be filed against a case the broker never opened.
"""
import pytest
from fastapi.testclient import TestClient

_CASE = {
    "case_id": "F1",
    "entities": [{"type": "ip", "value": "203.0.113.42"}],
    "window": {"start": "2026-12-18T14:00:00", "end": "2026-12-18T15:00:00"},
    "indices": ["aws-*"],
}

_FINDINGS = {
    "case_id": "F1",
    "findings": [
        {
            "summary": "IAM key created from a known-bad IP",
            "severity": "high",
            "mitre": ["T1098.001"],
            "entities": [{"type": "ip", "value": "203.0.113.42"}],
            "evidence_audit_ids": ["q1", "q2"],
        }
    ],
}


@pytest.fixture()
def client(tmp_path, monkeypatch):
    from app import findings

    monkeypatch.setattr(findings, "_FINDINGS_PATH", tmp_path / "findings.jsonl")
    from app.main import app

    return TestClient(app)


def test_findings_persist_and_recall(client):
    assert client.post("/cases", json=_CASE).status_code == 200
    resp = client.post("/findings", json=_FINDINGS)
    assert resp.status_code == 200 and resp.json()["recorded"] == 1

    got = client.get("/cases/F1/findings").json()["findings"]
    assert len(got) == 1
    f = got[0]
    assert f["severity"] == "high"
    assert f["mitre"] == ["T1098.001"]
    assert f["evidence_audit_ids"] == ["q1", "q2"]
    assert f["case_id"] == "F1" and f["ts"]


def test_findings_against_unknown_case_is_404(client):
    resp = client.post("/findings", json=dict(_FINDINGS, case_id="nope"))
    assert resp.status_code == 404


def test_findings_append_not_overwrite(client):
    client.post("/cases", json=_CASE)
    client.post("/findings", json=_FINDINGS)
    client.post("/findings", json=_FINDINGS)
    assert len(client.get("/cases/F1/findings").json()["findings"]) == 2
