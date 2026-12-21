"""Analyst feedback loop + Kibana deep link (M5).

- a disposition is recorded to institutional memory and recalled per entity;
- an invalid disposition is rejected;
- a Kibana deep link is scoped to the in-scope entity (native field) and the
  case window, and out-of-scope entities are refused.
"""
from fastapi.testclient import TestClient

_WINDOW = {"start": "2026-12-18T14:00:00", "end": "2026-12-18T15:00:00"}
_CASE = {
    "case_id": "FB",
    "entities": [{"type": "ip", "value": "198.51.100.200"}],
    "window": _WINDOW,
    "indices": ["aws-*"],
}


def _client() -> TestClient:
    from app.main import app

    return TestClient(app)


def _seed(c: TestClient) -> None:
    assert c.post("/cases", json=_CASE).status_code == 200


def test_verdict_is_recorded_and_recalled():
    c = _client()
    _seed(c)
    assert c.post("/verdict", json={"case_id": "FB", "disposition": "false_positive", "note": "known scanner"}).json()["recorded"] == 1

    entries = c.get("/memory", params={"entity_type": "ip", "entity_value": "198.51.100.200"}).json()["entries"]
    assert entries
    assert entries[0]["disposition"] == "false_positive"
    assert entries[0]["case_id"] == "FB"


def test_invalid_disposition_rejected():
    c = _client()
    _seed(c)
    resp = c.post("/verdict", json={"case_id": "FB", "disposition": "looks-bad"})
    assert resp.status_code == 400


def test_verdict_unknown_case_404():
    c = _client()
    resp = c.post("/verdict", json={"case_id": "ghost", "disposition": "benign"})
    assert resp.status_code == 404


def test_kibana_link_is_scoped_to_entity_and_window():
    c = _client()
    _seed(c)
    resp = c.get(
        "/cases/FB/kibana_link",
        params={"data_type": "aws_cloudtrail", "entity_type": "ip", "entity_value": "198.51.100.200"},
    )
    assert resp.status_code == 200
    url = resp.json()["url"]
    assert "/app/discover" in url
    assert "source.ip" in url               # SOF-ELK native field, via the ECS contract
    assert "198.51.100.200" in url
    assert "2026-12-18T14:00:00" in url      # case window start


def test_kibana_link_out_of_scope_entity_denied():
    c = _client()
    _seed(c)
    resp = c.get(
        "/cases/FB/kibana_link",
        params={"data_type": "aws_cloudtrail", "entity_type": "ip", "entity_value": "10.0.0.1"},
    )
    assert resp.status_code == 403
