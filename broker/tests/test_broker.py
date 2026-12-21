"""End-to-end broker test (mock mode): the three seams in one request.

Proves that a scoped query returns ECS-shaped, redacted evidence, and that an
out-of-scope request is denied in code.
"""
from fastapi.testclient import TestClient


def _client() -> TestClient:
    from app.main import app

    return TestClient(app)


_CASE = {
    "case_id": "C1",
    "entities": [{"type": "ip", "value": "203.0.113.42"}],
    "window": {"start": "2026-12-18T14:00:00", "end": "2026-12-18T15:00:00"},
    "indices": ["aws-*"],
}

_QUERY = {
    "case_id": "C1",
    "data_type": "aws_cloudtrail",
    "entity": {"type": "ip", "value": "203.0.113.42"},
    "window": {"start": "2026-12-18T14:00:00", "end": "2026-12-18T15:00:00"},
}


def test_in_scope_query_returns_ecs_and_redacts_secrets():
    c = _client()
    assert c.post("/cases", json=_CASE).status_code == 200

    resp = c.post("/query_evidence", json=_QUERY)
    assert resp.status_code == 200
    body = resp.json()

    # entity filter matched the two in-window events for that IP
    assert body["count"] == 2
    # projected into ECS field names
    assert body["hits"][0]["source.ip"] == "203.0.113.42"
    assert "event.action" in body["hits"][0]
    # secret in userAgent was redacted before leaving the broker
    assert "AKIAIOSFODNN7EXAMPLE" not in resp.text
    assert body["audit_id"]


def test_out_of_scope_entity_is_denied():
    c = _client()
    c.post("/cases", json=_CASE)
    bad = dict(_QUERY, entity={"type": "ip", "value": "10.0.0.1"})
    resp = c.post("/query_evidence", json=bad)
    assert resp.status_code == 403


def test_unknown_case_is_404():
    c = _client()
    resp = c.post("/query_evidence", json=dict(_QUERY, case_id="nope"))
    assert resp.status_code == 404


def test_case_scope_is_readable_for_the_action_broker():
    c = _client()
    c.post("/cases", json=_CASE)
    resp = c.get("/cases/C1")
    assert resp.status_code == 200
    body = resp.json()
    assert body["entities"] == [{"type": "ip", "value": "203.0.113.42"}]
    assert body["indices"] == ["aws-*"]
    assert c.get("/cases/nope").status_code == 404


def test_mock_mode_applies_the_time_window_like_elasticsearch():
    # the two in-scope events are at 14:05 and 14:06; a 14:30-15:00 pivot must not see them
    c = _client()
    c.post("/cases", json=_CASE)
    late = dict(_QUERY, window={"start": "2026-12-18T14:30:00", "end": "2026-12-18T15:00:00"})
    assert c.post("/query_evidence", json=late).json()["count"] == 0
    capped = dict(_QUERY, size=1)
    assert c.post("/query_evidence", json=capped).json()["count"] == 1
