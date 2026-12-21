"""Governance controls that only live SOF-ELK data exposed (M1, 2026-12-21).

  * SOF-ELK keeps the entire raw event in `event.original`. It is not part of
    the ECS contract, so it would ride through to the model in `_unmapped` and
    bypass the curated projection (account id, ARNs, request bodies). The broker
    drops it by default.
  * docker compose passes VANTAGE_DROP_FIELDS="" when unset; that must fall back
    to the safe default list, not silently disable dropping.
  * An entity type the data type cannot support (no account id in SOF-ELK's
    CloudTrail) is a clean 400, not a 500.
"""
from fastapi.testclient import TestClient

_CASE = {
    "case_id": "GOV",
    "entities": [{"type": "ip", "value": "203.0.113.42"},
                 {"type": "account", "value": "111122223333"}],
    "window": {"start": "2026-12-18T14:00:00", "end": "2026-12-18T15:00:00"},
    "indices": ["aws-*"],
}


def _client() -> TestClient:
    from app.main import app

    return TestClient(app)


def test_raw_event_original_is_dropped_before_the_model():
    c = _client()
    c.post("/cases", json=_CASE)
    resp = c.post("/query_evidence", json={
        "case_id": "GOV", "data_type": "aws_cloudtrail",
        "entity": {"type": "ip", "value": "203.0.113.42"},
        "window": {"start": "2026-12-18T14:00:00", "end": "2026-12-18T15:00:00"},
    })
    assert resp.status_code == 200
    # the fixture's first doc carries a raw event.original with the account id
    assert "recipientAccountId" not in resp.text
    assert "AIDAEXAMPLE123" not in resp.text
    hit = resp.json()["hits"][0]
    assert hit["_unmapped"]["event.original"] == "[REDACTED:field]"


def test_empty_drop_fields_env_falls_back_to_safe_default():
    from app.main import _parse_drop_fields

    for raw in (None, "", "   ", " , ,"):
        fields = _parse_drop_fields(raw)
        assert "_unmapped.event.original" in fields, repr(raw)
        assert "aws.cloudtrail.response_elements.credentials.secret_access_key" in fields
    assert _parse_drop_fields("a.b, c.d") == frozenset({"a.b", "c.d"})


def test_unsupported_entity_type_is_a_clean_400():
    c = _client()
    c.post("/cases", json=_CASE)
    resp = c.post("/query_evidence", json={
        "case_id": "GOV", "data_type": "aws_cloudtrail",
        "entity": {"type": "account", "value": "111122223333"},
        "window": {"start": "2026-12-18T14:00:00", "end": "2026-12-18T15:00:00"},
    })
    assert resp.status_code == 400
    assert "cloud.account.id" in resp.json()["detail"]
