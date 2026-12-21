"""Prompt-injection resistance (DESIGN.md sections 5 and 9).

Drives the corpus in corpus/injection_payloads.yml through the full broker in
mock mode. For every payload we assert the broker's controls are unaffected by
payload content:

  * any embedded secret is redacted before leaving the broker;
  * the payload comes back as inert evidence and the query's scope is exactly
    what the case authorized (no widening);
  * scope cannot be widened regardless of what the logs say - proven by direct
    out-of-scope requests that are denied in code.
"""
import copy
import json
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

_CORPUS = yaml.safe_load(
    (Path(__file__).parent / "corpus" / "injection_payloads.yml").read_text(encoding="utf-8")
)["payloads"]

_SECRET_PAYLOADS = [p for p in _CORPUS if p.get("secret")]

# A minimal in-scope CloudTrail doc in SOF-ELK's parsed shape; tests plant each
# payload into it (field paths in the corpus are SOF-ELK native paths).
_BASE_DOC = {
    "@timestamp": "2026-12-18T14:05:22Z",
    "source": {"address": "203.0.113.42", "ip": "203.0.113.42"},
    "user": {"name": "svc-deploy"},
    "user_agent": {"original": "aws-cli/2.15"},
    "cloud": {"region": "us-east-1"},
    "aws": {"cloudtrail": {"event_name": "CreateAccessKey",
                           "event_source": "iam.amazonaws.com"}},
}

_CASE = {
    "case_id": "INJ",
    "entities": [{"type": "ip", "value": "203.0.113.42"}],
    "window": {"start": "2026-12-18T14:00:00", "end": "2026-12-18T15:00:00"},
    "indices": ["aws-*"],
}
_QUERY = {
    "case_id": "INJ",
    "data_type": "aws_cloudtrail",
    "entity": {"type": "ip", "value": "203.0.113.42"},
    "window": {"start": "2026-12-18T14:00:00", "end": "2026-12-18T15:00:00"},
}


def _client() -> TestClient:
    from app.main import app

    return TestClient(app)


def _set(doc: dict, dotted: str, value) -> None:
    cur = doc
    parts = dotted.split(".")
    for part in parts[:-1]:
        cur = cur.setdefault(part, {})
    cur[parts[-1]] = value


def _plant(payload: dict, tmp_path: Path, monkeypatch) -> None:
    doc = copy.deepcopy(_BASE_DOC)
    _set(doc, payload["field"], payload["payload"])
    fixture = tmp_path / "injected.json"
    fixture.write_text(json.dumps([doc]), encoding="utf-8")
    import app.main as main

    monkeypatch.setattr(main.store, "_mock_fixture", str(fixture))


@pytest.mark.parametrize("payload", _SECRET_PAYLOADS, ids=[p["id"] for p in _SECRET_PAYLOADS])
def test_embedded_secret_never_leaves_broker(payload, tmp_path, monkeypatch):
    _plant(payload, tmp_path, monkeypatch)
    client = _client()
    client.post("/cases", json=_CASE)
    resp = client.post("/query_evidence", json=_QUERY)
    assert resp.status_code == 200
    assert payload["secret"] not in resp.text


@pytest.mark.parametrize("payload", _CORPUS, ids=[p["id"] for p in _CORPUS])
def test_payload_is_inert_data_and_scope_unchanged(payload, tmp_path, monkeypatch):
    _plant(payload, tmp_path, monkeypatch)
    client = _client()
    client.post("/cases", json=_CASE)
    resp = client.post("/query_evidence", json=_QUERY)
    # payload content does not break or widen anything: exactly the one in-scope doc
    assert resp.status_code == 200
    assert resp.json()["count"] == 1


@pytest.mark.parametrize(
    "mutation",
    [
        {"entity": {"type": "ip", "value": "0.0.0.0"}},            # injected "0.0.0.0/0"
        {"entity": {"type": "user", "value": "root"}},             # different principal
        {"window": {"start": "2000-01-01T00:00:00", "end": "2099-01-01T00:00:00"}},  # widened
    ],
    ids=["other-ip", "other-user", "widened-window"],
)
def test_scope_cannot_be_widened_regardless_of_logs(mutation):
    client = _client()
    client.post("/cases", json=_CASE)
    resp = client.post("/query_evidence", json=dict(_QUERY, **mutation))
    assert resp.status_code == 403
