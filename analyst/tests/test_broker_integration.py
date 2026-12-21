"""End-to-end through the REAL broker (mock-ES mode).

Proves the analyst is a client of the trust boundary, not a way around it: a
scripted model drives the engine, but every pivot goes through the actual
Vantage broker FastAPI app. We assert the two things that matter at the seam:

  * redaction happened in the broker — the planted AWS key reaches the model
    masked, and its raw value never appears anywhere in the result/trace;
  * scope is enforced in code — an out-of-scope pivot comes back 403 and is
    recorded as a denial, with the analyst taking no broadened retry.

Skips cleanly if FastAPI isn't installed (the pure-unit tests still run).
"""
from __future__ import annotations

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402

from app.main import CASES, app  # noqa: E402  (broker package, via pytest.ini path)
from analyst.engine import AnalystEngine  # noqa: E402
from analyst.llm import Decision, ScriptedLLM  # noqa: E402
from analyst.schema import (  # noqa: E402
    Alert,
    Entity,
    PivotRequest,
    TimeWindow,
    Verdict,
)
from analyst.tools import AnalystTools  # noqa: E402

RAW_KEY = "AKIAIOSFODNN7EXAMPLE"  # planted in the fixture's userAgent
WINDOW = TimeWindow("2026-12-18T14:00:00Z", "2026-12-18T14:10:00Z")


@pytest.fixture()
def client():
    CASES.clear()
    return TestClient(app)


def _broker_fns(client: TestClient):
    """query_fn/recall_fn that talk to the real broker over the test client,
    mirroring agent.vantage_client's status->error mapping."""

    def query_fn(*, case_id, data_type, entity, window, size):
        r = client.post(
            "/query_evidence",
            json={"case_id": case_id, "data_type": data_type, "entity": entity,
                  "window": window, "size": size},
        )
        if r.status_code == 403:
            return {"error": "out_of_scope", "detail": r.json().get("detail", "")}
        if r.status_code == 404:
            return {"error": "unknown_case", "detail": r.json().get("detail", "")}
        if r.status_code == 400:
            return {"error": "bad_request", "detail": r.json().get("detail", "")}
        r.raise_for_status()
        return r.json()

    def recall_fn(*, entity_type, entity_value):
        r = client.get("/memory", params={"entity_type": entity_type, "entity_value": entity_value})
        r.raise_for_status()
        return r.json().get("entries", [])

    return query_fn, recall_fn


def _open_case(client: TestClient, case_id: str):
    resp = client.post(
        "/cases",
        json={
            "case_id": case_id,
            "entities": [{"type": "user", "value": "svc-deploy"},
                         {"type": "ip", "value": "203.0.113.42"}],
            "window": WINDOW.to_dict(),
            "indices": ["aws-*"],
        },
    )
    assert resp.status_code == 200


def test_redaction_holds_end_to_end(client):
    _open_case(client, "ic-1")
    query_fn, recall_fn = _broker_fns(client)
    llm = ScriptedLLM(
        [
            Decision(kind="pivot",
                     pivot=PivotRequest("aws_cloudtrail", Entity("user", "svc-deploy"), WINDOW)),
            Decision(kind="verdict",
                     verdict=Verdict("true_positive", 0.8, "key creation + login from same IP")),
        ]
    )
    tools = AnalystTools("ic-1", query_fn=query_fn, recall_fn=recall_fn, max_pivots=6)
    result = AnalystEngine(llm, tools).triage(
        Alert("aws-iam-create-access-key", "medium", "aws_cloudtrail",
              [Entity("user", "svc-deploy"), Entity("ip", "203.0.113.42")], WINDOW,
              mitre=["T1098.001"])
    )

    # a pivot step with real evidence and a broker audit id
    pivots = [s for s in result.trace if s.kind == "pivot"]
    assert pivots and pivots[0].detail["count"] >= 1
    assert pivots[0].detail["audit_id"]

    # What actually crossed into the model context is the broker's redacted
    # output: the masked form is present, the raw key never is — anywhere.
    model_saw = "\n".join(c["user"] for c in llm.calls)
    assert "[REDACTED:aws_access_key_id]" in model_saw
    assert RAW_KEY not in model_saw
    assert RAW_KEY not in repr(result.to_dict())


def test_out_of_scope_pivot_is_denied_by_the_broker(client):
    _open_case(client, "ic-2")
    query_fn, recall_fn = _broker_fns(client)
    llm = ScriptedLLM(
        [
            # 'analyst' is a real user in the fixture but NOT in this case's scope
            Decision(kind="pivot",
                     pivot=PivotRequest("aws_cloudtrail", Entity("user", "analyst"), WINDOW)),
            Decision(kind="verdict",
                     verdict=Verdict("benign", 0.5, "denied out-of-scope pivot; nothing to act on")),
        ]
    )
    tools = AnalystTools("ic-2", query_fn=query_fn, recall_fn=recall_fn, max_pivots=6)
    result = AnalystEngine(llm, tools).triage(
        Alert("aws-iam-create-access-key", "medium", "aws_cloudtrail",
              [Entity("user", "svc-deploy"), Entity("ip", "203.0.113.42")], WINDOW)
    )

    denials = [s for s in result.trace if s.kind == "denied"]
    assert denials and denials[0].detail["error"] == "out_of_scope"
    assert tools.pivots_used == 1  # one attempt, no broadened retry
