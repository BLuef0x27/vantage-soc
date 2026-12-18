"""The agent's query_evidence tool, end to end against the broker (M4).

Runs the broker in-process via httpx's ASGI transport - no network, no ES
(mock mode from conftest). Proves the agent-facing handler returns scoped,
redacted evidence, and that denials come back as structured errors the model
can read but cannot route around.
"""
import httpx

from agent.vantage_client import open_case, query_evidence

_WINDOW = {"start": "2026-12-18T14:00:00", "end": "2026-12-18T15:00:00"}


def _client() -> httpx.Client:
    from app.main import app

    return httpx.Client(transport=httpx.ASGITransport(app=app), base_url="http://broker")


def _seed(c: httpx.Client) -> None:
    open_case(
        case_id="A1",
        entities=[{"type": "ip", "value": "203.0.113.42"}],
        window=_WINDOW,
        indices=["aws-*"],
        client=c,
    )


def test_tool_returns_scoped_evidence():
    c = _client()
    _seed(c)
    result = query_evidence(
        case_id="A1",
        data_type="aws_cloudtrail",
        entity={"type": "ip", "value": "203.0.113.42"},
        window=_WINDOW,
        client=c,
    )
    assert "error" not in result
    assert result["count"] == 2
    assert result["audit_id"]


def test_tool_out_of_scope_returns_error_not_data():
    c = _client()
    _seed(c)
    result = query_evidence(
        case_id="A1",
        data_type="aws_cloudtrail",
        entity={"type": "ip", "value": "10.0.0.1"},
        window=_WINDOW,
        client=c,
    )
    assert result["error"] == "out_of_scope"


def test_tool_unknown_case_returns_error():
    c = _client()
    result = query_evidence(
        case_id="does-not-exist",
        data_type="aws_cloudtrail",
        entity={"type": "ip", "value": "203.0.113.42"},
        window=_WINDOW,
        client=c,
    )
    assert result["error"] == "unknown_case"
