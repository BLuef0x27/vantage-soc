"""Webhook executor (signed handoff to a SOAR) and the query-broker scope source."""
from __future__ import annotations

import hashlib
import hmac
import json

import httpx
import pytest

from action_broker import executors
from action_broker.scope_source import QueryBrokerScope

PROPOSAL = {"id": "p1", "case_id": "C", "action": "disable_user",
            "target": {"type": "user", "value": "svc-deploy"}}


def test_webhook_signs_the_exact_body_it_sends():
    seen = {}

    def handler(request):
        seen["body"] = request.content
        seen["sig"] = request.headers["x-vantage-signature"]
        seen["event"] = request.headers["x-vantage-event"]
        return httpx.Response(200, json={"ticket": "SOAR-42"})

    ex = executors.WebhookExecutor("https://soar.test/hook", "s3cret",
                                   transport=httpx.MockTransport(handler))
    result = ex.execute(PROPOSAL)
    expected = "sha256=" + hmac.new(b"s3cret", seen["body"], hashlib.sha256).hexdigest()
    assert hmac.compare_digest(seen["sig"], expected)  # what a receiver would verify
    assert seen["event"] == "vantage.action.execute"
    assert json.loads(seen["body"])["proposal"]["action"] == "disable_user"
    assert result["dry_run"] is False and result["receipt"] == {"ticket": "SOAR-42"}


def test_webhook_non_2xx_is_a_failure():
    ex = executors.WebhookExecutor("https://soar.test/hook", "s",
                                   transport=httpx.MockTransport(lambda r: httpx.Response(500)))
    with pytest.raises(executors.ExecutorError, match="HTTP 500"):
        ex.execute(PROPOSAL)


def test_webhook_unreachable_is_a_failure():
    def handler(request):
        raise httpx.ConnectError("refused", request=request)

    ex = executors.WebhookExecutor("https://soar.test/hook", "s",
                                   transport=httpx.MockTransport(handler))
    with pytest.raises(executors.ExecutorError, match="unreachable"):
        ex.rollback(PROPOSAL)


def test_webhook_requires_url_and_secret(monkeypatch):
    monkeypatch.setenv("VANTAGE_EXECUTOR", "webhook")
    monkeypatch.setenv("VANTAGE_ACTION_WEBHOOK_URL", "https://soar.test/hook")
    monkeypatch.delenv("VANTAGE_ACTION_WEBHOOK_SECRET", raising=False)
    with pytest.raises(ValueError, match="secret"):
        executors.from_env()


def test_unknown_executor_kind_fails_fast(monkeypatch):
    monkeypatch.setenv("VANTAGE_EXECUTOR", "yolo")
    with pytest.raises(ValueError):
        executors.from_env()


def test_scope_comes_from_the_query_broker():
    def handler(request):
        if request.url.path == "/cases/C1":
            return httpx.Response(200, json={"case_id": "C1", "entities": [
                {"type": "user", "value": "svc-deploy"}, {"type": "ip", "value": "203.0.113.42"}],
                "window": {}, "indices": ["aws-*"]})
        return httpx.Response(404, json={"detail": "unknown case"})

    src = QueryBrokerScope("http://broker.test", transport=httpx.MockTransport(handler))
    assert src.entities("C1") == {("user", "svc-deploy"), ("ip", "203.0.113.42")}
    assert src.entities("ghost") is None
