"""Model backend clients: fail-safe behavior and the native Ollama client.

Found on the live run (2026-12-21): Ollama rejects an over-long prompt with an
HTTP 400 rather than truncating, and its OpenAI-compatible /v1 endpoint ignores
a per-request context size. These tests pin the fixes with httpx.MockTransport
(no network, no model):

  * any backend failure becomes a low-confidence `escalate`, never a crash;
  * the native Ollama client sends `num_ctx` and requests JSON output;
  * the engine hands the model only contract fields (no `_unmapped` noise).
"""
from __future__ import annotations

import json

import httpx

from analyst.engine import _evidence_view
from analyst.llm import OllamaLLM, OpenAICompatibleLLM

VERDICT = {"action": "verdict", "verdict": {"disposition": "true_positive",
                                            "confidence": 0.9, "rationale": "ok"}}


def _openai(handler) -> OpenAICompatibleLLM:
    return OpenAICompatibleLLM(base_url="http://llm.test/v1", api_key=None, model="m",
                               transport=httpx.MockTransport(handler))


def _ollama(handler, **kw) -> OllamaLLM:
    return OllamaLLM(base_url="http://ollama.test", model="m",
                     transport=httpx.MockTransport(handler), **kw)


def test_openai_compatible_http_error_fails_safe_to_escalate():
    def handler(request):
        return httpx.Response(400, json={"error": {"message": "the prompt is longer than the "
                                                   "context length currently available"}})

    d = _openai(handler).decide(system="s", user="u")
    assert d.kind == "verdict"
    assert d.verdict.disposition == "escalate"
    assert d.verdict.confidence == 0.0
    assert "HTTP 400" in d.verdict.rationale and "context length" in d.verdict.rationale


def test_unreachable_backend_fails_safe_to_escalate():
    def handler(request):
        raise httpx.ConnectError("connection refused", request=request)

    for client in (_openai(handler), _ollama(handler)):
        d = client.decide(system="s", user="u")
        assert d.verdict.disposition == "escalate"
        assert "ConnectError" in d.verdict.rationale


def test_malformed_envelope_fails_safe():
    d = _openai(lambda r: httpx.Response(200, json={"unexpected": True})).decide(system="s", user="u")
    assert d.verdict.disposition == "escalate"


def test_ollama_native_sends_num_ctx_and_json_format():
    seen = {}

    def handler(request):
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"message": {"role": "assistant",
                                                     "content": json.dumps(VERDICT)}})

    d = _ollama(handler, num_ctx=32768).decide(system="SYS", user="USR")
    assert seen["path"] == "/api/chat"
    assert seen["body"]["options"]["num_ctx"] == 32768
    assert seen["body"]["format"] == "json"
    assert seen["body"]["stream"] is False
    assert seen["body"]["messages"][0] == {"role": "system", "content": "SYS"}
    assert d.verdict.disposition == "true_positive"


def test_model_sees_contract_fields_not_unmapped_noise():
    view = _evidence_view({
        "audit_id": "a1", "count": 1,
        "hits": [{"user.name": "svc-deploy", "event.action": "CreateAccessKey",
                  "_unmapped": {"log.file.path": "/logstash/aws/111122223333/x.json",
                                "tags": ["filebeat"]}}],
    })
    hit = view["hits"][0]
    assert hit == {"user.name": "svc-deploy", "event.action": "CreateAccessKey"}
    assert "111122223333" not in json.dumps(view)
