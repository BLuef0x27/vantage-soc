"""analyst.service.submit_proposals: verdict -> pending proposals at the action broker."""
from __future__ import annotations

import json

import httpx

from analyst.service import submit_proposals


def test_submits_only_the_proposed_actions_as_the_analyst():
    seen = {}

    def handler(request):
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"case_id": "C", "proposals": [{"status": "pending"}]})

    result = {"verdict": {"disposition": "true_positive", "confidence": 0.97, "proposed_actions": [
        {"action": "disable_user", "target": {"type": "user", "value": "svc-deploy"},
         "reason": "compromised", "reversible": True, "requires_human": True}]}}
    out = submit_proposals(case_id="C", result=result, action_broker_url="http://ab.test",
                           transport=httpx.MockTransport(handler))
    assert seen["path"] == "/proposals"
    assert seen["body"]["submitted_by"] == "vantage-analyst"
    assert seen["body"]["source"] == {"disposition": "true_positive", "confidence": 0.97}
    assert seen["body"]["actions"] == [{"action": "disable_user",
                                        "target": {"type": "user", "value": "svc-deploy"},
                                        "reason": "compromised"}]
    assert out["proposals"][0]["status"] == "pending"


def test_no_proposed_actions_submits_nothing():
    def handler(request):  # pragma: no cover - must not be called
        raise AssertionError("should not contact the action broker")

    out = submit_proposals(case_id="C", result={"verdict": {"proposed_actions": []}},
                           action_broker_url="http://ab.test",
                           transport=httpx.MockTransport(handler))
    assert out == {"case_id": "C", "proposals": []}
