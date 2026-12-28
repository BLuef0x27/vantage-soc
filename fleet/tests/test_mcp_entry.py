"""Fleet-over-MCP read-only clamp (DESIGN-blue-fusion.md §8.1 / BF7).

The one guarantee: a mission launched over MCP can never reach the response path.
These prove the clamp with a fake orchestrator — no model, no broker.
"""
from __future__ import annotations

import pytest

from fleet.mcp_entry import ENFORCED_TIER, run_mission
from fleet.mission import MissionError

WINDOW = {"start": "2026-12-18T14:00:00", "end": "2026-12-18T15:00:00"}
ENT = [{"type": "ip", "value": "203.0.113.42"}]
ALERT = {"rule_id": "r", "severity": "medium", "data_type": "aws_cloudtrail",
         "entities": ENT, "window": WINDOW}


class FakeOrch:
    def __init__(self, proposals=None):
        self.received = None
        self._proposals = proposals

    def run(self, mission):
        self.received = mission
        return {"mission_id": mission.id, "kind": mission.kind,
                "governance_tier": mission.governance_tier, "steps": [{"role": "triage"}],
                "findings_recorded": 1, "proposals": self._proposals, "worker_results": {}}


def _spec(**kw):
    base = dict(id="M1", kind="triage", goal="g", entities=ENT, window=WINDOW,
                indices=["aws-*"], alert=ALERT)
    base.update(kw)
    return base


def test_propose_response_is_clamped_to_read_only_and_recorded():
    f = FakeOrch()
    out = run_mission(_spec(governance_tier="propose-response"), orchestrator=f)
    # the orchestrator actually received a read-only mission
    assert f.received.governance_tier == ENFORCED_TIER
    assert out["mcp_governance"] == {
        "requested_tier": "propose-response", "enforced_tier": "read-only", "downgraded": True,
    }


def test_read_only_request_is_not_flagged_as_downgraded():
    f = FakeOrch()
    out = run_mission(_spec(), orchestrator=f)
    assert f.received.governance_tier == "read-only"
    assert out["mcp_governance"]["downgraded"] is False


def test_entry_refuses_to_pass_through_any_proposals():
    # defence in depth: read-only already withholds the responder, but if an
    # orchestrator ever returned proposals, the entry point must not relay them.
    f = FakeOrch(proposals={"proposals": [{"id": "X"}]})
    with pytest.raises(AssertionError):
        run_mission(_spec(), orchestrator=f)


def test_malformed_mission_is_rejected():
    with pytest.raises(MissionError):
        run_mission(_spec(kind="respond", alert=None), orchestrator=FakeOrch())
