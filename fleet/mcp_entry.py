"""The MCP entry point for the fleet (DESIGN-blue-fusion.md §8.1 / BF7).

Another agent (AiSOC, Claude, Cursor, Continue) can launch an investigative
mission over MCP. The hard rule the MCP surface already enforces — it carries no
action tools — must hold here too, so a mission launched over MCP is **clamped to
`read-only`**: it may open a case and deploy the triage / hunt / deception workers
and write findings, but the responder is always withheld, so nothing an MCP
caller does can submit a response proposal.

The clamp lives here (not in the orchestrator) so the orchestrator stays the
single, uniform dispatcher for every caller; MCP is just a tier-limited door onto
it. The downgrade is recorded in the result so it is auditable.

The orchestrator is injectable for tests; in production it defaults to the real
one (broker client + analyst service). This module does no I/O itself.
"""
from __future__ import annotations

from typing import Any

from .mission import Mission
from .orchestrator import Orchestrator

ENFORCED_TIER = "read-only"


def run_mission(spec: dict[str, Any], *, orchestrator: Orchestrator | None = None) -> dict[str, Any]:
    """Launch a mission over the MCP boundary, clamped to read-only.

    `spec` is a Mission dict. Any requested governance tier is overridden to
    `read-only` before the mission is built, so the response path is unreachable
    from here regardless of what the caller asked for.
    """
    requested = spec.get("governance_tier", ENFORCED_TIER)
    clamped = {**spec, "governance_tier": ENFORCED_TIER}
    mission = Mission.from_dict(clamped)

    result = (orchestrator or Orchestrator()).run(mission)

    # Audit the clamp in the result; a propose-response request is downgraded.
    result["mcp_governance"] = {
        "requested_tier": requested,
        "enforced_tier": ENFORCED_TIER,
        "downgraded": requested != ENFORCED_TIER,
    }
    # Defence in depth: the read-only tier already withholds the responder, so a
    # proposal can never be produced here. Assert it rather than trust it.
    assert result.get("proposals") is None, "read-only MCP mission must not submit proposals"
    return result
