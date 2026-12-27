"""Drivable analyst entry points — the layer the MCP server (and any caller)
wraps to run a whole triage or hunt, not just a single evidence pull.

This module is intentionally free of any transport dependency (no MCP, no
FastAPI): it builds an `AnalystEngine` over the broker and returns the open,
JSON-serializable result. The MCP server is a thin wrapper over these two
functions, so the analyst is drivable the same way in-process, from a test, or
over MCP by another agent (AiSOC, Claude, Cursor, Continue).

The scope invariant is preserved here exactly as in the broker design: these
functions run **inside a case the orchestrator already opened** (they take a
`case_id`); they never open a case or seed scope, and the broker still denies
any pivot outside that case. `open_case` and `submit_verdict` remain
orchestrator/analyst-UI actions, deliberately not reachable from here.

`llm_client` / `query_fn` / `recall_fn` are injectable for tests; in production
they default to the env-configured model (`VANTAGE_LLM`) and the real broker
client. The model is resolved lazily (only when a run actually happens), so
importing this module never requires a configured model.
"""
from __future__ import annotations

from typing import Any, Callable

from . import llm as _llm
from .engine import AnalystEngine
from .schema import Alert, Entity, TimeWindow
from .tools import AnalystTools


def run_triage(
    *,
    case_id: str,
    alert: dict[str, Any],
    llm_client: Any | None = None,
    query_fn: Callable[..., Any] | None = None,
    recall_fn: Callable[..., Any] | None = None,
    max_pivots: int = 8,
) -> dict[str, Any]:
    """Triage one alert within an already-open case. Returns an AnalystResult dict."""
    engine = AnalystEngine(
        llm_client or _llm.from_env(),
        AnalystTools(case_id, query_fn=query_fn, recall_fn=recall_fn, max_pivots=max_pivots),
    )
    return engine.triage(Alert.from_dict(alert)).to_dict()


def run_hunt(
    *,
    case_id: str,
    hypothesis: str,
    scope_entities: list[dict[str, Any]],
    window: dict[str, Any],
    llm_client: Any | None = None,
    query_fn: Callable[..., Any] | None = None,
    recall_fn: Callable[..., Any] | None = None,
    max_pivots: int = 8,
) -> dict[str, Any]:
    """Run a hypothesis-driven hunt within an already-open case. Returns an
    AnalystResult dict whose `findings` capture what was established."""
    engine = AnalystEngine(
        llm_client or _llm.from_env(),
        AnalystTools(case_id, query_fn=query_fn, recall_fn=recall_fn, max_pivots=max_pivots),
    )
    return engine.hunt(
        hypothesis,
        scope_entities=[Entity.from_dict(e) for e in scope_entities],
        window=TimeWindow.from_dict(window),
    ).to_dict()


def submit_proposals(
    *,
    case_id: str,
    result: dict[str, Any],
    action_broker_url: str | None = None,
    submitted_by: str = "vantage-analyst",
    transport: Any | None = None,
) -> dict[str, Any]:
    """Hand a triage result's proposed actions to the action broker.

    This only creates *pending* proposals: a named human must approve each one
    at the action broker before anything runs, and the analyst identity can
    never approve its own submissions. Returns the broker's response (each
    proposal's id, status and out_of_scope flag); a verdict with no proposed
    actions submits nothing.
    """
    import os

    import httpx

    verdict = result.get("verdict") or {}
    actions = verdict.get("proposed_actions") or []
    if not actions:
        return {"case_id": case_id, "proposals": []}
    url = (action_broker_url or os.getenv("VANTAGE_ACTION_BROKER_URL", "http://action-broker:8081"))
    with httpx.Client(timeout=15.0, transport=transport) as client:
        resp = client.post(
            f"{url.rstrip('/')}/proposals",
            json={
                "case_id": case_id,
                "submitted_by": submitted_by,
                "source": {"disposition": verdict.get("disposition"),
                           "confidence": verdict.get("confidence")},
                "actions": [{"action": a["action"], "target": a["target"],
                             "reason": a.get("reason", "")} for a in actions],
            },
        )
        resp.raise_for_status()
        return resp.json()


def record_findings(
    *,
    case_id: str,
    result: dict[str, Any],
    broker_url: str | None = None,
    transport: Any | None = None,
) -> dict[str, Any]:
    """Persist a run's findings to the query broker's append-only findings log.

    First-class, ATT&CK-tagged findings carry the `evidence_audit_ids` the engine
    already reconciled against evidence actually gathered - so the dual graph can
    replay them with real receipts. A run with no findings records nothing.
    """
    import os

    import httpx

    found = result.get("findings") or []
    if not found:
        return {"case_id": case_id, "recorded": 0}
    url = broker_url or os.getenv("VANTAGE_BROKER_URL", "http://broker:8080")
    with httpx.Client(timeout=15.0, transport=transport) as client:
        resp = client.post(
            f"{url.rstrip('/')}/findings",
            json={"case_id": case_id, "findings": found},
        )
        resp.raise_for_status()
        return resp.json()
