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
