"""The analyst's tool layer — a thin, trace-recording wrapper over the broker.

Every evidence access the analyst makes goes through here, and through here goes
only to the Vantage broker (via `agent.vantage_client`), never to Elasticsearch.
The broker enforces scope and redaction; this layer adds two things the engine
needs: a per-run pivot budget (so a looping or flooded agent is bounded) and a
replayable trace of every call and its outcome.

Denials are data, not errors: an out-of-scope pivot comes back from the broker as
`{"error": "out_of_scope"}`, is recorded as a `denied` step, and is returned to
the engine as a finding to report — it is never retried with widened parameters.

`query_fn` / `recall_fn` are injected so tests can run fully offline with a fake
broker; in production they default to the real `vantage_client` calls.
"""
from __future__ import annotations

from typing import Any, Callable

from .schema import PivotRequest, ReasoningStep

try:  # the real broker client; optional so tests need no import side effects
    from agent import vantage_client as _vc

    _DEFAULT_QUERY: Callable[..., Any] | None = _vc.query_evidence
    _DEFAULT_RECALL: Callable[..., Any] | None = _vc.recall_memory
except Exception:  # pragma: no cover - agent package absent in some contexts
    _DEFAULT_QUERY = None
    _DEFAULT_RECALL = None

_DENIAL_KEYS = {"out_of_scope", "unknown_case", "bad_request"}


class AnalystTools:
    def __init__(
        self,
        case_id: str,
        *,
        query_fn: Callable[..., Any] | None = None,
        recall_fn: Callable[..., Any] | None = None,
        max_pivots: int = 8,
    ) -> None:
        self.case_id = case_id
        self.max_pivots = max_pivots
        self.pivots_used = 0
        self.trace: list[ReasoningStep] = []
        self._query = query_fn or _DEFAULT_QUERY
        self._recall = recall_fn or _DEFAULT_RECALL
        if self._query is None or self._recall is None:
            raise RuntimeError(
                "AnalystTools needs query_fn/recall_fn (or an importable agent.vantage_client)"
            )

    @property
    def budget_remaining(self) -> int:
        return max(0, self.max_pivots - self.pivots_used)

    def recall(self, entity_type: str, entity_value: str) -> list[dict[str, Any]]:
        entries = self._recall(entity_type=entity_type, entity_value=entity_value)
        self.trace.append(
            ReasoningStep(
                kind="recall",
                detail={
                    "entity": f"{entity_type}:{entity_value}",
                    "prior_verdicts": len(entries),
                },
            )
        )
        return entries

    def pivot(self, req: PivotRequest) -> dict[str, Any]:
        """Execute one evidence pivot through the broker. Consumes budget only on
        a real attempt; returns the broker payload (hits, or a structured error)."""
        if self.budget_remaining == 0:
            step = ReasoningStep(kind="error", detail={"reason": "pivot_budget_exhausted"})
            self.trace.append(step)
            return {"error": "budget_exhausted"}

        self.pivots_used += 1
        payload = self._query(
            case_id=self.case_id,
            data_type=req.data_type,
            entity=req.entity.to_dict(),
            window=req.window.to_dict(),
            size=req.size,
        )
        err = payload.get("error") if isinstance(payload, dict) else None
        if err in _DENIAL_KEYS:
            self.trace.append(
                ReasoningStep(
                    kind="denied",
                    detail={
                        "entity": req.entity.to_dict(),
                        "data_type": req.data_type,
                        "error": err,
                        "detail": payload.get("detail", ""),
                    },
                )
            )
            return payload

        count = payload.get("count", 0) if isinstance(payload, dict) else 0
        audit_id = payload.get("audit_id", "") if isinstance(payload, dict) else ""
        self.trace.append(
            ReasoningStep(
                kind="pivot",
                detail={
                    "entity": req.entity.to_dict(),
                    "data_type": req.data_type,
                    "window": req.window.to_dict(),
                    "rationale": req.rationale,
                    "count": count,
                    "audit_id": audit_id,
                },
            )
        )
        return payload
