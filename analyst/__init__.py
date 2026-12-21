"""Vantage AI SOC analyst — the decision plane.

A model-agnostic agent that triages alerts, investigates by pivoting through the
governed query broker, hunts on hypotheses, and *proposes* (never executes)
response actions. Every call to evidence goes through the Vantage broker, so the
trust boundary (scope + redaction, enforced outside the model) remains the
control of record — the analyst is a client of it, never a way around it.

Interop is a first-class goal: alerts, verdicts and findings are open,
ECS-aligned JSON (see `schema`), the LLM is pluggable (see `llm`), and the whole
engine runs over any ECS/Elastic store the broker is pointed at — not only
SOF-ELK. The same tools are exposed over MCP, so other agents (AiSOC, Claude,
Cursor, Continue) can drive this analyst or borrow its loop.
"""
from __future__ import annotations

from .schema import (
    Alert,
    AnalystResult,
    Entity,
    Finding,
    PivotRequest,
    ProposedAction,
    ReasoningStep,
    TimeWindow,
    Verdict,
)

__all__ = [
    "Alert",
    "AnalystResult",
    "Entity",
    "Finding",
    "PivotRequest",
    "ProposedAction",
    "ReasoningStep",
    "TimeWindow",
    "Verdict",
]
