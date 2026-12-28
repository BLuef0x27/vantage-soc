"""Mission value objects for the fleet orchestrator (DESIGN-blue-fusion.md §3).

A mission is a scoped defensive goal the orchestrator deploys agents against. It
is a plain dataclass with a JSON form, like the analyst's schema, so a mission
can be produced by a rule engine, a test, or another agent over MCP.

The mission's scope is the SAME scope the query broker enforces: the orchestrator
opens a case from it before any worker runs, and no worker can widen it.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

MISSION_KINDS = frozenset({"triage", "hunt", "respond", "deception"})
GOVERNANCE_TIERS = frozenset({"read-only", "propose-response"})


class MissionError(ValueError):
    """A mission is malformed for its kind."""


@dataclass
class Mission:
    id: str
    kind: str  # triage | hunt | respond
    goal: str
    entities: list[dict[str, str]]       # [{"type","value"}] - seeds the case scope
    window: dict[str, str]               # {"start","end"}
    indices: list[str]
    governance_tier: str = "read-only"   # read-only | propose-response
    alert: dict[str, Any] | None = None  # required for triage / respond
    hypothesis: str = ""                 # required for hunt
    canary: dict[str, Any] | None = None # required for deception

    def validate(self) -> "Mission":
        if self.kind not in MISSION_KINDS:
            raise MissionError(f"kind must be one of {sorted(MISSION_KINDS)}, got '{self.kind}'")
        if self.governance_tier not in GOVERNANCE_TIERS:
            raise MissionError(f"governance_tier must be one of {sorted(GOVERNANCE_TIERS)}")
        if self.kind in ("triage", "respond") and not self.alert:
            raise MissionError(f"a '{self.kind}' mission requires an alert")
        if self.kind == "hunt" and not self.hypothesis.strip():
            raise MissionError("a 'hunt' mission requires a hypothesis")
        if self.kind == "deception" and not (self.canary and self.canary.get("actor")):
            raise MissionError("a 'deception' mission requires a canary with an actor")
        if not self.entities:
            raise MissionError("a mission must scope at least one entity")
        return self

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "Mission":
        return Mission(
            id=d["id"], kind=d["kind"], goal=d.get("goal", ""),
            entities=list(d["entities"]), window=dict(d["window"]),
            indices=list(d["indices"]), governance_tier=d.get("governance_tier", "read-only"),
            alert=d.get("alert"), hypothesis=d.get("hypothesis", ""), canary=d.get("canary"),
        ).validate()


@dataclass
class MissionResult:
    """What a mission run returns: the case it ran under, the ordered steps the
    orchestrator dispatched, and what each worker produced."""

    mission_id: str
    kind: str
    governance_tier: str
    steps: list[dict[str, Any]] = field(default_factory=list)
    findings_recorded: int = 0
    proposals: dict[str, Any] | None = None
    worker_results: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
