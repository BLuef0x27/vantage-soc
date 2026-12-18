"""Per-case scope enforcement (DESIGN.md section 5).

Scope is checked HERE, in code, before any query runs - never inferred by the
language model. A prompt-injected instruction in log data cannot widen scope,
because the agent does not get to decide what is in scope.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


class ScopeError(PermissionError):
    """A requested query falls outside the case's authorized scope."""


@dataclass(frozen=True)
class TimeWindow:
    start: datetime
    end: datetime

    def __post_init__(self) -> None:
        if self.end < self.start:
            raise ValueError("time window end precedes start")

    def contains(self, other: "TimeWindow") -> bool:
        return self.start <= other.start and other.end <= self.end


@dataclass(frozen=True)
class Entity:
    type: str  # ip | user | account | domain
    value: str


@dataclass(frozen=True)
class CaseScope:
    case_id: str
    entities: frozenset[Entity]
    window: TimeWindow
    indices: frozenset[str]


def check_request(
    scope: CaseScope,
    *,
    entity: Entity,
    window: TimeWindow,
    index_set: frozenset[str],
) -> None:
    """Raise ScopeError unless the request is fully within the case scope."""
    if entity not in scope.entities:
        raise ScopeError(
            f"entity {entity.type}:{entity.value} is not in scope for case {scope.case_id}"
        )
    if not scope.window.contains(window):
        raise ScopeError(
            f"time window {window.start.isoformat()}..{window.end.isoformat()} "
            f"exceeds case {scope.case_id} scope"
        )
    out_of_scope = index_set - scope.indices
    if out_of_scope:
        raise ScopeError(
            f"indices {sorted(out_of_scope)} are not in scope for case {scope.case_id}"
        )
