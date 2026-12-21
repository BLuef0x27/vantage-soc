"""Open, interoperable schema for the Vantage analyst.

Everything the analyst consumes or emits is a plain dataclass with a stable
`to_dict()` / `from_dict()` JSON form, so other systems (AiSOC, a SOAR, a
notebook, another agent over MCP) can produce alerts for it and consume its
verdicts without importing this package. Field names are ECS-aligned where an
ECS field exists; dispositions match the broker's institutional-memory contract
(`true_positive | false_positive | benign | escalate`).

Nothing here talks to a model or the network — these are value objects.
"""
from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Disposition = Literal["true_positive", "false_positive", "benign", "escalate"]
EntityType = Literal["ip", "user", "account", "domain"]

VALID_DISPOSITIONS: frozenset[str] = frozenset(
    {"true_positive", "false_positive", "benign", "escalate"}
)


@dataclass(frozen=True)
class Entity:
    """A pivotable entity. `type`/`value` match the broker's scope contract."""

    type: EntityType
    value: str

    def to_dict(self) -> dict[str, str]:
        return {"type": self.type, "value": self.value}

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "Entity":
        return Entity(type=d["type"], value=d["value"])


@dataclass(frozen=True)
class TimeWindow:
    """ISO-8601 window. Strings, to round-trip through JSON and the broker as-is."""

    start: str
    end: str

    def to_dict(self) -> dict[str, str]:
        return {"start": self.start, "end": self.end}

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "TimeWindow":
        return TimeWindow(start=d["start"], end=d["end"])


@dataclass
class Alert:
    """A firing detection. The orchestrator seeds the case scope from these
    entities + window *before* the analyst runs; the analyst cannot widen it."""

    rule_id: str
    severity: str
    data_type: str
    entities: list[Entity]
    window: TimeWindow
    title: str = ""
    description: str = ""
    mitre: list[str] = field(default_factory=list)
    matched_docs: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["entities"] = [e.to_dict() for e in self.entities]
        d["window"] = self.window.to_dict()
        return d

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "Alert":
        return Alert(
            rule_id=d["rule_id"],
            severity=d["severity"],
            data_type=d["data_type"],
            entities=[Entity.from_dict(e) for e in d["entities"]],
            window=TimeWindow.from_dict(d["window"]),
            title=d.get("title", ""),
            description=d.get("description", ""),
            mitre=list(d.get("mitre", [])),
            matched_docs=list(d.get("matched_docs", [])),
        )


@dataclass
class PivotRequest:
    """A model-requested evidence pivot. The engine validates it against the
    case budget and the broker enforces scope; an out-of-scope pivot is recorded
    as a finding, never retried with broadened parameters."""

    data_type: str
    entity: Entity
    window: TimeWindow
    size: int = 50
    rationale: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "data_type": self.data_type,
            "entity": self.entity.to_dict(),
            "window": self.window.to_dict(),
            "size": self.size,
            "rationale": self.rationale,
        }

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "PivotRequest":
        return PivotRequest(
            data_type=d["data_type"],
            entity=Entity.from_dict(d["entity"]),
            window=TimeWindow.from_dict(d["window"]),
            size=int(d.get("size", 50)),
            rationale=d.get("rationale", ""),
        )


@dataclass
class ReasoningStep:
    """One replayable step of the analyst's work. The full ordered list is the
    audit trail: model prompts, tool calls, broker responses (already redacted),
    denials, and the final decision. Nothing here is secret — the broker scrubbed
    evidence before it ever reached the model, and thus before it reached here."""

    kind: str  # recall | pivot | denied | observation | verdict | hunt | error
    detail: dict[str, Any] = field(default_factory=dict)
    ts: float = field(default_factory=lambda: round(time.time(), 3))

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "detail": self.detail, "ts": self.ts}


@dataclass
class ProposedAction:
    """A response action the analyst RECOMMENDS. Propose-only: it is never
    executed by the analyst. `action` must be a key in the response action
    catalog; an action the model invents that is not in the catalog is dropped
    (the model is not the authority on what may run)."""

    action: str
    target: Entity
    reason: str
    reversible: bool = True
    requires_human: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "target": self.target.to_dict(),
            "reason": self.reason,
            "reversible": self.reversible,
            "requires_human": self.requires_human,
        }


@dataclass
class Finding:
    """A discrete observation from investigation or hunting, mapped to ATT&CK
    where possible and tied to the evidence (audit ids) that supports it."""

    summary: str
    severity: str = "info"
    mitre: list[str] = field(default_factory=list)
    entities: list[Entity] = field(default_factory=list)
    evidence_audit_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = {
            "summary": self.summary,
            "severity": self.severity,
            "mitre": self.mitre,
            "entities": [e.to_dict() for e in self.entities],
            "evidence_audit_ids": self.evidence_audit_ids,
        }
        return d


@dataclass
class Verdict:
    """The analyst's proposed disposition. A human remains the final authority;
    this is a recommendation with its confidence and supporting findings."""

    disposition: Disposition
    confidence: float  # 0.0 - 1.0
    rationale: str
    mitre: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    proposed_actions: list[ProposedAction] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "disposition": self.disposition,
            "confidence": self.confidence,
            "rationale": self.rationale,
            "mitre": self.mitre,
            "findings": [f.to_dict() for f in self.findings],
            "proposed_actions": [a.to_dict() for a in self.proposed_actions],
        }


@dataclass
class AnalystResult:
    """What a triage or hunt run returns: the case it ran under, the verdict (for
    triage) or findings (for hunting), and the complete replayable trace."""

    case_id: str
    mode: str  # "triage" | "hunt"
    verdict: Verdict | None
    findings: list[Finding]
    trace: list[ReasoningStep]
    kibana_links: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "mode": self.mode,
            "verdict": self.verdict.to_dict() if self.verdict else None,
            "findings": [f.to_dict() for f in self.findings],
            "trace": [s.to_dict() for s in self.trace],
            "kibana_links": self.kibana_links,
        }
