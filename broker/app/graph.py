"""The dual-graph model (DESIGN-blue-fusion.md section 4).

ARTEX binds two graphs - one for *what exists* (assets), one for *what was tried
and why* (exploration) - joined by anchors. This module is the blue mirror, and
the keystone claim it proves is this:

    The two graphs are not a new write path. They fall out of records Vantage
    already keeps - the append-only audit log and institutional memory - by
    replaying them.

So `graph.py` does not instrument the broker. It *reads* ``audit.jsonl`` (every
scoped query, denial and verdict) and ``memory.jsonl`` (per-entity dispositions)
after the fact and folds them into:

  * an ENTITY graph    - nodes: ip/user/account/domain seen in the work;
                         edges: entities that co-occurred in a mission.
  * an INVESTIGATION graph - nodes: case (mission), pivot (one query_evidence),
                         evidence (its result set), finding (the verdict);
                         edges: case->pivot->evidence, case->finding.
  * ANCHORS - cross-graph edges from investigation nodes to the entities they
                         touched: pivot-queried, case-scopes, finding-dispositions.

An anchor from a finding, through its pivots, to the evidence (keyed by the
``audit_id`` that dereferences to the immutable broker call) is the blue version
of "a finding bound to the request/response that proves it": receipts.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

ENTITY = "entity"
INVESTIGATION = "investigation"

# finding severity, ranked so the case node can carry the highest
_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _max_sev(a: str | None, b: str | None) -> str:
    ra = _SEV_RANK.get((a or "info").lower(), 0)
    rb = _SEV_RANK.get((b or "info").lower(), 0)
    return (a or "info") if ra >= rb else (b or "info")


# action-broker audit events -> the status an action node carries
_ACTION_STATUS = {
    "proposal.submitted": "pending",
    "proposal.denied_policy": "denied_policy",
    "proposal.approved": "approved",
    "proposal.rejected": "rejected",
    "proposal.expired": "expired",
    "action.executed": "executed",
    "action.failed": "failed",
    "action.rolled_back": "rolled_back",
}

# edge.kind
INTRA = "intra"  # within one graph
ANCHOR = "anchor"  # investigation node -> entity node (the receipts join)


@dataclass(frozen=True)
class Node:
    id: str
    kind: str  # entity | case | pivot | evidence | finding
    graph: str  # ENTITY | INVESTIGATION
    label: str
    attrs: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "graph": self.graph,
            "label": self.label,
            "attrs": self.attrs,
        }


@dataclass(frozen=True)
class Edge:
    src: str
    dst: str
    rel: str
    kind: str  # INTRA | ANCHOR
    attrs: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "src": self.src,
            "dst": self.dst,
            "rel": self.rel,
            "kind": self.kind,
            "attrs": self.attrs,
        }


def entity_id(etype: str, value: str) -> str:
    return f"ent:{etype}:{value}"


def _split_entity(spec: str) -> tuple[str, str]:
    """Audit logs an entity as ``type:value``; value may itself contain ':'."""
    etype, _, value = spec.partition(":")
    return etype, value


class VantageGraphs:
    """Two linked graphs built by replaying the audit trail + memory."""

    def __init__(self) -> None:
        self._nodes: dict[str, Node] = {}
        self._edges: dict[tuple[str, str, str], Edge] = {}
        # case_id -> set of entity node ids, for co-occurrence edges
        self._case_entities: dict[str, set[str]] = {}
        # action node id -> its case_id, for finding->action links in finalize
        self._action_cases: dict[str, str] = {}

    # -- construction -----------------------------------------------------

    def _add_node(
        self, id_: str, kind: str, graph: str, label: str, **attrs: Any
    ) -> str:
        existing = self._nodes.get(id_)
        if existing is None:
            self._nodes[id_] = Node(id_, kind, graph, label, dict(attrs))
        elif attrs:
            # merge new attributes into a node first seen on another event
            merged = {**existing.attrs, **{k: v for k, v in attrs.items() if v is not None}}
            self._nodes[id_] = Node(id_, kind, graph, existing.label, merged)
        return id_

    def _add_edge(
        self, src: str, dst: str, rel: str, kind: str, **attrs: Any
    ) -> None:
        key = (src, dst, rel)
        if key not in self._edges:
            self._edges[key] = Edge(src, dst, rel, kind, dict(attrs))

    def _entity(self, etype: str, value: str, case_id: str | None = None) -> str:
        nid = self._add_node(
            entity_id(etype, value),
            kind="entity",
            graph=ENTITY,
            label=f"{etype}:{value}",
            subtype=etype,
            value=value,
        )
        if case_id is not None:
            self._case_entities.setdefault(case_id, set()).add(nid)
        return nid

    def _case(self, case_id: str, **attrs: Any) -> str:
        return self._add_node(
            f"case:{case_id}",
            kind="case",
            graph=INVESTIGATION,
            label=f"mission {case_id}",
            case_id=case_id,
            **attrs,
        )

    # -- replay -----------------------------------------------------------

    def ingest_audit(self, records: Iterable[dict[str, Any]]) -> "VantageGraphs":
        for rec in records:
            event = rec.get("event")
            if event == "case.create":
                self._case(rec["case_id"], indices=rec.get("indices"))
            elif event == "query.ok":
                self._ingest_pivot(rec)
            elif event == "query.denied":
                self._ingest_denied(rec)
            elif event == "verdict":
                # The audit line carries only a count; the entity anchors come
                # from memory.jsonl (ingest_memory). Ensure the finding exists.
                self._finding(rec["case_id"], disposition=rec.get("disposition"))
        return self

    def ingest_memory(self, records: Iterable[dict[str, Any]]) -> "VantageGraphs":
        for rec in records:
            case_id = rec.get("case_id")
            ent = rec.get("entity", {})
            etype, value = ent.get("type"), ent.get("value")
            if not (case_id and etype and value):
                continue
            eid = self._entity(etype, value, case_id=case_id)
            fid = self._finding(
                case_id,
                disposition=rec.get("disposition"),
                note=rec.get("note"),
                analyst=rec.get("analyst"),
            )
            # anchor: this conclusion is about this entity
            self._add_edge(fid, eid, rel="dispositions", kind=ANCHOR)
        return self

    def ingest_action_audit(
        self, records: Iterable[dict[str, Any]]
    ) -> "VantageGraphs":
        """Fold the ACTION broker's audit trail into the investigation graph.

        The query broker proves what was *looked at*; the action broker proves
        what was *proposed and done about it*. Both are governed, both keep their
        own append-only log, and the two graphs span both - so a finding's
        receipts run all the way from evidence to the approved action.
        """
        for rec in records:
            pid = rec.get("proposal_id")
            if not pid:
                continue
            aid = f"action:{pid}"
            attrs: dict[str, Any] = {"proposal_id": pid}
            status = _ACTION_STATUS.get(rec.get("event", ""))
            if status:
                attrs["status"] = status
            for k in ("action", "approver", "out_of_scope", "reason", "quorum", "approvals"):
                if rec.get(k) is not None:
                    attrs[k] = rec[k]
            self._add_node(
                aid,
                kind="action",
                graph=INVESTIGATION,
                label=rec.get("action", "action"),
                **attrs,
            )
            case_id = rec.get("case_id")
            if case_id:
                cid = self._case(case_id)
                self._add_edge(cid, aid, rel="proposed-action", kind=INTRA)
                self._action_cases[aid] = case_id
            target = rec.get("target") or {}
            if target.get("type") and target.get("value"):
                eid = self._entity(target["type"], target["value"], case_id=case_id)
                # anchor: this action acts on this entity (the receipt for the act)
                self._add_edge(aid, eid, rel="acts-on", kind=ANCHOR)
        return self

    def ingest_findings(
        self, records: Iterable[dict[str, Any]]
    ) -> "VantageGraphs":
        """Fold persisted first-class findings into the investigation graph.

        A finding carries its ATT&CK technique, severity, and the
        `evidence_audit_ids` that prove it. Those enrich the case's finding node
        and - the ARTEX "findings with receipts" parity - link it by
        `supported-by` to the exact evidence nodes (keyed by audit_id) that
        justify it. Multiple findings per case are aggregated onto the one
        finding node: techniques unioned, the highest severity kept.
        """
        for rec in records:
            case_id = rec.get("case_id")
            if not case_id:
                continue
            fid = self._finding(case_id)
            cur = self._nodes[fid].attrs
            technique = list(
                dict.fromkeys([*cur.get("technique", []), *rec.get("mitre", [])])
            )
            severity = _max_sev(cur.get("severity"), rec.get("severity"))
            self._add_node(
                fid,
                kind="finding",
                graph=INVESTIGATION,
                label=cur.get("summary") or rec.get("summary") or f"finding {case_id}",
                technique=technique,
                severity=severity,
                summary=cur.get("summary") or rec.get("summary"),
            )
            for ent in rec.get("entities", []):
                if ent.get("type") and ent.get("value"):
                    eid = self._entity(ent["type"], ent["value"], case_id=case_id)
                    self._add_edge(fid, eid, rel="dispositions", kind=ANCHOR)
            for aid in rec.get("evidence_audit_ids", []):
                # receipts: the finding is supported by this exact broker call
                self._add_edge(fid, f"evid:{aid}", rel="supported-by", kind=INTRA)
        return self

    def _ingest_pivot(self, rec: dict[str, Any]) -> None:
        case_id = rec["case_id"]
        audit_id = rec.get("audit_id", "")
        cid = self._case(case_id)
        etype, value = _split_entity(rec.get("entity", ":"))
        eid = self._entity(etype, value, case_id=case_id) if value else None

        pid = self._add_node(
            f"pivot:{audit_id}",
            kind="pivot",
            graph=INVESTIGATION,
            label=f"query {rec.get('data_type', '?')}",
            audit_id=audit_id,
            data_type=rec.get("data_type"),
            window=rec.get("window"),
            result_count=rec.get("result_count"),
            status="ok",
        )
        self._add_edge(cid, pid, rel="ran-pivot", kind=INTRA)

        evid = self._add_node(
            f"evid:{audit_id}",
            kind="evidence",
            graph=INVESTIGATION,
            label=f"{rec.get('result_count', 0)} hits",
            audit_id=audit_id,  # the receipt: dereferences to the immutable broker call
            count=rec.get("result_count"),
        )
        self._add_edge(pid, evid, rel="produced", kind=INTRA)

        if eid is not None:
            # anchor: this step looked at this entity; this mission scopes it
            self._add_edge(pid, eid, rel="queried", kind=ANCHOR)
            self._add_edge(cid, eid, rel="scopes", kind=ANCHOR)

    def _ingest_denied(self, rec: dict[str, Any]) -> None:
        case_id = rec.get("case_id")
        if not case_id:
            return
        cid = self._case(case_id)
        pid = self._add_node(
            f"pivot:{rec.get('audit_id', 'denied-' + str(id(rec)))}",
            kind="pivot",
            graph=INVESTIGATION,
            label="denied",
            status="denied",
            reason=rec.get("reason"),
        )
        self._add_edge(cid, pid, rel="ran-pivot", kind=INTRA)

    def _finding(self, case_id: str, **attrs: Any) -> str:
        cid = self._case(case_id)
        fid = self._add_node(
            f"finding:{case_id}",
            kind="finding",
            graph=INVESTIGATION,
            label=f"finding {case_id}",
            case_id=case_id,
            **attrs,
        )
        self._add_edge(cid, fid, rel="concluded", kind=INTRA)
        return fid

    def finalize(self) -> "VantageGraphs":
        """Derive entity-graph co-occurrence edges and finding->action links."""
        for case_id, ents in self._case_entities.items():
            ordered = sorted(ents)
            for i, a in enumerate(ordered):
                for b in ordered[i + 1 :]:
                    self._add_edge(a, b, rel="co-in-case", kind=INTRA, case_id=case_id)
        # tie each proposed action back to the finding it came from
        for aid, case_id in self._action_cases.items():
            fid = f"finding:{case_id}"
            if fid in self._nodes:
                self._add_edge(fid, aid, rel="recommends", kind=INTRA)
        return self

    # -- views ------------------------------------------------------------

    @property
    def nodes(self) -> list[Node]:
        return list(self._nodes.values())

    @property
    def edges(self) -> list[Edge]:
        return list(self._edges.values())

    def anchors(self) -> list[Edge]:
        return [e for e in self._edges.values() if e.kind == ANCHOR]

    def subgraph(self, graph: str) -> dict[str, Any]:
        ids = {n.id for n in self._nodes.values() if n.graph == graph}
        return {
            "nodes": [n.to_dict() for n in self._nodes.values() if n.id in ids],
            "edges": [
                e.to_dict()
                for e in self._edges.values()
                if e.src in ids and e.dst in ids and e.kind == INTRA
            ],
        }

    def to_dict(self, view: str | None = None) -> dict[str, Any]:
        if view == ENTITY:
            return self.subgraph(ENTITY)
        if view == INVESTIGATION:
            return self.subgraph(INVESTIGATION)
        return {
            "nodes": [n.to_dict() for n in self._nodes.values()],
            "edges": [e.to_dict() for e in self._edges.values()],
            "stats": {
                "entities": sum(1 for n in self._nodes.values() if n.graph == ENTITY),
                "investigation_nodes": sum(
                    1 for n in self._nodes.values() if n.graph == INVESTIGATION
                ),
                "actions": sum(1 for n in self._nodes.values() if n.kind == "action"),
                "findings": sum(1 for n in self._nodes.values() if n.kind == "finding"),
                "anchors": len(self.anchors()),
            },
        }


# -- loaders --------------------------------------------------------------


def _read_jsonl(path: str | Path) -> list[dict[str, Any]]:
    p = Path(path)
    if not p.exists():
        return []
    out: list[dict[str, Any]] = []
    with open(p, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def build(
    audit_records: Iterable[dict[str, Any]],
    memory_records: Iterable[dict[str, Any]] = (),
    action_records: Iterable[dict[str, Any]] = (),
    finding_records: Iterable[dict[str, Any]] = (),
) -> VantageGraphs:
    """Build both graphs from in-memory record lists (the testable core)."""
    return (
        VantageGraphs()
        .ingest_audit(audit_records)
        .ingest_action_audit(action_records)
        .ingest_findings(finding_records)
        .ingest_memory(memory_records)
        .finalize()
    )


def from_logs(
    audit_path: str | Path,
    memory_path: str | Path | None = None,
    action_path: str | Path | None = None,
    findings_path: str | Path | None = None,
) -> VantageGraphs:
    """Build both graphs by replaying the on-disk query-broker audit, the action-
    broker audit, institutional memory, and the first-class findings log."""
    return build(
        _read_jsonl(audit_path),
        _read_jsonl(memory_path) if memory_path else (),
        _read_jsonl(action_path) if action_path else (),
        _read_jsonl(findings_path) if findings_path else (),
    )
