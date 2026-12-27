"""Vantage query broker - the governed seam between the AI agent and the lake.

Exposes the single tool the AiSOC agent is given: query_evidence. The broker,
not the agent:
  * holds the (read-only, least-privilege) Elasticsearch credential;
  * enforces per-case scope in code (scope.py);
  * redacts secrets/PII before anything reaches the model (redaction.py);
  * audits every call (audit.py).

Cases are created by the orchestrator / rule engine, never by the agent.
The in-memory case store here is a v1 stand-in for a signed case token or DB.
"""
from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from . import audit, findings, graph, memory
from .ecs import EcsMap, MappingError
from .es_client import EvidenceStore
from .kibana import discover_link
from .redaction import redact_doc
from .scope import CaseScope, Entity, ScopeError, TimeWindow, check_request

_MAP_PATH = os.getenv(
    "VANTAGE_ECS_MAP", str(Path(__file__).resolve().parents[2] / "mappings" / "ecs-map.yml")
)
# Fields masked wholesale before evidence reaches the model (paths in the
# ECS-projected doc). `_unmapped.event.original` is SOF-ELK's copy of the entire
# raw event: passing it through would bypass the ECS contract entirely (account
# id, ARNs, request bodies), so it is dropped by default.
_DEFAULT_DROP_FIELDS = ",".join(
    [
        "aws.cloudtrail.response_elements.credentials.secret_access_key",
        "_unmapped.event.original",
    ]
)
# `or` (not a getenv default): docker compose passes VANTAGE_DROP_FIELDS="" when
# unset, which must fall back to the safe default rather than disable dropping.
def _parse_drop_fields(raw: str | None) -> frozenset[str]:
    """Unset, empty, or whitespace-only -> the safe default list. Never an empty set."""
    fields = frozenset(f.strip() for f in (raw or "").split(",") if f.strip())
    return fields or _parse_default()


def _parse_default() -> frozenset[str]:
    return frozenset(f.strip() for f in _DEFAULT_DROP_FIELDS.split(",") if f.strip())


_DROP_FIELDS = _parse_drop_fields(os.getenv("VANTAGE_DROP_FIELDS"))
_KIBANA_URL = os.getenv("VANTAGE_KIBANA_URL", "http://localhost:5601")
_KIBANA_INDEX = os.getenv("VANTAGE_KIBANA_INDEX", "")  # Kibana data-view id; falls back to the data type's index
_ENTITY_ECS = {
    "ip": "source.ip",
    "user": "user.name",
    "account": "cloud.account.id",
    "domain": "dns.question.name",
}

app = FastAPI(title="Vantage query broker", version="0.1")

# The read-only cockpit (BF3) is a static, dependency-free UI over the read
# endpoints below. Served here so it is same-origin with the API and needs no
# separate web server. Guarded: absent in deployments that don't ship it.
_COCKPIT_DIR = Path(__file__).resolve().parents[2] / "cockpit"
if _COCKPIT_DIR.is_dir():
    from fastapi.staticfiles import StaticFiles

    app.mount("/cockpit", StaticFiles(directory=str(_COCKPIT_DIR), html=True), name="cockpit")

ecs_map = EcsMap.load(_MAP_PATH)
store = EvidenceStore()
CASES: dict[str, CaseScope] = {}


class EntityModel(BaseModel):
    type: str = Field(pattern="^(ip|user|account|domain)$")
    value: str


class WindowModel(BaseModel):
    start: str
    end: str

    def to_window(self) -> TimeWindow:
        from datetime import datetime

        return TimeWindow(datetime.fromisoformat(self.start), datetime.fromisoformat(self.end))


class CreateCaseRequest(BaseModel):
    case_id: str
    entities: list[EntityModel]
    window: WindowModel
    indices: list[str]


class QueryRequest(BaseModel):
    case_id: str
    data_type: str
    entity: EntityModel
    window: WindowModel
    size: int = 50


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/cases")
def create_case(req: CreateCaseRequest) -> dict[str, str]:
    CASES[req.case_id] = CaseScope(
        case_id=req.case_id,
        entities=frozenset(Entity(e.type, e.value) for e in req.entities),
        window=req.window.to_window(),
        indices=frozenset(req.indices),
    )
    audit.record("case.create", case_id=req.case_id, indices=req.indices)
    return {"case_id": req.case_id}


@app.get("/cases/{case_id}")
def get_case(case_id: str) -> dict[str, object]:
    """A case's authorized scope (orchestrator / action-broker read).

    The query broker is the single authority on case scope. The action broker
    asks here whether an action's target is in scope instead of trusting what a
    proposal claims. Read-only; not exposed as an agent tool.
    """
    scope = CASES.get(case_id)
    if scope is None:
        raise HTTPException(status_code=404, detail=f"unknown case {case_id}")
    return {
        "case_id": scope.case_id,
        "entities": sorted(
            ({"type": e.type, "value": e.value} for e in scope.entities),
            key=lambda e: (e["type"], e["value"]),
        ),
        "window": {"start": scope.window.start.isoformat(), "end": scope.window.end.isoformat()},
        "indices": sorted(scope.indices),
    }


@app.post("/query_evidence")
def query_evidence(req: QueryRequest) -> dict[str, object]:
    scope = CASES.get(req.case_id)
    if scope is None:
        raise HTTPException(status_code=404, detail=f"unknown case {req.case_id}")

    try:
        data_type = ecs_map.data_type(req.data_type)
    except MappingError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    entity = Entity(req.entity.type, req.entity.value)
    window = req.window.to_window()

    # 0. the entity type must be queryable for this data type (e.g. SOF-ELK's
    #    CloudTrail parser keeps no account id, so `account` is not offered)
    try:
        data_type.exact(_ENTITY_ECS[entity.type])
    except MappingError as exc:
        audit.record("query.unsupported_entity", case_id=req.case_id, reason=str(exc))
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    # 1. scope check (in code, before any query)
    try:
        check_request(scope, entity=entity, window=window, index_set=frozenset({data_type.index}))
    except ScopeError as exc:
        audit.record("query.denied", case_id=req.case_id, reason=str(exc))
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    # 2. query the lake with the broker's read-only credential
    native_hits = store.search(data_type=data_type, entity=entity, window=window, size=req.size)

    # 3. project to ECS, then redact BEFORE returning to the agent
    ecs_hits = [redact_doc(data_type.to_ecs(hit), _DROP_FIELDS) for hit in native_hits]

    audit_id = audit.record(
        "query.ok",
        case_id=req.case_id,
        data_type=req.data_type,
        entity=f"{entity.type}:{entity.value}",
        window=[req.window.start, req.window.end],
        result_count=len(ecs_hits),
    )
    return {"audit_id": audit_id, "count": len(ecs_hits), "hits": ecs_hits}


class VerdictRequest(BaseModel):
    case_id: str
    disposition: str  # true_positive | false_positive | benign | escalate
    note: str = ""
    analyst: str = ""


@app.post("/verdict")
def submit_verdict(req: VerdictRequest) -> dict[str, object]:
    """Analyst disposition -> institutional memory, recorded per case entity."""
    scope = CASES.get(req.case_id)
    if scope is None:
        raise HTTPException(status_code=404, detail=f"unknown case {req.case_id}")
    entities = [{"type": e.type, "value": e.value} for e in scope.entities]
    try:
        written = memory.record_verdict(
            case_id=req.case_id,
            disposition=req.disposition,
            entities=entities,
            note=req.note,
            analyst=req.analyst,
        )
    except memory.DispositionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    audit.record("verdict", case_id=req.case_id, disposition=req.disposition, entities=written)
    return {"recorded": written}


@app.get("/memory")
def get_memory(entity_type: str, entity_value: str) -> dict[str, object]:
    """Recall prior verdicts for an entity (the agent uses this before triaging)."""
    return {"entries": memory.recall(entity_type=entity_type, entity_value=entity_value)}


class FindingModel(BaseModel):
    summary: str = ""
    severity: str = "info"
    mitre: list[str] = Field(default_factory=list)
    entities: list[EntityModel] = Field(default_factory=list)
    evidence_audit_ids: list[str] = Field(default_factory=list)


class FindingsRequest(BaseModel):
    case_id: str
    findings: list[FindingModel]


@app.post("/findings")
def record_findings(req: FindingsRequest) -> dict[str, object]:
    """Persist an analyst run's findings (orchestrator/analyst action, not an
    agent tool). Append-only; the dual graph replays these for ATT&CK and the
    evidence anchors. The case must be known so a finding cannot be filed
    against a scope the broker never opened."""
    if req.case_id not in CASES:
        raise HTTPException(status_code=404, detail=f"unknown case {req.case_id}")
    payload = [
        {
            "summary": f.summary,
            "severity": f.severity,
            "mitre": f.mitre,
            "entities": [{"type": e.type, "value": e.value} for e in f.entities],
            "evidence_audit_ids": f.evidence_audit_ids,
        }
        for f in req.findings
    ]
    written = findings.record_findings(case_id=req.case_id, findings=payload)
    audit.record("findings.record", case_id=req.case_id, count=written)
    return {"recorded": written}


@app.get("/cases/{case_id}/findings")
def get_case_findings(case_id: str) -> dict[str, object]:
    """Recall the findings filed for a case (UI / cockpit read)."""
    return {"findings": findings.recall(case_id=case_id)}


@app.get("/cases/{case_id}/kibana_link")
def kibana_link(case_id: str, data_type: str, entity_type: str, entity_value: str) -> dict[str, str]:
    """A Kibana Discover deep link scoped to an in-scope entity and the case window."""
    scope = CASES.get(case_id)
    if scope is None:
        raise HTTPException(status_code=404, detail=f"unknown case {case_id}")
    try:
        dt = ecs_map.data_type(data_type)
    except MappingError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    entity = Entity(entity_type, entity_value)
    try:
        check_request(scope, entity=entity, window=scope.window, index_set=frozenset({dt.index}))
    except ScopeError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    ecs_field = _ENTITY_ECS.get(entity_type)
    if ecs_field is None:
        raise HTTPException(status_code=400, detail=f"unknown entity type '{entity_type}'")
    try:
        native_field = dt.native(ecs_field)
    except MappingError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    url = discover_link(
        base_url=_KIBANA_URL,
        index_pattern=_KIBANA_INDEX or dt.index,
        native_field=native_field,
        value=entity_value,
        start=scope.window.start.isoformat(),
        end=scope.window.end.isoformat(),
    )
    audit.record("kibana_link", case_id=case_id, entity=f"{entity_type}:{entity_value}")
    return {"url": url}


# -- dual-graph read model (DESIGN-blue-fusion.md section 4) ---------------
#
# Read-only. The graphs are DERIVED by replaying the append-only audit log and
# institutional memory - no new write path, no new trust surface. These endpoints
# back the receipts cockpit; they never query Elasticsearch and hold no credential.


def _build_graphs() -> graph.VantageGraphs:
    # the action broker keeps its own log; fold it in when its path is configured
    action_log = os.getenv("VANTAGE_ACTION_AUDIT_LOG")
    return graph.from_logs(
        audit._AUDIT_PATH, memory._MEM_PATH, action_log, findings._FINDINGS_PATH
    )


@app.get("/graph")
def get_graph(view: str | None = None) -> dict[str, object]:
    """The dual graph. ``view=entity`` or ``view=investigation`` for one side."""
    if view not in (None, graph.ENTITY, graph.INVESTIGATION):
        raise HTTPException(
            status_code=400,
            detail=f"view must be '{graph.ENTITY}' or '{graph.INVESTIGATION}'",
        )
    return _build_graphs().to_dict(view=view)


@app.get("/cases/{case_id}/graph")
def get_case_graph(case_id: str) -> dict[str, object]:
    """The investigation subgraph and anchored entities for one mission/case."""
    g = _build_graphs()
    want = f"case:{case_id}"
    node_ids = {
        n.id
        for n in g.nodes
        if n.attrs.get("case_id") == case_id or n.id == want
    }
    # pull in evidence/entities reachable from the case's nodes
    for e in g.edges:
        if e.src in node_ids:
            node_ids.add(e.dst)
    nodes = [n.to_dict() for n in g.nodes if n.id in node_ids]
    edges = [
        e.to_dict()
        for e in g.edges
        if e.src in node_ids and e.dst in node_ids
    ]
    if not nodes:
        raise HTTPException(status_code=404, detail=f"no graph for case {case_id}")
    return {"case_id": case_id, "nodes": nodes, "edges": edges}
