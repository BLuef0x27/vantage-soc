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

from . import audit
from .ecs import EcsMap, MappingError
from .es_client import EvidenceStore
from .redaction import redact_doc
from .scope import CaseScope, Entity, ScopeError, TimeWindow, check_request

_MAP_PATH = os.getenv(
    "VANTAGE_ECS_MAP", str(Path(__file__).resolve().parents[2] / "mappings" / "ecs-map.yml")
)
_DROP_FIELDS = frozenset(
    f.strip()
    for f in os.getenv(
        "VANTAGE_DROP_FIELDS",
        "aws.cloudtrail.response_elements.credentials.secret_access_key",
    ).split(",")
    if f.strip()
)

app = FastAPI(title="Vantage query broker", version="0.1")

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
