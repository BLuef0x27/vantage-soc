"""Reference client that backs the agent's query_evidence tool (DESIGN.md M4).

The AiSOC agent runtime calls `query_evidence(...)` when the model invokes the
tool. This client POSTs to the Vantage broker - it never talks to Elasticsearch
directly and holds no database credential. Scope and redaction are the broker's
job; this is a thin, safe adapter.

Denials (out-of-scope, unknown case) are returned as a structured error the model
can read and reason about, NOT raised in a way the agent could route around. The
broker is the control; the model only ever sees what the broker chose to return.
"""
from __future__ import annotations

import os
from typing import Any

import httpx

_BROKER_URL = os.getenv("VANTAGE_BROKER_URL", "http://broker:8080")
_TIMEOUT = float(os.getenv("VANTAGE_BROKER_TIMEOUT", "30"))


def _client(client: httpx.Client | None) -> tuple[httpx.Client, bool]:
    if client is not None:
        return client, False
    return httpx.Client(base_url=_BROKER_URL, timeout=_TIMEOUT), True


def query_evidence(
    *,
    case_id: str,
    data_type: str,
    entity: dict[str, str],
    window: dict[str, str],
    size: int = 50,
    client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Agent-facing tool handler. Returns broker results, or a structured error."""
    http, owned = _client(client)
    try:
        resp = http.post(
            "/query_evidence",
            json={
                "case_id": case_id,
                "data_type": data_type,
                "entity": entity,
                "window": window,
                "size": size,
            },
        )
    finally:
        if owned:
            http.close()

    if resp.status_code == 403:
        return {"error": "out_of_scope", "detail": _detail(resp)}
    if resp.status_code == 404:
        return {"error": "unknown_case", "detail": _detail(resp)}
    if resp.status_code == 400:
        return {"error": "bad_request", "detail": _detail(resp)}
    resp.raise_for_status()
    return resp.json()


def open_case(
    *,
    case_id: str,
    entities: list[dict[str, str]],
    window: dict[str, str],
    indices: list[str],
    client: httpx.Client | None = None,
) -> dict[str, Any]:
    """ORCHESTRATOR ONLY - not exposed to the agent as a tool.

    The orchestrator seeds a case's scope from the firing rule's entities before
    the agent is allowed to investigate.
    """
    http, owned = _client(client)
    try:
        resp = http.post(
            "/cases",
            json={"case_id": case_id, "entities": entities, "window": window, "indices": indices},
        )
    finally:
        if owned:
            http.close()
    resp.raise_for_status()
    return resp.json()


def recall_memory(
    *,
    entity_type: str,
    entity_value: str,
    client: httpx.Client | None = None,
) -> list[dict[str, Any]]:
    """Agent read: how was this entity judged in prior cases? (institutional memory)."""
    http, owned = _client(client)
    try:
        resp = http.get(
            "/memory", params={"entity_type": entity_type, "entity_value": entity_value}
        )
    finally:
        if owned:
            http.close()
    resp.raise_for_status()
    return resp.json().get("entries", [])


def submit_verdict(
    *,
    case_id: str,
    disposition: str,
    note: str = "",
    analyst: str = "",
    client: httpx.Client | None = None,
) -> dict[str, Any]:
    """ANALYST / UI action - not an agent tool. Records a disposition to memory.

    disposition: true_positive | false_positive | benign | escalate
    """
    http, owned = _client(client)
    try:
        resp = http.post(
            "/verdict",
            json={"case_id": case_id, "disposition": disposition, "note": note, "analyst": analyst},
        )
    finally:
        if owned:
            http.close()
    if resp.status_code in (400, 404):
        return {"error": _detail(resp)}
    resp.raise_for_status()
    return resp.json()


def _detail(resp: httpx.Response) -> str:
    try:
        return str(resp.json().get("detail", resp.text))
    except Exception:  # pragma: no cover - defensive
        return resp.text
