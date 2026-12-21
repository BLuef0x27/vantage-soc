"""Where the action broker learns a case's scope: the query broker.

The query broker is the single authority on case scope (it is what the
orchestrator seeds when a rule fires). The action broker never trusts a scope
claimed in a proposal; it asks the query broker, at submission and again at
approval time.
"""
from __future__ import annotations

import os
from typing import Any, Protocol


class ScopeSource(Protocol):  # pragma: no cover - protocol
    def entities(self, case_id: str) -> frozenset[tuple[str, str]] | None:
        """In-scope (type, value) pairs, or None if the case is unknown."""


class QueryBrokerScope:
    def __init__(self, base_url: str | None = None, *, timeout: float = 10.0,
                 transport: Any | None = None) -> None:
        self.base_url = (base_url or os.getenv("VANTAGE_QUERY_BROKER_URL",
                                               "http://broker:8080")).rstrip("/")
        self.timeout = timeout
        self._transport = transport

    def entities(self, case_id: str) -> frozenset[tuple[str, str]] | None:
        import httpx

        with httpx.Client(timeout=self.timeout, transport=self._transport) as client:
            resp = client.get(f"{self.base_url}/cases/{case_id}")
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        return frozenset((e["type"], e["value"]) for e in resp.json()["entities"])


class StaticScope:
    """Fixed scopes, for tests and offline demos."""

    def __init__(self, scopes: dict[str, list[tuple[str, str]]]) -> None:
        self._scopes = {k: frozenset(v) for k, v in scopes.items()}

    def entities(self, case_id: str) -> frozenset[tuple[str, str]] | None:
        return self._scopes.get(case_id)
