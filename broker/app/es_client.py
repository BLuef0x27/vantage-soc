"""Scoped, read-only access to the SOF-ELK Elasticsearch evidence lake.

The agent never holds an Elasticsearch credential (DESIGN.md section 5). Only
this broker does, and it uses a least-privilege, read-only service account.

A mock mode (VANTAGE_MOCK=1) serves canned fixtures so the end-to-end flow is
demonstrable without a running Elasticsearch - useful for CI and demos.
"""
from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any

from .ecs import DataType
from .scope import Entity, TimeWindow


class EvidenceStore:
    def __init__(self) -> None:
        self._mock = os.getenv("VANTAGE_MOCK", "0") == "1"
        self._mock_fixture = os.getenv(
            "VANTAGE_MOCK_FIXTURE",
            str(Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "cloudtrail_sample.json"),
        )
        self._client = None
        if not self._mock:
            from elasticsearch import Elasticsearch  # imported lazily

            self._client = Elasticsearch(
                os.environ["ES_URL"],
                api_key=os.environ.get("ES_API_KEY"),
                request_timeout=20,
            )

    def search(
        self,
        *,
        data_type: DataType,
        entity: Entity,
        window: TimeWindow,
        size: int = 50,
    ) -> list[dict[str, Any]]:
        if self._mock:
            return self._search_mock(data_type, entity, window)
        query = _build_query(data_type, entity, window)
        resp = self._client.search(index=data_type.index, query=query, size=size)  # type: ignore[union-attr]
        return [hit["_source"] for hit in resp["hits"]["hits"]]

    def _search_mock(
        self, data_type: DataType, entity: Entity, window: TimeWindow
    ) -> list[dict[str, Any]]:
        with open(self._mock_fixture, "r", encoding="utf-8") as handle:
            docs = json.load(handle)
        native_field = data_type.native(_entity_ecs_field(entity))
        out = []
        for doc in docs:
            if _get(doc, native_field) == entity.value:
                out.append(doc)
        return out


def _entity_ecs_field(entity: Entity) -> str:
    return {
        "ip": "source.ip",
        "user": "user.name",
        "account": "cloud.account.id",
        "domain": "dns.question.name",
    }[entity.type]


def _build_query(data_type: DataType, entity: Entity, window: TimeWindow) -> dict[str, Any]:
    return {
        "bool": {
            "filter": [
                {"term": {data_type.native(_entity_ecs_field(entity)): entity.value}},
                {
                    "range": {
                        data_type.timestamp: {
                            "gte": window.start.isoformat(),
                            "lte": window.end.isoformat(),
                        }
                    }
                },
            ]
        }
    }


def _get(doc: dict[str, Any], dotted: str) -> Any:
    cur: Any = doc
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur
