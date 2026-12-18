"""Verify the ECS contract against a LIVE SOF-ELK index (M1).

Pulls one real document from the configured index and reports how well
mappings/ecs-map.yml matches it. Run this once after attaching a SOF-ELK VM,
reconcile any missing/unmapped fields, and add a fixture so CI locks it in.

    python -m app.verify_mapping --data-type aws_cloudtrail \\
        --es-url "$ES_URL" --es-api-key "$ES_API_KEY"

Exit code: 0 = every mapped field present; 1 = some mapped field missing;
2 = no documents found in the index.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .ecs import EcsMap
from .mapping_check import coverage

_DEFAULT_MAP = os.getenv(
    "VANTAGE_ECS_MAP", str(Path(__file__).resolve().parents[2] / "mappings" / "ecs-map.yml")
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify the ECS map against live SOF-ELK data")
    parser.add_argument("--data-type", default="aws_cloudtrail")
    parser.add_argument("--es-url", default=os.getenv("ES_URL"))
    parser.add_argument("--es-api-key", default=os.getenv("ES_API_KEY"))
    parser.add_argument("--map", default=_DEFAULT_MAP)
    args = parser.parse_args(argv)

    if not args.es_url:
        parser.error("--es-url (or ES_URL) is required")

    from elasticsearch import Elasticsearch  # imported lazily; only needed live

    data_type = EcsMap.load(args.map).data_type(args.data_type)
    es = Elasticsearch(args.es_url, api_key=args.es_api_key, request_timeout=20)
    resp = es.search(index=data_type.index, size=1, query={"match_all": {}})
    hits = resp["hits"]["hits"]
    if not hits:
        print(f"no documents in index '{data_type.index}' - ingest some {args.data_type} first")
        return 2

    report = coverage(data_type, hits[0]["_source"])
    print(json.dumps(report, indent=2))
    if report["missing"]:
        print(f"\n{len(report['missing'])} mapped field(s) missing - reconcile ecs-map.yml")
        return 1
    print("\nall mapped fields present")
    return 0


if __name__ == "__main__":
    sys.exit(main())
