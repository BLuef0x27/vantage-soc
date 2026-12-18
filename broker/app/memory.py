"""Institutional memory - the analyst feedback loop (DESIGN.md sections 3.3 and 8).

Analyst dispositions (true positive / false positive / benign / escalate) are
recorded per entity so that a future alert on the same entity can recall how it
was judged before. Append-only JSONL, like the audit log.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

VALID_DISPOSITIONS = {"true_positive", "false_positive", "benign", "escalate"}

_MEM_PATH = Path(os.getenv("VANTAGE_MEMORY_LOG", "/var/log/vantage/memory.jsonl"))


class DispositionError(ValueError):
    """An unknown verdict disposition was submitted."""


def record_verdict(
    *,
    case_id: str,
    disposition: str,
    entities: list[dict[str, str]],
    note: str = "",
    analyst: str = "",
) -> int:
    """Append one memory entry per entity. Returns the number written."""
    if disposition not in VALID_DISPOSITIONS:
        raise DispositionError(
            f"disposition must be one of {sorted(VALID_DISPOSITIONS)}, got '{disposition}'"
        )
    ts = datetime.now(timezone.utc).isoformat()
    _MEM_PATH.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with open(_MEM_PATH, "a", encoding="utf-8") as handle:
        for entity in entities:
            handle.write(
                json.dumps(
                    {
                        "ts": ts,
                        "case_id": case_id,
                        "entity": entity,
                        "disposition": disposition,
                        "note": note,
                        "analyst": analyst,
                    }
                )
                + "\n"
            )
            count += 1
    return count


def recall(*, entity_type: str, entity_value: str) -> list[dict[str, Any]]:
    """Return prior verdicts for one entity, most recent first."""
    if not _MEM_PATH.exists():
        return []
    hits: list[dict[str, Any]] = []
    with open(_MEM_PATH, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            entry = json.loads(line)
            ent = entry.get("entity", {})
            if ent.get("type") == entity_type and ent.get("value") == entity_value:
                hits.append(entry)
    hits.sort(key=lambda e: e.get("ts", ""), reverse=True)
    return hits
