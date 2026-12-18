"""Append-only audit trail (DESIGN.md sections 5 and 9).

Every broker call is recorded: who/what/when/scope/result count. The log is
append-only JSONL so verdicts and data access are reproducible and tamper-evident.
"""
from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_AUDIT_PATH = Path(os.getenv("VANTAGE_AUDIT_LOG", "/var/log/vantage/audit.jsonl"))


def record(event: str, **fields: Any) -> str:
    """Append one audit record and return its id."""
    audit_id = str(uuid.uuid4())
    entry = {
        "audit_id": audit_id,
        "ts": datetime.now(timezone.utc).isoformat(),
        "event": event,
        **fields,
    }
    _AUDIT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(_AUDIT_PATH, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, default=str) + "\n")
    return audit_id
