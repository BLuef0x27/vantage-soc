"""Append-only audit trail for the action broker (same pattern as the query broker).

Every submission, policy denial, approval, rejection, execution, failure,
expiry and rollback is one JSONL line with who/what/when. Kept separate from
the query broker's log so data access and actions can be reviewed apart.
"""
from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _path() -> Path:
    return Path(os.getenv("VANTAGE_ACTION_AUDIT_LOG", "/var/log/vantage/actions.jsonl"))


def record(event: str, **fields: Any) -> str:
    audit_id = str(uuid.uuid4())
    entry = {"audit_id": audit_id, "ts": datetime.now(timezone.utc).isoformat(),
             "event": event, **fields}
    path = _path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, default=str) + "\n")
    return audit_id
