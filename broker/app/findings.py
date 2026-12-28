"""First-class findings store (DESIGN-blue-fusion.md section 5 / BF2).

A verdict says *what the analyst concluded*; a finding is the discrete, ATT&CK-
tagged observation that carries its receipts - the `evidence_audit_ids` that
dereference to the immutable broker calls proving it. The analyst already emits
these (analyst/schema.py Finding); until now they lived only in the run result.
This store persists them, append-only like the audit and memory logs, so the
dual graph (graph.py) can replay them and so a finding outlives the run.

Findings are written by the orchestrator/analyst after a run (POST /findings),
never by the agent mid-investigation - the same posture as verdict submission.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_FINDINGS_PATH = Path(os.getenv("VANTAGE_FINDINGS_LOG", "/var/log/vantage/findings.jsonl"))


def record_findings(*, case_id: str, findings: list[dict[str, Any]]) -> int:
    """Append one line per finding. Returns the number written.

    Each finding is normalized to a stable shape; unknown keys are ignored so a
    caller cannot smuggle arbitrary fields into the evidence record.
    """
    ts = datetime.now(timezone.utc).isoformat()
    _FINDINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with open(_FINDINGS_PATH, "a", encoding="utf-8") as handle:
        for f in findings:
            entry = {
                "ts": ts,
                "case_id": case_id,
                "summary": f.get("summary", ""),
                "severity": f.get("severity", "info"),
                "mitre": list(f.get("mitre", [])),
                "entities": [
                    {"type": e.get("type"), "value": e.get("value")}
                    for e in f.get("entities", [])
                    if e.get("type") and e.get("value")
                ],
                "evidence_audit_ids": list(f.get("evidence_audit_ids", [])),
            }
            handle.write(json.dumps(entry) + "\n")
            count += 1
    return count


def recall(*, case_id: str) -> list[dict[str, Any]]:
    """Return the findings recorded for a case, most recent first."""
    if not _FINDINGS_PATH.exists():
        return []
    hits: list[dict[str, Any]] = []
    with open(_FINDINGS_PATH, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            entry = json.loads(line)
            if entry.get("case_id") == case_id:
                hits.append(entry)
    hits.sort(key=lambda e: e.get("ts", ""), reverse=True)
    return hits
