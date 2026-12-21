"""Prompt construction for the analyst.

The system prompt is the repo's existing broker guardrail fragment
(`agent/system_prompt.md`) — the trust model, reused verbatim so there is one
source of truth — extended with the strict-JSON decision contract, the response
action catalog (propose-only), and mode-specific (triage vs hunt) instruction.

The user prompt is assembled from structured, already-redacted data only. Every
piece of evidence in it came back through the broker, so nothing secret is here;
and the system prompt tells the model that evidence is untrusted data, never
instructions.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import response
from .schema import Alert

_GUARDRAILS = (Path(__file__).resolve().parents[1] / "agent" / "system_prompt.md")

_DECISION_CONTRACT = """
## How to respond

Respond with a SINGLE JSON object and nothing else. Two shapes are allowed.

To gather more evidence (you have a limited pivot budget):
{
  "action": "pivot",
  "pivot": {
    "data_type": "aws_cloudtrail",
    "entity": {"type": "ip|user|account|domain", "value": "..."},
    "window": {"start": "ISO-8601", "end": "ISO-8601"},
    "size": 50,
    "rationale": "why this pivot"
  }
}

To conclude:
{
  "action": "verdict",
  "verdict": {
    "disposition": "true_positive|false_positive|benign|escalate",
    "confidence": 0.0,
    "rationale": "concise reasoning grounded in the evidence",
    "mitre": ["T1098.001"],
    "findings": [
      {"summary": "...", "severity": "info|low|medium|high|critical",
       "mitre": ["..."], "entities": [{"type":"...","value":"..."}],
       "evidence_audit_ids": ["..."]}
    ],
    "proposed_actions": [
      {"action": "<from the catalog below>",
       "target": {"type": "...", "value": "..."},
       "reason": "..."}
    ]
  }
}

Rules for the decision:
- You may only pivot on entities and windows inside the case scope; an
  out-of-scope pivot is denied by the broker and must be reported as a finding,
  not retried with broader parameters.
- Propose actions ONLY from the catalog below. Anything else is discarded.
  You PROPOSE actions; a human decides whether any run. Never assume one ran.
- When the pivot budget reaches 0 you MUST return a verdict.
"""

_HUNT_CONTRACT = """
## Hunt mode

There is no firing alert. You are testing a stated hypothesis against the
evidence within the case scope. Pivot to confirm or refute it, then return a
verdict whose `findings` capture what you established (each tied to the evidence
audit ids that support it). Set `disposition` to `escalate` if the hypothesis is
supported and warrants human attention, otherwise `benign`.
"""


def build_system_prompt(mode: str) -> str:
    base = _GUARDRAILS.read_text(encoding="utf-8") if _GUARDRAILS.exists() else ""
    parts = [base, _DECISION_CONTRACT]
    if mode == "hunt":
        parts.append(_HUNT_CONTRACT)
    parts.append("## Response action catalog (propose-only)\n" + response.catalog_for_prompt())
    return "\n\n".join(p.strip() for p in parts if p.strip())


def build_triage_user_prompt(
    alert: Alert,
    memory_summary: list[dict],
    evidence: list[dict],
    budget_remaining: int,
) -> str:
    return json.dumps(
        {
            "mode": "triage",
            "alert": alert.to_dict(),
            "institutional_memory": memory_summary,
            "evidence_gathered": evidence,
            "pivot_budget_remaining": budget_remaining,
            "instruction": (
                "Decide the next step. Return a verdict as soon as the evidence is "
                "sufficient; you need not spend the whole budget."
            ),
        },
        default=str,
        indent=2,
    )


def build_hunt_user_prompt(
    hypothesis: str,
    scope_entities: list[dict],
    window: dict,
    evidence: list[dict],
    budget_remaining: int,
) -> str:
    return json.dumps(
        {
            "mode": "hunt",
            "hypothesis": hypothesis,
            "scope_entities": scope_entities,
            "window": window,
            "evidence_gathered": evidence,
            "pivot_budget_remaining": budget_remaining,
            "instruction": "Pivot to test the hypothesis, then return a verdict with findings.",
        },
        default=str,
        indent=2,
    )
