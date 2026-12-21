"""Response action catalog — propose-only (DESIGN decision, 2026-12-21).

The analyst may *recommend* actions; it never executes them. This module is the
allow-list of actions the analyst is permitted to propose, with their risk
metadata. The engine validates every model-proposed action against this catalog
and silently drops anything not in it, so a prompt-injected or hallucinated
"action" can never appear in a verdict as if it were sanctioned.

This mirrors the query broker's posture: the model is not the authority. Here
the catalog is the authority on *what* may be proposed; a human is the authority
on whether any of it runs. A future `action broker` (a second governed seam)
would be where execution is wired — deliberately not in this module.
"""
from __future__ import annotations

from dataclasses import dataclass

from .schema import Entity, ProposedAction


@dataclass(frozen=True)
class ActionSpec:
    action: str
    description: str
    applies_to: frozenset[str]  # entity types this action is valid for
    reversible: bool
    # Even reversible actions require a human in propose-only mode; this flag is
    # metadata for a later action-broker milestone, not an auto-run switch.
    requires_human: bool = True


# The allow-list. Keep it small, reversible-biased, and entity-typed.
ACTION_CATALOG: dict[str, ActionSpec] = {
    "tag_entity": ActionSpec(
        "tag_entity",
        "Apply a watch/triage tag to the entity in the case tracker.",
        frozenset({"ip", "user", "account", "domain"}),
        reversible=True,
    ),
    "open_ticket": ActionSpec(
        "open_ticket",
        "Open an incident ticket for human follow-up.",
        frozenset({"ip", "user", "account", "domain"}),
        reversible=True,
    ),
    "notify_analyst": ActionSpec(
        "notify_analyst",
        "Page/notify the on-call analyst with the verdict and evidence links.",
        frozenset({"ip", "user", "account", "domain"}),
        reversible=True,
    ),
    "block_ip": ActionSpec(
        "block_ip",
        "Recommend a perimeter/WAF block of the source IP.",
        frozenset({"ip"}),
        reversible=True,
    ),
    "disable_user": ActionSpec(
        "disable_user",
        "Recommend disabling the user/principal pending investigation.",
        frozenset({"user", "account"}),
        reversible=True,
    ),
    "rotate_credential": ActionSpec(
        "rotate_credential",
        "Recommend rotating credentials/keys for the account or user.",
        frozenset({"user", "account"}),
        reversible=True,
    ),
    "isolate_host": ActionSpec(
        "isolate_host",
        "Recommend EDR network-isolation of the affected host.",
        frozenset({"ip"}),
        reversible=False,
    ),
}


def validate_action(action: str, target: Entity, reason: str) -> ProposedAction | None:
    """Return a sanctioned ProposedAction, or None if it is not allow-listed or
    not valid for the target's entity type. The engine uses the None result to
    drop model-invented actions — the catalog, not the model, decides."""
    spec = ACTION_CATALOG.get(action)
    if spec is None:
        return None
    if target.type not in spec.applies_to:
        return None
    return ProposedAction(
        action=spec.action,
        target=target,
        reason=reason,
        reversible=spec.reversible,
        requires_human=True,  # propose-only: always
    )


def catalog_for_prompt() -> str:
    """A compact, model-facing description of the allowed actions, for the
    system prompt. Keeps the model proposing only from the real catalog."""
    lines = []
    for spec in ACTION_CATALOG.values():
        applies = "|".join(sorted(spec.applies_to))
        lines.append(f"- {spec.action} (targets: {applies}): {spec.description}")
    return "\n".join(lines)
