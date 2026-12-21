"""Execution policy for the action broker.

What MAY be proposed is the response catalog (`analyst.response.ACTION_CATALOG`
— one source of truth, so the analyst and the action broker cannot drift). What
may RUN, and on whose say-so, is decided here:

  * the action must still be in the catalog and valid for the target type
    (re-checked at approval time too, in case the catalog changed);
  * a human approver is required, and must not be the submitter;
  * an out-of-scope target needs an explicit acknowledgment with a note;
  * auto-approval is opt-in per action via VANTAGE_AUTO_APPROVE (empty by
    default), and even then only for in-scope, reversible actions.
"""
from __future__ import annotations

import os

from analyst.response import ACTION_CATALOG, validate_action
from analyst.schema import Entity

AUTO_APPROVER = "policy:auto"


class PolicyError(PermissionError):
    """A proposal or decision violates the execution policy."""


def check_action(action: str, target: dict) -> dict:
    """Return the catalog view of a sanctioned action, or raise PolicyError."""
    try:
        entity = Entity(type=target["type"], value=str(target["value"]))
    except (KeyError, TypeError) as exc:
        raise PolicyError(f"malformed target: {target!r}") from exc
    sanctioned = validate_action(action, entity, "")
    if sanctioned is None:
        if action not in ACTION_CATALOG:
            raise PolicyError(f"action '{action}' is not in the response catalog")
        raise PolicyError(f"action '{action}' does not apply to a '{entity.type}' target")
    return {"action": sanctioned.action, "reversible": sanctioned.reversible}


def check_approver(approver: str, submitted_by: str) -> None:
    if not approver or not approver.strip():
        raise PolicyError("a named human approver is required")
    if approver.strip() == AUTO_APPROVER:
        raise PolicyError(f"'{AUTO_APPROVER}' is reserved for the auto-approve policy")
    if approver.strip() == submitted_by.strip():
        raise PolicyError("the submitter cannot approve its own proposal")


def check_out_of_scope_ack(out_of_scope: bool, acknowledged: bool, note: str) -> None:
    if out_of_scope and not (acknowledged and note and note.strip()):
        raise PolicyError(
            "target is outside the case scope: approving requires "
            "acknowledge_out_of_scope=true and a note explaining why"
        )


def auto_approve_actions(raw: str | None = None) -> frozenset[str]:
    """Actions that may run without a human, from VANTAGE_AUTO_APPROVE.

    Empty by default (every action needs a human — the chosen posture). Only
    catalog actions that are reversible are honored; anything else is ignored.
    """
    raw = os.getenv("VANTAGE_AUTO_APPROVE", "") if raw is None else raw
    wanted = {a.strip() for a in raw.split(",") if a.strip()}
    return frozenset(
        a for a in wanted if a in ACTION_CATALOG and ACTION_CATALOG[a].reversible
    )
