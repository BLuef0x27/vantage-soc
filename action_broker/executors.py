"""Executors: what actually happens once a human approves an action.

Two ship in this increment (DESIGN decision, 2026-12-21):

  * DryRunExecutor (default) — no side effects. Records precisely what WOULD be
    done, so the whole governance flow can be exercised and reviewed safely.
  * WebhookExecutor — hands the approved action to any SOAR / ticketing /
    automation endpoint as signed JSON. This is the interoperability seam: the
    action broker decides *whether* something may run; the receiving system,
    which holds the real credentials, does it. Requests are signed with
    HMAC-SHA256 so the receiver can verify they came from this broker.

Both implement execute() and rollback(). Executors raise on failure; the broker
records the action as failed rather than pretending it ran.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from typing import Any, Protocol

_WOULD = {
    "tag_entity": "tag {type}:{value} as 'vantage:watch' in the case tracker",
    "open_ticket": "open an incident ticket for {type}:{value}",
    "notify_analyst": "page the on-call analyst about {type}:{value}",
    "block_ip": "add {value}/32 to the perimeter/WAF blocklist",
    "disable_user": "disable principal {value}: deactivate its access keys and attach an explicit deny-all policy",
    "rotate_credential": "rotate credentials for {value}: issue a new key and deactivate the old ones",
    "isolate_host": "network-isolate host {value} via EDR",
}
_UNDO = {
    "tag_entity": "remove the 'vantage:watch' tag from {type}:{value}",
    "open_ticket": "close the incident ticket for {type}:{value}",
    "notify_analyst": "send an all-clear to the on-call analyst about {type}:{value}",
    "block_ip": "remove {value}/32 from the perimeter/WAF blocklist",
    "disable_user": "re-enable principal {value}: detach the deny-all policy and reactivate its keys",
    "rotate_credential": "reactivate the previous credentials for {value}",
}


class ExecutorError(RuntimeError):
    """The executor could not perform the action."""


class Executor(Protocol):  # pragma: no cover - protocol
    name: str

    def execute(self, proposal: dict[str, Any]) -> dict[str, Any]: ...

    def rollback(self, proposal: dict[str, Any]) -> dict[str, Any]: ...


def _describe(table: dict[str, str], proposal: dict[str, Any]) -> str:
    t = proposal["target"]
    tmpl = table.get(proposal["action"])
    if tmpl is None:
        raise ExecutorError(f"no executor mapping for action '{proposal['action']}'")
    return tmpl.format(type=t["type"], value=t["value"])


class DryRunExecutor:
    name = "dry-run"

    def execute(self, proposal: dict[str, Any]) -> dict[str, Any]:
        return {"executor": self.name, "dry_run": True, "would": _describe(_WOULD, proposal)}

    def rollback(self, proposal: dict[str, Any]) -> dict[str, Any]:
        return {"executor": self.name, "dry_run": True, "would": _describe(_UNDO, proposal)}


class WebhookExecutor:
    """POST approved actions to a SOAR/automation endpoint, HMAC-signed."""

    name = "webhook"

    def __init__(self, url: str, secret: str, *, timeout: float = 10.0,
                 transport: Any | None = None) -> None:
        if not url:
            raise ValueError("webhook executor needs a URL")
        if not secret:
            raise ValueError("webhook executor needs a signing secret")
        self.url = url
        self._secret = secret.encode()
        self.timeout = timeout
        self._transport = transport  # tests inject httpx.MockTransport

    def sign(self, body: bytes) -> str:
        return "sha256=" + hmac.new(self._secret, body, hashlib.sha256).hexdigest()

    def _send(self, event: str, proposal: dict[str, Any]) -> dict[str, Any]:
        import httpx

        body = json.dumps(
            {"event": event, "proposal": proposal,
             "sent_at": datetime.now(timezone.utc).isoformat()},
            sort_keys=True,
        ).encode()
        headers = {"content-type": "application/json", "x-vantage-event": event,
                   "x-vantage-signature": self.sign(body)}
        try:
            with httpx.Client(timeout=self.timeout, transport=self._transport) as client:
                resp = client.post(self.url, content=body, headers=headers)
        except httpx.HTTPError as exc:
            raise ExecutorError(f"webhook unreachable: {type(exc).__name__}: {exc}") from exc
        if resp.status_code // 100 != 2:
            raise ExecutorError(f"webhook returned HTTP {resp.status_code}: {resp.text[:200]}")
        try:
            receipt = resp.json()
        except ValueError:
            receipt = {"body": resp.text[:500]}
        return {"executor": self.name, "dry_run": False, "status_code": resp.status_code,
                "receipt": receipt}

    def execute(self, proposal: dict[str, Any]) -> dict[str, Any]:
        return self._send("vantage.action.execute", proposal)

    def rollback(self, proposal: dict[str, Any]) -> dict[str, Any]:
        return self._send("vantage.action.rollback", proposal)


def from_env() -> Executor:
    """VANTAGE_EXECUTOR = dryrun (default) | webhook."""
    kind = os.getenv("VANTAGE_EXECUTOR", "dryrun").lower()
    if kind == "webhook":
        return WebhookExecutor(os.getenv("VANTAGE_ACTION_WEBHOOK_URL", ""),
                               os.getenv("VANTAGE_ACTION_WEBHOOK_SECRET", ""))
    if kind != "dryrun":
        raise ValueError(f"unknown VANTAGE_EXECUTOR '{kind}' (dryrun | webhook)")
    return DryRunExecutor()
