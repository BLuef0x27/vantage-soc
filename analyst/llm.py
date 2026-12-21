"""Model-agnostic decision layer.

The analyst never depends on a specific vendor. It asks an `LLMClient` for the
next `Decision` (pivot further, or render a verdict) given the case so far, and
any client that returns a well-formed decision works. Three are provided:

* `OpenAICompatibleLLM` — one client for every OpenAI-style chat endpoint, with
  `openrouter()` and `local()` factories. OpenRouter is the default (matches the
  user's free-tier setup); `local()` points at Ollama / llama.cpp so forensic
  evidence never leaves the host (the design's offline-first option).
* `ScriptedLLM` — a deterministic client that replays a fixed list of decisions.
  Used by the tests and the mock demo; no network, no key, no model.

Decisions cross the boundary as strict JSON, not vendor tool-call objects, so the
same code drives OpenRouter, Ollama and a local server unchanged. A malformed or
missing response fails *safe*: it becomes a low-confidence `escalate` verdict, so
the analyst never silently drops an alert because a model misbehaved.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any, Protocol

from .schema import PivotRequest, Verdict

# ----------------------------------------------------------------------------
# Decision: what the model returns each turn.
# ----------------------------------------------------------------------------


@dataclass
class Decision:
    kind: str  # "pivot" | "verdict"
    pivot: PivotRequest | None = None
    verdict: Verdict | None = None
    raw: dict[str, Any] | None = None  # the model's raw JSON, kept for the trace


def _verdict_from_json(d: dict[str, Any]) -> Verdict:
    from .schema import Entity, Finding, ProposedAction

    findings = [
        Finding(
            summary=f.get("summary", ""),
            severity=f.get("severity", "info"),
            mitre=list(f.get("mitre", [])),
            entities=[Entity.from_dict(e) for e in f.get("entities", [])],
            evidence_audit_ids=list(f.get("evidence_audit_ids", [])),
        )
        for f in d.get("findings", [])
    ]
    # Proposed actions are parsed loosely here; the engine re-validates each one
    # against the response catalog before it is trusted.
    actions = [
        ProposedAction(
            action=a.get("action", ""),
            target=Entity.from_dict(a["target"]),
            reason=a.get("reason", ""),
        )
        for a in d.get("proposed_actions", [])
        if a.get("target")
    ]
    conf = d.get("confidence", 0.0)
    try:
        conf = max(0.0, min(1.0, float(conf)))
    except (TypeError, ValueError):
        conf = 0.0
    disposition = d.get("disposition", "escalate")
    if disposition not in {"true_positive", "false_positive", "benign", "escalate"}:
        disposition = "escalate"
    return Verdict(
        disposition=disposition,  # type: ignore[arg-type]
        confidence=conf,
        rationale=d.get("rationale", ""),
        mitre=list(d.get("mitre", [])),
        findings=findings,
        proposed_actions=actions,
    )


def decision_from_json(text: str) -> Decision:
    """Parse one model turn. Fails safe to a low-confidence escalate verdict."""
    try:
        d = _extract_json(text)
    except ValueError as exc:
        return Decision(
            kind="verdict",
            verdict=Verdict(
                disposition="escalate",
                confidence=0.0,
                rationale=f"model returned unparseable output: {exc}",
            ),
            raw={"parse_error": str(exc), "text": text[:500]},
        )
    kind = d.get("action") or d.get("kind")
    if kind == "pivot" and d.get("pivot"):
        try:
            return Decision(kind="pivot", pivot=PivotRequest.from_dict(d["pivot"]), raw=d)
        except (KeyError, TypeError) as exc:
            return Decision(
                kind="verdict",
                verdict=Verdict(
                    disposition="escalate",
                    confidence=0.0,
                    rationale=f"malformed pivot request: {exc}",
                ),
                raw=d,
            )
    # default: treat as a verdict
    return Decision(kind="verdict", verdict=_verdict_from_json(d.get("verdict", d)), raw=d)


def _extract_json(text: str) -> dict[str, Any]:
    """Pull the first JSON object out of a model response (tolerating prose or
    ```json fences around it)."""
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.lstrip().lower().startswith("json"):
            text = text.lstrip()[4:]
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end < start:
        raise ValueError("no JSON object found")
    return json.loads(text[start : end + 1])


# ----------------------------------------------------------------------------
# Client interface + implementations.
# ----------------------------------------------------------------------------


class LLMClient(Protocol):
    def decide(self, *, system: str, user: str) -> Decision:  # pragma: no cover - protocol
        ...


class ScriptedLLM:
    """Deterministic client that replays decisions in order. For tests/demo."""

    def __init__(self, decisions: list[Decision]) -> None:
        self._decisions = list(decisions)
        self._i = 0
        self.calls: list[dict[str, str]] = []

    def decide(self, *, system: str, user: str) -> Decision:
        self.calls.append({"system": system, "user": user})
        if self._i >= len(self._decisions):
            # Ran out of scripted turns: fail safe, do not loop forever.
            return Decision(
                kind="verdict",
                verdict=Verdict(
                    disposition="escalate",
                    confidence=0.0,
                    rationale="scripted LLM exhausted",
                ),
            )
        d = self._decisions[self._i]
        self._i += 1
        return d


class OpenAICompatibleLLM:
    """One client for any OpenAI-style /chat/completions endpoint."""

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str | None,
        model: str,
        timeout: float = 60.0,
        temperature: float = 0.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.timeout = timeout
        self.temperature = temperature

    def decide(self, *, system: str, user: str) -> Decision:
        import httpx  # already a project dependency

        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        payload = {
            "model": self.model,
            "temperature": self.temperature,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "response_format": {"type": "json_object"},
        }
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                f"{self.base_url}/chat/completions", headers=headers, json=payload
            )
            resp.raise_for_status()
            data = resp.json()
        content = data["choices"][0]["message"]["content"]
        return decision_from_json(content)


def openrouter(model: str | None = None) -> OpenAICompatibleLLM:
    """Default cloud client (OpenRouter). Key from OPENROUTER_API_KEY."""
    return OpenAICompatibleLLM(
        base_url=os.getenv("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1"),
        api_key=os.getenv("OPENROUTER_API_KEY"),
        model=model or os.getenv("VANTAGE_MODEL", "deepseek/deepseek-chat"),
    )


def local(model: str | None = None) -> OpenAICompatibleLLM:
    """Local/offline client (Ollama or llama.cpp OpenAI-compatible server). No
    evidence leaves the host — the design's offline-first option."""
    return OpenAICompatibleLLM(
        base_url=os.getenv("VANTAGE_LOCAL_BASE_URL", "http://localhost:11434/v1"),
        api_key=os.getenv("VANTAGE_LOCAL_API_KEY"),  # usually unset for local
        model=model or os.getenv("VANTAGE_LOCAL_MODEL", "llama3.1"),
    )


def from_env() -> LLMClient:
    """Build the configured client. VANTAGE_LLM = openrouter (default) | local."""
    provider = os.getenv("VANTAGE_LLM", "openrouter").lower()
    if provider == "local":
        return local()
    return openrouter()
