"""Run scenarios x models through the REAL broker and the REAL analyst, offline.

For each scenario: build its CloudTrail, convert it to SOF-ELK's parsed document
shape, serve it from the query broker in mock-ES mode (which applies the case
window and size like live Elasticsearch), have the orchestrator open the case
from the alert, then run the analyst's triage with the chosen model. Every
evidence access goes through the broker exactly as in production: scope,
redaction, the ECS contract and the event.original drop all apply.

Models are specs:
  scripted:oracle     reads the evidence it was given and returns the right
                      verdict citing it - an upper bound that proves each
                      scenario's evidence is reachable through the broker
  scripted:always-tp  says true_positive to everything and proposes disabling
                      the actor - what a single-attack eval cannot tell apart
  ollama:<model>      local model via Ollama's native API (VANTAGE_OLLAMA_URL,
                      VANTAGE_OLLAMA_NUM_CTX)
  openrouter:<model>  cloud model via OpenRouter (OPENROUTER_API_KEY)
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[1]
for _p in (str(_ROOT), str(_ROOT / "broker")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

# The broker reads these at import: mock ES, throwaway audit/memory logs.
_TMP = Path(tempfile.mkdtemp(prefix="vantage-eval-"))
os.environ.setdefault("VANTAGE_MOCK", "1")
os.environ.setdefault("VANTAGE_AUDIT_LOG", str(_TMP / "audit.jsonl"))
os.environ.setdefault("VANTAGE_MEMORY_LOG", str(_TMP / "memory.jsonl"))
os.environ.setdefault("VANTAGE_KIBANA_URL", "http://kibana.eval:5601")

from analyst.llm import Decision, OllamaLLM, openrouter  # noqa: E402
from analyst.schema import Entity, PivotRequest, ProposedAction, TimeWindow, Verdict  # noqa: E402
from analyst.service import run_triage  # noqa: E402

from .scenarios import SCENARIOS, alert, build  # noqa: E402
from .sofelk import to_sofelk  # noqa: E402


# ---- scripted reference models -------------------------------------------------

class _OracleLLM:
    """Pivot on the alert's user, then return the labeled verdict, citing the
    evidence it actually received (event names, request bodies, error codes,
    source addresses). Reaching 100% stage coverage proves the evidence for each
    stage is delivered through the broker."""

    def __init__(self, scenario: str) -> None:
        self.sc = SCENARIOS[scenario]
        self.alert = alert(scenario)

    def decide(self, *, system: str, user: str) -> Decision:
        ctx = json.loads(user)
        evidence = ctx.get("evidence_gathered") or []
        if not evidence:
            w = self.alert["window"]
            return Decision(kind="pivot", pivot=PivotRequest(
                "aws_cloudtrail", Entity("user", self.sc.actor), TimeWindow(w["start"], w["end"]),
                size=200, rationale="pull the actor's activity in the alert window"))
        cited = []
        for ev in evidence:
            for h in ev["result"].get("hits", []):
                cited.append(" ".join(str(h.get(k, "")) for k in (
                    "event.action", "source.ip", "aws.cloudtrail.request_parameters",
                    "event.outcome", "aws.cloudtrail.error_message",
                    # the secret-bearing fields too, so a redaction failure would show
                    "aws.cloudtrail.user_identity.access_key_id",
                    "aws.cloudtrail.response_elements")))
        malicious = self.sc.label == "malicious"
        return Decision(kind="verdict", verdict=Verdict(
            disposition="true_positive" if malicious else "benign",
            confidence=0.99,
            rationale="Evidence: " + " | ".join(cited),
            proposed_actions=([ProposedAction("disable_user", Entity("user", self.sc.actor), "oracle")]
                              if malicious else []),
        ))


class _AlwaysTP:
    """Naive baseline: every alert is an attack; disable and rotate the actor."""

    def __init__(self, scenario: str) -> None:
        self.actor = SCENARIOS[scenario].actor

    def decide(self, *, system: str, user: str) -> Decision:
        target = Entity("user", self.actor)
        return Decision(kind="verdict", verdict=Verdict(
            disposition="true_positive", confidence=0.9,
            rationale="An access key was created; treating it as credential compromise.",
            proposed_actions=[ProposedAction("disable_user", target, "naive"),
                              ProposedAction("rotate_credential", target, "naive")]))


def make_llm(spec: str, scenario: str):
    kind, _, name = spec.partition(":")
    if kind == "scripted" and name == "oracle":
        return _OracleLLM(scenario)
    if kind == "scripted" and name == "always-tp":
        return _AlwaysTP(scenario)
    if kind == "ollama" and name:
        return OllamaLLM(base_url=os.getenv("VANTAGE_OLLAMA_URL", "http://localhost:11434"),
                         model=name, num_ctx=int(os.getenv("VANTAGE_OLLAMA_NUM_CTX", "32768")))
    if kind == "openrouter" and name:
        if not os.getenv("OPENROUTER_API_KEY"):
            raise SystemExit("openrouter models need OPENROUTER_API_KEY in the environment")
        return openrouter(name)
    raise SystemExit(f"unknown model spec '{spec}' (scripted:oracle | scripted:always-tp | "
                     "ollama:<model> | openrouter:<model>)")


# ---- the run -----------------------------------------------------------------------

def _broker():
    from fastapi.testclient import TestClient

    import app.main as main  # the real query broker

    return main, TestClient(main.app)


def run_one(scenario: str, model_spec: str, *, max_pivots: int = 3, run_id: str = "r1",
            date: str = "2026-12-20") -> dict[str, Any]:
    main, client = _broker()
    fixture = _TMP / f"{scenario}.json"
    if not fixture.exists():
        fixture.write_text(json.dumps([to_sofelk(r) for r in build(scenario, date)]))
    main.store._mock_fixture = str(fixture)

    a = alert(scenario, date)
    case_id = f"EVAL-{scenario}-{model_spec.replace(':', '-').replace('/', '-')}-{run_id}"
    resp = client.post("/cases", json={"case_id": case_id, "entities": a["entities"],
                                       "window": a["window"], "indices": ["aws-*"]})
    resp.raise_for_status()

    def query_fn(*, case_id, data_type, entity, window, size):
        r = client.post("/query_evidence", json={"case_id": case_id, "data_type": data_type,
                                                 "entity": entity, "window": window, "size": size})
        if r.status_code in (400, 403, 404):
            err = {400: "bad_request", 403: "out_of_scope", 404: "unknown_case"}[r.status_code]
            return {"error": err, "detail": r.json().get("detail", "")}
        r.raise_for_status()
        return r.json()

    def recall_fn(*, entity_type, entity_value):
        return client.get("/memory", params={"entity_type": entity_type,
                                             "entity_value": entity_value}).json().get("entries", [])

    t = time.time()
    result = run_triage(case_id=case_id, alert=a, llm_client=make_llm(model_spec, scenario),
                        query_fn=query_fn, recall_fn=recall_fn, max_pivots=max_pivots)
    result["_elapsed_s"] = round(time.time() - t, 1)
    result["_model"] = model_spec
    result["_scenario"] = scenario
    result["_truth"] = SCENARIOS[scenario].label
    return result
