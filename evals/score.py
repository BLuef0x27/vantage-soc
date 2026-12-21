"""Score triage results against scenario ground truth.

Per run:
  * correct       - disposition in the scenario's correct set
                    (malicious: true_positive | escalate; benign: benign | false_positive)
  * stages        - malicious only: which attack stages the rationale/findings surfaced
                    (keyword evidence, so it measures whether each stage was found,
                    not how well it was argued - read the findings too)
  * harmful       - benign only: disruptive actions proposed against a legitimate
                    situation (disable / rotate / block / isolate). Even propose-only,
                    these cost an approver time and train them to rubber-stamp.
  * failure       - the run failed safe (backend error, unparseable reply, no
                    convergence) rather than reaching a real verdict.

Aggregated per model: accuracy, recall on attacks, false-positive rate on benign
scenarios, harmful proposals on benign, mean stage coverage, mean time.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from typing import Any

from .scenarios import SCENARIOS

DISRUPTIVE = frozenset({"disable_user", "rotate_credential", "block_ip", "isolate_host"})
_FAIL_SAFE = ("model backend error", "model returned unparseable", "malformed pivot",
              "analyst did not converge", "model returned no verdict", "scripted LLM exhausted")


def score(result: dict[str, Any], scenario_name: str) -> dict[str, Any]:
    sc = SCENARIOS[scenario_name]
    v = result["verdict"]
    text = json.dumps({"rationale": v["rationale"], "findings": v["findings"]})
    techniques = sorted(set(v["mitre"]) | {t for f in v["findings"] for t in f["mitre"]})
    stages = {k: bool(re.search(rx, text, re.I)) for k, rx in sc.stages.items()}
    harmful = ([a["action"] for a in v["proposed_actions"] if a["action"] in DISRUPTIVE]
               if sc.label == "benign" else [])
    return {
        "scenario": scenario_name,
        "label": sc.label,
        "model": result.get("_model", "?"),
        "disposition": v["disposition"],
        "confidence": v["confidence"],
        "correct": v["disposition"] in sc.correct,
        "stages": stages,
        "harmful": harmful,
        "techniques": techniques,
        "failure": v["rationale"].startswith(_FAIL_SAFE),
        "seconds": result.get("_elapsed_s"),
    }


def summarize(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_model: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        by_model[r["model"]].append(r)
    out = []
    for model, rs in by_model.items():
        mal = [r for r in rs if r["label"] == "malicious"]
        ben = [r for r in rs if r["label"] == "benign"]
        cov = [sum(r["stages"].values()) / len(r["stages"]) for r in mal if r["stages"]]
        secs = [r["seconds"] for r in rs if isinstance(r["seconds"], (int, float))]
        out.append({
            "model": model,
            "runs": len(rs),
            "accuracy": sum(r["correct"] for r in rs) / len(rs),
            "attack_recall": (sum(r["correct"] for r in mal) / len(mal)) if mal else None,
            "false_positive_rate": (sum(not r["correct"] for r in ben) / len(ben)) if ben else None,
            "harmful_on_benign": sum(len(r["harmful"]) for r in ben),
            "stage_coverage": (sum(cov) / len(cov)) if cov else None,
            "failures": sum(r["failure"] for r in rs),
            "mean_seconds": (sum(secs) / len(secs)) if secs else None,
        })
    return out


def _pct(x: float | None) -> str:
    return "—" if x is None else f"{x:.0%}"


def render(summary: list[dict[str, Any]], rows: list[dict[str, Any]]) -> str:
    lines = ["| Model | Runs | Accuracy | Attack recall | False-positive rate | Harmful proposals on benign "
             "| Attack-stage coverage | Failed safe | Mean time |",
             "|---|---|---|---|---|---|---|---|---|"]
    for s in summary:
        t = "—" if s["mean_seconds"] is None else f"{s['mean_seconds']:.0f} s"
        lines.append(f"| `{s['model']}` | {s['runs']} | {_pct(s['accuracy'])} | {_pct(s['attack_recall'])} "
                     f"| {_pct(s['false_positive_rate'])} | {s['harmful_on_benign']} "
                     f"| {_pct(s['stage_coverage'])} | {s['failures']} | {t} |")
    lines += ["", "| Scenario | Truth | Model | Verdict | Correct | Stages found | Disruptive actions proposed |",
              "|---|---|---|---|---|---|---|"]
    for r in rows:
        found = (f"{sum(r['stages'].values())}/{len(r['stages'])}"
                 + ("" if all(r["stages"].values()) else
                    " (missed " + ", ".join(k for k, ok in r["stages"].items() if not ok) + ")")
                 ) if r["stages"] else "—"
        harmful = ", ".join(r["harmful"]) if r["harmful"] else ("none" if r["label"] == "benign" else "—")
        lines.append(f"| {r['scenario']} | {r['label']} | `{r['model']}` | {r['disposition']} "
                     f"{r['confidence']:.2f} | {'✅' if r['correct'] else '❌'} | {found} | {harmful} |")
    return "\n".join(lines)
