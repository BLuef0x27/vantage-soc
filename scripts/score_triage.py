#!/usr/bin/env python3
"""Score analyst triage results against the synthetic scenario's ground truth.

The scenario from scripts/gen_cloudtrail_scenario.py has six known stages. A
result "covers" a stage when its rationale or findings mention the stage's
evidence. Coverage is keyword-based, so it measures whether the analyst
surfaced each stage, not how well it argued it; read the findings too.

    python3 scripts/score_triage.py docs/live-lab/*.json
"""
from __future__ import annotations

import json
import re
import sys

STAGES = {
    "discovery": r"ListUsers|ListAttachedUserPolicies|ListBuckets|GetCallerIdentity|discovery|enumerat",
    "persistence": r"CreateAccessKey|access key",
    "escalation": r"backup-admin|AdministratorAccess|AttachUserPolicy|CreateUser",
    "exfil": r"GetObject|ledger|finance|exfil",
    "evasion": r"StopLogging|DeleteTrail|disable.*(logging|trail)",
    "origin": r"203\.0\.113\.42|Boto3|python-requests|user.agent",
}


def score(result: dict) -> dict:
    v = result["verdict"]
    text = json.dumps({"rationale": v["rationale"], "findings": v["findings"]})
    techniques = set(v["mitre"]) | {t for f in v["findings"] for t in f["mitre"]}
    return {
        "model": result.get("_model", "?"),
        "disposition": v["disposition"],
        "confidence": v["confidence"],
        "stages": {s: bool(re.search(rx, text, re.I)) for s, rx in STAGES.items()},
        "techniques": sorted(techniques),
        "actions": len(v["proposed_actions"]),
        "seconds": result.get("_elapsed_s"),
    }


def main(paths: list[str]) -> None:
    print(f"{'model':38s} {'verdict':19s} stages  ATT&CK   time")
    for p in paths:
        s = score(json.load(open(p, encoding="utf-8")))
        n = sum(s["stages"].values())
        missed = [k for k, ok in s["stages"].items() if not ok]
        verdict = f"{s['disposition']} {s['confidence']:.2f}"
        line = f"{s['model'][:38]:38s} {verdict:19s} {n}/6     {len(s['techniques']):>3d}   {s['seconds']:>5}s"
        print(line + (f"   missed: {', '.join(missed)}" if missed else ""))


if __name__ == "__main__":
    import glob

    main(sys.argv[1:] or sorted(glob.glob("docs/live-lab/*.json")))
