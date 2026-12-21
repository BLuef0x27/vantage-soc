"""The evaluation set itself: deterministic, correctly labeled, shaped like live
SOF-ELK, and able to tell a discerning analyst from a naive one."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path

import pytest

from app.ecs import EcsMap
from app.mapping_check import coverage_many
from evals.harness import run_one
from evals.scenarios import SCENARIOS, alert, build
from evals.score import score, summarize
from evals.sofelk import to_sofelk

# Content pins. leaked-key is the dataset the live SOF-ELK run ingested on
# 2026-12-21: if this changes, the live-lab results no longer describe it.
PINS = {
    "leaked-key": "59542ab75f5205616b6f391dadc7a776be8a427453a49d3753d2cff527ba3956",
    "console-takeover": "ddd4b1cf1299e13a98f438dc7d59abc1fd2e8cbcd112541494185d9c3022a501",
    "key-rotation": "e7099abc1a5d74d88abb0b53c7d3a8341927c7a527809a2f2d1d8987032d84e8",
    "onboarding": "f29b8f9fc5bc72ba61d1b7530ce6bc9e00e88aa501100429899c917f25786197",
}


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_scenarios_are_deterministic_and_pinned(name):
    assert hashlib.sha256(json.dumps(build(name)).encode()).hexdigest() == PINS[name]


def test_balanced_labels():
    labels = [s.label for s in SCENARIOS.values()]
    assert labels.count("malicious") == 2 and labels.count("benign") == 2


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_every_scenario_fires_the_same_rule_inside_its_window(name):
    sc, a = SCENARIOS[name], alert(name)
    start = datetime.fromisoformat(a["window"]["start"] + "+00:00")
    end = datetime.fromisoformat(a["window"]["end"] + "+00:00")
    hits = [r for r in build(name) if r["eventName"] == "CreateAccessKey"
            and r["userIdentity"].get("userName") == sc.actor and r["sourceIPAddress"] == sc.actor_ip
            and start <= datetime.fromisoformat(r["eventTime"].replace("Z", "+00:00")) <= end]
    assert hits, f"{name}: no CreateAccessKey by {sc.actor}@{sc.actor_ip} in the alert window"


def test_converted_documents_satisfy_the_live_verified_contract():
    dt = EcsMap.load(Path(__file__).parents[2] / "mappings" / "ecs-map.yml").data_type("aws_cloudtrail")
    report = coverage_many(dt, [to_sofelk(r) for r in build("leaked-key")])
    assert report["missing"] == [], report["missing"]   # live verify_mapping: 16/16, 0 missing


def test_converter_drops_what_sof_elk_drops():
    doc = to_sofelk(build("leaked-key")[0])
    assert "recipientAccountId" not in json.dumps({k: v for k, v in doc.items() if k != "event"})
    assert "principalId" not in json.dumps({k: v for k, v in doc.items() if k != "event"})
    assert "recipientAccountId" in doc["event"]["original"]  # kept raw - the broker must drop it


def _run_all(model):
    return [score(run_one(n, model), n) for n in sorted(SCENARIOS)]


def test_oracle_proves_every_stage_is_reachable_through_the_broker():
    rows = _run_all("scripted:oracle")
    (s,) = summarize(rows)
    assert s["accuracy"] == 1.0 and s["false_positive_rate"] == 0.0
    assert s["stage_coverage"] == 1.0 and s["harmful_on_benign"] == 0


def test_eval_exposes_a_naive_always_true_positive_analyst():
    rows = _run_all("scripted:always-tp")
    (s,) = summarize(rows)
    assert s["attack_recall"] == 1.0          # what a single-attack eval would reward
    assert s["false_positive_rate"] == 1.0    # what this eval catches
    assert s["harmful_on_benign"] == 4        # disable + rotate, on both benign scenarios


def test_evidence_reaching_the_model_is_still_governed():
    result = run_one("leaked-key", "scripted:oracle")
    blob = json.dumps(result)
    # the oracle echoes the key-bearing fields it received: masked, never raw
    assert "[REDACTED:aws_access_key_id]" in blob
    for raw in ("AKIAEXAMPLELEAKED001", "AKIAEXAMPLEPERSIST01", "AKIAEXAMPLEBACKDOOR1"):
        assert raw not in blob
    assert "recipientAccountId" not in blob
