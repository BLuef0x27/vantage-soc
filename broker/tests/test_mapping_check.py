"""Coverage logic for the ECS contract (M1), tested with the CloudTrail fixture."""
import json
from pathlib import Path

from app.ecs import EcsMap
from app.mapping_check import coverage


def _data_type():
    path = Path(__file__).parents[2] / "mappings" / "ecs-map.yml"
    return EcsMap.load(path).data_type("aws_cloudtrail")


def _sample():
    path = Path(__file__).parent / "fixtures" / "cloudtrail_sample.json"
    return json.loads(path.read_text(encoding="utf-8"))[0]


def test_present_and_missing_are_classified():
    report = coverage(_data_type(), _sample())
    present = {p["native"] for p in report["present"]}
    missing = {m["native"] for m in report["missing"]}

    assert "sourceIPAddress" in present
    assert "eventName" in present
    assert "userIdentity.userName" in present
    # a mapped field absent from the minimal sample is reported missing, not hidden
    assert "userIdentity.sessionContext.sessionIssuer.userName" in missing
    # every mapped native field lands in exactly one bucket
    assert present.isdisjoint(missing)
