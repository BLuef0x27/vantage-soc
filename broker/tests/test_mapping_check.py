"""The ECS contract as reconciled against live SOF-ELK (M1), locked in by fixture.

The fixture is in the exact document shape SOF-ELK's CloudTrail parser
(6901-aws.conf) produced on the live VM, so these tests pin the contract that
`verify_mapping` proved: if SOF-ELK's parser output drifts, this fails in CI.
"""
import json
from pathlib import Path

import pytest

from app.ecs import EcsMap, MappingError
from app.es_client import _build_query
from app.mapping_check import coverage, coverage_many
from app.scope import Entity, TimeWindow


def _data_type():
    path = Path(__file__).parents[2] / "mappings" / "ecs-map.yml"
    return EcsMap.load(path).data_type("aws_cloudtrail")


def _samples():
    path = Path(__file__).parent / "fixtures" / "cloudtrail_sample.json"
    return json.loads(path.read_text(encoding="utf-8"))


def test_reconciled_core_fields_are_present():
    report = coverage(_data_type(), _samples()[0])
    present = {p["native"] for p in report["present"]}
    for native in ("source.ip", "user.name", "aws.cloudtrail.event_name",
                   "aws.cloudtrail.event_source", "user_agent.original", "cloud.region"):
        assert native in present, native


def test_optional_field_absent_from_one_doc_is_reported_missing_not_hidden():
    # errorCode exists only on failed calls: a single successful doc lacks it
    report = coverage(_data_type(), _samples()[0])
    missing = {m["native"] for m in report["missing"]}
    present = {p["native"] for p in report["present"]}
    assert "aws.cloudtrail.error_code" in missing
    assert present.isdisjoint(missing)


def test_sampling_many_docs_resolves_optional_fields():
    docs = _samples() + [{"aws": {"cloudtrail": {"error_code": "AccessDenied"}}}]
    report = coverage_many(_data_type(), docs)
    by_native = {p["native"]: p for p in report["present"]}
    assert "aws.cloudtrail.error_code" in by_native
    assert by_native["aws.cloudtrail.error_code"]["seen_in"] == 1
    assert by_native["source.ip"]["seen_in"] == 3


def test_fields_sof_elk_drops_are_not_offered():
    # SOF-ELK's parser discards recipientAccountId / principalId
    dt = _data_type()
    with pytest.raises(MappingError):
        dt.native("cloud.account.id")
    with pytest.raises(MappingError):
        dt.native("user.id")


def test_term_queries_use_the_keyword_subfield_for_text_fields():
    dt = _data_type()
    from datetime import datetime

    window = TimeWindow(datetime.fromisoformat("2026-12-20T14:00:00"),
                        datetime.fromisoformat("2026-12-20T15:00:00"))
    user_q = _build_query(dt, Entity("user", "svc-deploy"), window)
    term = user_q["bool"]["filter"][0]["term"]
    assert term == {"user.name.keyword": "svc-deploy"}  # not the analyzed text field

    ip_q = _build_query(dt, Entity("ip", "203.0.113.42"), window)
    assert ip_q["bool"]["filter"][0]["term"] == {"source.ip": "203.0.113.42"}  # ip type: as-is
