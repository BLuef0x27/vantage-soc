"""Native CloudTrail record -> the document shape SOF-ELK's parser produces.

Mirrors SOF-ELK's 6901-aws.conf (public/v20260706) as observed on the live VM
on 2026-12-21: most fields ECS-normalized, event name/source/error under
aws.cloudtrail.*, request/response/session bodies JSON-encoded into strings,
account id and principal id dropped, and the whole raw event kept in
event.original. Lets the evaluation harness run the real broker offline (mock
ES) against documents shaped exactly like live SOF-ELK's.

evals/tests pin this against the reconciled ECS contract: converted documents
must cover every mapped field the live verify_mapping run found (0 missing).
"""
from __future__ import annotations

import ipaddress
import json
from typing import Any


def _compact(value: Any) -> str | None:
    """SOF-ELK's json_encode, then its removal of null / empty encodings."""
    if value in (None, {}, []):
        return None
    return json.dumps(value, separators=(",", ":"))


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def to_sofelk(rec: dict[str, Any]) -> dict[str, Any]:
    ident = rec.get("userIdentity") or {}
    ct: dict[str, Any] = {
        "event_name": rec.get("eventName"),
        "event_source": rec.get("eventSource"),
        "event_type": rec.get("eventType"),
        "request_id": rec.get("requestID"),
        "shared_event_id": rec.get("eventID"),
        "user_identity": {
            "type": ident.get("type"),
            "arn": ident.get("arn"),
            "access_key_id": ident.get("accessKeyId"),
        },
    }
    session = _compact(ident.get("sessionContext"))
    if session:
        ct["user_identity"]["session_context"] = session
    if rec.get("errorCode"):
        ct["error_code"] = rec["errorCode"]
    if rec.get("errorMessage"):
        ct["error_message"] = rec["errorMessage"]
    flattened = {k: v for k, v in {
        "request_parameters": _compact(rec.get("requestParameters")),
        "response_elements": _compact(rec.get("responseElements")),
        "additional_eventdata": _compact(rec.get("additionalEventData")),
    }.items() if v}
    if flattened:
        ct["flattened"] = flattened

    source: dict[str, Any] = {"address": rec.get("sourceIPAddress")}
    if source["address"] and _is_ip(source["address"]):
        source["ip"] = source["address"]

    doc: dict[str, Any] = {
        "@timestamp": rec["eventTime"].replace("Z", ".000Z"),
        "labels": {"type": "aws"},
        "sof-elk": {"base_index": "aws"},
        "tags": ["filebeat", "aws_log"],
        "source": source,
        "user_agent": {"original": rec.get("userAgent")},
        "cloud": {"region": rec.get("awsRegion")},
        "aws": {"cloudtrail": ct},
        "event": {"original": json.dumps(rec)},
    }
    if ident.get("userName"):
        doc["user"] = {"name": ident["userName"]}
    return doc
