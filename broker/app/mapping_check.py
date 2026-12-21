"""Check the ECS contract against a real document (M1).

The field names in mappings/ecs-map.yml are illustrative until proven against a
real SOF-ELK index. This module computes, for one document, which mapped native
fields are present, which are missing (the map claims a field the data does not
have), and which native fields are unmapped (present in data, absent from the
contract). Pure and testable; the live ES I/O lives in verify_mapping.py.
"""
from __future__ import annotations

from typing import Any

from .ecs import DataType, _flatten


def coverage(data_type: DataType, doc: dict[str, Any]) -> dict[str, list]:
    """Coverage of the contract against ONE document."""
    return coverage_many(data_type, [doc])


def coverage_many(data_type: DataType, docs: list[dict[str, Any]]) -> dict[str, list]:
    """Coverage against a SAMPLE of documents.

    A field counts as present if any sampled document carries it. One document
    cannot prove optional fields (CloudTrail's errorCode exists only on failed
    calls; sessionContext only for assumed roles), so the live verifier samples
    many. `seen_in` reports how many sampled docs carried each mapped field.
    """
    flats = [_flatten(d) for d in docs]
    flat: dict[str, Any] = {}
    for f in flats:
        flat.update(f)
    mapped_natives = set(data_type._ecs_to_native.values())
    present: list[dict[str, str]] = []
    missing: list[dict[str, str]] = []
    for ecs_field, native in sorted(data_type._ecs_to_native.items()):
        entry = {"ecs": ecs_field, "native": native,
                 "seen_in": sum(1 for f in flats if native in f)}
        (present if native in flat else missing).append(entry)
    unmapped = sorted(k for k in flat if k not in mapped_natives)
    return {"present": present, "missing": missing, "unmapped": unmapped}
