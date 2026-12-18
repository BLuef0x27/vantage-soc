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
    flat = _flatten(doc)
    mapped_natives = set(data_type._ecs_to_native.values())
    present: list[dict[str, str]] = []
    missing: list[dict[str, str]] = []
    for ecs_field, native in sorted(data_type._ecs_to_native.items()):
        entry = {"ecs": ecs_field, "native": native}
        (present if native in flat else missing).append(entry)
    unmapped = sorted(k for k in flat if k not in mapped_natives)
    return {"present": present, "missing": missing, "unmapped": unmapped}
