"""ECS field contract (DESIGN.md section 4).

Loads mappings/ecs-map.yml and translates between ECS field names (what rules
and the agent speak) and SOF-ELK's native field names (what the indices hold).
Kept deliberately small: the mapping lives as reviewable data, not in code.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


class MappingError(KeyError):
    """A data type or ECS field is not present in the contract."""


@dataclass(frozen=True)
class DataType:
    name: str
    index: str
    timestamp: str
    _ecs_to_native: dict[str, str]
    _exact: dict[str, str] = field(default_factory=dict)

    def native(self, ecs_field: str) -> str:
        try:
            return self._ecs_to_native[ecs_field]
        except KeyError as exc:
            raise MappingError(
                f"ECS field '{ecs_field}' is not mapped for data type '{self.name}'"
            ) from exc

    def exact(self, ecs_field: str) -> str:
        """Native field to use for an exact-match (term) lookup on ``ecs_field``.

        SOF-ELK maps most strings as ``text`` with a ``.keyword`` sub-field; a
        term query against the analyzed text field silently matches nothing.
        The contract's ``exact:`` section names the keyword sub-field; fields
        without an entry (e.g. ``ip``-typed ones) are exact on their native name.
        """
        native = self.native(ecs_field)  # raises MappingError if unmapped
        return self._exact.get(ecs_field, native)

    def to_ecs(self, native_doc: dict[str, Any]) -> dict[str, Any]:
        """Project a native source document into ECS field names.

        Unmapped native keys are preserved under an ``_unmapped`` bucket so the
        broker can surface coverage gaps rather than hide them.
        """
        native_to_ecs = {v: k for k, v in self._ecs_to_native.items()}
        ecs: dict[str, Any] = {}
        unmapped: dict[str, Any] = {}
        for key, value in _flatten(native_doc).items():
            target = native_to_ecs.get(key)
            if target is None:
                unmapped[key] = value
            else:
                ecs[target] = value
        if unmapped:
            ecs["_unmapped"] = unmapped
        return ecs


class EcsMap:
    def __init__(self, data: dict[str, Any]) -> None:
        self._types: dict[str, DataType] = {}
        for name, spec in data.items():
            self._types[name] = DataType(
                name=name,
                index=spec["index"],
                timestamp=spec.get("timestamp", "@timestamp"),
                _ecs_to_native=dict(spec.get("fields", {})),
                _exact=dict(spec.get("exact", {})),
            )

    @classmethod
    def load(cls, path: str | Path) -> "EcsMap":
        with open(path, "r", encoding="utf-8") as handle:
            return cls(yaml.safe_load(handle) or {})

    def data_type(self, name: str) -> DataType:
        try:
            return self._types[name]
        except KeyError as exc:
            raise MappingError(f"unknown data type '{name}'") from exc


def _flatten(doc: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in doc.items():
        path = f"{prefix}{key}"
        if isinstance(value, dict):
            out.update(_flatten(value, prefix=f"{path}."))
        else:
            out[path] = value
    return out
