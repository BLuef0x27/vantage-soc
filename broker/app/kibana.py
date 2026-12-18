"""Build a Kibana Discover deep link scoped to a case's entity and time window
(DESIGN.md sections 3 and 8).

Lets an analyst jump from an AiSOC case straight into the raw SOF-ELK forensic
view, pre-filtered to the same entity and time range the agent investigated.

The link queries the NATIVE field name (what the index actually holds); callers
pass the field already translated from ECS via the mapping contract.
"""
from __future__ import annotations

from urllib.parse import quote

# rison punctuation we keep literal; spaces and double quotes get percent-encoded.
_SAFE = "(),:'"


def discover_link(
    *,
    base_url: str,
    index_pattern: str,
    native_field: str,
    value: str,
    start: str,
    end: str,
) -> str:
    """Return a Kibana 8.x Discover URL filtered to field:value over [start, end]."""
    g = f"(time:(from:'{start}',to:'{end}'))"
    kql = f'{native_field}:"{value}"'
    a = f"(index:'{index_pattern}',query:(language:kuery,query:'{kql}'))"
    return (
        f"{base_url.rstrip('/')}/app/discover#/"
        f"?_g={quote(g, safe=_SAFE)}&_a={quote(a, safe=_SAFE)}"
    )
