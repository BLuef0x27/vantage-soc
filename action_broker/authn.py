"""Approver authentication (DESIGN-blue-fusion.md section 6.2 / BF4).

The action broker's v1 limitation was that the approver identity was *asserted*
in the request body. BF4 replaces that with a verified identity: an approver
holds an Ed25519 private key; the broker holds their public key; an approval
carries a signature over the EXACT proposal_id and decision. The broker verifies
the signature in code - the model, and now the network caller, is never trusted
to name the approver.

Chosen over OIDC/mTLS because it keeps the broker offline-first and dependency-
light (no identity provider, no proxy to trust), verifies in a few lines, binds
a signature to one proposal + one decision (so it cannot be replayed onto a
different action), and composes into an N-of-M two-person rule later. The seam
is pluggable: an OIDC/mTLS proxy that sets a verified approver could satisfy the
same contract.

Registry source (data, not code), like the ECS map: a JSON file at
VANTAGE_APPROVER_KEYS mapping key_id -> {"name", "public_key" (hex)}. If no file
is configured (or it is empty), authN is DISABLED and the broker falls back to
the asserted-approver v1 behavior - meant only for a localhost/proxied dev run.

Replay: the signed message binds proposal_id + decision, and a proposal makes a
single state transition (pending -> decided; executed -> rolled_back), so a
captured signature can only ever re-drive the same, already-made decision, which
the status guard rejects. A nonce/freshness window is a documented follow-on.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

# decision tokens that go into the signed message
APPROVE = "approve"
REJECT = "reject"
ROLLBACK = "rollback"


class AuthnError(PermissionError):
    """An approval signature is missing, malformed, or does not verify."""


def approval_message(proposal_id: str, decision: str) -> bytes:
    """The exact bytes an approver signs. Binding proposal_id + decision means a
    signature authorizes one decision on one proposal and nothing else."""
    return f"vantage-approval|v1|{proposal_id}|{decision}".encode("utf-8")


@dataclass(frozen=True)
class Approver:
    key_id: str
    name: str
    _public: Ed25519PublicKey

    def verify(self, signature: bytes, message: bytes) -> None:
        self._public.verify(signature, message)  # raises InvalidSignature


class ApproverRegistry:
    """key_id -> Approver. Empty registry => authN disabled (asserted fallback)."""

    def __init__(self, approvers: dict[str, Approver] | None = None) -> None:
        self._by_id = approvers or {}

    @property
    def enforced(self) -> bool:
        return bool(self._by_id)

    @classmethod
    def from_env(cls) -> "ApproverRegistry":
        path = os.getenv("VANTAGE_APPROVER_KEYS", "").strip()
        if not path:
            return cls({})
        return cls.from_file(path)

    @classmethod
    def from_file(cls, path: str | Path) -> "ApproverRegistry":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: dict[str, dict]) -> "ApproverRegistry":
        out: dict[str, Approver] = {}
        for key_id, spec in data.items():
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(spec["public_key"]))
            out[key_id] = Approver(key_id=key_id, name=spec["name"], _public=pub)
        return cls(out)

    def verify(self, key_id: str, signature_hex: str, message: bytes) -> str:
        """Return the approver's name if the signature verifies, else raise."""
        if not key_id or not signature_hex:
            raise AuthnError("a signed approval (key_id + signature) is required")
        approver = self._by_id.get(key_id)
        if approver is None:
            raise AuthnError(f"unknown approver key_id '{key_id}'")
        try:
            approver.verify(bytes.fromhex(signature_hex), message)
        except (InvalidSignature, ValueError) as exc:
            raise AuthnError("approval signature does not verify") from exc
        return approver.name


# ---- helpers for key generation and signing (CLI / tests / approver side) ----


def generate_keypair() -> tuple[str, str]:
    """Return (private_hex, public_hex) for a new Ed25519 approver key."""
    from cryptography.hazmat.primitives import serialization

    priv = Ed25519PrivateKey.generate()
    priv_hex = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    ).hex()
    pub_hex = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()
    return priv_hex, pub_hex


def sign(private_hex: str, proposal_id: str, decision: str) -> str:
    """Sign an approval decision with an approver's private key (hex)."""
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_hex))
    return priv.sign(approval_message(proposal_id, decision)).hex()
