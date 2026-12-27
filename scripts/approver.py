#!/usr/bin/env python3
"""Approver key tool for the action broker's signed-approval authN (BF4).

Run from the repo root so `action_broker` is importable:

  # 1. Generate an approver keypair and a registry entry for the broker:
  python scripts/approver.py keygen --name soc-analyst-1 --key-id k1
  #    -> prints the PRIVATE key (keep it with the approver) and a JSON snippet
  #       for VANTAGE_APPROVER_KEYS (holds only the PUBLIC key).

  # 2. The approver signs a specific decision on a specific proposal:
  python scripts/approver.py sign --private <hex> --proposal <id> --decision approve
  #    -> prints the signature; POST it with key_id to /proposals/<id>/approve.

The broker verifies the signature against the registered public key; identity
comes from the key, never from an asserted string.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from action_broker import authn  # noqa: E402


def _keygen(args: argparse.Namespace) -> None:
    private_hex, public_hex = authn.generate_keypair()
    entry = {args.key_id: {"name": args.name, "public_key": public_hex}}
    print("# PRIVATE key (give to the approver; the broker never sees it):")
    print(private_hex)
    print("\n# Registry entry for VANTAGE_APPROVER_KEYS (public only):")
    print(json.dumps(entry, indent=2))


def _sign(args: argparse.Namespace) -> None:
    if args.decision not in (authn.APPROVE, authn.REJECT, authn.ROLLBACK):
        raise SystemExit(f"decision must be one of {authn.APPROVE}|{authn.REJECT}|{authn.ROLLBACK}")
    print(authn.sign(args.private, args.proposal, args.decision))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    kg = sub.add_parser("keygen", help="generate an approver keypair + registry entry")
    kg.add_argument("--name", required=True, help="human-readable approver name")
    kg.add_argument("--key-id", required=True, help="stable id for this key in the registry")
    kg.set_defaults(func=_keygen)

    sg = sub.add_parser("sign", help="sign a decision on a proposal")
    sg.add_argument("--private", required=True, help="approver private key (hex)")
    sg.add_argument("--proposal", required=True, help="proposal id being decided")
    sg.add_argument("--decision", required=True, help="approve | reject | rollback")
    sg.set_defaults(func=_sign)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
