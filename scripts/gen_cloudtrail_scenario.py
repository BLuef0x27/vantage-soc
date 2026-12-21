#!/usr/bin/env python3
"""Generate a synthetic AWS CloudTrail dataset for the Vantage live demo / evals.

Output is native CloudTrail format ({"Records": [...]}, gzipped, AWS file naming),
so it goes through SOF-ELK's own converter exactly like real logs:

    python3 scripts/gen_cloudtrail_scenario.py --out /tmp/ct                  # leaked-key
    python3 scripts/gen_cloudtrail_scenario.py --out /tmp/ct --scenario onboarding
    # copy to the SOF-ELK VM, then:
    aws-cloudtrail2sof-elk.py -r /path/to/ct -o /logstash/aws/

Scenarios, ground truth and the shared benign baseline live in evals/scenarios.py.
The default (leaked-key, seed 1337, 2026-12-20) is byte-for-byte the dataset the
live SOF-ELK run ingested. Everything is synthetic and safe to publish.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from evals.scenarios import SCENARIOS, build, write_cloudtrail  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", required=True, help="output directory")
    ap.add_argument("--scenario", default="leaked-key", choices=sorted(SCENARIOS))
    ap.add_argument("--date", default="2026-12-20", help="scenario day, YYYY-MM-DD (UTC)")
    ap.add_argument("--seed", type=int, default=1337)
    args = ap.parse_args()

    records = build(args.scenario, args.date, args.seed)
    files = write_cloudtrail(records, Path(args.out))
    print(f"wrote {len(records)} records in {files} files to {args.out}")


if __name__ == "__main__":
    main()
