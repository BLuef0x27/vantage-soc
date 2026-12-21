"""CLI: run the evaluation and write results.

    python -m evals.run --model scripted:oracle --model scripted:always-tp
    python -m evals.run --model ollama:qwen3-coder:30b --out evals/results/2026-12-21
    OPENROUTER_API_KEY=... python -m evals.run --model openrouter:anthropic/claude-sonnet-5.6 --repeats 3

Writes one JSON per run plus summary.json and summary.md to --out (if given),
and prints the summary table. Exits non-zero only on harness errors; model
quality is reported, not asserted (CI asserts the scripted baselines instead).
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .harness import run_one
from .scenarios import SCENARIOS
from .score import render, score, summarize


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Evaluate the Vantage analyst on labeled scenarios")
    ap.add_argument("--model", action="append", required=True,
                    help="scripted:oracle | scripted:always-tp | ollama:<m> | openrouter:<m> (repeatable)")
    ap.add_argument("--scenario", action="append", choices=sorted(SCENARIOS),
                    help="default: all scenarios")
    ap.add_argument("--repeats", type=int, default=1)
    ap.add_argument("--max-pivots", type=int, default=3)
    ap.add_argument("--out", help="directory for per-run JSON + summary")
    args = ap.parse_args(argv)

    scenarios = args.scenario or list(SCENARIOS)
    out = Path(args.out) if args.out else None
    if out:
        out.mkdir(parents=True, exist_ok=True)

    rows = []
    for model in args.model:
        for sc in scenarios:
            for k in range(1, args.repeats + 1):
                result = run_one(sc, model, max_pivots=args.max_pivots, run_id=f"r{k}")
                row = score(result, sc)
                rows.append(row)
                verdict = f"{row['disposition']} {row['confidence']:.2f}"
                print(f"{model:40s} {sc:17s} r{k}: {verdict:20s} "
                      f"{'correct' if row['correct'] else 'WRONG'}  {row['seconds']}s", flush=True)
                if out:
                    slug = model.replace(":", "_").replace("/", "_")
                    (out / f"{sc}__{slug}__r{k}.json").write_text(json.dumps(result, indent=2) + "\n")

    summary = summarize(rows)
    table = render(summary, rows)
    print("\n" + table)
    if out:
        (out / "summary.json").write_text(json.dumps({"summary": summary, "runs": rows}, indent=2) + "\n")
        (out / "summary.md").write_text(table + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
