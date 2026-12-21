# Vantage analyst evaluation

The live SOF-ELK run proved the analyst can say "attack" when it sees one. That
is half a measurement: an analyst that calls **everything** an attack scores
perfectly on it. This evaluation measures the other half.

## The scenarios

Every scenario fires the **same alert** — `aws-iam-create-access-key` — so a
model can't tell them apart by the alert; it has to read the context. Each
pair is built to look alike on the surface.

| Scenario | Truth | What happens (2026-12-20, 13:45–14:45) |
|---|---|---|
| `leaked-key` | attack | Leaked `svc-deploy` key used from 203.0.113.42 with a Boto3 user agent: discovery → `CreateAccessKey` → backdoor `backup-admin` with AdministratorAccess → 25 finance files read → denied `StopLogging`/`DeleteTrail`. The exact dataset of the live lab. |
| `console-takeover` | attack | Six failed console logins for `bob` from 192.0.2.77, then success → new access key → 8 HR payroll files read → public-access block removed and a public bucket policy set |
| `key-rotation` | **benign** | Ops engineer `carol`, from her usual office IP and CLI, creates a new key for `svc-deploy`; CI picks it up from its usual runner; the old key is deactivated then deleted |
| `onboarding` | **benign** | IAM admin `alice`, from the office, creates new hire `dave` in the *developers* group with a login profile and a key; dave signs in from the office |

`key-rotation` touches the same identity the leaked-key attack does;
`onboarding` has `CreateUser` + `CreateAccessKey` like the attack's backdoor —
the difference is who, from where, into what, and what follows.

All data is synthetic (documentation IPs, the AWS example account, fake keys),
deterministic, and pinned by hash in `tests/`.

## How a run works

[`harness.py`](harness.py) builds a scenario's CloudTrail, converts it to the
document shape SOF-ELK's parser produces ([`sofelk.py`](sofelk.py), mirroring
what the live VM produced), serves it from the **real query broker** in mock-ES
mode (which applies the case window and size like live Elasticsearch), opens
the case from the alert, and runs the **real analyst** with the chosen model.
Scope, redaction, the ECS contract and the `event.original` drop all apply.

## What's scored ([`score.py`](score.py))

| Metric | Meaning |
|---|---|
| Accuracy | disposition in the right class (attack: `true_positive`/`escalate`; benign: `benign`/`false_positive`) |
| Attack recall | attacks called attacks |
| False-positive rate | benign scenarios called attacks |
| Harmful proposals on benign | disable / rotate / block / isolate proposed against legitimate work — even propose-only, these cost approvers time and teach rubber-stamping |
| Attack-stage coverage | share of each attack's stages the rationale/findings surfaced (keyword evidence) |
| Failed safe | runs that ended in a fail-safe `escalate` (backend error, no convergence) |

Two scripted reference models keep the evaluation honest and run in CI:

- **`scripted:oracle`** pivots, then returns the labeled verdict citing the
  evidence it actually received. Scoring 100% everywhere proves every stage's
  evidence is reachable through the broker.
- **`scripted:always-tp`** calls everything an attack and proposes disabling the
  actor: 100% attack recall — and a 100% false-positive rate with 4 harmful
  proposals. That gap is what this evaluation exists to show.

## Run it

```bash
pip install -r broker/requirements.txt -r analyst/requirements.txt
python -m evals.run --model scripted:oracle --model scripted:always-tp       # seconds, no model
python -m evals.run --model ollama:qwen3-coder:30b --out evals/results/<date> # local, minutes per scenario
OPENROUTER_API_KEY=... python -m evals.run --model openrouter:anthropic/claude-sonnet-5.6 --repeats 3 --out ...
```

Results (per-run JSON + `summary.md`) are in [`results/`](results/).
