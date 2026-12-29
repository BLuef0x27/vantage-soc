# Vantage

[![ci](https://github.com/BLuef0x27/vantage-soc/actions/workflows/ci.yml/badge.svg)](https://github.com/BLuef0x27/vantage-soc/actions/workflows/ci.yml)

**An AI-SOC reference architecture: agentic LLM triage (AiSOC) over a forensic Elastic
evidence lake (SOF-ELK), with the evidence↔model trust boundary as a first-class control.**

<p align="center">
  <img src="docs/defense-architecture.svg" alt="Vantage governed defensive architecture: sources and the SOF-ELK evidence lake feed a scope/redaction/audit query broker; a fleet of role agents (triage, hunt, deception) reason over a dual graph; a deny-by-default action broker with signed, two-person approval gates every actuator; and a receipts chain binds evidence to finding to approval to action." width="100%">
</p>

Vantage is a design for safely fusing two open-source projects that solve opposite
halves of the same problem:

| Project | Role | What it is |
|---|---|---|
| [SOF-ELK](https://github.com/philhagen/sof-elk) (Phil Hagen / SANS) | **Data plane** — the evidence lake | A customized Elastic stack (Filebeat → Logstash → Elasticsearch → Kibana) with a large library of forensic log parsers and dashboards. Normalizes heterogeneous security/forensic logs and lets a human hunt. It has no detection or reasoning engine. |
| [AiSOC](https://github.com/beenuar/AiSOC) (beenuar, MIT) | **Decision plane** — the AI analyst | An agentic AI SOC: a ~7,400-rule detection library, an LLM agent that triages alerts and logs every prompt/tool-call/rationale step so runs are replayable, and an analyst feedback loop that feeds institutional memory. It lacks a deep, normalized telemetry store to reason over. |

**Thesis:** SOF-ELK is the eyes and the evidence; AiSOC is the analyst. Elasticsearch
is the contract between them. Put the AI analyst *on top of* the forensic lake and give
it a governed, read-only tool to pivot through that evidence — with the trust boundary
between evidence and model treated as a first-class design concern, not an afterthought.

> **Status:** Design + tested v1 scaffold (CI-green). The three seams — scope, redaction,
> ECS translation — are implemented and tested; the broker and MCP server are in; and the
> **decision plane is now implemented** — a model-agnostic AI SOC analyst ([analyst/](analyst/))
> that triages, investigates, hunts, and proposes (never executes) response actions, all
> through the broker. It has been run against a live SOF-ELK VM with local and cloud models
> (see [Live lab](#live-lab)). Proposed actions now go to an **action broker** where a named
> human approves each one before it runs (dry-run or signed webhook). "Vantage" is a working codename — rename freely.

## Architecture

SOF-ELK normalizes logs into Elasticsearch (the data plane). AiSOC's rules run as scheduled
queries over that store; when one fires, its agent investigates — but **every pivot goes
through the Vantage query broker**, which enforces the case's scope in code, redacts secrets,
and audits each call before any evidence reaches the model. The analyst dispositions the
verdict, which feeds institutional memory. Elasticsearch is the contract; the broker is the
trust boundary.

```mermaid
flowchart TB
    subgraph SRC[Sources]
        A[Cloud / network / host logs<br/>CloudTrail, NetFlow, passive DNS, EDR]
    end

    subgraph DP[SOF-ELK data plane · evidence lake]
        LS[Logstash parsers] --> ES[(Elasticsearch<br/>normalized indices)] --> KB[Kibana<br/>human hunt view]
    end

    subgraph GOV[Trust boundary · Vantage query broker]
        MAP[ECS field contract]
        SCOPE[Scope enforced in code]
        RED[Deterministic redaction]
    end

    subgraph DEC[AiSOC decision plane · AI analyst]
        RULES[Rule engine<br/>scheduled ES queries] --> AGENT[LLM triage agent<br/>replayable reasoning] --> UI[Case / verdict UI]
        MEM[Institutional memory] <--> AGENT
    end

    H[Analyst]

    A --> LS
    ES --> MAP --> RULES
    AGENT -->|query_evidence| SCOPE
    SCOPE --> RED --> ES
    UI <--> H
    H -->|TP / FP / benign / escalate| MEM
    UI -. deep link scoped to entity + time .-> KB
```

Full detail, including the agent investigation loop and threat model, is in
[DESIGN.md](DESIGN.md).

## HTTP API

Vantage is two governed FastAPI services, each with a full OpenAPI 3.1 contract
(CI-validated):

- **Query broker** (the trust boundary): [`docs/openapi-query-broker.yaml`](docs/openapi-query-broker.yaml)
  Scoped, redacted, audited evidence access; cases, verdicts, findings, the dual graph.
- **Action broker** (deny-by-default actuation): [`docs/openapi-action-broker.yaml`](docs/openapi-action-broker.yaml)
  Propose, signed human approval (Ed25519), quorum for irreversible actions, rollback.

The governed request flow, end to end:

```mermaid
sequenceDiagram
    participant AN as AiSOC analyst
    participant QB as Query broker
    participant ES as SOF-ELK (Elasticsearch)
    participant AB as Action broker
    participant HU as Human approver

    AN->>QB: POST /query_evidence (case-scoped)
    QB->>QB: enforce scope, redact, audit
    QB->>ES: scoped query
    ES-->>QB: hits
    QB-->>AN: ECS hits + audit_id
    AN->>QB: POST /verdict and /findings
    AN->>AB: POST /proposals (propose only, never executes)
    AB->>AB: deny-by-default policy check, flag out-of-scope
    HU->>AB: POST /proposals/{id}/approve (Ed25519 signed)
    Note over AB,HU: irreversible actions require a quorum (two-person rule)
    AB->>AB: execute via configured actuator (dryrun by default)
    AB-->>HU: executed (or rolled back via /rollback)
```

## Repository map

| Path | What it is |
|---|---|
| **[DESIGN.md](DESIGN.md)** | The full design: architecture + diagrams, the ECS mapping seam, the LLM trust boundary & threat model, the agent investigation loop, deployment topology, a scoped v1, an evaluation plan, and open questions. |
| [docs/v1-cloudtrail.md](docs/v1-cloudtrail.md) | v1 walkthrough — the CloudTrail flow end to end, and how to run it. |
| [docs/security-eval.md](docs/security-eval.md) | Prompt-injection corpus + the per-payload invariants proving the broker boundary holds. |
| [docs/m1-sof-elk-attach.md](docs/m1-sof-elk-attach.md) | Runbook for attaching a live SOF-ELK VM and reconciling the ECS map against real data. |
| [docs/code-mode.md](docs/code-mode.md) | Design note: whether the Code Mode MCP pattern fits Vantage, and on what security conditions. |
| [broker/](broker/) | The query broker: the governed seam the agent calls. Scope enforcement, deterministic redaction, ECS translation, audit log, tests. |
| [agent/](agent/) | Wiring `query_evidence` into the AiSOC agent: tool schema, reference client, guardrail prompt. |
| [analyst/](analyst/) | The decision plane: a model-agnostic AI SOC analyst (triage, investigation, hunting, propose-only response) that drives the four capabilities through the broker. Open ECS-aligned schema, pluggable LLM (OpenRouter/local/scripted), fully tested in mock mode. |
| [action_broker/](action_broker/) | The governed seam from proposal to action: catalog re-check, named human approval (never the submitter), case-scope check against the query broker with a noted override, expiry, rollback, dry-run or HMAC-signed webhook executor, append-only audit. Not reachable by the agent. |
| [mcp_server/](mcp_server/) | MCP server exposing the broker's agent-safe tools **and the whole analyst** (`triage`, `hunt`) to any MCP client — a thin passthrough; the broker stays the control point. |
| [mappings/ecs-map.yml](mappings/ecs-map.yml) | The ECS ⇄ SOF-ELK field contract. |
| [detections/](detections/) | Detection-as-code rules, expressed in ECS. |
| [docker-compose.yml](docker-compose.yml) | v1 topology: Elasticsearch + Kibana + broker (`ES_URL` points it at an external SOF-ELK VM). |
| [evals/](evals/) | Analyst evaluation: four labeled scenarios that fire the same alert (two attacks, two routine), an offline harness through the real broker and analyst, scoring (accuracy, false-positive rate, harmful proposals, stage coverage), and recorded results. |
| [scripts/action_demo.sh](scripts/action_demo.sh) | Self-verifying proposal → approval → action demo (runs in CI), replaying the actions Sonnet 5.6 proposed on the live case. |
| [scripts/fusion_demo.sh](scripts/fusion_demo.sh) | Self-verifying **full-fusion** run (CI): the whole blue-fusion path end to end — evidence → finding → proposal → signed human approval → executed action — then **asserts the dual graph's receipts chain** binds the approved action back through the finding to the evidence `audit_id`. Live-ready: `VANTAGE_MOCK=0 ES_URL=… VANTAGE_WINDOW=… ./scripts/fusion_demo.sh` runs the same chain against a live SOF-ELK. |
| [scripts/live_lab_demo.sh](scripts/live_lab_demo.sh) | Live-lab walkthrough (needs the M1 lab); recorded as `docs/live-lab.gif` via `docs/live-lab.tape`. |
| [scripts/score_triage.py](scripts/score_triage.py), [docs/live-lab/](docs/live-lab/) | Recorded analyst runs on the live case and the ground-truth scorer for them. |
| [scripts/gen_cloudtrail_scenario.py](scripts/gen_cloudtrail_scenario.py) | Deterministic synthetic CloudTrail (benign baseline + a full leaked-key attack chain) in native AWS format, for the live SOF-ELK demo. Safe to publish. |

**Start with [DESIGN.md](DESIGN.md)**, then [docs/v1-cloudtrail.md](docs/v1-cloudtrail.md).

## v1 scaffold status

The design is complete; the v1 scaffold makes the three seams concrete and tested
(scope, redaction, ECS translation), runnable in mock mode with no Elasticsearch:

```bash
cd broker && pip install -r requirements.txt && VANTAGE_MOCK=1 pytest -q
```

The query broker, ECS contract, detection-as-code, a prompt-injection security eval, the
AiSOC agent-tool wiring, the analyst feedback loop + Kibana deep link, and an MCP server are
all in and tested. The last step — attaching a live SOF-ELK VM — is a documented runbook
with a mapping-verification tool ([docs/m1-sof-elk-attach.md](docs/m1-sof-elk-attach.md));
it needs a VM and real logs rather than more code.

## Demo

[`scripts/demo.sh`](scripts/demo.sh) walks one CloudTrail alert through the whole flow in
mock mode (no Elasticsearch) and asserts the security invariants at each step — it runs in
CI as a self-verifying integration test:

```bash
pip install -r broker/requirements.txt
./scripts/demo.sh
```

![Vantage end-to-end demo](docs/demo.gif)

<sub>Recording regenerates deterministically with [VHS](https://github.com/charmbracelet/vhs):
`vhs docs/demo.tape` (see [docs/demo.tape](docs/demo.tape)).</sub>

```
1) orchestrator opens a case (scope seeded from the firing rule)
2) agent pivots via query_evidence        → 2 events, embedded AWS key redacted
3) an out-of-scope pivot                   → denied 403, in code
4) analyst dispositions the case           → recorded + recalled from memory
5) deep link into the raw SOF-ELK view     → scoped Kibana URL
```

## Live lab

The same flow against a **live SOF-ELK VM** (Elasticsearch 9.4.3) with a synthetic
CloudTrail attack, and the AI analyst's verdicts from a local model and two cloud models.
Runbook and results: [docs/m1-sof-elk-attach.md](docs/m1-sof-elk-attach.md).

![Vantage live lab walkthrough](docs/live-lab.gif)

## Evaluation

One live scenario proves the analyst can call an attack an attack — but an
analyst that calls *everything* an attack scores perfectly on it. [`evals/`](evals/)
measures the other half: four scenarios that all fire the **same** alert
(`aws-iam-create-access-key`) — two attacks and two benign look-alikes (a
legitimate key rotation, a routine new-hire onboarding) — run through the real
broker and the real analyst.

![False-positive rate by model](docs/eval-fp-rate.svg)

| Model | Attack recall | False-positive rate | Harmful proposals on benign |
|---|---|---|---|
| `qwen3-coder:30b` (local, CPU) | 100% | **100%** | 4 |
| `deepseek-v4.1-flash-1017` (cloud) | 100% | **50%** | 8 |
| `claude-sonnet-5.6` (cloud) | 100% | **0%** | 0 |

Every model catches the attacks; only the strongest also leaves the two
legitimate operations alone. The hard case is onboarding — a new user *plus* an
access key, structurally the same shape as the attack's backdoor-admin step.
This is the concrete argument for the [action broker](action_broker/): under an
auto-approve policy the weaker models would have disabled innocent users, so a
verdict stays a recommendation a human approves. Full method, scoring and raw
results: [evals/README.md](evals/README.md).

## Why this is interesting (for a reviewer)

Most "AI SOC" demos bolt an LLM onto raw alerts. The hard, interesting problems are the
*seams*:

1. **Schema contract** — making one project's rules fire against the other's data (ECS as lingua franca).
2. **LLM data governance** — forensic evidence contains PII/secrets; the agent must never be the authorization or redaction boundary.
3. **Replayable reasoning** — every agent decision is auditable and feeds a human-in-the-loop feedback cycle.

Vantage is a study of those seams.

## Attribution

Vantage integrates and builds on two independent open-source projects. It is not
affiliated with, endorsed by, or supported by their maintainers. SOF-ELK's maintainers
explicitly do not support use of its configuration outside the SOF-ELK VM; see
[DESIGN.md](DESIGN.md) for how that constraint is handled.

## License

MIT — see [LICENSE](LICENSE).
