# Vantage

[![ci](https://github.com/BLuef0x27/vantage-soc/actions/workflows/ci.yml/badge.svg)](https://github.com/BLuef0x27/vantage-soc/actions/workflows/ci.yml)

**An AI-SOC reference architecture: agentic LLM triage (AiSOC) over a forensic Elastic
evidence lake (SOF-ELK), with the evidence↔model trust boundary as a first-class control.**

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

> **Status:** Design / reference architecture. This repository is the design doc and a
> v1 scope, not yet an implementation. "Vantage" is a working codename — rename freely.

## Repository map

| Path | What it is |
|---|---|
| **[DESIGN.md](DESIGN.md)** | The full design: architecture + diagrams, the ECS mapping seam, the LLM trust boundary & threat model, the agent investigation loop, deployment topology, a scoped v1, an evaluation plan, and open questions. |
| [docs/v1-cloudtrail.md](docs/v1-cloudtrail.md) | v1 walkthrough — the CloudTrail flow end to end, and how to run it. |
| [docs/security-eval.md](docs/security-eval.md) | Prompt-injection corpus + the per-payload invariants proving the broker boundary holds. |
| [broker/](broker/) | The query broker: the governed seam the agent calls. Scope enforcement, deterministic redaction, ECS translation, audit log, tests. |
| [agent/](agent/) | Wiring `query_evidence` into the AiSOC agent: tool schema, reference client, guardrail prompt. |
| [mappings/ecs-map.yml](mappings/ecs-map.yml) | The ECS ⇄ SOF-ELK field contract. |
| [detections/](detections/) | Detection-as-code rules, expressed in ECS. |
| [docker-compose.yml](docker-compose.yml) | v1 topology: Elasticsearch + Kibana + broker. |

**Start with [DESIGN.md](DESIGN.md)**, then [docs/v1-cloudtrail.md](docs/v1-cloudtrail.md).

## v1 scaffold status

The design is complete; the v1 scaffold makes the three seams concrete and tested
(scope, redaction, ECS translation), runnable in mock mode with no Elasticsearch:

```bash
cd broker && pip install -r requirements.txt && VANTAGE_MOCK=1 pytest -q
```

It is a reference implementation of the seams, not yet a live SOC — the SOF-ELK VM
attach and the AiSOC agent tool registration are tracked in [DESIGN.md](DESIGN.md) section 8.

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
