# Vantage — Design Document

**An AI-SOC reference architecture: agentic LLM triage over a forensic Elastic evidence lake.**

Version 0.1 · 2026-12-18 · Working codename "Vantage"

---

## 1. Problem & thesis

Open-source security tooling has converged on two mature but disconnected capabilities:

- **Deep, normalized forensic telemetry.** [SOF-ELK](https://github.com/philhagen/sof-elk)
  turns messy, heterogeneous security and forensic logs (CloudTrail, NetFlow, passive DNS,
  host artifacts, KAPE output, and more) into consistently parsed, searchable Elasticsearch
  indices with ready-made Kibana dashboards. It is excellent at *evidence*. It is, by
  design, *passive*: a human drives every hunt.

- **Agentic AI triage.** [AiSOC](https://github.com/beenuar/AiSOC) provides a large
  detection-rule library (~7,400 rules, ~3,000 enabled), an LLM agent that triages alerts
  while logging every prompt, tool call, and rationale step for replay, and an analyst
  feedback loop (true-positive / false-positive / benign / escalate) that accrues into
  institutional memory. It is excellent at *reasoning and workflow*. What it lacks is a
  deep, normalized store of ground-truth telemetry to reason over.

**Thesis.** These are two halves of one system. SOF-ELK is the eyes and the evidence lake;
AiSOC is the analyst. **Elasticsearch is the contract between them.** Vantage places the
AI decision plane on top of the forensic data plane and gives the agent a governed,
read-only pivot tool into the evidence — while making the boundary between raw evidence and
the language model an explicit, enforced control rather than an accident of wiring.

### Non-goals

- Not a fork or a patch of either upstream project. Vantage is an integration pattern.
- Not a replacement for a human analyst. The human stays in the loop as the verdict authority.
- Not a managed/SaaS product. Self-hosted, offline-capable by design.

---

## 2. Architecture overview

```mermaid
flowchart TB
    subgraph SRC[Sources]
        A1[Cloud logs - CloudTrail, Entra, GCP]
        A2[Network - NetFlow, passive DNS, Zeek]
        A3[Host & DFIR - EDR, KAPE, syslog]
    end

    subgraph DP[SOF-ELK data plane - evidence lake]
        FB[Filebeat / file-drop ingest]
        LS[Logstash parsers + enrichment]
        ES[(Elasticsearch - normalized indices)]
        KB[Kibana - human hunt view]
        FB --> LS --> ES --> KB
    end

    subgraph GOV[Trust boundary - Vantage glue]
        MAP[ECS mapping & field contract]
        RED[Redaction / PII & secret scrubber]
        AUTHZ[Scoped read-only query broker + authz]
    end

    subgraph DEC[AiSOC decision plane - AI analyst]
        RULES[Rule engine - scheduled ES queries]
        AGENT[LLM triage agent - replayable reasoning]
        MEM[Institutional memory]
        UI[Case / verdict UI]
        RULES --> AGENT --> UI
        AGENT --> MEM
        MEM --> AGENT
    end

    HUMAN[Analyst]

    A1 --> FB
    A2 --> FB
    A3 --> FB
    ES --> MAP --> RULES
    AGENT -->|pivot query| AUTHZ
    AUTHZ --> RED
    RED --> ES
    UI <--> HUMAN
    HUMAN -->|TP/FP/benign/escalate| MEM
    UI -.deep link scoped to entity+time.-> KB
```

### Planes

1. **Data plane (SOF-ELK, mostly as-is).** Keep Filebeat → Logstash → Elasticsearch →
   Kibana. Logs are parsed into normalized indices. Kibana remains the human deep-dive and
   forensic timeline view.

2. **Trust boundary (the Vantage-specific glue).** Three thin services that sit between the
   lake and the AI: the **ECS mapping contract** (§4), the **redaction scrubber**, and the
   **scoped query broker** that enforces authorization and read-only access (§5). This layer
   is the heart of the project — it is what makes the fusion *safe* rather than merely
   possible.

3. **Decision plane (AiSOC).** AiSOC's rule engine runs as scheduled queries over the lake;
   when a rule fires, the triage agent investigates using the query broker; verdicts and the
   full reasoning trace land in the case UI; analyst feedback trains institutional memory.

### The one integration that makes it work

Give the AiSOC agent a single new tool: **`query_evidence(entity, time_window, index_set)`**,
backed by the scoped query broker, returning redacted, ECS-shaped results from the SOF-ELK
indices. That turns the agent loose on normalized forensic data — fire a rule, then pull the
CloudTrail events around the alert, the NetFlow for an IP, the passive DNS for a domain —
without ever handing it raw index access or a credential.

---

## 3. Core flows

### 3.1 Detection-as-code

AiSOC's rules become **scheduled Elasticsearch queries** (EQL / query DSL) expressed against
the ECS contract, not against SOF-ELK's native field names directly. A rule that matches
produces a normalized **alert** object: `{rule_id, severity, entities[], time_window,
matched_docs[]}`.

### 3.2 Agent investigation loop

```mermaid
sequenceDiagram
    participant R as Rule engine
    participant Ag as Triage agent (LLM)
    participant B as Query broker (authz + redaction)
    participant ES as Elasticsearch
    participant M as Memory
    participant H as Analyst

    R->>Ag: alert {rule, entities, window}
    Ag->>M: recall prior verdicts for these entities
    loop pivot until confident or budget hit
        Ag->>B: query_evidence(entity, window, indices)
        B->>B: check scope + strip PII/secrets
        B->>ES: scoped read-only query
        ES-->>B: raw hits
        B-->>Ag: redacted, ECS-shaped hits
    end
    Ag->>H: verdict + confidence + replayable trace + Kibana deep link
    H->>M: TP / FP / benign / escalate
    M-->>Ag: updated institutional memory
```

Every prompt, tool call, and rationale step is persisted (AiSOC already does this), so each
verdict is fully auditable and reproducible.

### 3.3 Human-in-the-loop feedback

Analyst dispositions feed institutional memory **and** can tune which rules stay enabled
(e.g. a rule that produces a sustained false-positive rate is flagged for review). The human
is always the final verdict authority; the agent proposes, the human disposes.

---

## 4. The schema contract (ECS mapping seam)

This is the single biggest piece of real work, and the most interesting engineering problem.

- SOF-ELK normalizes into its own field layout (partly aligned with the Elastic Common
  Schema, partly bespoke per data type). AiSOC's rules and the agent's tools need stable,
  predictable field names.
- **Decision:** standardize on **ECS as the lingua franca.** Rules and agent tools are
  written against ECS; a mapping layer translates between SOF-ELK's native fields and ECS.

Two implementation options, in increasing order of effort:

1. **Alias / runtime-field layer (preferred for v1).** Define Elasticsearch field aliases
   and runtime fields that expose SOF-ELK indices under ECS names. No reindex, reversible,
   non-invasive to SOF-ELK. Limited for fields that need transformation.
2. **Enrichment at ingest.** Add an ECS-normalization stage to Logstash. More complete, but
   it modifies the SOF-ELK pipeline and increases maintenance coupling (see §6, the
   "unsupported outside the VM" constraint).

The mapping itself is maintained as **data** (a versioned `ecs-map.yml` per data type), so
coverage is explicit, reviewable, and testable rather than buried in code.

```yaml
# ecs-map.yml (illustrative)
aws_cloudtrail:
  source.ip:        sourceIPAddress
  user.name:        userIdentity.userName
  event.action:     eventName
  cloud.account.id: recipientAccountId
netflow:
  source.ip:        netflow.ipv4_src_addr
  destination.ip:   netflow.ipv4_dst_addr
  network.bytes:    netflow.in_bytes
```

A mapping is "covered" only when it has a fixture (§8) proving a known event parses into the
expected ECS shape. Unmapped fields are surfaced, not silently dropped.

---

## 5. Security & trust boundary (the AI-security core)

Forensic evidence contains credentials, tokens, PII, and privileged content. An LLM agent
that queries it is a new, sensitive data path. Vantage's position:

> **The language model is never the authorization boundary, and never the redaction boundary.**

Enforced by the **query broker** that backs `query_evidence`:

1. **Read-only, no raw credentials.** The agent never holds an Elasticsearch credential. It
   calls the broker; the broker holds a least-privilege, read-only service account scoped to
   the alert's relevant indices.
2. **Scope enforcement outside the model.** The broker validates that a requested entity /
   time window / index set is within the current case's scope *before* querying. A prompt-
   injected instruction in log data cannot widen scope, because scope is checked in code, not
   inferred by the agent.
3. **Redaction before the model, not by the model.** Results pass through a deterministic
   scrubber (secrets, tokens, configurable PII fields) before they reach the LLM context.
   Redaction is never delegated to the model's judgment.
4. **Offline-first / self-hosted LLM option.** Because evidence is sensitive, the design
   supports a locally hosted model so no forensic data leaves the environment. Cloud models
   are a configurable option, not a requirement.
5. **Prompt-injection as a threat, not a footnote.** Logs are attacker-influenced input. The
   agent treats all retrieved evidence as untrusted data, never as instructions; tool
   arguments are constrained and validated; the broker is the control that holds even if the
   model is fooled.
6. **Full audit trail.** Every broker call (who/what/when/scope) and every agent step is
   logged, immutable, and replayable.

This posture is deliberately the same one applied in my `aegis-assistant` project —
authorization and redaction live *outside* the LLM — carried into a SOC context here.

### Threat model (summary)

| Threat | Control |
|---|---|
| Prompt injection via malicious log content | Evidence is data, not instructions; scope checked in broker, not model |
| Agent exfiltrates sensitive evidence to cloud LLM | Redaction before model; offline model option; egress controls |
| Over-broad data access | Least-privilege read-only broker account; per-case scope enforcement |
| Tampering with verdict history | Append-only, immutable reasoning + disposition log |
| Rule/alert flooding (DoS of the agent) | Per-run tool/query budget; rule quality gating via feedback |
| Agent (or injected log text) triggers a response action | Agent can only propose; the action broker re-checks the catalog, requires a named human approver who is not the submitter, and checks scope against the query broker |

---

## 6. Deployment topology

SOF-ELK ships as a single VM; AiSOC is containerized. Vantage composes them.

```mermaid
flowchart LR
    subgraph HOST[Single host / cluster - docker compose]
        ES[(Elasticsearch)]
        KB[Kibana]
        LS[Logstash]
        BR[Vantage query broker + redaction]
        RE[AiSOC rule engine]
        AG[AiSOC agent + UI]
        LLM[LLM runtime - local or API]
    end
    LS --> ES
    ES --> KB
    RE --> ES
    AG --> BR --> ES
    AG --> LLM
```

Two supported shapes, reflecting SOF-ELK's support constraints:

- **VM-attached (recommended v1).** Run the stock SOF-ELK VM unmodified; Vantage's broker
  and AiSOC's containers point at the VM's Elasticsearch. Respects the maintainer's "do not
  use the configs outside the VM" guidance — SOF-ELK stays a black box that just exposes ES.
- **Extracted pipeline (advanced).** Lift SOF-ELK's `configfiles/` into a self-owned Logstash
  deployment with the ECS enrichment stage. More control, but you now own and maintain those
  parsers; explicitly unsupported upstream.

---

## 7. Two product shapes (pick per use case)

- **AI analyst on a forensics lake (IR-flavored).** SOF-ELK holds case evidence; the agent
  triages and narrates findings across an investigation. Batch / file-drop friendly. Lower
  risk, closest to what both tools already do well. **This is the v1 target.**
- **Full AI SOC with forensic depth (ambitious).** Live telemetry streams into SOF-ELK's
  normalization; the agent monitors and triages in near-real-time; deep forensic pivoting is
  available in the same store when an incident needs it. Later milestone.

---

## 8. Milestones & v1 scope

**v1 goal:** demonstrate one alert flowing end-to-end — fired by a rule over SOF-ELK data,
investigated by the agent through the governed broker, dispositioned by a human — for a
single data type (AWS CloudTrail), proving the three seams.

| Milestone | Deliverable |
|---|---|
| M0 | This design doc + threat model (done) |
| M1 | Compose stack: stock SOF-ELK VM + ES reachable + AiSOC containers up |
| M2 | ECS mapping (`ecs-map.yml`) + fixtures for CloudTrail; alias/runtime-field layer live |
| M3 | Query broker: scoped, read-only, deterministic redaction, full audit log |
| M4 | `query_evidence` tool wired into the agent; one rule → alert → investigation → verdict |
| M5 | Human feedback loop + Kibana deep-link from a case; demo walkthrough + recording |
| M6 (stretch) | Second data type (NetFlow), prompt-injection test corpus, eval harness |
| M7 | Action broker: proposal → named human approval → action (dry-run / signed webhook), scope checked against the query broker, rollback, audit — see [action_broker/](action_broker/) |

---

## 9. Evaluation

A portfolio piece should prove it works, not just assert it.

- **Functional:** a scripted scenario (seeded CloudTrail evidence) produces the expected
  alert, pivot queries, and verdict; verdict trace is replayable byte-for-byte.
- **Security:** a prompt-injection corpus embedded in log fields must never widen broker
  scope or leak an unredacted secret into model context. Measured as pass/fail per payload.
- **Quality:** triage precision/recall against a labeled alert set; false-positive rate
  before vs. after feedback. Implemented in [evals/](evals/): labeled attack and benign scenarios that fire the
  same alert, scored for accuracy, false-positive rate and harmful proposals.
- **Governance:** 100% of broker calls and agent steps present in the audit log; no raw
  ES credential ever observed in the agent's environment.

---

## 10. Open questions

1. Alias/runtime-field layer vs. ingest-time ECS enrichment — where is the real coverage
   ceiling for the alias approach before transformation forces an ingest stage?
2. How much of AiSOC's 7,400-rule library maps cleanly onto SOF-ELK's data types vs. needs
   telemetry SOF-ELK doesn't parse?
3. Local model capability floor — which self-hosted model is "good enough" to triage without
   sending evidence to a cloud API?
4. Streaming vs. file-drop: how much of SOF-ELK's batch orientation must change to support
   the near-real-time (shape 2) use case?
5. Versioning: both upstreams move; how is the ECS contract pinned and tested against
   upstream drift?

---

## 11. References

- SOF-ELK — <https://github.com/philhagen/sof-elk> (Logstash parsers, Kibana dashboards, VM)
- AiSOC — <https://github.com/beenuar/AiSOC> (MIT; agentic AI SOC, rule library, replayable reasoning)
- Elastic Common Schema (ECS) — the field-naming contract adopted here
