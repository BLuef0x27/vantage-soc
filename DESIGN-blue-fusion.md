# Vantage — Blue Fusion Addendum

**Turning the AI-SOC reference architecture into a deployable defensive-operations
platform: an autonomous blue mirror of ARTEX that keeps its receipts.**

Version 0.1 · 2026-12-27 · addendum to [`DESIGN.md`](DESIGN.md)

---

## 0. Why this document

`DESIGN.md` describes Vantage as a *triage* integration: a rule fires, one agent
investigates through the governed broker, a human dispositions. That is the decision
plane working as an analyst.

As of `v0.3.0` Vantage already does more than triage: the `analyst/` plane runs triage,
hypothesis-driven **hunts**, and **propose-only response**, and the `action_broker/`
plane carries a proposed action through approve → execute → roll-back under a human. So
the single-agent *capabilities* are largely in place.

What is still missing — and what this addendum adds — is the connective tissue that makes
them *defensive operations* rather than three separate services: **fleet coordination**
across missions (§3), and the two product features that make
[ARTEX](https://github.com/Autumn-27) legible as a product rather than a pile of scripts:

1. a **dual-graph model** (asset graph ⟷ investigation graph, joined by anchors), and
2. **findings that carry their receipts** (every verdict bound to the exact evidence
   that justifies it).

The thesis of the fusion, stated as ARTEX's tagline is for offense:

> **Autonomous defensive operations that keep their receipts.**

Nothing here forks ARTEX or AiSOC. It is the same integration-pattern discipline as the
base design, applied to the operations loop.

---

## 1. The ARTEX mirror

ARTEX is one coherent offensive product: a planner decomposes a goal into intents,
worker agents run real tools, results write back into two linked graphs, and every
autonomous action passes a gate. Vantage already owns the hardest *governance* half of
the blue equivalent — a redaction + scope trust boundary ARTEX has no counterpart to.
What is missing is ARTEX's structure and its face.

| ARTEX organ (offense) | Vantage today (shipped, `v0.3.0`) | This addendum adds |
|---|---|---|
| Planner → worker → write-back loop | `analyst/` runs triage + hunt + propose-response (`service.py`) over one case | **§3 fleet coordination across missions** |
| Worker runs a real tool, gated | `query_evidence` + `scope.py` (+ `redaction.py`) | — (done; reused as the read tool) |
| Asset graph — *what exists* | `Entity(type,value)`, flat | **§4 entity graph** |
| Exploration graph — *what was tried & why* | each pivot/verdict is a flat audit line | **§4 investigation graph** |
| Findings bound to evidence | analyst verdict + `proposed_actions` | **§5 ATT&CK + evidence_refs + graph anchors** |
| Autonomy with brakes (on actions) | `action_broker/` submit→approve→execute; approver **asserted** | **§6 approver authN + governance tiers** |
| Tasks / agents / graph / findings UI | none | **§7 receipts cockpit** |
| Audit trail | query-broker + action-broker JSONL | reused as the **source of the graphs** |

The crucial reframing: **the audit log is not just a compliance artifact — it is the raw
material of the investigation graph.** Every `audit.record(...)` line is already one
timestamped step with a case, an entity, and a result count. Replaying it reconstructs
*what the fleet did and why*, tamper-evident, after the fact. §4's spike proves exactly
this.

---

## 2. Scope of this addendum

In scope: the data model (§4), findings (§5), the operations/response posture (§6), the
fleet/dispatch model (§3), and the cockpit's shape (§7). Out of scope: changing the
evidence lake, the ECS contract, or the read-path trust boundary — all of which stand
unchanged and are the foundation this builds on.

---

## 3. Agent fleet & dispatch (the planner→worker mirror)

Triage is one mission type. Defensive *operations* means Vantage can **deploy agents**
against a defensive goal and have them coordinate under governance.

### 3.1 Missions

A **mission** is a scoped defensive goal with an owner and a budget:

```
mission {
  id, kind,                 # triage | hunt | respond | deception
  goal,                     # natural-language objective
  scope,                    # the CaseScope that already backs the broker (entities, window, indices)
  budget,                   # max agent turns, max broker queries, max wall-clock
  governance_tier,          # read-only | propose-response | execute-approved
}
```

A mission's `scope` is the **same `CaseScope`** the broker already enforces — missions
do not invent a second authorization path. The orchestrator opens the case (as it does
today via `open_case`, orchestrator-only); agents inherit that scope and can never widen
it, because scope is checked in code (§5 of the base design).

### 3.2 Roles (worker agents)

Each role is a worker with a **tool allow-list**, mirroring ARTEX's argv-prefix rules.
The first three already exist as drivable entrypoints in `analyst/service.py` — this
addendum does not reinvent them, it coordinates them:

| Role | Shipped entrypoint | Reads | May propose |
|---|---|---|---|
| **Triage** | `run_triage(case_id, alert)` | `query_evidence`, `recall_memory` | a verdict + `proposed_actions` |
| **Threat-hunter** | `run_hunt(case_id, hypothesis, …)` | `query_evidence` across a hypothesis | findings |
| **Responder** | `submit_proposals(...)` → `action_broker` | the verdict's `proposed_actions` | actions from the `response.py` catalog |
| **Deception-operator** | `analyst.deception.run_deception` (BF6) | canary/honeypot telemetry (detection-kit) | a high-fidelity finding + containment |

Every worker already runs **inside a case the orchestrator opened** and can never widen
scope — the broker enforces that in code. The planner decides *which* roles to deploy
against a mission; it never grants a role a tool outside its allow-list. The
deception-operator (BF6) is fed by the detection-kit's canaries and is **deterministic** —
a canary has no legitimate use, so interaction is compromise by design and needs no model.

### 3.3 The dispatch loop

**Implemented in `fleet/` (BF5):** `fleet.orchestrator.Orchestrator.run(mission)` opens the
case, deploys the role workers by mission kind, persists findings, gates the responder on
the governance tier, and deploys a follow-on hunt on escalation — all through the same
governed surfaces, so the run lands in the dual graph and the cockpit with no special path.

```mermaid
sequenceDiagram
    participant O as Orchestrator / planner
    participant Wk as Worker agents (roles)
    participant B as Broker (scope + redaction + audit)
    participant G as Graph store
    participant H as Approver (human)

    O->>B: open_case(scope)         %% orchestrator-only, seeds scope
    O->>Wk: dispatch(role, intent, budget)
    loop until goal proven or budget hit
        Wk->>B: query_evidence(...)  %% gated, redacted, audited
        B-->>Wk: redacted ECS hits
        Wk->>G: write-back: pivot node + anchor to entity
    end
    Wk->>G: finding {entities, technique, severity, evidence refs}
    alt mission.kind == respond
        Wk->>B: propose_action(...)  %% deny-by-default
        B->>H: action awaits approval
        H-->>B: approve / reject (authenticated)
        B->>G: action node + outcome (never executed without approval)
    end
    O->>H: verdict + replayable trace + cockpit link
```

The write-back step is new and is the whole point: **agents don't just answer, they
extend the two graphs.** That is what makes a fleet's work inspectable.

### 3.4 Knowledge isolation

Borrowed from `purple-swarm-lab`: offensive and defensive knowledge stores never mix, so
nothing here lets a blue agent "cheat" by reading attacker intent. Defensive missions
read only the evidence lake and institutional memory.

---

## 4. The dual-graph model

ARTEX's power is two graphs joined by anchors. Vantage's blue equivalent:

### 4.1 Entity graph — *what exists in the environment*

Nodes are the things the SOC reasons about; they already exist as `Entity(type, value)`
in `scope.py` and are keyed on in `memory.py`.

```
entity node   = { id: "ent:<type>:<value>", kind: "entity",
                  subtype: ip|user|account|domain|host|asset, attrs }
entity edge   = observed relation, e.g.
                user  —assumed→  role
                ip    —contacted→ domain
                user  —co-in-case→ ip      (seen together in a mission)
```

The entity graph is the *standing* picture of the environment; it persists across
missions and accretes as agents observe more.

### 4.2 Investigation graph — *what was tried, what it produced, and why*

Nodes are the steps of defensive work; they already exist, latent, as lines in
`audit.jsonl`.

```
case node     = { id: "case:<case_id>", kind: "case", attrs: indices }      # a mission/task
pivot node    = { id: "pivot:<audit_id>", kind: "pivot",
                  attrs: data_type, window, result_count, status }          # one query_evidence call
evidence node = { id: "evid:<audit_id>", kind: "evidence", attrs: count }   # the result set it produced
finding node  = { id: "finding:<case_id>", kind: "finding",
                  attrs: disposition, severity, technique, note }           # the conclusion
action node   = { id: "action:<proposal_id>", kind: "action",
                  attrs: action, status, approver, out_of_scope }           # from the action broker

case    —ran-pivot→       pivot
pivot   —produced→        evidence
case    —concluded→       finding
finding —supported-by→    evidence    # BF2 receipts: the finding's evidence_audit_ids
case    —proposed-action→ action
finding —recommends→      action
```

### 4.3 Anchors — the join that makes receipts

Anchors are cross-graph edges from an investigation node to an entity node:

```
pivot   —queried→      entity      (this step looked at this thing)
case    —scopes→       entity      (this mission was authorized for this thing)
finding —dispositions→ entity      (this conclusion is about this thing)
action  —acts-on→      entity      (this response acts on this thing)
```

An anchor from a `finding` through its `pivot`s to the `evidence` (keyed by `audit_id`)
**is the blue version of "a finding bound to the request/response that proves it."** The
`audit_id` dereferences to the exact, immutable broker call — the receipt — without
duplicating sensitive evidence into the graph.

### 4.4 Two sources, one model

The graph is buildable two ways, and they must agree:

1. **Replay** (tamper-evident reconstruction): fold the query-broker `audit.jsonl`, the
   action-broker `actions.jsonl`, `memory.jsonl`, and the first-class `findings.jsonl`
   into the model after the fact. Proves the graph *falls out of records already kept*.
   This is the BF1 spike (`broker/app/graph.py`), extended in BF2, done.
2. **Live** (future): the broker emits nodes/edges as events happen, so the cockpit
   updates in real time.

Replay is the keystone because it needs no new writes and is provable against the
existing CloudTrail fixture and tests.

---

## 5. Findings as first-class objects

The analyst returns a structured verdict (disposition, confidence, rationale) with
allow-listed `proposed_actions` and a list of ATT&CK-tagged `Finding`s. **BF2** made those
findings first-class: the engine reconciles each finding's `evidence_audit_ids` against
the evidence *actually gathered* (a fabricated citation is dropped; a finding that cites
nothing is anchored to the whole evidence set — the model is never the authority on what
evidence exists), the broker persists them append-only (`findings.jsonl`, `POST
/findings`), and the graph replays them — enriching the case's finding node with technique
+ severity and linking it `supported-by` to the exact evidence nodes that prove it. The
shape:

```
finding {
  id, case_id,
  entities[],              # anchored into the entity graph
  technique,               # MITRE ATT&CK id, reusing artex-detection-kit's mappings
  severity,
  evidence_refs[],         # audit_ids + hit ids — the receipts
  rationale,               # the agent's replayable reasoning trace
  disposition,             # true_positive | false_positive | benign | escalate
  analyst,                 # the authority who dispositioned it
}
```

`evidence_refs` is the contract that every finding is falsifiable: a reviewer can
dereference each `audit_id` to the immutable broker call and re-derive the conclusion.

---

## 6. Defensive operations & brakes (the "deploy agents" capstone)

Read-only triage is safe by construction. *Operations* means agents can change the
environment — isolate a host, disable an access key, block an IP — and that is where
ARTEX's "autonomy with brakes" gets mirrored onto blue actions.

### 6.1 The response action broker — **already shipped** (`action_broker/`)

This exists as of `v0.3.0`; the addendum describes it, it does not propose it. The
`action_broker/` service is a second governed surface, deny-by-default, modeled on the
`query_evidence` posture:

```
POST /proposals                      submit (orchestrator/analyst)  -> pending
POST /proposals/{id}/approve|reject  human decision                 -> executed|rejected
POST /proposals/{id}/rollback        human, reversible actions only -> rolled_back
```

- The agent only **proposes**, via `analyst.submit_proposals`; it never executes, and
  never holds the executor's credentials. The model is never the authorization boundary.
- Each action is validated in code against the `response.py` catalog (7 reversible-biased
  actions, entity-typed); a hallucinated action is dropped.
- The submitter can **never approve its own proposal** (`policy.check_approver`), and
  scope is **re-checked at approval time** against the query broker's `GET /cases/{id}`.
- Every submission, denial, approval, rejection, execution, failure, expiry and rollback
  is one line in the action broker's own append-only log — and **§4's graph now replays
  that log too**, so an action becomes an investigation node anchored to its target
  entity and tied back to the finding that recommended it (BF1, done).

### 6.2 Approver authN — **done (BF4): Ed25519 signed approvals**

The v1 gap — approver identity *asserted in the request body* — is closed. When an
approver registry is configured (`VANTAGE_APPROVER_KEYS`, public keys as data), an
approval must carry an **Ed25519 signature over the exact `proposal_id` + decision**
(`action_broker/authn.py`); the broker verifies it in code and takes the approver from
the **verified key**, never from a string the caller asserts. Properties:

- **Chosen over OIDC/mTLS** to stay offline-first and dependency-light — no identity
  provider, no proxy to trust — while giving a provable, bound identity. The seam is
  pluggable: an OIDC/mTLS proxy that sets a verified approver could satisfy it later.
- A signature authorizes **exactly one proposal and one decision**, so it cannot be
  replayed onto another action; a proposal's single state transition blocks reuse of a
  signature for a decision already made.
- The submitter-≠-approver separation is now **cryptographic** (the resolved key name is
  checked against the submitter), and every approval/denial is audited
  (`proposal.approved` / `approval.denied_authn`).
- With **no** registry the broker falls back to the asserted v1 behavior (localhost /
  proxied only). `scripts/approver.py` generates keys and signs decisions.
- **Two-person rule (BF4.1, done):** an irreversible action (e.g. `isolate_host`)
  requires a **quorum of distinct approvers** (`VANTAGE_IRREVERSIBLE_QUORUM`, default 2)
  before it executes — each a distinct verified identity, none the submitter. The first
  approval is recorded and the action stays pending until the quorum is met; the cockpit
  shows the `N/M approvals` progress.

This closes the loop: a fleet can be *deployed* against a `respond` mission and will do
real defensive work, but no irreversible action happens without a verified human
releasing it over the evidence.

### 6.3 Governance tiers

| Tier | Agents may | Human role |
|---|---|---|
| `read-only` | query evidence, write findings | dispositions verdicts |
| `propose-response` | + propose actions | approves/rejects each action |
| `execute-approved` | + execute **approved** actions | pre-authorizes the allow-list; approves each |

Default tier is `read-only`. Raising a mission's tier is an orchestrator action, audited,
never a decision the agent can make for itself. This maps onto the shipped broker's
`auto_approve` policy, which **ships empty** — so today every action waits for a human,
i.e. `execute-approved` collapses into `propose-response` until approver authN (§6.2)
makes an auto-approve entry safe to trust.

---

## 7. The receipts cockpit

A thin, **read-only** UI over the broker's HTTP API and the graph store — the face ARTEX
has. **Shipped in BF3** as `cockpit/`: three static files (no build step, no CDN,
offline-first) the broker serves at `/cockpit/`, same-origin with the read endpoints.
Panels map onto ARTEX's:

| ARTEX panel | Vantage cockpit panel | Backed by |
|---|---|---|
| graph | dual-graph viewer (entity ⟷ investigation, anchors highlighted) | `GET /graph` |
| assets | entity table | entity subgraph |
| tasks | missions / cases | `CASES` + case nodes |
| findings | findings with drill-down to receipts | finding nodes + `evidence_refs` |
| agents | mission dispatch + per-agent trace | reasoning trace (AiSOC already logs it) |
| logs / traffic | the audit trail / evidence hits | `audit.jsonl` |
| llm | model & eval view | ties into the existing model-comparison/eval work |
| sessions | mission history | case nodes over time |

The cockpit never holds a credential and never calls Elasticsearch; it reads the same
governed surfaces the agents do. It is a *view* of the graphs, not a second source of
truth.

---

## 8. Milestones (this addendum)

| Milestone | Deliverable | State |
|---|---|---|
| BF0 | This addendum + the ARTEX mirror & threat-model deltas | **done** |
| BF1 | **Graph spike** — `graph.py` replays the query-broker audit, **the action-broker audit**, and memory into the two graphs with anchors; `GET /graph*` endpoints; tests over the CloudTrail flow + the proposal→approve→execute trail | **done** |
| BF2 | Findings first-class: trustworthy `evidence_audit_ids` (reconciled against gathered evidence), persisted (`findings.jsonl`, `POST /findings`), replayed into the graph with ATT&CK + severity + `supported-by` receipts | **done** |
| BF3 | Read-only cockpit (`cockpit/`): static, dependency-free UI served by the broker at `/cockpit/`; missions list, per-mission findings+receipts+ATT&CK, investigation/response flow, assets view | **done** |
| BF4 | **Approver authN** — Ed25519 signed approvals (`authn.py`, `VANTAGE_APPROVER_KEYS`, `scripts/approver.py`): identity from a verified key, bound to one proposal+decision, submitter separation cryptographic | **done** |
| BF4.1 | Two-person rule: irreversible actions need a quorum of distinct approvers (`VANTAGE_IRREVERSIBLE_QUORUM`, default 2); cockpit shows `N/M` progress | **done** |
| BF5 | Fleet coordination (`fleet/`): an orchestrator opens the case and deploys role workers by mission kind; governance tier gates the responder; an escalation deploys a follow-on hunt in-scope; results write back through the governed surfaces into the graph | **done** |
| BF6 | Deception-operator (`analyst/deception.py`): a `deception` mission kind for canary interactions — deterministic (no model), high-fidelity finding with receipts + catalog containment, tier-gated; ties in `artex-detection-kit` canaries | **done** |
| BF7 | Fleet over MCP (read-only): a `run_mission` MCP tool (`fleet/mcp_entry.py`) so another agent can launch investigative missions — clamped to `read-only`, so it never reaches the response path; CI asserts the clamp | **done** |
| BF8 | Live SOF-ELK fleet run: the whole stack against real evidence, not fixtures — validation, no new trust surface | planned (§8.1) |

BF1 is intentionally first and smallest: it earns the "two graphs, one audit trail"
headline from data Vantage *already* produces, with no new write path and no new trust
surface.

### 8.1 Planned (optional)

Neither is required — the goal ("deploy agents for defensive ops that keep their receipts")
is met by BF1–BF6. These extend reach and prove the stack on live data.

**BF7 — Fleet over MCP (read-only).** Expose `fleet.orchestrator.Orchestrator.run` as an
MCP tool (`run_mission`), alongside the existing `query_evidence` / `recall_memory` /
`triage` / `hunt`, so another agent (AiSOC, Claude, Cursor, Continue) can launch a mission.
The hard constraint is the one the MCP surface already enforces: it carries **no action
tools** (CI asserts nothing matching approve / execute / rollback / action / proposal). So
`run_mission` over MCP is **clamped to `governance_tier: read-only`** — it may open a case
and deploy the triage / hunt / deception workers and write findings, but the responder is
always withheld; a mission that asks for `propose-response` is downgraded and the downgrade
is recorded in the result. Response stays a human-initiated, non-MCP path. **Done (BF7):** the clamp lives in
`fleet/mcp_entry.run_mission` (overrides the tier to `read-only`, records the downgrade in
the result's `mcp_governance`, and asserts no proposals are relayed); `mcp_server/` exposes
it as the `run_mission` tool; CI asserts both that the MCP surface still has no action
tools and that a `propose-response` request is clamped with no proposals produced. No change
to the orchestrator, the broker, or the action broker.

**BF8 — Live SOF-ELK fleet run.** Prove the whole stack on real evidence instead of
fixtures. Bring up the stock SOF-ELK VM (runbook: `docs/m1-sof-elk-attach.md`), point the
query broker's read-only account at its Elasticsearch, seed CloudTrail, fire a rule, and run
a mission through the fleet against **live** ES. *Done when:* the mission's pivots, its
findings (carrying real `audit_id` receipts), its proposed response, and the dual
graph / cockpit all reflect live data, and every governance seam — scope and redaction in
the query broker, Ed25519 approver authN and the two-person rule in the action broker —
holds end-to-end on real evidence. This is a validation / operational milestone with no new
trust surface; it closes the loop from BF1's mock replay to a live, inspectable run. The lab
is GPU-poor and CPU-only, so a local model is the floor and a cloud model the thorough path
(the measured trade-off already recorded in the eval work).

---

## 9. Threat-model deltas

The base design's threat model (§5) stands. Operations add actuators, so it gains rows:

| Threat | Control |
|---|---|
| Agent proposes a harmful/irreversible action (coerced by injected log content) | Deny-by-default action broker; allow-list per tier checked in code; **human approval required to execute** |
| Approval forged or replayed | Approver identity is a **verified Ed25519 signature** (BF4), not an asserted string; the signature binds one `proposal_id` + decision and a proposal transitions once, so it cannot be replayed; approvals and auth denials are audited |
| Graph becomes a second, divergent source of truth | Graph is *derived* from the audit log (replay); live writes carry the same `audit_id`; replay and live must agree |
| Fleet amplifies blast radius (many agents, more actions) | Per-mission budget (turns/queries/wall-clock); governance tier caps capability; scope is one `CaseScope` shared by all workers |
| Cross-team knowledge leakage into a blue agent | Defensive missions read only evidence lake + institutional memory; no attacker-intent store (from `purple-swarm-lab`) |

---

## 10. Relationship to the other blue projects

This addendum deliberately makes Vantage the **spine** that the sibling projects feed:

- **`artex-detection-kit`** supplies detections (→ rules/alerts that open missions),
  ATT&CK mappings (→ finding `technique`), and canary/honeypot telemetry (→ the
  deception-operator role).
- **`purple-swarm-lab`** supplies the deny-by-default gate pattern (§6) and the
  ATT&CK coverage-scoring idea (a future cockpit metric), plus the containment and
  knowledge-isolation discipline.
- **Vantage** supplies what neither had: the governed evidence trust boundary, the
  two-graph receipts model, and the deployable fleet.
