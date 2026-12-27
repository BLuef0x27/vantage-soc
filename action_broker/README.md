# Vantage action broker

The governed seam between **an AI-proposed response action** and **an action
that actually runs**. The analyst only ever proposes; this service is the only
place a proposal can become an action, and it is built like the query broker:
the model is never the authority, every rule is checked in code, and every
decision is audited.

```
analyst verdict ──submit──► pending ──human approves──► executed ──► rolled_back
                    │          ├──human rejects──► rejected            (reversible only)
                    │          └──TTL──► expired
                    └──► denied_policy (not in catalog / wrong target type)
```

## Rules it enforces

| Rule | Where | Why |
|---|---|---|
| Action must be in the response catalog and valid for the target's entity type | at submit **and** at approval | A hallucinated or injected action can never run; a catalog change applies to pending proposals too |
| Every action needs a **named human approver** | approval | Chosen posture (2026-12-21). Auto-approval exists (`VANTAGE_AUTO_APPROVE`) but ships **empty**, and only honors reversible catalog actions on in-scope targets |
| The submitter can't approve its own proposal (`vantage-analyst` can't approve) | approval, rollback | The analyst can propose, never authorize |
| Target must be **in the case scope**, else an explicit `acknowledge_out_of_scope` **plus a note** | approval | Scope comes from the query broker (the single scope authority), fetched at submit and **re-checked at approval** — never taken from the proposal |
| Pending proposals expire (`VANTAGE_PROPOSAL_TTL_S`, default 24 h) | any access | A stale recommendation can't be approved later out of context |
| Duplicate (case, action, target) proposals collapse | submit | Re-running triage doesn't pile up the same action |
| Executor failure is recorded as `failed` | execution | Nothing is ever assumed to have run |
| Only reversible actions can be rolled back; `isolate_host` can't | rollback | Matches the catalog's reversibility metadata |
| Append-only audit of every step (`VANTAGE_ACTION_AUDIT_LOG`) | everywhere | Kept apart from the query broker's data-access log |

The agent has **no route here**: the MCP server wraps only the evidence tools
and the analyst (`query_evidence`, `recall_memory`, `triage`, `hunt`). CI asserts
that no approve/execute/rollback/action tool is ever exposed over MCP.

## Executors

- **`dryrun`** (default): no side effects; records exactly what *would* happen
  (`"would": "disable principal svc-deploy: deactivate its access keys and attach an explicit deny-all policy"`).
- **`webhook`**: hands the approved action to any SOAR / ticketing / automation
  endpoint, which holds the real credentials. This is the interoperability
  seam. Each request is JSON with `x-vantage-event`
  (`vantage.action.execute` | `vantage.action.rollback`) and an HMAC signature
  over the exact body:

  ```python
  # receiver side: verify before acting
  import hashlib, hmac
  expected = "sha256=" + hmac.new(SECRET, request_body_bytes, hashlib.sha256).hexdigest()
  if not hmac.compare_digest(expected, request.headers["x-vantage-signature"]):
      reject()
  ```

  A non-2xx answer, timeout or refused connection marks the action `failed`.

## API

| Method | Path | Who | Body |
|---|---|---|---|
| `POST` | `/proposals` | orchestrator / analyst | `{case_id, submitted_by, source, actions:[{action, target:{type,value}, reason}]}` |
| `GET` | `/proposals?case_id=&status=` | approvers | |
| `GET` | `/proposals/{id}` | approvers | |
| `POST` | `/proposals/{id}/approve` | **human** | `{approver, note, acknowledge_out_of_scope}` |
| `POST` | `/proposals/{id}/reject` | human | `{approver, note}` |
| `POST` | `/proposals/{id}/rollback` | human | `{approver, note}` |

From the analyst side, `analyst.service.submit_proposals(case_id=..., result=...)`
turns a triage result's proposed actions into pending proposals.

## Configuration

| Variable | Default | |
|---|---|---|
| `VANTAGE_QUERY_BROKER_URL` | `http://broker:8080` | scope authority |
| `VANTAGE_EXECUTOR` | `dryrun` | `dryrun` \| `webhook` |
| `VANTAGE_ACTION_WEBHOOK_URL`, `VANTAGE_ACTION_WEBHOOK_SECRET` | — | both required for `webhook` (startup fails otherwise) |
| `VANTAGE_AUTO_APPROVE` | empty | comma list; only reversible catalog actions are honored |
| `VANTAGE_PROPOSAL_TTL_S` | `86400` | |
| `VANTAGE_ACTION_AUDIT_LOG` | `/var/log/vantage/actions.jsonl` | |

## Run

```bash
pip install -r action_broker/requirements.txt
python -m uvicorn action_broker.main:app --host 127.0.0.1 --port 8081   # from the repo root
./scripts/action_demo.sh   # self-verifying end-to-end demo (query broker + action broker, dry-run)
```

## Known limitations (v1)

- **Approver identity:** signed approvals (BF4) close the original v1 gap. Set
  `VANTAGE_APPROVER_KEYS` to a registry of approver public keys and every
  approval must carry an Ed25519 signature over the exact proposal_id + decision;
  identity comes from the verified key, not the request body, and a signature
  cannot be replayed onto another proposal or decision. Generate keys and sign
  with `scripts/approver.py`. With **no** registry the broker falls back to the
  asserted-approver behavior, which is safe only on `127.0.0.1` or behind an
  authenticating proxy.
- Proposals live in memory (like the query broker's cases); a restart drops
  pending ones. The audit log is durable.
- No two-person rule yet for irreversible actions (`isolate_host`); one
  approver suffices.
