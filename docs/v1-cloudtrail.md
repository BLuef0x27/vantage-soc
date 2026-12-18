# v1 walkthrough — CloudTrail, end to end

This is the scoped v1 from [DESIGN.md](../DESIGN.md) section 8: prove the three seams
on a single data type (AWS CloudTrail). It is a reference scaffold — enough to run the
flow in mock mode and to show how the live wiring fits together.

## The scenario

1. A detection fires: [`detections/cloudtrail/iam_create_access_key.yml`](../detections/cloudtrail/iam_create_access_key.yml)
   matches an `IAM CreateAccessKey` event.
2. The orchestrator opens a **case** whose scope is seeded from the rule's entities
   (the actor `user.name`, the `source.ip`) and its time window.
3. The AiSOC agent investigates by calling the broker's one tool,
   `query_evidence`, to pull the surrounding events for that IP.
4. The broker **enforces scope in code**, queries Elasticsearch with its own
   read-only credential, projects results into **ECS**, and **redacts secrets**
   before returning them to the agent.
5. Every call is appended to the **audit log**.

## The three seams, and where they live

| Seam | File |
|---|---|
| ECS field contract (ECS ⇄ SOF-ELK native) | [`mappings/ecs-map.yml`](../mappings/ecs-map.yml), [`broker/app/ecs.py`](../broker/app/ecs.py) |
| Scope enforced outside the model | [`broker/app/scope.py`](../broker/app/scope.py) |
| Deterministic redaction before the model | [`broker/app/redaction.py`](../broker/app/redaction.py) |

## Run it

**Mock mode (no Elasticsearch needed):**

```bash
cd broker
pip install -r requirements.txt
VANTAGE_MOCK=1 pytest -q        # runs the scope + redaction + end-to-end tests
```

**Live, via compose:**

```bash
cp .env.example .env
docker compose up -d            # elasticsearch + kibana + broker
curl localhost:8080/healthz

# open a case (orchestrator's job), then query as the agent would
curl -sX POST localhost:8080/cases -H 'content-type: application/json' -d '{
  "case_id":"C1",
  "entities":[{"type":"ip","value":"203.0.113.42"}],
  "window":{"start":"2026-12-18T14:00:00","end":"2026-12-18T15:00:00"},
  "indices":["aws-*"]
}'

curl -sX POST localhost:8080/query_evidence -H 'content-type: application/json' -d '{
  "case_id":"C1","data_type":"aws_cloudtrail",
  "entity":{"type":"ip","value":"203.0.113.42"},
  "window":{"start":"2026-12-18T14:00:00","end":"2026-12-18T15:00:00"}
}'
```

An out-of-scope entity, a widened time window, or an unlisted index is rejected with
`403` — in code, before any query runs.

## Security eval

The broker boundary is tested against a prompt-injection corpus — see
[security-eval.md](security-eval.md). `VANTAGE_MOCK=1 pytest -q` runs it alongside the
unit and end-to-end tests.

## Feedback loop & Kibana deep link

After triage, an analyst dispositions the case; it is recorded to institutional memory
and recalled on future alerts for the same entity:

```bash
curl -sX POST localhost:8080/verdict -H 'content-type: application/json' -d '{
  "case_id":"C1","disposition":"true_positive","note":"confirmed key abuse","analyst":"chris"
}'
curl -s "localhost:8080/memory?entity_type=ip&entity_value=203.0.113.42"
```

And a deep link jumps from the case into the raw SOF-ELK view in Kibana, pre-filtered to
the same entity and window:

```bash
curl -s "localhost:8080/cases/C1/kibana_link?data_type=aws_cloudtrail&entity_type=ip&entity_value=203.0.113.42"
```

## Not yet wired (tracked in DESIGN.md section 8)

- M1 attaching a real SOF-ELK VM / ingesting live CloudTrail.
