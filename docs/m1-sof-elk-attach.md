# M1 — attach a live SOF-ELK VM

Goal: replace mock mode with a real SOF-ELK Elasticsearch, ingest real AWS CloudTrail,
and run the demo flow against live forensic data. This is the "VM-attached" shape from
[DESIGN.md](../DESIGN.md) section 6: SOF-ELK stays a black box that only exposes Elasticsearch;
the broker and AiSOC point at it. That respects SOF-ELK's "not supported outside the VM"
stance — we do not lift its Logstash config.

> This is a runbook, not an automated step — it needs a VM and real logs. Everything the
> code side needs is already in place; the work is wiring and **reconciling the ECS map
> against real field names** (the one gotcha that bites every integration).

## 1. Stand up SOF-ELK

- Download and import the SOF-ELK VM (OVA) per its README; give it enough RAM for the
  Elastic stack. Boot it; note its IP.
- Its Elasticsearch listens on `:9200`, Kibana on `:5601`.

## 2. Ingest CloudTrail

- Copy CloudTrail JSON (`*.json` or `*.json.gz`) into the VM's `/logstash/aws/` directory.
  SOF-ELK's bundled Logstash parses it — no custom pipeline from us.
- In Kibana → Discover, confirm events appear. Note the **index / data view** name SOF-ELK
  used (varies by version). Find it with:

  ```bash
  curl -s "http://<vm-ip>:9200/_cat/indices?v" | grep -i aws
  ```

## 3. Reconcile the ECS contract (do not skip)

`mappings/ecs-map.yml` ships with an illustrative `index: "aws-*"` and illustrative native
field names. Real SOF-ELK may use a different index and may already ECS-normalize some
fields. Verify against one real document:

```bash
cd broker
pip install -r requirements.txt
python -m app.verify_mapping --data-type aws_cloudtrail \
    --es-url "http://<vm-ip>:9200" --es-api-key "$ES_API_KEY"
```

It prints `present` / `missing` / `unmapped` fields and exits non-zero if the map claims a
field the data lacks. For each `missing`, fix the native name in `ecs-map.yml`; review
`unmapped` for fields worth adding. Then update `index:` to the real index/pattern, capture
a sanitized real document as a new fixture under `broker/tests/fixtures/`, and let
`test_mapping_check.py` lock the contract in CI.

## 4. Create a least-privilege read-only key

The broker's credential must be read-only and scoped to the SOF-ELK indices only
(DESIGN.md section 5). In Kibana Dev Tools:

```jsonc
POST /_security/api_key
{
  "name": "vantage-broker-ro",
  "role_descriptors": {
    "vantage_ro": {
      "indices": [
        { "names": ["aws-*"], "privileges": ["read", "view_index_metadata"] }
      ]
    }
  }
}
```

Use the returned `encoded` value as `ES_API_KEY`. The agent never sees it — only the broker does.

## 5. Point the broker at live data

```bash
cp .env.example .env     # at the repo root
# then set, in .env:
#   VANTAGE_MOCK=0
#   ES_API_KEY=<the encoded key from step 4>
#   VANTAGE_KIBANA_INDEX=<the Kibana data-view id, for deep links>
```

Set the broker's `ES_URL` to the VM (in `docker-compose.yml` it defaults to the bundled
`elasticsearch` service; for a real VM, point it at `http://<vm-ip>:9200`). Bring it up and
confirm:

```bash
docker compose up -d broker
curl -s localhost:8080/healthz
```

## 6. Run the flow against live data

Open a case for a real entity/time window seen in your CloudTrail, then query as the agent
would (see [v1-cloudtrail.md](v1-cloudtrail.md) for the exact calls). Confirm:

- `query_evidence` returns real events, ECS-shaped, with any secrets redacted;
- an out-of-scope entity is still denied `403`;
- `kibana_link` opens the matching events in the VM's Kibana.

## Definition of done

- [ ] `verify_mapping` exits `0` against the live index (map reconciled).
- [ ] A real (sanitized) CloudTrail fixture added; `test_mapping_check` green on it.
- [ ] Broker runs with `VANTAGE_MOCK=0` against the VM's Elasticsearch.
- [ ] The five demo steps pass against live data, with a read-only key.

## Later (DESIGN.md section 8)

- Near-real-time ingest (Filebeat streaming) for the "full AI SOC" shape.
- A second data type (NetFlow), repeating steps 2–3.
