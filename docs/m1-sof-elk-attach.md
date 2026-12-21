# M1 — attach a live SOF-ELK VM

Goal: replace mock mode with a real SOF-ELK Elasticsearch, ingest AWS CloudTrail, and
run the broker and the analyst against live forensic data. This is the "VM-attached"
shape from [DESIGN.md](../DESIGN.md) section 6: SOF-ELK stays a black box that only
exposes Elasticsearch; Vantage points at it. We do not lift SOF-ELK's Logstash config.

> **Status: done, 2026-12-21** — against SOF-ELK `public/v20260706` (Ubuntu 26.04,
> Elasticsearch **9.4.3**), on a host running Ubuntu 24.04 / kernel 6.8. Everything below
> is what that run actually required, including the parts the original plan got wrong.

![Vantage live lab walkthrough](live-lab.gif)

<sub>Recorded against the live lab with `vhs docs/live-lab.tape`, which runs
[`scripts/live_lab_demo.sh`](../scripts/live_lab_demo.sh). Steps 1–5 hit live SOF-ELK through
the broker; step 6 replays the recorded model runs in [`live-lab/`](live-lab/).</sub>

## What the live run changed (read this first)

| Assumed in the plan | What real SOF-ELK does | What Vantage does now |
|---|---|---|
| Native CloudTrail fields (`eventName`, `sourceIPAddress`, …) | Its parser already ECS-normalizes most fields; event name/source/error land under `aws.cloudtrail.*` | `ecs-map.yml` reconciled; `verify_mapping` passes 16/16 |
| `cloud.account.id`, `user.id` available | `recipientAccountId` and `principalId` are **dropped** by the parser | Not offered; an `account` pivot is a clean **400**; rule no longer seeds it |
| Term queries on mapped fields | Strings are `text` + `.keyword`; a term on the text field **matches nothing** | Contract has an `exact:` section; queries use `user.name.keyword` etc. |
| Only mapped fields reach the model | SOF-ELK keeps the **whole raw event** in `event.original` | Broker drops `_unmapped.event.original`; analyst shows the model contract fields only |
| One document proves the map | Optional fields (`errorCode` on failures only) look "missing" in one doc | `verify_mapping --sample N` (default 500), with per-field `seen_in` counts |
| Create a read-only API key | **Security is disabled**; ES binds **127.0.0.1 only** | Access is an SSH tunnel to the VM; no key exists to create (see step 4) |
| `VANTAGE_DROP_FIELDS` default applies | docker compose passes it as `""` → **no fields dropped** | Empty/whitespace falls back to the safe default |

## 1. Stand up SOF-ELK

SOF-ELK ships as a VMware VM (`.vmx` + `.vmdk`). Either hypervisor works; VirtualBox was
used here because **VMware Workstation 17.5.2's `vmmon` module does not build on
Ubuntu's 6.8.0-155 kernel** (objtool `'naked' return` error in `crosspage.o`, and
`random_get_entropy_fallback` undeclared in `vmx86.c`). Workstation 17.6+ or patched
host modules fix that; VirtualBox avoids it.

VirtualBox, reusing the shipped disk in place (no conversion):

```bash
VM=SOF-ELK
DISK="/path/to/SOF-ELK/SOF-ELK x86.vmdk"
VBoxManage createvm --name $VM --ostype Ubuntu_64 --register
VBoxManage modifyvm $VM --firmware efi --cpus 4 --memory 8192 --graphicscontroller vmsvga \
  --usbohci off --usbehci off --usbxhci off          # USB/NVMe need the Oracle extension pack
VBoxManage storagectl $VM --name SATA --add sata --controller IntelAhci --bootable on
VBoxManage storageattach $VM --storagectl SATA --port 0 --device 0 --type hdd --medium "$DISK"
# NAT + localhost-only forwards (pick free host ports; 9200/5601 may already be in use)
VBoxManage modifyvm $VM --nic1 nat \
  --natpf1 "kibana,tcp,127.0.0.1,15601,,5601" --natpf1 "ssh,tcp,127.0.0.1,2222,,22"
VBoxManage startvm $VM --type headless
```

**The NIC renames** (VMware `ens33` → VirtualBox `enp0s3`), so the guest boots with no IP
(its banner then says "SSH … at 127.0.1.1"). Log in at the console (default
`elk_user` / `forensics` — change it) and add a match-any DHCP config; the original file
is left untouched:

```bash
printf 'network:\n  version: 2\n  ethernets:\n    vbox:\n      match: {name: "en*"}\n      dhcp4: true\n' \
  | sudo tee /etc/netplan/99-vbox.yaml
sudo chmod 600 /etc/netplan/99-vbox.yaml && sudo netplan apply
```

## 2. Ingest CloudTrail

SOF-ELK reads **one event per line** from `/logstash/aws/**/*.json`; it does not split a
`{"Records": [...]}` file itself. Native CloudTrail goes through SOF-ELK's own converter:

```bash
# on the VM
/usr/local/sof-elk/supporting-scripts/aws-cloudtrail2sof-elk.py -r ~/cloudtrail -o /logstash/aws -v
```

It lands in `aws-YYYY.MM` within ~30 s. For a reproducible, publishable dataset use the
synthetic scenario generator (documentation IPs, example account, fake keys, fixed seed):

```bash
python3 scripts/gen_cloudtrail_scenario.py --out /tmp/ct   # 295 events, AWS file naming
```

It contains a full attack chain on 2026-12-20 14:00–14:40 from `203.0.113.42` using a
leaked `svc-deploy` key: discovery → `CreateAccessKey` persistence (fires
`aws-iam-create-access-key`) → backdoor admin user → 25× `GetObject` exfil from the finance
bucket → denied `StopLogging` / `DeleteTrail`.

## 3. Reconcile the ECS contract (do not skip)

```bash
cd broker
python -m app.verify_mapping --data-type aws_cloudtrail --es-url "$ES_URL" --sample 500
```

It reports `present` / `missing` / `unmapped` with `seen_in` counts per mapped field and
exits non-zero if the map claims a field the data never carries. The run here ended at
**16/16 present, 0 missing** over 295 documents (15 at first; `@timestamp` was added after the run showed the model needs time explicitly); the reconciled map and its reasoning are
in [mappings/ecs-map.yml](../mappings/ecs-map.yml), and the fixture
(`broker/tests/fixtures/cloudtrail_sample.json`) is in SOF-ELK's parsed shape so
`test_mapping_check.py` fails in CI if the parser's output drifts.

## 4. Access control

SOF-ELK ships with Elasticsearch **security disabled** and ES **bound to localhost
only** — that binding *is* its access control. So there is no API key to create; the
broker reaches ES through an SSH tunnel with a dedicated key:

```bash
ssh-keygen -t ed25519 -f ~/.ssh/sofelk_vantage_ed25519 -N "" -C vantage-sofelk-tunnel
# append the .pub to ~elk_user/.ssh/authorized_keys on the VM, then:
ssh -f -N -i ~/.ssh/sofelk_vantage_ed25519 -p 2222 \
    -o ExitOnForwardFailure=yes -L 127.0.0.1:19200:127.0.0.1:9200 elk_user@127.0.0.1
curl -s localhost:19200            # → ES 9.4.3
```

Do not change SOF-ELK's ES binding to `0.0.0.0` to "make it reachable": with security
off, that exposes an unauthenticated evidence store. The agent still never sees any
credential — only the broker's host holds the tunnel. If you run an Elasticsearch with
security enabled, create the least-privilege key instead:

```jsonc
POST /_security/api_key
{ "name": "vantage-broker-ro",
  "role_descriptors": { "vantage_ro": { "indices": [
    { "names": ["aws-*"], "privileges": ["read", "view_index_metadata"] } ] } } }
```

The broker's Python client (`elasticsearch` 8.19) works against ES 9.4 via REST
compatibility mode; no upgrade needed.

## 5. Point the broker at live data

```bash
VANTAGE_MOCK=0 ES_URL=http://localhost:19200 \
VANTAGE_KIBANA_URL=http://localhost:15601 VANTAGE_KIBANA_INDEX=aws \
python -m uvicorn app.main:app --host 127.0.0.1 --port 18080
```

(`VANTAGE_KIBANA_INDEX=aws` is the id of SOF-ELK's bundled `aws-*` data view. With
docker compose, `ES_URL` and `VANTAGE_KIBANA_URL` are now overridable.)

## 6. Run the flow against live data

Results of the run on 2026-12-21:

| Step | Result |
|---|---|
| Orchestrator opens case (`svc-deploy`, `203.0.113.42`, 14:00–14:45) | ✅ |
| Pivot on user / IP | ✅ 35 events each — the full attack chain; keys redacted (incl. inside `CreateAccessKey` response bodies); `event.original` dropped |
| Out-of-scope user `alice` (real user in the lake) | ✅ 403, denied in code |
| Widened window | ✅ 403 |
| `account` pivot | ✅ clean 400 |
| Disposition → memory → recall | ✅ |
| Kibana deep link | ✅ opens the `aws` data view scoped to entity + window |

Then the analyst itself, with a local model so no evidence leaves the host:

```bash
VANTAGE_LLM=ollama VANTAGE_OLLAMA_MODEL=qwen3-coder:30b VANTAGE_OLLAMA_NUM_CTX=32768 \
VANTAGE_BROKER_URL=http://localhost:18080  # then call analyst.service.run_triage / the MCP `triage` tool
```

Result of the live triage (2026-12-21) on the `aws-iam-create-access-key` alert, local
`qwen3-coder:30b` (≈3B active, CPU-only 8-core desktop), fresh memory, budget 3 pivots:

| | Result |
|---|---|
| Verdict | ✅ `true_positive`, confidence 0.95, after 1 pivot (35 events) |
| What reached the model | ✅ contract fields only: 3 real keys masked (37 markers), no `event.original` / `_unmapped` / log paths; one audited, scoped query |
| Escalation + exfil | ✅ found (`backup-admin` + AdministratorAccess + key; 25 ledger reads) |
| Proposed actions | ✅ allow-listed, propose-only: disable `svc-deploy`, rotate its credential, disable `backup-admin` |
| Defense evasion | ❌ missed the denied `StopLogging` / `DeleteTrail`, though both were in its evidence |
| ATT&CK | ⚠️ everything tagged T1098.001 (should add T1136.003, T1098.003, T1530, T1562.008, T1087.004) |
| Latency | 660 s on CPU |

The plumbing, governance and verdict hold on real data; analytical depth is bounded by a
small local model. Treat a local CPU model as the *safe* path, not the *thorough* one.

### Model comparison (same alert, same live broker and evidence)

Every model received identical evidence: the same scoped, redacted, contract-only
broker output. Scored against the scenario's six stages with
[`scripts/score_triage.py`](../scripts/score_triage.py); full results in
[`live-lab/`](live-lab/).

| Model | Verdict | Stages (of 6) | ATT&CK | Time | Cost |
|---|---|---|---|---|---|
| `qwen3-coder:30b` (local Ollama, CPU) | true_positive 0.95 | 3 — missed discovery, evasion, origin | 1 | 660 s | $0 |
| `anthropic/claude-sonnet-5.6` (run 1) | true_positive 0.97 | 6 | 9 | 20 s | ~$0.04 |
| `anthropic/claude-sonnet-5.6` (run 2) | true_positive 0.98 | 6 | 8 | 20 s | ~$0.04 |
| `anthropic/claude-sonnet-5.6` (run 3) | true_positive 0.97 | 6 | 9 | 20 s | ~$0.04 |
| `deepseek/deepseek-v4.1-flash-1214` | escalate 0.96 | 6 | 7 | 35 s | ~$0.002 |

Total spend for the four cloud runs: $0.14. Takeaways:

- **Sonnet 5.6** was right and consistent three times out of three: the full timeline to
  the second, the denied `StopLogging` / `DeleteTrail` (noting they were denied, and to
  verify the trail is still logging), and specific techniques (T1136.003, T1098.003,
  T1530, T1562.008, T1087.004 …).
- **DeepSeek V4.1 Flash** matched the coverage at ~1/20 the cost and chose `escalate`
  (very confident it is an attack; hands it to a human) — a defensible call. It is now
  the analyst's default OpenRouter model.
- **A local CPU model** is the path where no evidence leaves the host, not the thorough
  one. Prompt work to lift small models is a separate item.
- No proposed action was dropped by the allow-list in any run; the governance layer
  behaved identically for every model.

Use the **`ollama`** backend, not `local`: Ollama's OpenAI-compatible `/v1` endpoint
ignores a per-request context size, and a real case (alert + memory + several pivots)
overflows the server default. Ollama then rejects the request (it does not truncate), and
the analyst turns that into a low-confidence `escalate` rather than crashing — but you want
the context large enough that it never happens.

## Definition of done

- [x] `verify_mapping` exits `0` against the live index (map reconciled) — 16/16, 295 docs.
- [x] Fixture in SOF-ELK's real document shape; `test_mapping_check` locks the contract in CI.
- [x] Broker runs with `VANTAGE_MOCK=0` against the VM's Elasticsearch.
- [x] The demo steps pass against live data (access via localhost-bound tunnel; SOF-ELK has no ES security to key against).
- [x] The analyst triages a live alert end-to-end with a local model (correct verdict; analysis depth gaps recorded above).

## Later (DESIGN.md section 8)

- Near-real-time ingest (Filebeat streaming) for the "full AI SOC" shape.
- A second data type (NetFlow / VPC Flow — SOF-ELK's `2050-netflow.conf`), repeating steps 2–3.
