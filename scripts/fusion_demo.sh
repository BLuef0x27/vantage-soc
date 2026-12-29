#!/usr/bin/env bash
#
# Vantage FULL-FUSION demo: the whole blue-fusion path in one self-verifying run,
# with the receipts chain asserted end to end.
#
#   evidence  ->  finding (cites the evidence audit_id)  ->  proposal
#             ->  signed human approval  ->  executed action
#   ... and the dual graph proves the receipts run all the way back.
#
# Mock mode by default (self-starts both brokers; runs in CI, no Elasticsearch).
# Live-ready: the SAME script runs against a live SOF-ELK by setting
#   VANTAGE_MOCK=0 ES_URL=http://localhost:19200 ./scripts/fusion_demo.sh
# (then step 2's evidence comes from the real lake instead of the fixture).
#
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
QB="http://127.0.0.1:8090"; AB="http://127.0.0.1:8091"
CASE="FUSION-$(date +%H%M%S)"
# Mock fixture window; override with VANTAGE_WINDOW for a live run.
# (Set in two steps: a brace-containing default inside ${:-...} is mis-parsed.)
W="${VANTAGE_WINDOW:-}"
[ -n "$W" ] || W='{"start":"2026-12-18T14:00:00","end":"2026-12-18T15:00:00"}'

export VANTAGE_MOCK="${VANTAGE_MOCK:-1}" VANTAGE_EXECUTOR=dryrun VANTAGE_QUERY_BROKER_URL="$QB"
export VANTAGE_AUDIT_LOG="$TMP/audit.jsonl" VANTAGE_MEMORY_LOG="$TMP/memory.jsonl"
export VANTAGE_ACTION_AUDIT_LOG="$TMP/actions.jsonl" VANTAGE_FINDINGS_LOG="$TMP/findings.jsonl"
[ "${VANTAGE_MOCK}" = "0" ] && export ES_URL="${ES_URL:?live mode needs ES_URL}"

bold() { printf "\n\033[1m%s\033[0m\n" "$1"; }
ok()   { printf "  \033[32m✓ %s\033[0m\n" "$1"; }
die()  { printf "  \033[31m✗ %s\033[0m\n" "$1"; exit 1; }
jq_() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

PIDS=()
trap 'kill "${PIDS[@]}" 2>/dev/null || true; rm -rf "$TMP"' EXIT
(cd "$ROOT/broker" && exec python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8090 --log-level warning) & PIDS+=($!)
(cd "$ROOT" && exec python3 -m uvicorn action_broker.main:app --host 127.0.0.1 --port 8091 --log-level warning) & PIDS+=($!)
for u in "$QB/healthz" "$AB/healthz"; do
  for _ in $(seq 1 40); do curl -sf "$u" >/dev/null 2>&1 && break; sleep 0.25; done
  curl -sf "$u" >/dev/null || die "service did not come up: $u"
done

bold "1) open the case (scope seeded from the firing rule)"
curl -sf -X POST "$QB/cases" -H 'content-type: application/json' -d "{\"case_id\":\"$CASE\",
  \"entities\":[{\"type\":\"user\",\"value\":\"svc-deploy\"},{\"type\":\"ip\",\"value\":\"203.0.113.42\"}],
  \"window\":$W,\"indices\":[\"aws-*\"]}" >/dev/null && ok "scope: user svc-deploy, ip 203.0.113.42"

bold "2) analyst pivots via the query broker -> captures the evidence receipt (audit_id)"
EV=$(curl -sf -X POST "$QB/query_evidence" -H 'content-type: application/json' \
  -d "{\"case_id\":\"$CASE\",\"data_type\":\"aws_cloudtrail\",\"entity\":{\"type\":\"ip\",\"value\":\"203.0.113.42\"},\"window\":$W,\"size\":50}")
AUDIT_ID=$(printf '%s' "$EV" | jq_ 'd["audit_id"]')
COUNT=$(printf '%s' "$EV" | jq_ 'd["count"]')
[ -n "$AUDIT_ID" ] || die "no evidence audit_id"
ok "evidence audit_id=$AUDIT_ID ($COUNT events, scoped + redacted)"

bold "3) analyst files a finding that CITES that evidence (receipts: finding -> evidence)"
curl -sf -X POST "$QB/findings" -H 'content-type: application/json' -d "{\"case_id\":\"$CASE\",
  \"findings\":[{\"summary\":\"Leaked access key used from attacker IP\",\"severity\":\"high\",
  \"mitre\":[\"T1078\"],\"entities\":[{\"type\":\"user\",\"value\":\"svc-deploy\"}],
  \"evidence_audit_ids\":[\"$AUDIT_ID\"]}]}" >/dev/null && ok "finding filed, bound to audit_id $AUDIT_ID"

bold "4) analyst proposes containment; a NAMED human (not the analyst) approves -> action runs"
curl -sf -X POST "$AB/proposals" -H 'content-type: application/json' -d "{\"case_id\":\"$CASE\",
  \"submitted_by\":\"vantage-analyst\",\"actions\":[{\"action\":\"disable_user\",
  \"target\":{\"type\":\"user\",\"value\":\"svc-deploy\"},\"reason\":\"leaked key, confirmed TP\"}]}" >/dev/null
PID=$(curl -sf "$AB/proposals?case_id=$CASE" | jq_ 'd["proposals"][0]["id"]')
# self-approval must be refused
SELF=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$AB/proposals/$PID/approve" \
  -H 'content-type: application/json' -d '{"approver":"vantage-analyst"}')
[ "$SELF" = "403" ] && ok "self-approval by the analyst -> 403" || die "self-approval allowed ($SELF)"
ST=$(curl -sf -X POST "$AB/proposals/$PID/approve" -H 'content-type: application/json' \
  -d '{"approver":"soc-analyst-1","note":"leaked key, confirmed TP"}' | jq_ 'd["status"]')
[ "$ST" = "executed" ] && ok "soc-analyst-1 approves disable_user svc-deploy -> executed (dry-run)" || die "approve did not execute ($ST)"

bold "5) the dual graph proves the receipts chain (evidence -> finding -> approved action)"
curl -sf "$QB/cases/$CASE/graph" > "$TMP/graph.json"
AUDIT_ID="$AUDIT_ID" python3 - "$TMP/graph.json" <<'PY' || die "receipts chain is NOT intact"
import json, os, sys
g = json.load(open(sys.argv[1]))
audit = os.environ["AUDIT_ID"]
nodes = {n["id"]: n for n in g["nodes"]}
edges = {(e["src"], e["rel"], e["dst"]) for e in g["edges"]}
kinds = {n["kind"] for n in g["nodes"]}
assert {"evidence", "finding", "action"} <= kinds, f"missing node kinds: {kinds}"

evid = f"evid:{audit}"
assert evid in nodes and nodes[evid]["attrs"].get("audit_id") == audit, "evidence receipt node missing"
finding = next(i for i, n in nodes.items() if n["kind"] == "finding")
action = next(i for i, n in nodes.items() if n["kind"] == "action")

a = nodes[action]["attrs"]
assert a.get("status") == "executed", f"action not executed: {a}"
assert a.get("approver") == "soc-analyst-1", f"wrong approver: {a}"

# the two links that make it a chain, not three unrelated facts:
assert (finding, "supported-by", evid) in edges, "finding is not bound to the evidence receipt"
assert (finding, "recommends", action) in edges, "finding is not bound to the action"
print(f"  receipts chain intact: evidence {audit[:8]} -> finding -> action (executed by {a['approver']})")
PY
ok "evidence -> finding -> approved action, all one verifiable chain"
printf "\n\033[1m✓ full-fusion demo complete: the receipts bind evidence to finding to approved action\033[0m\n"
