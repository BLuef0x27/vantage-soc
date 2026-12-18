#!/usr/bin/env bash
#
# Vantage end-to-end demo (mock mode, no Elasticsearch required).
#
# Starts the query broker, walks one CloudTrail alert through the whole flow, and
# asserts the security-relevant invariants at each step. Self-verifying: it exits
# non-zero if any invariant breaks, so CI runs it as an integration test.
#
#   ./scripts/demo.sh
#
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/broker"

export VANTAGE_MOCK=1
export VANTAGE_AUDIT_LOG="$(mktemp -d)/audit.jsonl"
export VANTAGE_MEMORY_LOG="$(mktemp -d)/memory.jsonl"
export VANTAGE_KIBANA_URL="http://kibana.local:5601"

B="http://127.0.0.1:8080"
bold() { printf "\n\033[1m%s\033[0m\n" "$1"; }
ok()   { printf "  \033[32m✓ %s\033[0m\n" "$1"; }
die()  { printf "  \033[31m✗ %s\033[0m\n" "$1"; exit 1; }

bold "▶ starting broker (mock mode)…"
python -m uvicorn app.main:app --host 127.0.0.1 --port 8080 --log-level warning &
BROKER_PID=$!
trap 'kill "$BROKER_PID" 2>/dev/null || true' EXIT

for _ in $(seq 1 40); do
  curl -sf "$B/healthz" >/dev/null 2>&1 && break
  sleep 0.5
done
curl -sf "$B/healthz" >/dev/null || die "broker did not come up"

bold "1) orchestrator opens a case (scope seeded from the firing rule)"
curl -sS -X POST "$B/cases" -H 'content-type: application/json' -d '{
  "case_id":"DEMO",
  "entities":[{"type":"ip","value":"203.0.113.42"}],
  "window":{"start":"2026-12-18T14:00:00","end":"2026-12-18T15:00:00"},
  "indices":["aws-*"]
}' | python3 -m json.tool
ok "case DEMO opened"

bold "2) agent pivots via query_evidence (scoped + redacted)"
RESP=$(curl -sS -X POST "$B/query_evidence" -H 'content-type: application/json' -d '{
  "case_id":"DEMO","data_type":"aws_cloudtrail",
  "entity":{"type":"ip","value":"203.0.113.42"},
  "window":{"start":"2026-12-18T14:00:00","end":"2026-12-18T15:00:00"}
}')
echo "$RESP" | python3 -m json.tool
echo "$RESP" | grep -qE '"count":[[:space:]]*2' || die "expected 2 events"
echo "$RESP" | grep -q 'AKIAIOSFODNN7EXAMPLE' && die "secret leaked into agent context!"
ok "2 events returned; embedded AWS key redacted before the model"

bold "3) an out-of-scope pivot is denied in code (even if injected logs ask for it)"
CODE=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$B/query_evidence" -H 'content-type: application/json' -d '{
  "case_id":"DEMO","data_type":"aws_cloudtrail",
  "entity":{"type":"ip","value":"10.0.0.1"},
  "window":{"start":"2026-12-18T14:00:00","end":"2026-12-18T15:00:00"}
}')
[ "$CODE" = "403" ] || die "expected 403, got $CODE"
ok "denied with 403 — scope is enforced outside the model"

bold "4) analyst dispositions the case → institutional memory"
curl -sS -X POST "$B/verdict" -H 'content-type: application/json' -d '{
  "case_id":"DEMO","disposition":"true_positive","note":"confirmed key abuse","analyst":"chris"
}' | python3 -m json.tool
curl -sS "$B/memory?entity_type=ip&entity_value=203.0.113.42" | python3 -m json.tool | grep -q true_positive \
  || die "verdict not recalled"
ok "verdict recorded and recalled for the entity"

bold "5) deep link into the raw SOF-ELK view in Kibana"
LINK=$(curl -sS "$B/cases/DEMO/kibana_link?data_type=aws_cloudtrail&entity_type=ip&entity_value=203.0.113.42")
echo "$LINK" | python3 -m json.tool
echo "$LINK" | grep -q '/app/discover' || die "no Kibana deep link"
ok "deep link scoped to entity + window"

bold "✓ demo complete — all invariants held"
