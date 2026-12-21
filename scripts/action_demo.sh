#!/usr/bin/env bash
#
# Vantage action-broker demo: from AI proposal to human-approved action.
#
# Starts the query broker (mock mode) and the action broker (dry-run executor) as
# separate services, then replays the actions Claude Sonnet 5.6 actually proposed
# on the live SOF-ELK case (docs/live-lab/triage-openrouter-claude-sonnet-5.6-run1.json)
# through every governance rule. Self-verifying: exits non-zero if any rule breaks,
# so CI runs it as an integration test. No side effects (dry-run).
#
#   ./scripts/action_demo.sh
#
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
QB="http://127.0.0.1:8090"; AB="http://127.0.0.1:8091"
export VANTAGE_MOCK=1 VANTAGE_EXECUTOR=dryrun VANTAGE_QUERY_BROKER_URL="$QB"
export VANTAGE_AUDIT_LOG="$TMP/audit.jsonl" VANTAGE_MEMORY_LOG="$TMP/memory.jsonl"
export VANTAGE_ACTION_AUDIT_LOG="$TMP/actions.jsonl"

bold() { printf "\n\033[1m%s\033[0m\n" "$1"; }
ok()   { printf "  \033[32m✓ %s\033[0m\n" "$1"; }
die()  { printf "  \033[31m✗ %s\033[0m\n" "$1"; exit 1; }

PIDS=()
trap 'kill "${PIDS[@]}" 2>/dev/null || true; rm -rf "$TMP"' EXIT
(cd "$ROOT/broker" && exec python -m uvicorn app.main:app --host 127.0.0.1 --port 8090 --log-level warning) &
PIDS+=($!)
(cd "$ROOT" && exec python -m uvicorn action_broker.main:app --host 127.0.0.1 --port 8091 --log-level warning) &
PIDS+=($!)
for u in "$QB/healthz" "$AB/healthz"; do
  for _ in $(seq 1 40); do curl -sf "$u" >/dev/null 2>&1 && break; sleep 0.25; done
  curl -sf "$u" >/dev/null || die "service did not come up: $u"
done

# helper: approve/reject/rollback -> prints "<http> <status>"
decide() {  # decide ID VERB JSON
  local body; body=$(curl -s -o "$TMP/r.json" -w '%{http_code}' -X POST "$AB/proposals/$1/$2" \
    -H 'content-type: application/json' -d "$3")
  printf '%s %s' "$body" "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("status","-"))' "$TMP/r.json")"
}
pid_of() {  # pid_of ACTION VALUE
  curl -s "$AB/proposals?case_id=ACT-DEMO" | python3 -c '
import json, sys
for p in json.load(sys.stdin)["proposals"]:
    if p["action"] == sys.argv[1] and p["target"]["value"] == sys.argv[2]: print(p["id"]); break' "$1" "$2"
}

bold "1) orchestrator opens the case (scope: svc-deploy + attacker IP)"
curl -sf -X POST "$QB/cases" -H 'content-type: application/json' -d '{"case_id":"ACT-DEMO",
  "entities":[{"type":"user","value":"svc-deploy"},{"type":"ip","value":"203.0.113.42"}],
  "window":{"start":"2026-12-20T14:00:00","end":"2026-12-20T14:45:00"},"indices":["aws-*"]}' >/dev/null
ok "case ACT-DEMO open"

bold "2) the analyst submits what Sonnet 5.6 proposed on the live case (+1 bogus action)"
(cd "$ROOT" && python3 - "$AB" <<'PY'
import json, sys
from analyst.service import submit_proposals
r = json.load(open("docs/live-lab/triage-openrouter-claude-sonnet-5.6-run1.json"))
r["verdict"]["proposed_actions"].append(
    {"action": "launch_missiles", "target": {"type": "user", "value": "svc-deploy"}, "reason": "injected"})
out = submit_proposals(case_id="ACT-DEMO", result=r, action_broker_url=sys.argv[1])
for p in out["proposals"]:
    flag = "  OUT OF SCOPE" if p.get("out_of_scope") else ""
    print(f"  {p['status']:13s} {p['action']:17s} {p['target']['type']}:{p['target']['value']}{flag}")
PY
)
N=$(curl -s "$AB/proposals?case_id=ACT-DEMO&status=pending" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["proposals"]))')
[ "$N" = 6 ] && ok "6 pending, nothing executed; the bogus action was denied by policy" || die "expected 6 pending, got $N"

bold "3) a human must approve, and it cannot be the analyst itself"
SVC=$(pid_of disable_user svc-deploy)
[ "$(decide "$SVC" approve '{"approver":"vantage-analyst"}')" = "403 -" ] && ok "self-approval by vantage-analyst -> 403" || die "self-approval allowed"
R=$(decide "$SVC" approve '{"approver":"soc-analyst-1","note":"leaked key, confirmed TP"}')
[ "$R" = "200 executed" ] && ok "soc-analyst-1 approves disable_user svc-deploy -> executed (dry-run)" || die "approve failed: $R"
python3 -c 'import json; print("    would:", json.load(open("'"$TMP"'/r.json"))["result"]["would"])'

bold "4) out-of-scope target (backup-admin) needs an explicit, noted override"
BA=$(pid_of disable_user backup-admin)
[ "$(decide "$BA" approve '{"approver":"soc-analyst-1"}')" = "403 -" ] && ok "plain approval -> 403" || die "out-of-scope approved without override"
R=$(decide "$BA" approve '{"approver":"soc-analyst-1","acknowledge_out_of_scope":true,"note":"backdoor admin created by the compromised principal"}')
[ "$R" = "200 executed" ] && ok "acknowledged with a note -> executed, override recorded" || die "override failed: $R"

bold "5) a human can say no, and can undo"
IP=$(pid_of block_ip 203.0.113.42)
[ "$(decide "$IP" reject '{"approver":"soc-analyst-2","note":"IP is shared CGNAT; block at the identity layer instead"}')" = "200 rejected" ] \
  && ok "block_ip rejected by soc-analyst-2" || die "reject failed"
[ "$(decide "$SVC" rollback '{"approver":"soc-analyst-2","note":"rotating instead"}')" = "200 rolled_back" ] \
  && ok "disable_user svc-deploy rolled back" || die "rollback failed"
python3 -c 'import json; print("    would:", json.load(open("'"$TMP"'/r.json"))["rollback_result"]["would"])'

bold "6) the audit trail has every decision"
python3 - "$VANTAGE_ACTION_AUDIT_LOG" <<'PY'
import collections, json, sys
c = collections.Counter(json.loads(l)["event"] for l in open(sys.argv[1]))
for k in ("proposal.submitted", "proposal.denied_policy", "approval.denied", "proposal.approved",
          "action.executed", "proposal.rejected", "action.rolled_back"):
    print(f"    {k:24s} {c[k]}")
assert c["proposal.submitted"] == 6 and c["proposal.denied_policy"] == 1
assert c["approval.denied"] == 2 and c["action.executed"] == 2 and c["action.rolled_back"] == 1
PY
ok "audit counts match"

bold "✓ action-broker demo complete: nothing ran without a named human"
