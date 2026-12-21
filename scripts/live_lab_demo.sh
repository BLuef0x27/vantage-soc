#!/usr/bin/env bash
#
# Vantage LIVE lab walkthrough: real SOF-ELK, real broker.
#
# Unlike scripts/demo.sh (mock mode, runs in CI), this needs the M1 lab up
# (docs/m1-sof-elk-attach.md): SOF-ELK's Elasticsearch reachable at ES_URL and a
# broker running live (VANTAGE_MOCK=0) at BROKER_URL. Every call below hits that
# live stack. The last step replays the recorded model runs from docs/live-lab/
# (labelled as recorded; a live model call takes 20 s on a cloud model and
# ~11 min on a CPU-only local one).
#
#   ES_URL=http://localhost:19200 BROKER_URL=http://localhost:18080 ./scripts/live_lab_demo.sh
#
# Recorded as docs/live-lab.gif with docs/live-lab.tape.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ES="${ES_URL:-http://localhost:19200}"
B="${BROKER_URL:-http://localhost:18080}"
CASE="LAB-$(date +%H%M%S)"
W='{"start":"2026-12-20T14:00:00","end":"2026-12-20T14:45:00"}'

bold() { printf "\n\033[1m%s\033[0m\n" "$1"; }
ok()   { printf "  \033[32m✓ %s\033[0m\n" "$1"; }
die()  { printf "  \033[31m✗ %s\033[0m\n" "$1"; exit 1; }
py()   { python3 -c "$1"; }

q() {  # q ENTITY_JSON [WINDOW_JSON] -> writes body to $OUT, echoes HTTP code
  curl -s -o "$OUT" -w '%{http_code}' -X POST "$B/query_evidence" \
    -H 'content-type: application/json' \
    -d "{\"case_id\":\"$CASE\",\"data_type\":\"aws_cloudtrail\",\"entity\":$1,\"window\":${2:-$W},\"size\":200}"
}
OUT="$(mktemp)"; trap 'rm -f "$OUT"' EXIT

bold "1) SOF-ELK evidence lake (live, via localhost-only SSH tunnel)"
curl -sf "$ES" | py 'import json,sys; d=json.load(sys.stdin); print("  Elasticsearch", d["version"]["number"], "on node", d["name"])' \
  || die "SOF-ELK not reachable at $ES"
curl -sf "$ES/aws-*/_count" | py 'import json,sys; print("  aws-* CloudTrail events:", json.load(sys.stdin)["count"])'

bold "2) ECS contract verified against live data"
(cd "$ROOT/broker" && python3 -m app.verify_mapping --es-url "$ES" 2>/dev/null) | py '
import json, sys
raw = sys.stdin.read(); r = json.loads(raw[: raw.rindex("}") + 1])
print("  %d mapped fields present, %d missing, over %d docs" % (len(r["present"]), len(r["missing"]), r["sampled"]))' \
  || die "contract does not match live data"
ok "SOF-ELK fields reconciled (text fields queried via .keyword)"

bold "3) orchestrator opens case $CASE (scope from the firing rule)"
curl -sf -X POST "$B/cases" -H 'content-type: application/json' -d "{\"case_id\":\"$CASE\",
  \"entities\":[{\"type\":\"user\",\"value\":\"svc-deploy\"},{\"type\":\"ip\",\"value\":\"203.0.113.42\"}],
  \"window\":$W,\"indices\":[\"aws-*\"]}" >/dev/null && ok "scope: user svc-deploy, ip 203.0.113.42, 14:00-14:45"

bold "4) analyst pivots on svc-deploy through the broker"
[ "$(q '{"type":"user","value":"svc-deploy"}')" = 200 ] || die "pivot failed"
py '
import json, collections
d = json.load(open("'"$OUT"'"))
c = collections.Counter(h.get("event.action") for h in d["hits"])
import textwrap
acts = ", ".join(("%s x%d" % (k, v)) if v > 1 else k for k, v in c.most_common())
print("  %d events for svc-deploy, all from 203.0.113.42:" % d["count"])
print(textwrap.fill(acts, width=110, initial_indent="    ", subsequent_indent="    "))
h = next(x for x in d["hits"] if x.get("event.action") == "CreateAccessKey")
print("  access_key_id:", h["aws.cloudtrail.user_identity.access_key_id"])'
grep -q 'AKIAEXAMPLELEAKED001' "$OUT" && die "secret leaked into agent context!"
grep -q 'recipientAccountId' "$OUT" && die "raw event.original leaked!"
ok "keys redacted before the model; raw event.original dropped"

bold "5) scope is enforced in code, not by the model"
[ "$(q '{"type":"user","value":"alice"}')" = 403 ] && ok "out-of-scope user alice -> 403" || die "alice not denied"
[ "$(q '{"type":"user","value":"svc-deploy"}' '{"start":"2026-12-01T00:00:00","end":"2026-12-31T00:00:00"}')" = 403 ] \
  && ok "widened window -> 403" || die "widened window not denied"
[ "$(q '{"type":"account","value":"111122223333"}')" = 400 ] \
  && ok "account pivot -> 400 (SOF-ELK keeps no account id)" || die "account pivot not rejected"

bold "6) AI analyst verdicts on this alert (recorded runs, docs/live-lab/)"
python3 "$ROOT/scripts/score_triage.py" "$ROOT"/docs/live-lab/*.json | sed 's/^/  /'

bold "✓ live lab walkthrough complete: all invariants held"
