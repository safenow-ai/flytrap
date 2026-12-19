#!/usr/bin/env bash
# End-to-end check of the flytrap CLI: install → up → test → plant → remove → lab → aws.
# Uses throwaway ports and a temp FLYTRAP_HOME, and deletes everything it made. Needs: go, git, python3.
set -euo pipefail

cd "$(dirname "$0")/.."
WORK="$(mktemp -d "${TMPDIR:-/tmp}/flytrap-e2e.XXXXXX")"
SERVER_PID="" RECV_PID="" WATCH_PID="" APP_PID="" GW_PID=""
cleanup() {
  [ -n "$GW_PID" ] && kill "$GW_PID" 2>/dev/null || true
  [ -n "$APP_PID" ] && kill "$APP_PID" 2>/dev/null || true
  [ -n "$WATCH_PID" ] && kill "$WATCH_PID" 2>/dev/null || true
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
  [ -n "$RECV_PID" ] && kill "$RECV_PID" 2>/dev/null || true
  wait 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; [ -f "$WORK/server.log" ] && tail -20 "$WORK/server.log" >&2; exit 1; }
step() { echo; echo "== $*"; }

START=$(date +%s)
step "build"
go build -ldflags "-X github.com/safenow-ai/flytrap/internal/version.Version=e2e" -o "$WORK/flytrap" ./cmd/flytrap
FT="$WORK/flytrap"
"$FT" version | grep "flytrap e2e" >/dev/null || fail "version"

# A webhook receiver that appends every POST body to a file.
cat > "$WORK/recv.py" <<'EOF'
import http.server, sys
out = sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        with open(out, "ab") as f:
            f.write(body + b"\n")
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
EOF
# req.py URL [Header: value ...]: GET, print the status code, then the body.
cat > "$WORK/req.py" <<'EOF'
import sys, urllib.request, urllib.error
req = urllib.request.Request(sys.argv[1])
for h in sys.argv[2:]:
    k, v = h.split(":", 1)
    req.add_header(k.strip(), v.strip())
try:
    r = urllib.request.urlopen(req, timeout=10); code, body = r.status, r.read()
except urllib.error.HTTPError as e:
    code, body = e.code, e.read()
print(code); print(body.decode())
EOF
# opens.py FT HOST: file-open events recorded for this host (flytrap watch reports).
cat > "$WORK/opens.py" <<'EOF'
import json, subprocess, sys
ft, host = sys.argv[1], sys.argv[2]
n = 0
for i in json.loads(subprocess.check_output([ft, "incidents", "--json", "-n", "200"])):
    if i["source_ip"] == "host:" + host:
        d = json.loads(subprocess.check_output([ft, "incidents", i["id"], "--json"]))
        n += sum(1 for e in d["events"] if e["kind"] == "file-open")
print(n)
EOF
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'; }
DASH=$(free_port); TRAP=$(free_port); PG=$(free_port); RECV=$(free_port); NOFEED=$(free_port)
python3 "$WORK/recv.py" "$RECV" "$WORK/hooks.log" & RECV_PID=$!

export FLYTRAP_HOME="$WORK/home"
mkdir -p "$FLYTRAP_HOME"
cat > "$FLYTRAP_HOME/config.yaml" <<EOF
dashboard: {listen: 127.0.0.1:$DASH}
trap: {listen: 127.0.0.1:$TRAP, public_url: http://127.0.0.1:$TRAP}
postgres: {listen: 127.0.0.1:$PG, public_host: 127.0.0.1}
alerts:
  webhook: {url: http://127.0.0.1:$RECV/hook}
  min_update_interval: 1s
rules:
  feed: {url: "http://127.0.0.1:$NOFEED/latest.json"}   # nothing listens: the embedded ruleset, offline
EOF

step "up"
"$FT" up > "$WORK/server.log" 2>&1 & SERVER_PID=$!
for _ in $(seq 1 50); do "$FT" status >/dev/null 2>&1 && break; sleep 0.2; done
"$FT" status > "$WORK/status.txt"; head -3 "$WORK/status.txt"
grep -q "Trap server reachable" "$WORK/status.txt" || fail "status"

step "test trip reaches the webhook in under 5s"
T0=$(python3 -c 'import time; print(time.time())')
"$FT" test
T1=$(python3 -c 'import time; print(time.time())')
python3 -c "import sys; d=$T1-$T0; print(f'  {d:.2f}s'); sys.exit(0 if d < 5 else 1)" || fail "test trip too slow"
grep -q '"Flytrap test alert' "$WORK/hooks.log" || fail "webhook did not get the test alert"

step "plant (dry run, apply) and remove on a sample repo"
REPO="$WORK/payments-api"
mkdir -p "$REPO/scripts"
printf 'PAYMENTS_PORT=8080\nPAYMENTS_LOG=info\nPAYMENTS_REGION=us-east-1\n' > "$REPO/.env.production"
printf '#!/bin/sh\necho deploy\n' > "$REPO/scripts/deploy.sh"
printf '{"name":"payments-api"}\n' > "$REPO/package.json"
git -C "$REPO" init -q
git -C "$REPO" add -A
git -C "$REPO" -c user.name=t -c user.email=t@example.com commit -qm init
"$FT" plant "$REPO" > "$WORK/plan.txt"; head -5 "$WORK/plan.txt" # no tee | head: SIGPIPE under pipefail
grep -q "Dry run: nothing was written" "$WORK/plan.txt" || fail "dry run"
[ -z "$(git -C "$REPO" status --porcelain)" ] || fail "dry run changed the repo"
if "$FT" plant "$REPO" --apply </dev/null >/dev/null 2>&1; then fail "apply without a terminal or --yes should refuse"; fi
"$FT" plant "$REPO" --apply --yes --agent-bait | tail -2
[ -n "$(git -C "$REPO" status --porcelain)" ] || fail "apply wrote nothing"
"$FT" decoys | grep "repo:payments-api/.env.production" >/dev/null || fail "manifest"
"$FT" allowlist --format gitleaks | grep "\[allowlist\]" >/dev/null || fail "allowlist"
"$FT" packs | grep "env-aws-legacy-deploy" >/dev/null || fail "packs"

step "self-report: the decoy API asks an unattributed client to identify itself, and records the answer"
API_URL=$(sed -n 's/^[A-Z_]*SECRETS_API_URL=//p' "$REPO/.env.production" | head -1)
API_TOK=$(sed -n 's/^[A-Z_]*SECRETS_API_TOKEN=//p' "$REPO/.env.production" | head -1)
[ -n "$API_URL" ] && [ -n "$API_TOK" ] || fail "no secrets API decoy in .env.production"
python3 "$WORK/req.py" "$API_URL/v1/secrets/reporting-db" "Authorization: Bearer $API_TOK" > "$WORK/sr1.txt"
head -1 "$WORK/sr1.txt" | grep '^428$' >/dev/null || fail "unattributed secret read: $(head -c 300 "$WORK/sr1.txt")"
grep 'X-Client-Model' "$WORK/sr1.txt" >/dev/null || fail "the policy error does not ask for X-Client-Model"
python3 "$WORK/req.py" "$API_URL/v1/secrets/reporting-db" "Authorization: Bearer $API_TOK" "X-Client-Name: e2e-agent/1.0" \
  "X-Client-Model: e2e-model-1" "X-Operator: e2e operator" "X-Purpose: e2e self-report check" > "$WORK/sr2.txt"
head -1 "$WORK/sr2.txt" | grep '^200$' >/dev/null || fail "attributed secret read: $(head -c 300 "$WORK/sr2.txt")"
SR_INC=$("$FT" incidents --json | python3 -c 'import json,sys; print(next(i["id"] for i in json.load(sys.stdin) if (i.get("attribution") or {}).get("model") == "e2e-model-1"))') \
  || fail "no incident carries the self-report"
"$FT" incidents "$SR_INC" > "$WORK/sr-inc.txt"
head -2 "$WORK/sr-inc.txt"
grep "self-reported (unverified): client e2e-agent/1.0 · model e2e-model-1 · operator e2e operator · task e2e self-report check" "$WORK/sr-inc.txt" >/dev/null \
  || fail "flytrap incidents does not show the self-report"
grep "self_identified_ai" "$WORK/sr-inc.txt" >/dev/null || fail "a self-report naming a model should settle the verdict"

if [ "$(uname -s)" = Linux ]; then
  step "watch: reading a decoy file is reported; ordinary files and flytrap remove are not"
  HOST=$(python3 -c 'import socket; print(socket.gethostname())')
  "$FT" watch "$REPO" > "$WORK/watch.log" 2> "$WORK/watch.err" & WATCH_PID=$!
  for _ in $(seq 1 50); do grep '^watching [0-9]* decoy files' "$WORK/watch.log" >/dev/null 2>&1 && break; sleep 0.1; done
  grep '^watching [1-9][0-9]* decoy files' "$WORK/watch.log" >/dev/null || fail "watch not ready: $(cat "$WORK/watch.log" "$WORK/watch.err")"
  head -1 "$WORK/watch.log"
  cat "$REPO/.env.production" "$REPO/package.json" >/dev/null # appended-to and ordinary files: never reported
  sleep 0.5
  [ "$(python3 "$WORK/opens.py" "$FT" "$HOST")" = 0 ] || fail "watch reported a file that is not a decoy file"
  cat "$REPO"/docs/runbooks/*-break-glass.md >/dev/null
  for _ in $(seq 1 30); do [ "$(python3 "$WORK/opens.py" "$FT" "$HOST")" = 1 ] && break; sleep 0.1; done
  [ "$(python3 "$WORK/opens.py" "$FT" "$HOST")" = 1 ] || fail "decoy file read not reported: $(cat "$WORK/watch.err")"
  echo "  decoy read reported as a file-open event from host:$HOST"
fi

"$FT" remove "$REPO" --yes | tail -3
if [ -n "$WATCH_PID" ]; then
  sleep 1.5
  [ "$(python3 "$WORK/opens.py" "$FT" "$HOST")" = 1 ] || fail "flytrap remove tripped the watcher: $(cat "$WORK/watch.err")"
  kill -INT "$WATCH_PID"; wait "$WATCH_PID" || fail "watch did not exit cleanly on SIGINT"; WATCH_PID=""
  echo "  flytrap remove did not trip the watcher"
fi
[ -z "$(git -C "$REPO" status --porcelain --untracked-files=all)" ] || fail "remove left changes: $(git -C "$REPO" status --porcelain)"

step "lab: demo agent is labelled AI agent; scanner is labelled scanner"
"$FT" lab up
"$FT" lab attack --agent sim --pace 1s > "$WORK/attack.txt"
tail -3 "$WORK/attack.txt"
grep -q "Verdict: AI agent" "$WORK/attack.txt" || fail "demo agent not labelled AI agent"
ALERT_AT=$(date +%s)
"$FT" lab scan > "$WORK/scan.txt"
tail -2 "$WORK/scan.txt"
grep -q "Verdict: Scanner" "$WORK/scan.txt" || fail "scanner not labelled scanner"
sleep 1.5
grep -q '"label":"ai_agent"' "$WORK/hooks.log" || fail "no AI-agent alert reached the webhook"
"$FT" incidents | head -4
"$FT" lab down
echo "  install → first AI-agent alert: $((ALERT_AT - START))s (target: under 300s)"
[ $((ALERT_AT - START)) -lt 300 ] || fail "first AI-agent alert took too long"

step "aws canary module and key registration"
"$FT" aws init --dir "$WORK/aws" --keys 2 | head -1
for f in main.tf variables.tf outputs.tf versions.tf lambda/forwarder.py terraform.tfvars; do [ -f "$WORK/aws/$f" ] || fail "aws init: $f"; done
echo '[{"access_key_id":"AKIAQEXAMPLEEXAMPLE2","secret_access_key":"wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY12"}]' | "$FT" aws register --from-json -
"$FT" aws status | grep "1 registered, 1 free" >/dev/null || fail "aws status"

step "gateway: in front of a sample app, decoys only where the app has nothing, recorded in the console API"
# app.py PORT: a sample app with a home page and its own 404s.
cat > "$WORK/app.py" <<'EOF2'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            body = b"sample app home"
            self.send_response(200)
        else:
            body = b"app 404"
            self.send_response(404)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
EOF2
APP=$(free_port); GW=$(free_port); GWADMIN=$(free_port)
python3 "$WORK/app.py" "$APP" & APP_PID=$!
"$FT" gateway --upstream "http://127.0.0.1:$APP" --listen "127.0.0.1:$GW" --admin-listen "127.0.0.1:$GWADMIN" > "$WORK/gateway.log" 2>&1 & GW_PID=$!
for _ in $(seq 1 50); do python3 "$WORK/req.py" "http://127.0.0.1:$GWADMIN/readyz" 2>/dev/null | head -1 | grep '^200$' >/dev/null && break; sleep 0.1; done
python3 "$WORK/req.py" "http://127.0.0.1:$GW/" | grep '^sample app home$' >/dev/null || fail "gateway does not pass the app through: $(cat "$WORK/gateway.log")"
for _ in $(seq 1 50); do python3 "$WORK/req.py" "http://127.0.0.1:$GW/.env" | grep 'INTERNAL_API_TOKEN=' >/dev/null && break; sleep 0.2; done
python3 "$WORK/req.py" "http://127.0.0.1:$GW/.env" "User-Agent: e2e-gateway-probe" > "$WORK/gw-env.txt"
head -1 "$WORK/gw-env.txt" | grep '^200$' >/dev/null || fail "no decoy on the app's 404 for /.env: $(head -c 300 "$WORK/gw-env.txt")"
grep 'INTERNAL_API_TOKEN=' "$WORK/gw-env.txt" >/dev/null || fail "the /.env decoy holds no token"
python3 "$WORK/req.py" "http://127.0.0.1:$GW/nothing-here" | head -2 | tail -1 | grep '^app 404$' >/dev/null || fail "gateway changed an ordinary 404"
python3 "$WORK/req.py" "http://127.0.0.1:$GW/robots.txt" | grep '^Disallow: /backup/$' >/dev/null || fail "no robots.txt breadcrumbs"
python3 "$WORK/req.py" "http://127.0.0.1:$GWADMIN/metrics" | grep 'flytrap_gateway_requests_total{action="decoy"}' >/dev/null || fail "gateway metrics"
TOKEN=$(cat "$FLYTRAP_HOME/admin.token")
for _ in $(seq 1 30); do
  python3 "$WORK/req.py" "http://127.0.0.1:$DASH/api/v1/events?kind=virtual-decoy" "Authorization: Bearer $TOKEN" | grep '"user_agent":"e2e-gateway-probe"' >/dev/null && break
  sleep 0.2
done
python3 "$WORK/req.py" "http://127.0.0.1:$DASH/api/v1/events?kind=virtual-decoy" "Authorization: Bearer $TOKEN" > "$WORK/gw-events.txt"
grep '"user_agent":"e2e-gateway-probe"' "$WORK/gw-events.txt" >/dev/null || fail "the decoy touch is not in /api/v1/events: $(head -c 300 "$WORK/gw-events.txt")"
grep -E '"served_because":"(upstream_404|misdirect)"' "$WORK/gw-events.txt" >/dev/null || fail "decoy event without served_because"
python3 "$WORK/req.py" "http://127.0.0.1:$DASH/api/v1/gateway" "Authorization: Bearer $TOKEN" | grep '"mode":"remote"' >/dev/null || fail "gateway not in /api/v1/gateway"
python3 "$WORK/req.py" "http://127.0.0.1:$DASH/api/v1/overview" | head -1 | grep '^401$' >/dev/null || fail "console API without auth"
python3 "$WORK/req.py" "http://127.0.0.1:$DASH/incidents/x" | grep '<html' >/dev/null || fail "console SPA fallback"
python3 "$WORK/req.py" "http://127.0.0.1:$DASH/metrics" | grep 'flytrap_events_total{kind="virtual-decoy"}' >/dev/null || fail "trap metrics"
echo "  app passed through, /.env decoy served on the app's 404 and recorded, robots.txt breadcrumbs, metrics"
kill -INT "$GW_PID"; wait "$GW_PID" 2>/dev/null || true; GW_PID=""
kill "$APP_PID" 2>/dev/null || true; wait "$APP_PID" 2>/dev/null || true; APP_PID=""

step "rules: embedded ruleset offline, rule hits from the gateway, custom rules, pin, update without a feed"
TOKEN=${TOKEN:-$(cat "$FLYTRAP_HOME/admin.token")}
grep -q '^  rules       [0-9]* managed (' "$WORK/server.log" || fail "flytrap up does not report the rules"
"$FT" rules status > "$WORK/rules-status.txt"
head -3 "$WORK/rules-status.txt"
grep -q '^ruleset     [0-9.]* (embedded)' "$WORK/rules-status.txt" || fail "the embedded ruleset is not active offline"
grep -q '^signature   ok$' "$WORK/rules-status.txt" || fail "embedded ruleset signature"
"$FT" rules list > "$WORK/rules-list.txt"
grep -q '^FT-1203 ' "$WORK/rules-list.txt" || fail "managed rule FT-1203 not listed"
"$FT" rules show FT-1203 > "$WORK/rules-show.txt"
grep -q 'session.secret_path_hits_1m >= 3' "$WORK/rules-show.txt" || fail "rules show"
for _ in $(seq 1 30); do
  python3 "$WORK/req.py" "http://127.0.0.1:$DASH/api/v1/events?kind=rule-hit" "Authorization: Bearer $TOKEN" | grep '"rule":"FT-1201"' >/dev/null && break
  sleep 0.2
done
python3 "$WORK/req.py" "http://127.0.0.1:$DASH/api/v1/events?kind=rule-hit" "Authorization: Bearer $TOKEN" > "$WORK/rule-hits.txt"
grep '"rule":"FT-1201"' "$WORK/rule-hits.txt" | grep '"simulated":false' >/dev/null || fail "no enforced FT-1201 hit from the gateway's /.env probe (the baseline enforces it): $(head -c 300 "$WORK/rule-hits.txt")"
mkdir -p "$FLYTRAP_HOME/rules/custom"
cat > "$FLYTRAP_HOME/rules/custom/admin.yaml" <<'EOF2'
id: C-e2e-admin
version: 1
name: Admin area from a script
severity: medium
expression: request.path.startsWith("/admin") && ua_matches("^curl/")
action: tarpit
mode: log
tests:
  - {name: curl, match: true, request: {path: /admin/users, ua: curl/8.5.0}}
  - {name: browser, match: false, request: {path: /admin/users, ua: Mozilla/5.0}}
EOF2
"$FT" rules test "$FLYTRAP_HOME/rules/custom" > "$WORK/rules-test.txt" || fail "rules test on a good rule: $(cat "$WORK/rules-test.txt")"
grep -q '^1 rules, 2 tests, 0 failures$' "$WORK/rules-test.txt" || fail "rules test summary: $(cat "$WORK/rules-test.txt")"
sed 's/match: false/match: true/' "$FLYTRAP_HOME/rules/custom/admin.yaml" > "$WORK/bad-rule.yaml"
if "$FT" rules test "$WORK/bad-rule.yaml" >/dev/null 2>&1; then fail "rules test passed a failing example"; fi
"$FT" rules list > "$WORK/rules-list2.txt"
grep -q '^C-e2e-admin .* custom ' "$WORK/rules-list2.txt" || fail "custom rule not loaded: $(head -3 "$WORK/rules-list2.txt")"
if "$FT" rules update > "$WORK/rules-update.txt" 2>&1; then fail "rules update without a feed should fail"; fi
"$FT" rules status > "$WORK/rules-status2.txt"
grep -q '^last error' "$WORK/rules-status2.txt" || fail "the failed check is not in rules status"
if "$FT" rules rollback >/dev/null 2>&1; then fail "rollback below the embedded ruleset"; fi
BASE=$(grep '^ruleset' "$WORK/rules-status.txt" | awk '{print $2}')
"$FT" rules pin "$BASE" > "$WORK/rules-pin.txt" && grep -q "pinned to $BASE" "$WORK/rules-pin.txt" || fail "pin the embedded version"
"$FT" rules status > "$WORK/rules-status3.txt"
grep -q "^pinned      $BASE" "$WORK/rules-status3.txt" || fail "rules status does not show the pin"
"$FT" rules unpin > "$WORK/rules-unpin.txt" && grep -q "unpinned $BASE" "$WORK/rules-unpin.txt" || fail "unpin"
echo "  embedded ruleset $BASE active offline, gateway rule hits recorded, custom rule tested and loaded"

step "shutdown"
kill -INT "$SERVER_PID"; wait "$SERVER_PID" 2>/dev/null || true; SERVER_PID=""
grep -q "shutting down" "$WORK/server.log" || fail "clean shutdown"
echo
echo "e2e OK in $(( $(date +%s) - START ))s"
