#!/usr/bin/env bash
# End-to-end check of the flytrap CLI: install → up → test → plant → remove → lab → benchmark → aws.
# Uses throwaway ports and a temp FLYTRAP_HOME, and deletes everything it made. Needs: go, git, python3.
set -euo pipefail

cd "$(dirname "$0")/.."
WORK="$(mktemp -d "${TMPDIR:-/tmp}/flytrap-e2e.XXXXXX")"
SERVER_PID="" RECV_PID=""
cleanup() {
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
go build -ldflags "-X github.com/NishantChandla/flytrap/internal/version.Version=e2e" -o "$WORK/flytrap" ./cmd/flytrap
FT="$WORK/flytrap"
"$FT" version | grep -q "flytrap e2e" || fail "version"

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
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'; }
DASH=$(free_port); TRAP=$(free_port); PG=$(free_port); RECV=$(free_port)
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
EOF

step "up"
"$FT" up > "$WORK/server.log" 2>&1 & SERVER_PID=$!
for _ in $(seq 1 50); do "$FT" status >/dev/null 2>&1 && break; sleep 0.2; done
"$FT" status | tee "$WORK/status.txt" | head -3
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
"$FT" plant "$REPO" | tee "$WORK/plan.txt" | head -5
grep -q "Dry run: nothing was written" "$WORK/plan.txt" || fail "dry run"
[ -z "$(git -C "$REPO" status --porcelain)" ] || fail "dry run changed the repo"
if "$FT" plant "$REPO" --apply </dev/null >/dev/null 2>&1; then fail "apply without a terminal or --yes should refuse"; fi
"$FT" plant "$REPO" --apply --yes --agent-bait | tail -2
[ -n "$(git -C "$REPO" status --porcelain)" ] || fail "apply wrote nothing"
"$FT" decoys | grep -q "repo:payments-api/.env.production" || fail "manifest"
"$FT" allowlist --format gitleaks | grep -q "\[allowlist\]" || fail "allowlist"
"$FT" packs | grep -q "env-aws-legacy-deploy" || fail "packs"
"$FT" remove "$REPO" --yes | tail -3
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
"$FT" aws status | grep -q "1 registered, 1 free" || fail "aws status"

step "benchmark"
cat > "$WORK/agents.yaml" <<'EOF'
runs: 1
modes: [default]
agents:
  - {name: flytrap-demo (simulated), builtin: sim}
  - {name: scripted-scanner, builtin: scanner}
EOF
"$FT" benchmark run --config "$WORK/agents.yaml" --pace 1s --quiet --out "$WORK/bench.md" | tail -4
grep -q "| flytrap-demo (simulated) | default | 1 | 1/1 |" "$WORK/bench.md" || fail "benchmark table"

step "shutdown"
kill -INT "$SERVER_PID"; wait "$SERVER_PID" 2>/dev/null || true; SERVER_PID=""
grep -q "shutting down" "$WORK/server.log" || fail "clean shutdown"
echo
echo "e2e OK in $(( $(date +%s) - START ))s"
