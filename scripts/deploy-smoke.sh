#!/usr/bin/env bash
# Deployment smoke test: brings Flytrap up the two documented ways and checks that the gateway
# serves the app, answers with a decoy where the app has none, and that the touch reaches the trap
# server's API.
#
#   scripts/deploy-smoke.sh compose   # deploy/compose: app + gateway + trap server (needs Docker)
#   scripts/deploy-smoke.sh helm      # deploy/helm/flytrap on a throwaway kind cluster (needs Docker,
#                                     # kind, kubectl, helm)
#
# Both build the image from this checkout (deploy/docker/Dockerfile, tag flytrap:local).
set -euo pipefail
cd "$(dirname "$0")/.."

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
# Retry a command until it succeeds (up to $1 seconds).
until_ok() { local n=$1; shift; for _ in $(seq 1 "$n"); do if "$@" >/dev/null 2>&1; then return 0; fi; sleep 1; done; "$@"; }
TOKEN="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
W="$(mktemp -d "${TMPDIR:-/tmp}/flytrap-deploy.XXXXXX")"

# check <gateway base URL> <admin base URL>
check() {
  local gw=$1 admin=$2
  until_ok 60 curl -fsS "$gw/" -o "$W/home.html"
  grep -i "<html" "$W/home.html" >/dev/null || fail "the gateway did not pass the app's page through"
  # Before any probe: a probe flags the session, and later requests may then be misdirected.
  code=$(curl -s -o /dev/null -w '%{http_code}' "$gw/no-such-page")
  [ "$code" = 404 ] || fail "the gateway changed an ordinary 404 into $code"
  until_ok 30 curl -fsS "$gw/.env" -A "deploy-smoke" -o "$W/env.txt"
  grep '=' "$W/env.txt" >/dev/null || fail "no decoy for /.env: $(head -c 200 "$W/env.txt")"
  for _ in $(seq 1 30); do
    curl -fsS -H "Authorization: Bearer $TOKEN" "$admin/api/v1/events?kind=virtual-decoy" -o "$W/events.json" || true
    grep '"user_agent":"deploy-smoke"' "$W/events.json" >/dev/null 2>&1 && break
    sleep 1
  done
  grep '"user_agent":"deploy-smoke"' "$W/events.json" >/dev/null || fail "the decoy touch never reached the trap server: $(head -c 300 "$W/events.json")"
  curl -fsS "$admin/" | grep -i "<html" >/dev/null || fail "the console is not served"
  echo "OK: app passed through, decoy served on the app's 404, touch recorded by the trap server"
}

compose() {
  printf 'FLYTRAP_TOKEN=%s\n' "$TOKEN" > deploy/compose/.env
  trap 'docker compose -f deploy/compose/docker-compose.yml logs --no-color --tail 40 || true;
        docker compose -f deploy/compose/docker-compose.yml down -v || true; rm -f deploy/compose/.env; rm -rf "$W"' EXIT
  docker compose -f deploy/compose/docker-compose.yml build
  docker compose -f deploy/compose/docker-compose.yml up -d
  until_ok 90 curl -fsS http://127.0.0.1:9091/readyz
  check http://127.0.0.1:8080 http://127.0.0.1:7070
}

helmsmoke() {
  local cluster=flytrap-smoke
  trap 'kubectl -n flytrap get pods -o wide || true; kubectl -n flytrap logs -l app.kubernetes.io/name=flytrap --tail 40 --all-containers || true;
        kill $(jobs -p) 2>/dev/null || true; kind delete cluster --name '"$cluster"' || true; rm -rf "$W"' EXIT
  docker build -f deploy/docker/Dockerfile -t flytrap:local .
  kind create cluster --name "$cluster" --wait 120s
  kind load docker-image flytrap:local --name "$cluster"
  kubectl create namespace flytrap
  # The app to protect: nginx with its default page.
  kubectl -n flytrap create deployment shop --image=nginx:1.27-alpine --port=80
  kubectl -n flytrap expose deployment shop --port=80
  helm lint --strict deploy/helm/flytrap
  helm install ft deploy/helm/flytrap -n flytrap --wait --timeout 5m \
    --set image.repository=flytrap --set image.tag=local --set image.pullPolicy=Never \
    --set adminToken.value="$TOKEN" --set trap.publicURL=http://ft-flytrap.flytrap.svc:7071 \
    --set gateway.enabled=true --set gateway.upstream=http://shop.flytrap.svc:80 --set gateway.replicaCount=1
  kubectl -n flytrap rollout status deployment/shop --timeout 120s
  kubectl -n flytrap port-forward svc/ft-flytrap-gateway 18080:80 >"$W/pf-gw.log" 2>&1 &
  kubectl -n flytrap port-forward svc/ft-flytrap-admin 17070:7070 >"$W/pf-admin.log" 2>&1 &
  until_ok 30 curl -fsS -o /dev/null http://127.0.0.1:17070/healthz
  check http://127.0.0.1:18080 http://127.0.0.1:17070
}

case "${1:-}" in
  compose) compose ;;
  helm) helmsmoke ;;
  *) echo "usage: $0 compose|helm" >&2; exit 2 ;;
esac
