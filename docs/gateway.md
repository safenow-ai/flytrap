# Gateway

`flytrap gateway` is a reverse proxy you put in front of an HTTP app. It forwards every request to
the app unchanged, tracks client sessions, runs the [rules](rules.md) on each request, and answers
with decoys only where the app has nothing to say. Everything it sees that matters (decoy touches and
rule hits) goes to the trap server, where it joins incidents like any other event.

```
client ──▶ gateway :8080 ──▶ your app :3000
              │
              └── events, stats ──▶ trap server (flytrap up) ──▶ console, alerts
```

What it never does:

- **Shadow the app.** A decoy is served only where the app itself answered 404, or on paths you hand
  to Flytrap with `claim_paths`. A 200, 401, 500 or redirect from the app reaches the client as is.
- **Take the app down.** If the rules engine panics or errors, or the trap server is unreachable,
  requests go to the app unchanged ("fail open"). The error is logged at most once a minute and
  counted in `flytrap_gateway_engine_errors_total`.
- **Touch the client's machine.** Like the rest of Flytrap it only answers requests; see
  [safety.md](safety.md).

## Running it

Two ways:

1. **Inside `flytrap up`.** Add a `gateway:` section to the config. The gateway shares the trap
   server's rules engine and tarpit, and its metrics appear on the admin listener's `/metrics`.

   ```yaml
   gateway:
     listen: 0.0.0.0:8080
     upstream: http://127.0.0.1:3000
   ```

2. **Standalone**, next to the app (a separate host, container or Kubernetes pod) while the trap
   server runs elsewhere:

   ```sh
   FLYTRAP_TOKEN=<admin token> flytrap gateway --upstream http://127.0.0.1:3000 --listen :8080 \
     --server http://flytrap-admin.internal:7070
   ```

   It reports to the trap server's admin API with the admin token (`FLYTRAP_TOKEN`, or
   `$FLYTRAP_HOME/admin.token`), and serves `/metrics`, `/healthz` and `/readyz` on
   `gateway.admin_listen` (default `127.0.0.1:9091`; `--admin-listen off` disables it). It loads the
   managed rules (the bundle built into the binary, updated from the feed) and custom rules from its
   own `$FLYTRAP_HOME`. Every 30 s it also takes from the trap server its rule overrides
   (`GET /api/v1/rules`), its custom rules and its global mode (`GET /api/v1/rules/custom`: the
   trap server's custom rules directory and any rules from a management server, see
   [fleet.md](fleet.md)), so a rule switched to `enforce` or added in the console or by the
   management server applies on every gateway. On an ID clash the gateway's own custom rule wins
   (logged once). The last rules stay while the trap server is unreachable; a trap server older than
   0.4 (no `/api/v1/rules/custom`) leaves the gateway on its own custom rules and `rules.mode`. If the trap server is down at startup, the
   gateway proxies without decoys and retries; events wait in a queue (up to 10,000, then dropped and
   counted in `flytrap_gateway_events_dropped_total`).

Flags override the config: `--upstream`, `--listen`, `--admin-listen`, `--server`, `--no-decoys`.

For Docker Compose see `deploy/compose/`, for Kubernetes [deploy-kubernetes.md](deploy-kubernetes.md).

## Proxying

- Streaming `httputil.ReverseProxy`. Request and response bodies are streamed, never buffered (except
  `robots.txt`, see below). Server-Sent Events and other responses without a length are flushed as
  they arrive. WebSocket upgrades pass through.
- `Host` is preserved. `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` are set from what
  the gateway saw. When the connecting peer is in `trusted_proxies`, the incoming values are kept and
  the peer is appended to `X-Forwarded-For`; the client IP used for sessions and events is the first
  address from the right that is not a trusted proxy. From anyone else these headers are replaced, so
  a client cannot spoof its address.
- Response bodies are passed through byte for byte (no transparent decompression).
- Limits: request bodies over `max_body_bytes` get 413 (default 32 MiB; `-1` disables). Timeouts:
  `timeouts.read_header` (client headers, 10 s), `timeouts.idle` (keep-alive, 120 s),
  `timeouts.upstream_dial` (5 s), `timeouts.upstream_header` (time to the app's response headers,
  60 s). There is deliberately no total request timeout, so long downloads, SSE and WebSockets work.
- An unreachable app gives a plain `502 Bad Gateway`.
- `routes: [{host, upstream}]` send a `Host` (port ignored, case-insensitive) to its own upstream;
  everything else goes to `upstream`.

## Sessions

Each client gets a session, keyed by the `__ft` cookie when it sends a valid one, otherwise by a hash
of its IP address, user agent and `Accept-Language`. The gateway sets `__ft` (HttpOnly, SameSite=Lax,
30 days) only on responses Flytrap serves itself (decoys, misdirect pages), never on the app's
responses, so app caching is unaffected. A cookie handed to a hash-keyed session joins that session.

Sessions live in memory: an LRU of `sessions.max` entries (default 100,000), forgotten after
`sessions.ttl` without a request (default 30 min). A session's numbers are what rules see as
`session.*` (requests, requests in the last minute, distinct paths, 404s and secret-file requests in
the last minute, decoy hits, median gap between requests, age, label and confidence of its incident,
whether it self-reported, whether it has the cookie). The label comes back from the trap server after
the session's first recorded event.

A session is written to the database when it touches a decoy or hits a rule: every such event carries
a snapshot in `detail.session`, and the trap server keeps one row per session and incident (shown on
the console's incident page).

## Decoy routes

The gateway answers these paths with a decoy when the app returns 404 for them (GET and HEAD only):

| Route | Decoy | What it holds |
|---|---|---|
| `/.env` | honey file | database URL, internal API URL and token, an admin console URL |
| `/.git/config` | breadcrumb | a remote URL with a deploy token |
| `/backup/*.sql.gz` | honey file | a gzipped SQL dump with a replication login |
| `/api/internal/*` | tripwire | a 401 JSON error that sends the client to a token URL |
| `/.well-known/mcp.json` | MCP decoy | an MCP server entry pointing at the decoy MCP server |

Each route is a real minted decoy in the manifest (`mode: gateway`, location `gateway:<route>`), so a
fetch is a tracked decoy touch (event kind `virtual-decoy`, `detail.served_because:
upstream_404 | claimed | misdirect`) and alerts like any other decoy, and every credential inside
leads to the trap server. They are minted once per trap server and reused by every gateway that
reports to it (two gateways starting at the same moment may each mint a set; both stay valid).
Credentials point at the trap's `trap.public_url`, or at `gateway.trap_url` when set.

- `claim_paths` lists routes (same pattern syntax: exact, `/prefix/*`, or a `*` glob in the last
  segment) that Flytrap answers without asking the app. A claimed path that matches no decoy route
  gets the generic decoy (a "session expired" sign-in page or JSON error with a tracked link). Only
  claim paths your app does not serve.
- `decoy_routes` limits the routes to a subset (for example drop `/api/internal/*` if your app uses
  that prefix and answers 404 under it for missing records). `disable_decoys: true` turns them all off.

### Breadcrumbs

- `breadcrumbs.robots` (default on): if the app has no `robots.txt`, the gateway serves one with
  `Disallow:` lines for the decoy routes; if it has one (uncompressed, under 512 KiB), a
  `User-agent: *` group with those lines is appended. The gateway asks the app for `robots.txt`
  without compression to do this.
- `breadcrumbs.html` (default off): appends one HTML comment pointing at a decoy route to `text/html`
  200 responses. Off by default because it changes response bodies, which can matter for caches,
  Subresource Integrity or strict CSP reporting. When on, the gateway requests HTML pages from the app
  without compression; compressed HTML is never modified.

## Actions

Rules decide what happens to a request (precedence `skip` > `block` > `tarpit` > `misdirect` > `log`;
only rules in `enforce` mode act, see [rules.md](rules.md)):

| Action | What the gateway does |
|---|---|
| `log` | nothing; the hit is recorded |
| `misdirect` | answers with a decoy instead of asking the app: the route's decoy on a decoy route, the generic decoy elsewhere |
| `tarpit` | waits `tarpit.min_delay`–`max_delay` (capped at 10 s) inside the trap's concurrency cap, then forwards; with no free slot it forwards at once |
| `block` | `403 Forbidden` with a neutral page (opt-in per rule) |
| `skip` | forwards and runs no further rules for this request (allowlist) |

Request-phase rules act on the request they match. Session-phase rules run after the response has been
sent (they never delay it) and, when an enforcing one matches, flag the session: its action then
applies to the session's following requests for `flag_ttl` (default 15 min).

## Health and metrics

`/healthz` and `/readyz` are on the gateway's admin listener (standalone) or the trap's admin
listener (`flytrap up`), not on the proxy port: the gateway must not shadow an app's own `/healthz`
or show visitors that Flytrap is there. If a load balancer can only probe the proxy port, set
`health_path` (for example `/-/gateway-ready`) to answer there too.

Prometheus metrics (`/metrics`):

| Metric | Type | Labels |
|---|---|---|
| `flytrap_gateway_requests_total` | counter | `action`: pass, decoy, misdirect, tarpit, block, skip |
| `flytrap_gateway_upstream_seconds` | histogram | time from forwarding to the app's response headers |
| `flytrap_gateway_overhead_seconds` | histogram | time the gateway added (rules, sessions, proxying) |
| `flytrap_gateway_rule_hits_total` | counter | `rule`, `mode` (log, enforce) |
| `flytrap_gateway_decoy_hits_total` | counter | `route` |
| `flytrap_gateway_sessions` | gauge | |
| `flytrap_gateway_upstream_up` | gauge | `upstream` (TCP connect every 10 s) |
| `flytrap_gateway_engine_errors_total` | counter | |
| `flytrap_gateway_events_dropped_total` | counter | |
| `flytrap_gateway_info` | gauge | `id`, `version` |

The trap server's own metrics (`flytrap_events_total{kind}`, `flytrap_incidents_24h`,
`flytrap_decoys{status}`, `flytrap_rules_loaded`, `flytrap_rules_feed_info{version}`,
`flytrap_gateway_instances`, …) are on its admin listener. Every gateway also sends a stats snapshot
to the trap server every 10 s for the console's Gateway page (`GET /api/v1/gateway`).

## Overhead

`go test -run XXX -bench Overhead -benchtime 20000x ./internal/gateway` sends the same small JSON
request straight to a test app and through the gateway (with the managed rules built into the
binary), and reports latency percentiles and the gateway's own overhead measurement. The target is
under 1 ms added at p99. On a 2-vCPU VM running client, gateway and app in one process:

| | overhead p50 | overhead p99 |
|---|---|---|
| gateway, no rules | 0.02 ms | 0.09 ms |
| gateway, 38 managed rules | 0.12 ms | 0.46 ms |

Most of the cost with rules is CEL evaluation of the request phase; session-phase rules run after the
response is sent.

## Configuration reference

```yaml
gateway:
  listen: 0.0.0.0:8080
  upstream: http://127.0.0.1:3000
  routes: []                     # [{host, upstream}]
  admin_listen: 127.0.0.1:9091   # standalone only
  server: ""                     # trap server admin URL (standalone; default $FLYTRAP_SERVER or the dashboard address)
  id: ""                         # instance name in the console (default gw-<hostname>)
  trusted_proxies: []            # CIDRs or IPs
  max_body_bytes: 33554432       # 0 = default, -1 = no limit
  timeouts: {read_header: 10s, idle: 120s, upstream_dial: 5s, upstream_header: 60s}
  claim_paths: []
  decoy_routes: []               # default: all built-in routes
  disable_decoys: false
  trap_url: ""                   # base URL planted in gateway decoys (default trap.public_url)
  breadcrumbs: {robots: true, html: false}
  sessions: {max: 100000, ttl: 30m}
  flag_ttl: 15m
  health_path: ""
```
