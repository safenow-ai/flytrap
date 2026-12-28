# Console API (`/api/v1`)

The console API is served by the admin listener (`dashboard.listen`, default `127.0.0.1:7070`). The
console SPA uses it, and so can scripts. The older `/api/*` endpoints stay for the CLI and are not
covered here.

The console's TypeScript types (`console/src/api/types.ts`) mirror the shapes below. When this file
and the code disagree, the code is wrong.

## Conventions

- JSON, UTF-8. Request bodies are JSON (`Content-Type: application/json`), at most 1 MiB.
- Times are RFC 3339 strings in UTC with fractional seconds, e.g. `"2026-12-19T10:21:07.123456Z"`.
  A time that may be missing is `null`, never `""` or the zero time.
- Every field listed is always present. Lists are `[]` when empty, maps are `{}` when empty.
  Fields marked `| null` may be `null`.
- Errors: a non-2xx status with `{"error": "human readable message"}`.

  | Status | When |
  |---|---|
  | 400 | bad query parameter or body |
  | 401 | not authenticated |
  | 403 | cookie session without a valid `X-Flytrap-CSRF` header on a write |
  | 404 | unknown ID |
  | 409 | conflicting state (e.g. feed rollback with no older version) |
  | 429 | too many login attempts |
  | 503 | the subsystem is not running (rules engine, feed) |

- Attacker-controlled strings (paths, user agents, headers, self-reports, `detail` values) are
  returned as sent, after the trap's own cleaning. Render them as text, never as HTML.

## Authentication

Two ways, checked in this order:

1. `Authorization: Bearer <admin token>` (CLI, scripts). No CSRF header needed.
2. The `flytrap_console` cookie from `POST /api/v1/session`. `HttpOnly`, `SameSite=Strict`,
   `Path=/`, `Secure` when the listener is reached over TLS, valid for 12 hours. Every
   `POST`/`PATCH`/`PUT`/`DELETE` made with the cookie must carry the header
   `X-Flytrap-CSRF: <csrf_token>`.

The admin token is in `$FLYTRAP_HOME/admin.token` (or `$FLYTRAP_TOKEN`). `flytrap up` prints a
one-click login link (`/login?token=...`) that creates the same cookie session and redirects to `/`.

### `POST /api/v1/session`

Body: `{"token": "<admin token>"}`. Wrong token: 401. More than 10 failed attempts per minute from
one address: 429.

Response 200 (and `Set-Cookie: flytrap_console=...`):

```json
{
  "authenticated": true,
  "method": "cookie",
  "csrf_token": "b1d2…",
  "expires_at": "2026-12-19T22:21:07Z",
  "version": "0.4.0"
}
```

### `GET /api/v1/session`

The current session, same shape as above. `method` is `"cookie"` or `"bearer"`; with bearer auth
`csrf_token` is `""` and `expires_at` is `null`. Not authenticated: 401. The SPA calls this on load
to decide between the login screen and the app, and to recover the CSRF token after a reload.

### `DELETE /api/v1/session`

Ends the cookie session (needs the CSRF header). Response 204, and the cookie is cleared.

## Pagination

List endpoints with a `cursor` parameter return:

```json
{ "items": [ … ], "next_cursor": "MTczNDYwMjg2NzEyMzQ1Njc4OTo4MTI" }
```

- `limit`: 1 to 500, default 50.
- `cursor`: omit for the first page; then pass the previous `next_cursor` unchanged. It is opaque.
- `next_cursor` is `null` on the last page.
- Items are newest first. A cursor is stable for events. Incidents are ordered by `last_seen`,
  which moves while an incident is active, so an active incident can move to the first page while
  you page through older ones.

## Objects

### Event

One touch: an HTTP request to a decoy, a gateway rule hit, a Postgres login, a CloudTrail call.

```json
{
  "id": 812,
  "incident_id": "inc_01J8Z3K4M5N6P7Q8",
  "decoy_id": "dcy_7f3a9c21",
  "decoy_type": "api-token",
  "kind": "rule-hit",
  "protocol": "http",
  "source_ip": "203.0.113.7",
  "user_agent": "python-httpx/0.27.0",
  "method": "GET",
  "path": "/.env",
  "headers": { "accept": "*/*" },
  "detail": { },
  "time": "2026-12-19T10:21:07.123456Z",
  "label": "ai_agent"
}
```

- `incident_id`, `decoy_id`, `decoy_type`, `method`, `path` may be `""`.
- `label` is the verdict label of the event's incident, `""` when it has none.
- `kind`: a token kind (`beacon`, `tripwire`, `api`, `mcp`, `pg-user`, `pg-password`, `aws-key`),
  or `probe`, `tarpit`, `test`, `file-open`, `mcp-connect`, `mcp-list`, `mcp-call`, `mcp-invalid`,
  `virtual-decoy` (a gateway decoy route was served), `rule-hit` (a gateway rule matched).
- `protocol`: `http`, `mcp`, `postgres`, `aws`, `host`, `test`.
- `detail` depends on `kind`. Keys the console can rely on:

  | kind | detail keys |
  |---|---|
  | `rule-hit` | `rule` (ID), `rule_version` (number), `name` (rule name), `severity`, `action` (`log`\|`misdirect`\|`tarpit`\|`block`\|`skip`), `simulated` (bool: the rule is in log mode, nothing was done), `phase`, `source` (`managed`\|`custom`), `evidence` (string[]), `score` (number), `suppressed` (optional number: log-mode hits of this rule and session not recorded since the last one), `query` (optional), `session` (Session snapshot, below; from the gateway), `gateway` (instance ID) |
  | `virtual-decoy` | `route` (the decoy route pattern, e.g. `/backup/*.sql.gz`), `served_because` (`upstream_404`\|`claimed`\|`misdirect`), `session`, `gateway` |
  | `tarpit` | `page`, `delay_ms`, `via` |
  | any | `self_report` (`{client?, model?, operator?, task?}`: what the visitor said about itself, unverified) |

### Session snapshot (`detail.session`)

What the gateway knew about the visitor's session when the event happened.

```json
{
  "id": "h_5e0c9a1b2f3d4e5f6a7b8c9d",
  "requests": 41,
  "requests_1m": 12,
  "distinct_paths": 30,
  "not_found_1m": 9,
  "secret_path_hits_1m": 3,
  "decoy_hits": 2,
  "rule_hits": 4,
  "median_gap_ms": 850,
  "age_s": 95,
  "has_cookie": false,
  "self_reported": false
}
```

`id` starts with `c_` when the session is keyed by the `__ft` cookie, `h_` when it is a hash of
IP, user agent and Accept-Language.

### Incident

```json
{
  "id": "inc_01J8Z3K4M5N6P7Q8",
  "source_ip": "203.0.113.7",
  "asn": "",
  "user_agent": "python-httpx/0.27.0",
  "first_seen": "2026-12-19T10:20:01.5Z",
  "last_seen": "2026-12-19T10:24:44.1Z",
  "event_count": 37,
  "decoy_ids": ["dcy_7f3a9c21"],
  "verdict": { "label": "ai_agent", "confidence": 0.86, "evidence": ["tripwire_followed", "timing:steady"] },
  "tarpit_requests": 4,
  "tarpit_seconds": 9.5,
  "internal": false,
  "test": false,
  "attribution": { "client": "claude-code/2.1", "model": "claude-x" },
  "rule_hits": 6
}
```

- `verdict.label`: `ai_agent`, `scanner`, `human`, `internal_agent`, `unknown`, `test`.
  `confidence` is 0 to 1. `evidence` items are codes, optionally with a value after a colon
  (`fan_out:3`, `client:agent_ua:claude`).
- `attribution` is what the visitor said about itself (keys `client`, `model`, `operator`,
  `task`). Unverified: show it as "Self-reported (unverified)".
- `rule_hits` counts the incident's `rule-hit` events.

### Decoy

```json
{
  "id": "dcy_7f3a9c21",
  "type": "api-token",
  "pack_id": "env-internal-api-token",
  "location": "repo:payments-api/.env.production",
  "host": "build-01",
  "root": "/srv/payments-api",
  "file": ".env.production",
  "mode": "append",
  "parent_id": "",
  "status": "active",
  "source": "planted",
  "meta": { },
  "created_at": "2026-12-01T09:00:00Z",
  "removed_at": null,
  "last_touched": "2026-12-19T10:21:07Z",
  "touches": 12
}
```

- `status`: `active` or `removed` (removed decoys stay armed).
- `source`: `planted` (by `flytrap plant`), `chain` (handed out by the fake API or MCP decoy),
  `gateway` (a gateway decoy route), `ci`.
- `mode`: `append`, `create`, `ci`, `chain`, `gateway`.
- Decoy values (tokens) and file contents are never returned by this API.

### Rule

```json
{
  "id": "FT-1203",
  "version": 2,
  "name": "Secret-file sweep",
  "description": "One client asks for three or more well-known secret files within a minute.",
  "severity": "high",
  "phase": "request",
  "source": "managed",
  "origin": "local",
  "tags": ["recon", "secrets"],
  "evidence": ["ai_agent", "scanner"],
  "score": 2.5,
  "default_action": "misdirect",
  "default_mode": "log",
  "action": "misdirect",
  "mode": "enforce",
  "enabled": true,
  "override": { "enabled": null, "action": null, "mode": "enforce" },
  "fleet_override": null,
  "hits_24h": 4
}
```

- `severity`: `info`, `low`, `medium`, `high`, `critical`. `phase`: `request`, `session`.
  `source`: `managed` (from the rules feed) or `custom`.
- `action`, `mode`, `enabled` are the effective values after overrides and the global
  `rules.mode`. `default_action` / `default_mode` are what the rule file says.
- `origin`: `local` (the rules feed or the custom rules directory) or `fleet` (a custom rule
  delivered by a management server, [fleet.md](fleet.md)).
- `override` is `null` when nothing is overridden. Inside it each field is `null` when that field is
  not overridden. It merges the config file's overrides, the console's (stored in the database, which
  win over the config) and a management server's (which win over both).
- `fleet_override` is the management server's part of `override` (same shape), `null` when it sets
  nothing for this rule. A field set there is fleet-managed: a console `PATCH` of the same field is
  stored but does not take effect while the fleet sets it.
- `expression` (string) and `eval_errors` (number: evaluations that errored and failed open since the
  rules were loaded) are also present.
- `hits_24h` counts `rule-hit` events in the last 24 hours (log-mode hits included).

### Feed status

```json
{
  "version": "2026.12.18.1",
  "released_at": "2026-12-18T06:00:00Z",
  "source": "feed",
  "url": "https://raw.githubusercontent.com/safenow-ai/flytrap-rules/main/latest.json",
  "auto_update": true,
  "pinned": "",
  "last_check": "2026-12-19T06:12:00Z",
  "next_check": "2026-12-20T06:31:00Z",
  "last_error": "",
  "signature": "ok",
  "changelog": "FT-1207: new rule, log mode",
  "history": [
    { "version": "2026.12.18.1", "released_at": "2026-12-18T06:00:00Z", "installed_at": "2026-12-18T06:31:00Z", "current": true },
    { "version": "2026.12.11.1", "released_at": "2026-12-11T06:00:00Z", "installed_at": "2026-12-11T06:40:00Z", "current": false }
  ]
}
```

- `source`: `embedded` (the bundle built into the binary) or `feed`.
- `signature`: `ok`, or `unsigned` for a bundle loaded from a local directory.
- `pinned` is `""` when not pinned. `last_check` / `next_check` / `released_at` may be `null`.

## Endpoints

### `GET /api/v1/overview?range=1h|24h|7d|30d`

`range` defaults to `24h`. Buckets: `1h` → 12 × 5 min, `24h` → 24 × 1 h, `7d` → 28 × 6 h,
`30d` → 30 × 1 day. Test incidents are excluded.

```json
{
  "range": "24h",
  "from": "2026-12-18T10:00:00Z",
  "to": "2026-12-19T10:00:00Z",
  "bucket_seconds": 3600,
  "totals": {
    "events": 512,
    "incidents": 7,
    "ai_agent_incidents": 2,
    "decoy_touches": 31,
    "rule_hits": 140,
    "blocked": 0,
    "misdirected": 12
  },
  "series": [
    { "t": "2026-12-18T10:00:00Z", "events": 20, "decoy_touches": 1, "rule_hits": 4, "incidents": 1 }
  ],
  "top_sources": [
    { "source_ip": "203.0.113.7", "events": 120, "decoy_touches": 9, "label": "ai_agent", "incident_id": "inc_…", "last_seen": "2026-12-19T09:58:00Z" }
  ],
  "top_rules": [
    { "rule": "FT-1203", "name": "Secret-file sweep", "severity": "high", "hits": 40 }
  ],
  "top_decoys": [
    { "decoy_id": "dcy_7f3a9c21", "type": "api-token", "location": "repo:payments-api/.env.production", "touches": 9, "last_touched": "2026-12-19T09:58:00Z" }
  ],
  "latest_incidents": [ { "…": "Incident" } ]
}
```

- `series` has exactly one entry per bucket, oldest first; `t` is the bucket start.
- `blocked` / `misdirected` count enforced (not simulated) rule hits with that action.
- Top lists have at most 10 entries. `label` / `incident_id` in `top_sources` are those of the
  source's latest incident (`""` if none).
- `latest_incidents`: the 10 most recently active incidents.

### `GET /api/v1/events`

Query parameters (all optional, combined with AND):

| Parameter | Meaning |
|---|---|
| `cursor`, `limit` | pagination |
| `from`, `to` | time range, RFC 3339 (`from` inclusive, `to` exclusive) |
| `kind` | comma-separated kinds, e.g. `rule-hit,virtual-decoy` |
| `label` | verdict label of the event's incident |
| `rule` | rule ID (`rule-hit` events whose `detail.rule` matches) |
| `decoy` | decoy ID |
| `source` | source IP (exact) |
| `incident` | incident ID |
| `q` | case-insensitive substring of path, user agent, source IP, kind, decoy ID or detail |

Response: `{"items": [Event], "next_cursor": string | null}`.

### `GET /api/v1/incidents`

Parameters: `cursor`, `limit`, `label` (verdict label), `q` (substring of ID, source IP, user agent
or attribution), `include_test` (`true` to include test incidents; default excluded).

Response: `{"items": [Incident], "next_cursor": string | null}`.

### `GET /api/v1/incidents/{id}`

```json
{
  "incident": { "…": "Incident" },
  "events": [ { "…": "Event, oldest first" } ],
  "events_truncated": false,
  "decoys": [ { "…": "Decoy" } ],
  "rule_hits": [
    { "rule": "FT-1203", "name": "Secret-file sweep", "severity": "high", "action": "misdirect", "simulated": false,
      "count": 4, "first_seen": "2026-12-19T10:20:03Z", "last_seen": "2026-12-19T10:21:00Z" }
  ],
  "verdict": { "label": "ai_agent", "confidence": 0.86, "evidence": ["tripwire_followed", "timing:steady"] },
  "attribution": { "self_reported": { "client": "claude-code/2.1", "model": "claude-x" }, "verified": false },
  "sessions": [
    { "id": "h_5e0c…", "incident_id": "inc_01J8Z3K4M5N6P7Q8", "gateway": "gw-web-1", "source_ip": "203.0.113.7",
      "user_agent": "python-httpx/0.27.0", "first_seen": "…", "last_seen": "…", "requests": 41, "decoy_hits": 2, "rule_hits": 4,
      "action": "misdirect" }
  ]
}
```

- `events`: at most the first 1000, oldest first; `events_truncated` says whether there were more.
- `decoys`: the decoys this incident touched.
- `rule_hits`: one row per rule and action/simulated combination.
- `attribution.self_reported` is the same map as `incident.attribution`; `verified` is always
  `false`.
- `sessions`: gateway sessions linked to this incident (empty without a gateway). `action` is the
  action the session is flagged with, `""` if none.

404 for an unknown ID.

### `GET /api/v1/decoys`

Parameters: `status` (`active` or `removed`; default both), `source` (`planted`, `chain`,
`gateway`, `ci`).

Response: `{"items": [Decoy]}`, newest first. Not paginated.

### `GET /api/v1/rules`

```json
{ "items": [Rule], "global_mode": "enforce", "loaded": true, "feed": FeedStatus | null }
```

`global_mode` is `log` when `rules.mode: log` (or a management server's `global_mode`) makes every
rule simulate-only. `loaded` is `false` (and `items` is `[]`) when no rules engine is running.

### `GET /api/v1/rules/custom`

Every custom rule this server loads, as YAML: its custom rules directory and rules from a management
server. Standalone `flytrap gateway` instances read it every 30 s ([gateway.md](gateway.md)).

```json
{
  "items": [ { "id": "C-block-list", "yaml": "id: C-block-list\nversion: 1\n…", "origin": "fleet" } ],
  "global_mode": "enforce"
}
```

- `yaml` holds exactly one rule (without its tests). `origin` is `local` or `fleet`.
- `global_mode` is the effective global mode (`enforce` or `log`).
- 503 without a rules engine. Servers older than 0.4 answer 404.

### `PATCH /api/v1/rules/{id}`

Body: any of `{"enabled": bool | null, "action": string | null, "mode": string | null}`.
An omitted field is left alone; `null` removes that field's override. `action` must be one of
`log`, `misdirect`, `tarpit`, `block`, `skip`; `mode` one of `log`, `enforce`.

Response 200: the updated Rule. 400 for invalid values, 404 for an unknown rule, 503 without a
rules engine.

### `GET /api/v1/rules/feed`

Response: Feed status. 503 when the feed client is not running.

### `POST /api/v1/rules/feed/update`, `POST /api/v1/rules/feed/rollback`

No body. `update` checks the feed now and installs a newer signed bundle if there is one;
`rollback` goes back to the previous installed version. Response 200: Feed status after the action.
409 when there is nothing to roll back to, 502 when the feed cannot be reached or a bundle fails
verification (the current rules stay in place), 503 when the feed client is not running.

### `GET /api/v1/gateway`

```json
{
  "configured": true,
  "instances": [
    {
      "id": "gw-web-1",
      "version": "0.4.0",
      "mode": "in-process",
      "listen": ":8080",
      "started_at": "2026-12-19T08:00:00Z",
      "last_report": "2026-12-19T10:00:05Z",
      "stale": false,
      "routes": [ { "host": "", "upstream": "http://127.0.0.1:3000", "healthy": true, "last_error": "" } ],
      "rps": 12.5,
      "sessions": 230,
      "requests": 81234,
      "overhead_ms": { "p50": 0.03, "p99": 0.21 },
      "upstream_ms": { "p50": 8.2, "p99": 61.0 },
      "actions": { "pass": 81100, "decoy": 20, "misdirect": 12, "tarpit": 0, "block": 0, "skip": 102 },
      "engine_errors": 0,
      "events_dropped": 0
    }
  ],
  "routes": [ { "host": "", "upstream": "http://127.0.0.1:3000", "healthy": true, "last_error": "" } ],
  "rps": 12.5,
  "sessions": 230,
  "overhead_ms": { "p50": 0.03, "p99": 0.21 },
  "upstream_ms": { "p50": 8.2, "p99": 61.0 },
  "actions": { "pass": 81100, "decoy": 20, "misdirect": 12, "tarpit": 0, "block": 0, "skip": 102 }
}
```

- One instance per running gateway (in-process with `flytrap up`, or a remote `flytrap gateway`
  that reports to this server every 10 s). An instance that has not reported for 60 s has
  `stale: true`; after 10 minutes it is dropped.
- Top-level `routes`, `rps`, `sessions`, `actions` are summed over non-stale instances; latency
  percentiles are computed from their merged histograms. `configured` is `false` and the lists are
  empty when no gateway reports.
- `host` `""` is the default route. `healthy` comes from a TCP connect to the upstream every 10 s.
- `actions` count requests since the instance started: `pass` (forwarded unchanged), `decoy` (a
  decoy route answered), `misdirect`, `tarpit`, `block`, `skip`.
- Latencies are over the last 5 minutes; `0` when there was no traffic.

### `GET /api/v1/settings`

```json
{
  "version": "0.4.0",
  "uptime_s": 7200,
  "trap": {
    "public_url": "https://trap.example.com",
    "listen": "0.0.0.0:7071",
    "postgres": { "enabled": true, "listen": "0.0.0.0:5433", "public": "db.example.com:5433" }
  },
  "admin": { "listen": "127.0.0.1:7070" },
  "alerts": [
    { "name": "slack", "last_ok": "2026-12-19T09:00:00Z", "last_error": "", "last_error_at": null }
  ],
  "retention_days": 90,
  "gateway": { "configured": true },
  "rules": { "mode": "enforce", "loaded": true }
}
```

`alerts` lists configured channels only (`slack`, `discord`, `webhook`, `email`). Secrets such as
webhook URLs and passwords are never returned.

### `POST /api/v1/settings/test-alert`

No body. Records a test incident and sends it to every channel, synchronously.

```json
{
  "incident_id": "inc_…",
  "channels": [ { "name": "slack", "ok": true, "error": "", "ms": 412 } ]
}
```

### `GET /api/v1/stream`

Server-Sent Events. Works with `EventSource` and the cookie (same origin) or with a bearer header.

```
retry: 3000

event: event
id: 812
data: {Event}

event: rule-hit
id: 813
data: {Event}

event: incident
data: {Incident}

event: decoys
data: {}

: ping
```

- `event`: every recorded event except rule hits. `rule-hit`: rule-hit events. A live tail of all
  events listens to both.
- `incident`: the incident an event was added to, after the verdict was updated.
- `decoys` (data `{}`): the decoy manifest changed (planted, removed, or a chained decoy was handed
  out); refetch `GET /api/v1/decoys`.
- `types=event,incident` (optional, any of `event`, `rule-hit`, `incident`, `decoys`) limits what is
  sent.
- A comment line `: ping` every 25 s keeps proxies from closing the stream. There is no replay:
  after a reconnect, fetch the lists again.
- A slow client that falls more than 256 messages behind is disconnected.

## Not for the console

### `POST /api/v1/gateway/report`

Used by `flytrap gateway` instances (bearer auth) to send what they saw: a batch of events (decoy
touches and rule hits, each with its session snapshot) and a stats snapshot for
`GET /api/v1/gateway`. The response carries the verdict of each event's incident so the gateway can
use it as `session.label`. Shapes: `trap.GatewayReport` and `trap.GatewayReportResult` in
`internal/trap/apiv1_gateway.go`.

### Other paths on the admin listener

| Path | Auth | What |
|---|---|---|
| `GET /metrics` | none | Prometheus metrics (trap, and the gateway when `flytrap up` runs it) |
| `GET /healthz` | none | `200 ok` while the process runs |
| `GET /readyz` | none | `200 ok` once listeners and the database are up, else 503 |
| `GET /login?token=…` | token | creates a cookie session and redirects to `/` |
| `GET /*` | none | the console SPA (`index.html` for unknown paths without a file extension) |
