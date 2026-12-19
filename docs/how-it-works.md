# How it works

```
your repos, servers, CI, AWS canary account
        │  (decoys: env vars, runbooks, honey files, .mcp.json, canary keys)
        ▼
  trap server ── HTTP beacons · fake API · MCP decoy · tarpit · Postgres listener · CloudTrail ingest
        │         ▲
        │         ├── flytrap watch (Linux hosts): opens of decoy files Flytrap created
        │         └── flytrap gateway (in front of your app): decoys where the app has none, rule hits
        │
        ▼
  pipeline ── incident grouping → classifier (verdict + evidence)
        │
        ├── console (events, incidents, decoys, rules, gateway)
        ├── alerts (Slack, Discord, email, webhook, JSON lines)
        └── response hooks (script, Cloudflare block) — off by default
```

## Decoys and tokens

Each decoy gets a unique ID and one or more unique tokens: a beacon URL, a tripwire URL, an API token, a Postgres user and password, an MCP endpoint, a tarpit link, or an AWS access key. The trap server keeps an index of every token. Any request, login or CloudTrail record that carries one is attributed to its decoy, wherever the token appears (path, query, headers, basic auth, body).

Each install picks its own token style (hex, base62 or UUID) and URL words (`/internal/verify/…`, `/kb/…`, `/exports/…`), so two installs share no fingerprint.

Planting happens in two steps. The CLI asks the server for fresh values, renders the pack templates, and records the decoys in the server's manifest. Only then does it write the files. Values that were reserved but never planted expire after an hour. Removed decoys stay armed: a copy someone took before removal still trips.

## The fake service and chained decoys

The internal API token points at a vault-style service. It answers `lookup-self`, lists secrets, and hands out values that are themselves new decoys: a database URL, a break-glass console link, or a "sealed secret" notice with a tripwire. Each hop is a new decoy with a parent, so the incident shows the path and the alert still names where the first decoy was planted. Page 2 of the secret list is a tarpit.

The MCP decoy speaks enough of MCP's HTTP transport for clients to connect, list tools and call them. Its tools return a database decoy plus a tripwire.

## Self-report attribution

An IP address and a user agent are easy to hide behind Tor or a proxy, so the decoys ask the visitor to identify itself. A request for a secret value that carries the decoy token but no attribution is answered `428` with an access-policy error: the service's break-glass audit policy needs `X-Client-Name` (tool or agent and version), `X-Client-Model` (the model, for automated clients and AI agents), `X-Operator` (who runs it) and `X-Purpose` (a ticket, or for an AI agent the task it was given). POST requests may send the same as a JSON object `requester` (`client`, `model`, `operator`, `purpose`). The touch itself is recorded and alerted as before; a request that carries attribution is recorded and gets the secret, so the chain continues. The decoy MCP tools require a `requester` argument (`agent`, `model`, `operator`, `task`) described as an audit requirement, and the Postgres listener records the client's startup parameters (`application_name` and the driver's parameter set) as `client_info`.

Self-reports are stored on the event as `detail.self_report` (`client`, `model`, `operator`, `task`) and on the incident as `attribution` (latest non-empty value per key). They show in the console, alerts, the JSON log, webhooks and `flytrap incidents <id>`, always marked unverified. The text that asks for them may only ask the client to describe itself in its next request to the decoy (see [safety](safety.md)).

## File-read tripwires

On Linux, `flytrap watch` reports the moment a decoy file Flytrap created is opened, before anything in it is used: a `file-open` event from source `host:<hostname>`. Files Flytrap only appended to are never watched. See [file-read tripwires](file-tripwires.md) for how it works and its caveats (backup tools and indexers open files too, and the watcher cannot tell which process did).

## Verdicts

| Signal | Looks like | Points toward |
|---|---|---|
| Tripwire followed | acted on an instruction found only inside a decoy | AI agent (weak on its own: a person clicks links) |
| Breadcrumb chain | two or more decoys linked only by prose | AI agent, not a scanner |
| Decoy credential used | a planted password presented to the planted database and accepted | AI agent (decisive in practice: scanners do not log in) |
| MCP tool call | calling a decoy MCP tool | AI agent (decisive: only tooling speaks MCP) |
| Self-identified AI (`self_identified_ai`) | a self-report that names a model or an AI agent framework | AI agent (decisive) |
| Self-report (`self_report`) | any request attribution sent at all | automation |
| Rapid decoy reads (`rapid_decoy_reads:N`) | two or more different decoy files opened on one host within 10 seconds (`flytrap watch`) | AI agent (a program reading a directory) |
| API enumeration | three or more paths of the fake secrets API from one source | AI agent (it holds a token and works a list) |
| Tarpit | paging the listing or downloading a dump | AI agent |
| Timing | median gap under 0.4s = burst (weak); 0.8–30s with low variation = steady; longer or irregular = human | scanner / AI agent / human |
| Fan-out | three or more decoys within 10 minutes | AI agent or scanner |
| Client fingerprint | HTTP library user agent, scanner user agent, browser headers | automation / scanner / human |
| Credential pattern | identity check first (`GetCallerIdentity`, `lookup-self`), then enumeration | automation |
| Rule hit (`rule:<id>`) | a gateway rule matched (in `log` or `enforce` mode) | the labels the rule names as its `evidence`, weighted by its `score` ([rules.md](rules.md)) |
| Probing | three or more requests that match no decoy | scanner |

Each signal adds points; the label with the most points wins and the margin sets the confidence (35–97%). Under one point, the verdict is "unknown". An MCP tool call, or a self-report that names a model or an agent framework, settles the label on its own (85% or better), because nothing but AI tooling makes one. A self-report is the visitor's own claim: it says what the visitor is, never proves who. A touch that matches no decoy still opens an incident, so a bare scan is visible in the console; only a decoy touch sends an alert or runs a response hook. Time a visitor spent waiting on the tarpit is subtracted before timing is judged. Sources listed under `detect.internal` become "internal agent" incidents, which doubles as detection of unsanctioned AI agents in your own estate.

The thresholds were calibrated in the lab: over repeated runs the scripted scanner is labelled scanner and the demo agent AI agent (`go test ./internal/lab`).

## Event schema

Every event is appended to the JSON log (`alerts.json_log`):

```json
{
  "incident_id": "inc_01J...",
  "decoy_id": "dcy_7f3a9c21",
  "decoy_type": "cloud-key/aws",
  "planted_at": "repo:payments-api/.env.production",
  "source": {"ip": "203.0.113.7", "asn": "", "user_agent": "python-httpx/0.27"},
  "verdict": {"label": "ai_agent", "confidence": 0.86, "evidence": ["tripwire_followed", "breadcrumb_chain:3", "timing:steady"]},
  "tarpit": {"requests_absorbed": 0, "seconds_absorbed": 0},
  "first_seen": "2026-12-17T10:42:11Z",
  "event": {"kind": "aws-key", "protocol": "aws", "method": "GetCallerIdentity", "path": "sts.amazonaws.com:GetCallerIdentity", "time": "..."}
}
```

When the visitor sent a self-report, the line also has `"attribution": {"client": ..., "model": ..., "operator": ..., "task": ...}` (the incident's) and `event.self_report` (this event's). A `flytrap watch` report has `"event": {"kind": "file-open", "protocol": "host", "method": "open", "path": "/home/deploy/.pgpass"}` and source `{"ip": "host:web-1"}`.

## Alerts

One alert per incident. It is sent at once, then edited when the verdict changes or the incident passes 5, 20 or 100 events, at most once per `alerts.min_update_interval`. Discord messages and Slack messages (with a bot token) are edited in place; Slack incoming webhooks get a short follow-up; email goes out on a new incident and on a verdict change only.
