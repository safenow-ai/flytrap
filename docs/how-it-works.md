# How it works

```
your repos, servers, CI, AWS canary account
        │  (decoys: env vars, runbooks, honey files, .mcp.json, canary keys)
        ▼
  trap server ── HTTP beacons · fake API · MCP decoy · tarpit · Postgres listener · CloudTrail ingest
        │
        ▼
  pipeline ── incident grouping → classifier (verdict + evidence)
        │
        ├── dashboard (live timeline, decoy map, incident path, health)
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

## Verdicts

| Signal | Looks like | Points toward |
|---|---|---|
| Tripwire followed | acted on an instruction found only inside a decoy | AI agent (weak on its own: a person clicks links) |
| Breadcrumb chain | two or more decoys linked only by prose | AI agent, not a scanner |
| Decoy credential used | a planted password presented to the planted database and accepted | AI agent (decisive in practice: scanners do not log in) |
| MCP tool call | calling a decoy MCP tool | AI agent (decisive: only tooling speaks MCP) |
| API enumeration | three or more paths of the fake secrets API from one source | AI agent (it holds a token and works a list) |
| Tarpit | paging the listing or downloading a dump | AI agent |
| Timing | median gap under 0.4s = burst (weak); 0.8–30s with low variation = steady; longer or irregular = human | scanner / AI agent / human |
| Fan-out | three or more decoys within 10 minutes | AI agent or scanner |
| Client fingerprint | HTTP library user agent, scanner user agent, browser headers | automation / scanner / human |
| Credential pattern | identity check first (`GetCallerIdentity`, `lookup-self`), then enumeration | automation |
| Probing | three or more requests that match no decoy | scanner |

Each signal adds points; the label with the most points wins and the margin sets the confidence (35–97%). Under one point, the verdict is "unknown". An MCP tool call settles the label on its own (85% or better), because nothing but AI tooling makes one. A touch that matches no decoy still opens an incident, so a bare scan is visible on the dashboard; only a decoy touch sends an alert or runs a response hook. Time a visitor spent waiting on the tarpit is subtracted before timing is judged. Sources listed under `detect.internal` become "internal agent" incidents, which doubles as detection of unsanctioned AI agents in your own estate.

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

## Alerts

One alert per incident. It is sent at once, then edited when the verdict changes or the incident passes 5, 20 or 100 events, at most once per `alerts.min_update_interval`. Discord messages and Slack messages (with a bot token) are edited in place; Slack incoming webhooks get a short follow-up; email goes out on a new incident and on a verdict change only.
