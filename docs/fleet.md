# Fleet: connecting Flytrap to a management server

A Flytrap that runs `flytrap up` can report to a **management server**: a service that collects
events, incidents, decoys and rules from many Flytraps (each one is a **sensor**) and sends back a
policy (rule overrides, custom rules, a global mode) and a few commands. Detection always runs on the
sensor; the management server only sees what the sensor sends and only changes what the policy below
allows.

The protocol is small and documented here in full, so anyone can implement a management server.

```
flytrap up (sensor) ──HTTPS, every 15 s──▶ management server   POST {url}/sync
        ▲                                        │
        └──────── ack, policy, commands ─────────┘
```

## Connecting

```sh
flytrap connect --url https://fleet.example.com/api/fleet/v1 --enroll-token <token> [--name web-1]
flytrap up                     # syncs in the background
flytrap fleet status           # or: flytrap connect --status   (--json for scripts)
flytrap disconnect             # forget the server
```

- `flytrap connect` enrolls with the management server (`POST {url}/enroll`) and saves the sensor
  credentials in `$FLYTRAP_HOME/fleet/credentials.json` (mode `0600`: `url`, `sensor_id`,
  `sensor_token`, `name`). The name defaults to `fleet.name`, then the host name. Enrolling again
  with the same name re-binds the same sensor and rotates its token.
- A running `flytrap up` notices new credentials within 30 seconds; no restart is needed. It also
  starts syncing at once after a restart.
- `flytrap fleet status` shows the server, the sensor's ID and name, the last sync, the last error,
  the policy version (and policy errors) and how much is waiting to be sent. It reads the files the
  connector keeps, so it works whether `flytrap up` runs or not.
- `flytrap disconnect` deletes the credentials, the sync state, the stored policy and the policy's
  custom rules. Fleet overrides, custom rules and the global mode stop applying (a running
  `flytrap up` drops them within 30 seconds). If `fleet.token` or `fleet.enroll_token` is still set in
  the config or the environment, `flytrap up` connects again on its next start.

## Configuration

Instead of `flytrap connect` (for containers and configuration management):

```yaml
fleet:
  url: https://fleet.example.com/api/fleet/v1
  token: ""            # an already-issued sensor token, used as is
  enroll_token: ""     # enroll on start when there are no saved credentials
  name: ""             # default: the host name
  interval: 15s        # between syncs, unless the server says otherwise
```

Environment: `FLYTRAP_FLEET_URL`, `FLYTRAP_FLEET_TOKEN`, `FLYTRAP_FLEET_ENROLL_TOKEN`,
`FLYTRAP_FLEET_NAME`.

Which credentials are used: `fleet.token` (config or environment) > the saved credentials >
`fleet.enroll_token` (enroll on start, then save the credentials). With `fleet.token` the sensor ID
may be unknown to the sensor; the server identifies the sensor by its token.

The URL must be `https://`. Plain `http://` is accepted only for loopback hosts (`127.0.0.1`,
`::1`, `localhost`), for a management server on the same machine.

## What happens on the sensor

- On start, before the trap serves anything, the last stored policy is applied
  (`$FLYTRAP_HOME/fleet/policy.json`), so it is in force while the server is unreachable.
- Then the connector syncs every 15 s (or `interval_s` from the server), in the background. It never
  sits in the path of trap or gateway traffic: when the management server is slow, down or refuses
  the sensor, detection, alerts and the gateway keep working with the last policy ("fail open").
- Failures (network errors, 429, 5xx) are retried with exponential backoff and jitter, up to
  5 minutes (a `Retry-After` header in seconds is honoured up to that cap). Each new error is logged
  once, and recovery is logged.
- **401** means the sensor was revoked or the token is wrong: the connector logs it once and stops
  syncing. Flytrap keeps running with the last policy. New credentials (`flytrap connect`) resume
  syncing without a restart.
- Memory is bounded: at most 500 events and 200 incidents per sync, a request body of at most
  8 MiB, and at most 100 command results waiting.

## Policy

- **Overrides** are a layer above the config file's and the console's overrides: field by field,
  a fleet override wins (`null` in the policy means "no fleet override for this field"). The console
  (`GET /api/v1/rules`) shows the merged override in `override` and the fleet's part in
  `fleet_override`. A console `PATCH /api/v1/rules/{id}` still works and is stored, but where the
  fleet sets the same field, the fleet's value is the one in effect.
- **Custom rules** are written to `$FLYTRAP_HOME/rules/fleet/` (the directory is replaced as a
  whole) and loaded next to `rules.custom_dir`, with `origin: "fleet"`. Each YAML document must hold
  exactly one rule whose `id` is the given ID and starts with `C-`. A rule that does not parse or
  compile is skipped and reported in `policy.errors`; the others load. A local custom rule with the
  same ID wins (and the fleet rule is reported as an error).
- **`global_mode`** `enforce` or `log` replaces `rules.mode`; `null` leaves the config's mode.
- Standalone gateways that report to this Flytrap get its custom rules (fleet ones included) and
  global mode from `GET /api/v1/rules/custom`, and its merged overrides from `GET /api/v1/rules`
  ([gateway.md](gateway.md)).

## Protocol v1

JSON, UTF-8. Times are RFC 3339 in UTC. Errors: a non-2xx status with `{"error": "…"}`. Every request
carries `User-Agent: flytrap/<version>`. The sensor does not follow redirects.

### `POST {url}/enroll`

Request:

```json
{ "enroll_token": "…", "name": "web-1", "hostname": "web-1", "version": "0.4.0", "os": "linux", "arch": "amd64" }
```

Response 200:

```json
{ "sensor_id": "sen_…", "sensor_token": "…", "name": "web-1", "interval_s": 15 }
```

| Status | Meaning |
|---|---|
| 401 | unknown, revoked or expired enrollment token |
| 403 | the server does not accept more sensors (e.g. a sensor limit) |
| 429 | too many attempts |

Enrolling again with the name of an existing (not revoked) sensor re-binds that sensor and rotates
its token, so a container that restarts without its volume does not create a new sensor each time.
Enrollment tokens are reusable until revoked or expired.

### `POST {url}/sync`

`Authorization: Bearer <sensor_token>`. Body at most 8 MiB.

Request:

```json
{
  "protocol": 1,
  "sensor": { "id": "sen_…", "name": "web-1", "version": "0.4.0", "hostname": "web-1", "os": "linux", "arch": "amd64",
              "started_at": "2026-12-28T09:58:00Z", "uptime_s": 120, "public_url": "https://ops.example.com", "mode": "up" },
  "events": [ "Event", "…" ],
  "more_events": false,
  "incidents": [ "Incident", "…" ],
  "decoys": [ "Decoy", "…" ],
  "decoys_hash": "9f2c…",
  "rules": { "items": [ "Rule", "…" ], "global_mode": "enforce", "loaded": true, "feed": "FeedStatus or null",
             "load_errors": [ { "id": "C-x", "file": "x.yaml", "error": "…" } ] },
  "gateway": "GET /api/v1/gateway or null",
  "policy": { "version": 7, "errors": [ { "rule_id": "C-x", "error": "…" } ] },
  "command_results": [ { "id": "cmd_…", "ok": true, "error": "", "result": {} } ]
}
```

- Event, Incident, Decoy, Rule, Feed status and the gateway object have exactly the shapes of the
  console API ([api.md](api.md)); a Rule also carries `origin` (`local`: the feed or the custom rules
  directory; `fleet`: delivered by the management server) and `fleet_override`.
- `events`: events with an ID above the last acknowledged one, in ascending ID order, at most 500.
  `more_events` is `true` when more are waiting; the sensor then syncs again right away.
- `incidents`: incidents (test incidents included) whose `last_seen` is at or after the last
  acknowledged time, least recently active first, at most 200. An incident that is still active is
  sent again each time it changes.
- `decoys` is `null` unless the manifest's hash differs from the last acknowledged `decoys_hash` (or
  a `resync` was asked for); then it is the whole manifest. `decoys_hash` (sha256, hex, of the
  stored manifest: every decoy, its status and when it was last touched) is always present. Treat it
  as opaque: compare it, don't recompute it.
- `rules` is `null` unless the rules changed (ignoring the `hits_24h` and `eval_errors` counters) or
  5 minutes passed since they were last sent (or a `resync` was asked for).
- `gateway` is sent on every sync while a gateway reports to this sensor, else `null`.
- `policy.version` is the version of the policy in force (`0` for none); `errors` are the parts of
  it that could not be applied (`rule_id` `""` for errors not about one rule).
- `command_results` are the results of commands from earlier syncs. They are sent until a sync
  succeeds.
- `sensor.id` may be `""` when the sensor was configured with a token directly.

Response 200:

```json
{
  "ack": { "events_through": 812, "incidents_through": "2026-12-28T10:00:00Z", "decoys_hash": "9f2c…" },
  "interval_s": 15,
  "policy": null,
  "commands": [ { "id": "cmd_…", "type": "test_alert" } ]
}
```

- **Cursors move only to what the server acknowledges.** A failed sync sends the same data again;
  so does a partial acknowledgment. The server should upsert events by (sensor, event `id`) and
  incidents by (sensor, incident `id`), so re-sends are harmless. A missing or `null` `ack` field
  leaves that cursor where it was. If `events_through` is above the sensor's highest event ID (a new
  database), the sensor starts again from 0.
- `interval_s` (5 to 3600) replaces the sensor's interval; `0` or missing keeps it.
- `policy` is `null` when the sensor's `policy.version` is current, else the whole policy:

  ```json
  {
    "version": 8,
    "global_mode": "enforce",
    "overrides": { "FT-1203": { "enabled": null, "action": null, "mode": "enforce" } },
    "custom_rules": [ { "id": "C-block-list", "yaml": "id: C-block-list\nversion: 1\n…" } ]
  }
  ```

  `global_mode` is `"enforce"`, `"log"` or `null`. The sensor stores the policy, applies it at once
  and reports the new version (and any errors) on the next sync.
- `commands` run once each (a command ID seen again is answered with the stored result, not run
  again); results come back on the next sync, which follows right away:

  | Type | Does | `result` |
  |---|---|---|
  | `test_alert` | records a test incident and sends it to every alert channel (like `POST /api/v1/settings/test-alert`) | `{"incident_id", "channels": [{"name", "ok", "error", "ms"}]}` |
  | `feed_update` | checks the rules feed now (like `POST /api/v1/rules/feed/update`) | Feed status |
  | `feed_rollback` | goes back to the previous rules version | Feed status |
  | `resync` | sends `decoys` and `rules` in full on the next sync | `{}` |
  | anything else | nothing | `ok: false`, `error: "unknown command"` |

- 401: the token is revoked or wrong; the sensor stops syncing (see above). 429 and 5xx: the sensor
  backs off and retries.

### Writing a management server

A minimal server needs two endpoints. `/enroll` checks the enrollment token and returns a sensor ID
and a random token (store only its hash). `/sync` authenticates the bearer token, upserts what it
received, and answers with `ack` set to the highest event `id`, the latest incident `last_seen` and
the `decoys_hash` it stored, `policy: null` unless the sensor's `policy.version` differs from the
current one, and any queued commands.

## Security

- **Outbound only.** The sensor opens HTTPS connections to the management server; nothing listens
  for it. A management server cannot reach the sensor's console or admin API, and the protocol has
  no command that runs code, reads files or changes anything but the rules (overrides, custom rules,
  global mode), the rules feed version and test alerts.
- **What the policy can do.** It can switch rules on, off, to `enforce`, `log` or to any action
  including `block`, and add custom rules (CEL expressions with the same cost limits as local ones).
  Connect only to a management server you trust with that.
- **Tokens.** The sensor token is stored in `$FLYTRAP_HOME/fleet/credentials.json`, readable only by
  its owner (`0600`), and sent only in the `Authorization` header to the configured URL (redirects are
  not followed). An enrollment token passed with `--enroll-token` is not stored. Treat both like
  passwords.
- **What is sent.** Events and incidents include source IP addresses, user agents, request paths,
  headers and other strings an attacker controls, plus what visitors said about themselves; the
  decoy manifest includes host names and file paths where decoys are planted (never decoy values).
  Source IPs can be personal data. Retention on the management server is the server's: Flytrap's
  `retention_days` applies only to the sensor's own database.
- A management server must treat everything it receives as untrusted input (render attacker-controlled
  strings as text, never as HTML).
