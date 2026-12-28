# Configuration

Flytrap reads `$FLYTRAP_CONFIG`, or `$FLYTRAP_HOME/config.yaml` (default `~/.flytrap/config.yaml`). Every field is optional; `config.example.yaml` lists them all with comments.

Environment overrides: `FLYTRAP_HOME`, `FLYTRAP_CONFIG`, `FLYTRAP_DASHBOARD_ADDR`, `FLYTRAP_TRAP_ADDR`, `FLYTRAP_PUBLIC_URL`, `FLYTRAP_PG_ADDR`, `FLYTRAP_PG_PUBLIC_HOST`, `FLYTRAP_SLACK_WEBHOOK`, `FLYTRAP_DISCORD_WEBHOOK`, `FLYTRAP_WEBHOOK_URL`, `FLYTRAP_JSON_LOG`, `FLYTRAP_TAILOR_PROVIDER`, `FLYTRAP_TAILOR_MODEL`, `FLYTRAP_TAILOR_BASE_URL`, `FLYTRAP_TAILOR_API_KEY`, `FLYTRAP_FLEET_URL`, `FLYTRAP_FLEET_TOKEN`, `FLYTRAP_FLEET_ENROLL_TOKEN`, `FLYTRAP_FLEET_NAME`. The CLI also reads `FLYTRAP_SERVER` and `FLYTRAP_TOKEN` to reach a remote trap server.

## Alert channels

```yaml
alerts:
  slack: {webhook_url: https://hooks.slack.com/services/...}
  discord: {webhook_url: https://discord.com/api/webhooks/...}
  webhook: {url: https://siem.example.com/flytrap, secret: change-me}
  email: {smtp_host: smtp.example.com, smtp_port: 587, username: u, password: p, from: flytrap@example.com, to: [sec@example.com]}
```

The webhook body is `{"event": "incident.created" | "incident.updated", "title", "text", "first_step", "incident", "decoys"}`. With a secret, `X-Flytrap-Signature: sha256=<hex HMAC-SHA256 of the body>`.

Alerts include the visitor's self-report when it sent one ("Self-reported (unverified): client … · model … · operator … · task …"); the webhook's `incident` carries it as `attribution`. In Slack and Discord the values are inert code spans and Discord messages never mention anyone.

## File-read tripwires

`flytrap watch [path...]` (Linux) needs no configuration: it uses the same server address and admin token as the other CLI commands (`FLYTRAP_SERVER`, `FLYTRAP_TOKEN`, or the local data directory) and watches the decoy files planted on this host. `--refresh` (default `30s`) sets how often it re-reads the manifest. Run it under your process supervisor, as the user the decoys were planted for. See [file-read tripwires](file-tripwires.md).

## Response hooks

Off until configured. Hooks run once per incident, only for the labels in `respond.labels` at or above `respond.min_confidence`, never for internal or test incidents or private/loopback sources, and at most `respond.max_per_hour` times.

```yaml
respond:
  labels: [ai_agent]
  script: {command: [/usr/local/bin/on-incident.sh]}   # incident JSON on stdin; FLYTRAP_INCIDENT_ID, FLYTRAP_SOURCE_IP, FLYTRAP_VERDICT in env
  cloudflare: {api_token: ..., zone_id: ...}          # adds an IP access rule (mode: block) on your zone
```

## Data retention

Source IPs and request metadata can be personal data (GDPR, India's DPDP Act). `retention_days` (default 90) deletes older events and incidents hourly.

## Gateway

The `gateway:` section puts Flytrap in the traffic path in front of an HTTP app; `flytrap up` runs
the gateway too when `gateway.upstream` or `gateway.routes` is set. Every setting is described in
[gateway.md](gateway.md).

## Rules

The `rules:` section sets the rules engine's global mode (`enforce` or `log`), the custom rules
directory, per-rule overrides (`enabled`, `action`, `mode`) and the managed rules feed (URL,
auto-update, interval, extra public keys). See [rules.md](rules.md).

## Fleet

The `fleet:` section (or `flytrap connect`) connects `flytrap up` to a management server: `url`,
`token` (an already-issued sensor token), `enroll_token` (enroll on start when there are no saved
credentials), `name` (default: the host name) and `interval` (default `15s`). Credentials saved by
`flytrap connect` live in `$FLYTRAP_HOME/fleet/credentials.json`. See [fleet.md](fleet.md).
