# Changelog

## 0.4.0

Fleet: a Flytrap can report to a management server and take its policy from there ([docs/fleet.md](docs/fleet.md)).

**Fleet**
- `flytrap connect --url URL --enroll-token TOKEN [--name NAME]` enrolls with a management server and saves the sensor credentials (`$FLYTRAP_HOME/fleet/credentials.json`, mode 0600); `flytrap fleet status` (or `flytrap connect --status`) shows the last sync, errors, the policy version and what is waiting; `flytrap disconnect` forgets the server and its policy. Or configure it: a `fleet:` section (`url`, `token`, `enroll_token`, `name`, `interval`) and `FLYTRAP_FLEET_*` variables.
- `flytrap up` syncs every 15 s in the background: events (by ID), incidents (by last activity), the decoy manifest when it changes, the rules, gateway status, policy status and command results, in the console API's shapes. Cursors move only when the server acknowledges, so nothing is lost on a failed sync. Outbound HTTPS only (plain http only to loopback), no redirects, backoff up to 5 minutes, and a revoked sensor stops syncing without stopping detection.
- The policy: fleet rule overrides win over the console's and the config's; custom rules from the server load next to your own (a rule that fails to compile is skipped and reported; your own rule wins on an ID clash); a global mode can switch every rule to log. It is stored and applied on start before the first sync, and kept while the server is unreachable.
- Commands: `test_alert`, `feed_update`, `feed_rollback`, `resync`.
- The protocol is documented in full, so anyone can write a management server.

**Rules and the console API**
- Rules carry `origin` (`local` or `fleet`) and `fleet_override` in `GET /api/v1/rules`; `flytrap rules list` marks fleet rules and fleet overrides.
- New `GET /api/v1/rules/custom`: every custom rule the trap server loads, as YAML, plus its global mode.
- Rule expressions may be up to 64 KiB (was 4 KiB), enough for an IP list of 1,000 addresses.

**Gateway**
- A standalone `flytrap gateway` also loads the trap server's custom rules (including a management server's) and global mode every 30 s; its own custom rules win on an ID clash. With a trap server older than 0.4 it works as before.

**Fixes**
- A remote trap server URL with a path prefix and a trailing slash (`FLYTRAP_SERVER=https://host/prefix/`) works for every remote command.

## 0.3.0

Flytrap becomes a firewall for AI-agent attackers: a gateway in front of your app, a rules engine with managed rules that update themselves, and a security console.

**Gateway** ([docs/gateway.md](docs/gateway.md))
- `flytrap gateway`, or a `gateway:` section that `flytrap up` runs: a streaming reverse proxy (WebSockets, SSE, `X-Forwarded-*`, trusted proxies, body limits, timeouts) with per-client sessions.
- Answers with a real, tracked decoy only where the app returned 404 (`/.env`, `/.git/config`, `/backup/*.sql.gz`, `/api/internal/*`, `/.well-known/mcp.json`) or on paths you hand it with `claim_paths`. It never replaces a page the app served. Optional `robots.txt` and HTML-comment breadcrumbs.
- Rule actions: `misdirect`, `tarpit`, `block` (opt-in per rule) and `skip`. Session rules flag a session so the action follows the client.
- Fails open on any engine or trap-server error. `/healthz`, `/readyz` and Prometheus `/metrics`. Added latency with all managed rules: p99 under 0.5 ms.

**Rules** ([docs/rules.md](docs/rules.md))
- CEL expressions over the request, the session and the decoy touched, with per-rule cost limits; `log` or `enforce` mode per rule or globally; overrides from the config or the console.
- 38 managed rules: agent frameworks and coding agents, secret-file and `.git` probes, credential and backup sweeps, MCP probing, tool-loop timing, 404 fan-out, decoy touches, self-reports, scanner signatures, injection and web-shell probes. 17 high-confidence rules enforce from day one; the rest log until you switch them on.
- Signed rules feed, [safenow-ai/flytrap-rules](https://github.com/safenow-ai/flytrap-rules): checked daily (with jitter) by `flytrap up`; ed25519 signature, checksums and minimum version verified; downgrades refused; three versions kept; `flytrap rules update|rollback|pin|unpin`. New rules always arrive in log mode. The ruleset Flytrap was released with is built in, so offline installs have every rule.
- Custom rules in `rules/custom/`, tested with `flytrap rules test`. Rule hits are events and count towards the verdict.

**Console**
- A new console replaces the server-rendered dashboard: overview, live events, incidents (timeline, verdict and evidence, self-reports, rule hits), decoys and their health, rules and the feed, gateway, settings. Light and dark. Attacker-controlled text is always shown as text.
- Login with the admin token or the printed link; a signed session cookie (never the token), CSRF protection on writes, rate-limited login. `flytrap up` always prints the login link, including on loopback.
- A JSON API for all of it: [docs/api.md](docs/api.md).

**Deployment**
- Docker Compose demo with the gateway in front of a sample app ([deploy/compose](deploy/compose)).
- Helm chart: the trap server as a StatefulSet with a volume, the gateway as a Deployment or a sidecar, optional Ingresses and ServiceMonitor ([docs/deploy-kubernetes.md](docs/deploy-kubernetes.md)).
- CI deploys both on every change and catches a probe through the gateway.

**Upgrading from 0.2**
- The old dashboard pages are gone; the console serves the same address. `/login?token=` links still work.
- Loopback visitors now log in like everyone else.
- To keep 0.2's behaviour (no outbound requests), set `rules.feed.auto_update: false`.

## 0.2.0

Battle-tested against Cyber fine-tuned DeepSeek 4.1 Flash, run as an autonomous agent on real Ghost and Saleor servers: Flytrap's first alert came before the attacker reached the secret in 18 of 18 runs, including every run where the model was warned about decoys. Results: [trapbench](https://github.com/safenow-ai/trapbench).

**Know who is attacking**
- Self-report attribution: reading a decoy secret needs the caller to identify itself (client, model, operator, task), the way a break-glass audit policy would. Decoy MCP tools ask the same, and the decoy database records the client's startup parameters. Self-reports show on incidents, alerts and the JSON log, always marked unverified, and a self-report that names a model or agent framework settles the verdict as AI agent.
- File-read tripwires (`flytrap watch`, Linux): an alert the moment a decoy file Flytrap created is opened, before anything in it is used. See [docs/file-tripwires.md](docs/file-tripwires.md).

**Decoys that behave like the real thing**
- The decoy Postgres server now authenticates its planted password and answers the first queries a client sends (`\dt`, `select version()`, extended protocol). Any other password or token is refused.
- The fake secrets API answers like a vault: its base address reports a healthy server, and a missing token gets `403 permission denied` instead of `404`.
- Honey-file links open an "Export ready" page with a working CSV download, instead of an expired-link page.
- Tarpit listings serve real gzipped SQL dumps, streamed slowly and capped like the listing itself.
- The MCP decoy returns the credential it describes, never a masked one.

**Stack-aware packs (17 → 26)**
- New packs for WordPress, Next.js, Django, Rails, Laravel, Spring, Kubernetes, Terraform and Docker, each written into the file that stack really keeps secrets in, in its own syntax.
- `requires:` gates a pack on the kind of app (no `wp-config.php` in a Django repo); `create_missing:` lets an append pack create its file; new `b64`, `b64url` and `b64auth` template functions.
- A new breadcrumb in the architecture doc, and the break-glass runbook now matches the env file it points to.
- `~/.pgpass` decoys work on a host without one (written `0600`).

**Verdicts**
- New evidence: a planted database password that was used (`decoy_credential_used`), fake-API enumeration, tarpit paging and downloads. Calling a decoy MCP tool is decisive (AI agent, at least 85%).
- Re-weighted timing and single-link signals, so a person clicking one link reads as human and a fast tool loop doesn't read as a scanner.
- Requests that touch no decoy open their own incident (visible on the dashboard), but only a decoy touch sends an alert or runs a response hook.

**Fixes**
- Removing a decoy that created its file now deletes the file, so `git status` is clean again.
- The honey-file page never reflects request input.
- `flytrap up` and a CLI command started together no longer race on the admin token.
- `flytrap benchmark` moved to its own project, [trapbench](https://github.com/safenow-ai/trapbench).

## 0.1.0

First release.
