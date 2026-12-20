# Getting started

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/safenow-ai/flytrap/main/install.sh | sh
```

Other options: `brew install --cask safenow-ai/tap/flytrap`, the Docker image
`ghcr.io/safenow-ai/flytrap`, a binary from the releases page, or `go install github.com/safenow-ai/flytrap/cmd/flytrap@latest`.

## Run the trap server

```sh
flytrap up
```

| Listener | Default | What it is |
|---|---|---|
| Console and admin API | `127.0.0.1:7070` | keep it on loopback or a private network |
| Trap | `0.0.0.0:7071` | beacons, fake API, MCP decoy, tarpit, CloudTrail ingest |
| Postgres | `0.0.0.0:5433` | the decoy database: accepts only the passwords Flytrap planted, then answers a client's first queries; refuses everything else |

Decoys point at `trap.public_url`. Set it to a hostname or IP of your own that the places you plant decoys can reach, for example `https://ops-internal.example.com`. Data (SQLite database, admin token, JSON log) lives in `~/.flytrap` or `$FLYTRAP_HOME`.

The CLI talks to the server with the admin token in `$FLYTRAP_HOME/admin.token`. To plant on another machine, copy the token there and set `FLYTRAP_SERVER=http://trap-host:7070` and `FLYTRAP_TOKEN=...`.

As a service: see `deploy/systemd/flytrap.service`. In Docker:

```sh
docker run -d --name flytrap -p 127.0.0.1:7070:7070 -p 7071:7071 -p 5433:5433 \
  -e FLYTRAP_PUBLIC_URL=https://ops-internal.example.com -v flytrap:/data ghcr.io/safenow-ai/flytrap
docker logs flytrap   # prints the console login link
```

## Open the console

`flytrap up` prints a login link (`http://127.0.0.1:7070/login?token=…`). Open it, or open the console and paste the admin token from `$FLYTRAP_HOME/admin.token`. The console shows the overview, the live event stream, incidents with their verdicts, decoys, rules and the gateway. It is on the admin listener, so keep that private (a reverse proxy with your own auth, a VPN or an SSH tunnel if you need it from elsewhere).

## Check alerts

Add a channel to `~/.flytrap/config.yaml` (see [configuration](configuration.md)), restart, then:

```sh
flytrap test
```

## Plant

```sh
flytrap plant ./payments-api           # dry run
flytrap plant ./payments-api --apply
```

- `--profile server` (automatic for your home directory) plants into `~/.aws/credentials`, `~/.pgpass` and a notes file.
- `--ci github-actions` prints decoy variables to add to your CI settings.
- `--only api-token,tripwire` limits packs by ID or type. `--packs ./my-packs` adds your own.
- `--tailor` refines names with the configured LLM (it sends file paths and variable names, never values).
- Tripwires and the MCP decoy are skipped in repos with commits in the last 14 days, because your own coding agents would trip them. `--agent-bait` overrides that.
- Planting into a public GitHub repo is refused unless you pass `--public-ok`.

Then tell your secret scanners:

```sh
flytrap allowlist --format gitleaks > .gitleaks.toml
```

## Remove

```sh
flytrap remove ./payments-api
flytrap remove --all          # everything planted on this host
```

Removal uses the manifest on the trap server. A decoy file that was edited since planting is left alone unless you pass `--force`. CI decoys are marked removed; delete the variables by hand.

## Watch decoy files (Linux)

```sh
flytrap watch            # alert the moment a decoy file Flytrap created on this host is opened
```

A decoy normally trips when it is used; `flytrap watch` also catches an agent that only reads it. It watches only files that exist solely as decoys, never your own files that a decoy was appended to. Keep it running under your process supervisor. See [file-read tripwires](file-tripwires.md) for the caveats.

## Put the gateway in front of your app

Decoys in your files catch an attacker who is already inside. The gateway also catches one probing your website: it forwards every request to your app and answers with a decoy only where your app answered 404.

```yaml
# ~/.flytrap/config.yaml
gateway:
  listen: 0.0.0.0:8080
  upstream: http://127.0.0.1:3000   # your app
```

Restart `flytrap up` and send your traffic to port 8080 (or put the gateway behind your load balancer, and list it in `gateway.trusted_proxies`). Then try it:

```sh
curl -s localhost:8080/        # your app, unchanged
curl -s localhost:8080/.env    # your app has none, so this is a decoy; the console shows the touch
```

To run the gateway on its own next to the app, in Docker Compose or on Kubernetes, see [gateway.md](gateway.md), [`deploy/compose`](../deploy/compose) and [deploy-kubernetes.md](deploy-kubernetes.md).

## Rules

The gateway runs the managed rules that come with Flytrap and update themselves daily from [safenow-ai/flytrap-rules](https://github.com/safenow-ai/flytrap-rules):

```sh
flytrap rules status     # active ruleset, signature, next check
flytrap rules list       # every rule, its action and mode
```

High-confidence rules act from day one; the rest only log until you switch them on in the console's Rules page or with `rules.overrides`. Nothing blocks unless you opt in per rule. Write your own in `$FLYTRAP_HOME/rules/custom/`. See [rules.md](rules.md).

## The lab

```sh
flytrap lab up        # writes a sample service under $FLYTRAP_HOME/lab and plants every decoy in it
flytrap lab attack    # demo agent (your model if configured, else simulated)
flytrap lab scan      # a scripted scanner, for comparison
flytrap lab down
```
