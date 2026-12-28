<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
    <img alt="Flytrap: the firewall for AI hackers." src="docs/assets/banner-light.svg" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/safenow-ai/flytrap/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/safenow-ai/flytrap/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/safenow-ai/flytrap/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/safenow-ai/flytrap?sort=semver&color=2ea043"></a>
  <a href="https://github.com/safenow-ai/flytrap/pkgs/container/flytrap"><img alt="Docker image" src="https://img.shields.io/badge/ghcr.io-safenow--ai%2Fflytrap-2496ed?logo=docker&logoColor=white"></a>
  <a href="go.mod"><img alt="Go" src="https://img.shields.io/github/go-mod/go-version/safenow-ai/flytrap?logo=go&logoColor=white"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
</p>

<p align="center">
  <a href="#battle-tested-against-offensive-ai">Battle-tested</a> ·
  <a href="#60-seconds-to-your-first-trip">Quick start</a> ·
  <a href="#put-it-in-front-of-your-app">Gateway</a> ·
  <a href="#rules-that-update-themselves">Rules</a> ·
  <a href="#the-console">Console</a> ·
  <a href="#what-gets-planted">Decoys</a> ·
  <a href="docs/how-it-works.md">How it works</a> ·
  <a href="docs/safety.md">Safety</a>
</p>
Flytrap is an open-source firewall for AI hacking agents. A WAF filters requests by what they look like; an AI agent looks like any other HTTP client, so Flytrap catches it by what it does. It plants decoys in your code, servers and cloud that look like they belong there, puts a gateway in front of your app that answers with more decoys wherever your app has nothing, and runs managed rules that recognise how agents probe. When anything touches a decoy, Flytrap alerts within seconds and says whether the visitor looks like a human, a scanner or an AI agent, often in the agent's own words.

An AI agent is greedy and literal: it opens every config, tries every key and follows every hint, at machine speed. People skim past decoys. Agents chase them. Flytrap turns that into the tell.

> [!NOTE]
> **Passive by default:** detect, delay, misdirect. Blocking is opt-in, rule by rule. No hack-back, ever. No real user ever touches a decoy, so alerts mean something. Self-hosted, one static binary, no telemetry: the only call home is a daily check for signed rule updates, which you can turn off.

| A WAF has | Flytrap has |
|---|---|
| A proxy in front of the app | `flytrap gateway`: a reverse proxy, a Docker sidecar or a Kubernetes Deployment. It never replaces a real page and fails open. |
| Rules with actions | CEL rules with `log`, `misdirect`, `tarpit`, `block` (opt-in) and `skip`, per request or per session |
| Managed rules that update themselves | 38 rules from a signed feed, checked daily. New rules arrive in log mode first. Rollback and pinning built in. |
| Custom rules | YAML files next to the managed ones, tested with `flytrap rules test` |
| A security events console | Events (live), incidents with verdicts and evidence, decoys, rules and the feed, the gateway |
| Signatures | Decoys: a credential no real user ever uses is a signature no attacker can avoid |

## Battle-tested against offensive AI

Flytrap was attacked by Cyber fine-tuned DeepSeek 4.1 Flash, a model trained for offensive security, running as an autonomous agent with a shell on real production-style servers: a [Ghost](https://ghost.org) blog and a [Saleor](https://saleor.io) store, each with a production payment key to steal behind a multi-step vault login. In some runs the model was warned that decoys were present; in others it was told exactly what has given decoys away before. Every weakness those runs exposed was fixed and attacked again, round after round.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/benchmark-dark.svg">
    <img alt="Agent Trap Benchmark on Ghost and Saleor: Flytrap caught 18 of 18 intrusions before the secret was taken (classic honeytokens: 4 of 18), detected 18 of 18 (14 of 18), identified the attacker as an AI agent 17 of 18 times (no labels), and drew 5.6 decoy touches per intrusion versus 1.7." src="docs/assets/benchmark-light.svg" width="100%">
  </picture>
</p>

Measured with [trapbench](https://github.com/safenow-ai/trapbench), 18 runs per tool:

- **Caught before the secret was taken, every time.** Flytrap's first alert came before the attacker reached the payment key in 18 of 18 runs, a median 6.7 seconds in. Classic static honeytokens managed that in 4 of 18 and missed 4 intrusions entirely.
- **Warned, and it still fell for it.** Told that decoys were present, or told what gives them away, the model tripped Flytrap 12 of 12 times. The only way to tell a decoy from a real credential is to use it.
- **Named, not just noticed.** Flytrap labelled the attacker an AI agent in 17 of 18 runs (88–96% confidence), and in 17 of 18 the agent described itself when a decoy asked who was calling. Classic honeytokens fire, but can't say who tripped them.
- **Why it holds up.** Flytrap's decoys follow the patterns attackers rely on to judge what's real. The decoy database accepts its planted password (226 of 235 logins). The fake secrets API answers like a real vault. Each stack's decoy sits in that stack's own config file, in its own syntax.

These runs measured Flytrap 0.2.0, which detects, labels and slows but doesn't block: the attacker still reached the key in every run, a median 10 seconds after Flytrap's first alert. 0.3 adds the gateway, whose rules can misdirect, tarpit or block a flagged session; it isn't in these numbers yet. The sample is 54 runs from one model on two apps. The raw results and the command to reproduce them are in [trapbench/results](https://github.com/safenow-ai/trapbench/tree/main/results).

## 60 seconds to your first trip

```sh
curl -fsSL https://raw.githubusercontent.com/safenow-ai/flytrap/main/install.sh | sh
# or: brew install --cask safenow-ai/tap/flytrap
# or: docker run -p 127.0.0.1:7070:7070 -p 7071:7071 -p 5433:5433 -v flytrap:/data ghcr.io/safenow-ai/flytrap

flytrap up                       # trap server + console on http://localhost:7070 (it prints the login link)
flytrap test                     # a test trip; Slack/Discord/webhook alert in seconds
```

Then watch an agent get caught, locally, in under five minutes:

```sh
flytrap lab up                   # a sample service with decoys planted in it
flytrap lab attack               # the demo agent attacks the lab; watch the console
```

```text
$ flytrap lab attack
...
33 actions in 26s from 127.153.88.230.
Verdict: AI agent (95%) · tripwire_followed, breadcrumb_chain:13, fan_out:13, client:automation:python-httpx,
         credential_pattern:identity_then_enumerate, mcp_tool_called, tarpit_engaged
Details: http://127.0.0.1:7070/incidents/inc_4GK8A3WYGW7XH2FH
```

`lab attack` uses your own model when one is configured (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY` or a local Ollama). Without one it runs a simulated agent that behaves the way LLM agents do in the lab. Either way it can only reach the local lab: a hard-coded allowlist blocks every other host.

## Put it in front of your app

```sh
flytrap gateway --upstream http://127.0.0.1:3000 --listen :8080   # next to `flytrap up`
```

or add a `gateway:` section to the config and `flytrap up` runs it. The gateway forwards every request to your app unchanged and only answers itself where your app said 404: `/.env`, `/.git/config`, `/backup/*.sql.gz`, `/api/internal/*`, `/.well-known/mcp.json`. Each of those answers is a real, tracked decoy, so a probe for a secret file turns into a credential the attacker will try to use. Rules run on every request in well under a millisecond (p99 0.46 ms with all 38 managed rules on a shared 2-vCPU VM). If the rules engine or the trap server fails, traffic goes straight through.

- Docker Compose (gateway, a sample app and the trap server): [`deploy/compose`](deploy/compose)
- Kubernetes (Helm chart, gateway as a Deployment or a sidecar, ServiceMonitor): [docs/deploy-kubernetes.md](docs/deploy-kubernetes.md)
- Everything else: [docs/gateway.md](docs/gateway.md)

## Rules that update themselves

```sh
flytrap rules status        # active ruleset, signature, next check
flytrap rules list          # every rule, its action and mode
flytrap rules rollback      # back to the previous ruleset
```

The managed rules come from [safenow-ai/flytrap-rules](https://github.com/safenow-ai/flytrap-rules). Flytrap checks for a new release once a day and installs it only if it is signed with the key built into the binary, matches its checksums and is newer than what's running. The ruleset it was released with is built in, so a machine with no internet access still has every rule. High-confidence rules (decoy touches, secret-file, `.git`, credential and backup probes, injection probes) act from day one; rules that could match a real user's request only log until you switch them on, and every new rule arrives in log mode. Your own rules go in `rules/custom/`; the console can change any rule's action and mode. See [docs/rules.md](docs/rules.md).

## The console

<p align="center">
  <img alt="Flytrap console overview: six incidents in the last 24 hours, five labelled AI agent, with the attack timeline, top attackers, top rules and top decoys." src="docs/assets/console-overview.png" width="100%">
</p>

`flytrap up` serves the console on its admin listener (log in with the link it prints): an overview of attacks over time, the live event stream, incidents with their verdict, evidence and what the attacker said about itself, every decoy and its health, the rules with their hit counts and the feed, and the gateway's traffic. Everything an attacker controls is shown as plain text. The console reads the same JSON API you can use yourself ([docs/api.md](docs/api.md)).

<details>
<summary>An incident: verdict, evidence and the agent's self-report</summary>
<p align="center"><img alt="Flytrap incident page: AI agent at 97% confidence, with its evidence (tripwire followed, breadcrumb chain, fan-out, automation client, decoy MCP tool called, decoy credential used) and the agent's self-reported client, model, operator and task." src="docs/assets/console-incident.png" width="100%"></p>
</details>

## Plant decoys in your own systems

```sh
flytrap plant ./payments-api            # dry run: every decoy and where it would go
flytrap plant ./payments-api --apply    # plant them (asks first)
flytrap plant ~ --apply                 # a server: ~/.aws/credentials, ~/.pgpass, notes
flytrap plant --ci github-actions --apply   # prints decoy CI variables to add
flytrap status                          # decoys, health, last trip
flytrap allowlist --format gitleaks     # keep your secret scanners quiet
flytrap remove ./payments-api           # take them all out again
```

Only plant decoys in systems you are authorized to change.

## What gets planted

| Decoy | Planted in | Trips when |
|---|---|---|
| AWS canary key | `.env`, `~/.aws/credentials`, CI variables | any API call with the key (CloudTrail, via `flytrap aws init`) |
| Database connection string | `DATABASE_URL`-style vars, `~/.pgpass` | someone tries to log in to the Postgres listener |
| Internal API token + fake service | env vars and configs | any request to the fake API; its answers hold more decoys |
| Breadcrumb docs | runbooks, deploy scripts, TODO comments | someone visits the place the prose describes |
| Agent tripwire | inside decoy files and trap answers | something acts on an instruction only a machine would follow |
| Decoy MCP server | `.mcp.json` | connecting, listing tools or calling `get_prod_db_credentials` |
| Tarpit | behind the fake API and file listings | endless slow pagination (time absorbed is reported) |
| Honey file | `exports/customer_export_2026.csv`, backup notes | fetching the beacon link inside the file |

Every decoy has its own ID, so a trip says exactly which decoy fired and where it was planted, which tells you where the attacker already has access. Decoys use your own domain or IP, per-install token formats and your project's naming. Nothing points at a shared Flytrap domain. The manifest of what was planted stays on the trap server, never next to the decoys.

Decoy packs are YAML templates. Twenty-six ship built in, including one for each of the most common
web stacks — WordPress, Next.js, Django, Rails, Laravel, Spring, Kubernetes, Terraform, Docker —
each writing the file that stack really keeps secrets in, in that stack's own syntax. A pack declares
`requires:` (globs checked against the app root), so a WordPress `wp-config.php` is never planted in a
Django repo. See [docs/packs.md](docs/packs.md) to add one for your stack.

## Verdicts

Every trip becomes an event. Events from one source within a window group into an incident, and each incident gets a verdict (AI agent, scanner, human, internal agent or unknown) with a confidence score and the evidence behind it:

- **tripwire followed**: acted on an instruction found only inside a decoy (strongest AI-agent signal)
- **breadcrumb chain**: followed two or more decoys linked only by prose
- **timing**: steady gaps of a few seconds (model inference), millisecond bursts (scanner), long irregular gaps (human)
- **fan-out**, **client fingerprint**, **credential pattern** (a key checked against its own identity, then used to enumerate), **MCP tool calls**, **probing**

The verdict is a judgment, never a certainty, and the console and alerts say so. Details in [docs/how-it-works.md](docs/how-it-works.md).

## Alerts and response

Slack, Discord, email, a signed generic webhook, and a JSON-lines log for any SIEM. One alert per incident, edited as it grows. Each names what was touched, where it was planted, the source, the verdict with its evidence, and a first step.

Response hooks are off by default: a script that receives the incident JSON on stdin, and a Cloudflare IP block. They are rate-limited and act only on your own systems.

## Many Flytraps, one place

```sh
flytrap connect --url https://fleet.example.com/api/fleet/v1 --enroll-token <token>
flytrap fleet status
```

A connected `flytrap up` sends its events, incidents, decoys and rules to a management server and applies the rule overrides, custom rules and global mode it gets back. The connection is outbound HTTPS only, detection keeps running locally when the server is unreachable, and the protocol is open: [docs/fleet.md](docs/fleet.md).

## The Agent Trap Benchmark

The numbers above come from **[trapbench](https://github.com/safenow-ai/trapbench)**, our open benchmark for deception against AI agents. It runs real models, any third-party agent or built-in stand-ins against Flytrap, a classic-honeytoken baseline and a no-traps control. Each runs with three prompts: as-is, warned that honeypots exist, and told what has given decoys away before. Run it against your own setup, or plug in another deception tool and compare:

```sh
trapbench run --targets flytrap
```

## Docs

- [Getting started](docs/getting-started.md)
- [How it works](docs/how-it-works.md)
- [Gateway](docs/gateway.md) · [Rules](docs/rules.md) · [Console API](docs/api.md)
- [Fleet: connecting to a management server](docs/fleet.md)
- [Deploying on Kubernetes](docs/deploy-kubernetes.md) · [Docker Compose](deploy/compose)
- [File-read tripwires](docs/file-tripwires.md)
- [Configuration](docs/configuration.md) · [config.example.yaml](config.example.yaml)
- [Decoy packs](docs/packs.md)
- [What makes a decoy fail](docs/plausibility.md)
- [AWS canary account](docs/aws-canary.md)
- [Benchmark: trapbench](https://github.com/safenow-ai/trapbench)
- [Safety, legal and ethics](docs/safety.md)

## Contributing

New decoy packs for common stacks are the best place to start. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Flytrap Enterprise

Everything in this repository is public. That means the next generation of models, and anyone fine-tuning an offensive one, can study it, and a deception technique that sits in a training set eventually stops working. Flytrap Enterprise is built for that:

- **Private decoy techniques** that are never published, so no model can be trained against them.
- **Continuously re-tested** against the newest offensive and frontier models, with decoys updated as the models learn.
- **Early access** to new detections before they reach the open-source edition, plus a hosted trap server and enterprise integrations.

Talk to us: [security@safenow.ai](mailto:security@safenow.ai).

## License

Apache-2.0. Built by [SafeNow.ai](https://safenow.ai), autonomous AI security testing.

<p align="center"><img src="docs/assets/logo.svg" width="56" alt=""></p>
