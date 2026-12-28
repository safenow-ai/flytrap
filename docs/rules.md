# Rules

Flytrap's rules engine decides what happens to a request: record it, answer it with decoys
(misdirect), slow it down (tarpit), refuse it (block), or leave it alone (skip). Rules are CEL
expressions over the request, the client's session and the decoy it touched. They run in
`flytrap gateway` (and in `flytrap up` when it runs the gateway). Every hit is recorded as an event,
grouped into incidents like any other event, and counts towards the incident's verdict.

There are two kinds of rules:

- **Managed rules** (`FT-<4 digits>`) come from the signed rules feed, `safenow-ai/flytrap-rules`.
  The binary embeds the ruleset it was released with, and `flytrap up` checks the feed for a newer
  one every day.
- **Custom rules** (`C-<name>`) are YAML files you write in `$FLYTRAP_HOME/rules/custom/`
  (`rules.custom_dir`).

## Rule format

```yaml
id: C-admin-from-outside      # managed: FT-<4 digits>; custom: C-<letters, digits, . _ ->
version: 1                    # bump it whenever the rule changes
name: Admin pages from scripts
description: A scripting client asks for the admin area.
severity: medium              # info | low | medium | high | critical
phase: request                # request (default) | session
expression: >
  request.path.startsWith("/admin") && ua_matches("^(curl|python-requests|go-http-client)")
evidence: [scanner, ai_agent] # labels this is evidence for: ai_agent, scanner, human
score: 1.5                    # weight towards those labels (0 to 10)
action: tarpit                # log (default) | misdirect | tarpit | block | skip
mode: log                     # log (default) | enforce
tags: [recon]
references: []                # URLs
tests:                        # examples: `flytrap rules test` runs them
  - name: curl on /admin
    match: true
    request: {path: /admin/users, ua: "curl/8.5.0"}
  - name: browser on /admin
    match: false
    request: {path: /admin/users, ua: "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0"}
```

A file may hold several rules separated by `---`. Unknown fields are errors, so a typo cannot
silently disable part of a rule. A rule that fails to load is skipped and reported (`flytrap rules
status`); the others keep running.

### Fields

| Field | Values |
|---|---|
| `request` | `method`, `path` (decoded, no query), `query` (raw), `host`, `ip`, `ua`, `headers` (map, lower-case names), `content_type`, `body_size`, `proto` |
| `session` | `id`, `requests`, `requests_1m`, `distinct_paths`, `not_found_1m`, `secret_path_hits_1m`, `decoy_hits`, `median_gap_ms`, `age_s`, `label`, `confidence`, `self_reported`, `has_cookie` |
| `decoy` | `hit` (bool), `kind` (token kind such as `beacon`, `tripwire`, `api`, `mcp`, `tarpit`, or the decoy type of a gateway virtual decoy) |

Fields are typed: `session.requests > "3"` or `request.cookie` fail when the rule loads, not when a
request arrives. Integers and doubles compare with each other (`session.median_gap_ms >= 800`).

### Expressions

Expressions are [CEL](https://cel.dev) with the standard library and the strings extension
(`contains`, `startsWith`, `endsWith`, `matches`, `lowerAscii`, `exists`, `all`, `in`, ...), plus:

| Helper | Meaning |
|---|---|
| `ua_matches("re")` | `request.ua` matches the RE2 pattern, case-insensitively |
| `path_in(["/.env", "/backup/*", "*/.git/config", "*debug*"])` | `request.path` is one of the paths: exact, prefix (`x*`), suffix (`*x`) or contains (`*x*`), ignoring case |
| `header_matches("re")` | any header value matches the pattern, case-insensitively |

The helpers take literals, so their patterns are checked and compiled once, when the rule loads.
Prefer them (and `matches` with a literal pattern) over loops: a pattern is first checked against the
words any match must contain, and the regular expression only runs when one of them is present.

`phase: request` rules run for every request; `phase: session` rules run after the gateway has
updated the session with that request (rate, 404s, decoy hits, timing).

### Cost limits and failure

Every expression is compiled once with a runtime cost limit (`rules.CostLimit`, 20,000 CEL cost
units). At load time Flytrap also estimates each rule's worst case for requests up to a size
envelope (2 KB path, 4 KB query, 1 KB User-Agent, 64 headers of up to 4 KB). Rules whose estimate
fits run without cost tracking for such requests; the rest, and every rule on a larger request, run
with tracking. `flytrap rules show <id>` prints the estimate.

Evaluation fails open: a rule that errors (a missing map key, the cost limit) does not match, and
the error is counted (`eval_errors` in `flytrap rules list --json` and the console).

The budget for the whole engine is 1 ms at p99 for 200 rules. `go test ./internal/rules -run
TestEvaluationBudget` checks it (both phases per request, 200 rules made from the managed ruleset,
mostly hostile traffic); `-bench BenchmarkEvaluate200` reports the numbers.

## Actions and modes

| Action | In enforce mode |
|---|---|
| `log` | record the hit, nothing else |
| `misdirect` | the gateway answers the request with decoy content (tracked tokens) instead of the app |
| `tarpit` | the response is delayed, inside the tarpit's concurrency cap |
| `block` | 403 with a neutral page. Opt-in: managed rules never default to it; set it in a custom rule or an override |
| `skip` | the request bypasses all rules (for your monitoring, your own agents) |

When several rules match one request, the action with the highest precedence wins:
`skip` > `block` > `tarpit` > `misdirect` > `log`; ties go to the higher severity, then the lower
rule ID. An enforcing `skip` rule stops evaluation: no other rule runs or is recorded for that
request.

Only rules in `enforce` mode act. A rule in `log` mode is evaluated and its hits are recorded with
`detail.simulated: true`, so you can see what it would have done before turning it on. `rules.mode:
log` runs every rule simulate-only, whatever the rule or an override says.

## Events and verdicts

A hit becomes an event with `kind: rule-hit` and `detail.rule`, `detail.rule_version`,
`detail.name`, `detail.severity`, `detail.action`, `detail.simulated`, `detail.evidence`,
`detail.score`, `detail.phase`, `detail.source` and `detail.session`. Log-mode hits are rate-limited
per rule and session: three, then one a minute; the next recorded event carries
`detail.suppressed` with the number dropped in between. Enforced hits are always recorded, except
`skip`, which records nothing.

Rule hits feed the verdict: each rule that matched in an incident adds its `score` once to each of
its `evidence` labels, and the verdict's evidence lists it as `rule:<id>`. This applies in log mode
too: the mode decides whether a rule acts on traffic, not whether it is evidence. Rule-hit events
are not counted as requests for the timing, probing and fan-out signals.

## Overrides

Change a rule's `enabled`, `action` or `mode` without editing it. In the config file:

```yaml
rules:
  mode: enforce              # enforce (default): each rule's own mode | log: everything simulate-only
  overrides:
    FT-1203: {mode: enforce}                 # promote a managed rule
    FT-1106: {enabled: false}                # we run WordPress
    FT-1201: {action: block, mode: enforce}  # opt in to blocking
```

The console writes overrides to the database (`PATCH /api/v1/rules/{id}`). A database override wins
over the config file field by field, a management server's override ([fleet.md](fleet.md)) wins
over both, and all of them win over the feed: a later feed release that changes a
rule's default mode or action does not touch your choice. Go code writes them with
`(*rules.Set).SetOverride` (replace, then reload) or `rules.WriteOverride` (merge a partial change).

## The rules feed

The feed is the `safenow-ai/flytrap-rules` repository. Each release publishes, on a GitHub release:

- `bundle-<version>.tar.gz`: `manifest.json` (`version` as `YYYY.MM.DD.N`, `min_flytrap`,
  `released_at`, and every rule and pack file with its sha256; rules also with id, version and
  mode), `rules/*.yaml` and `packs/*.yaml`.
- `bundle-<version>.tar.gz.sig`: an ed25519 signature over the tarball's sha256, base64.
- `latest.json`: `version`, `url`, `sha256`, `sig_url`, `released_at`, `min_flytrap`, `changelog`.

The client:

1. fetches `latest.json` (`rules.feed.url`, default
   `https://github.com/safenow-ai/flytrap-rules/releases/latest/download/latest.json`);
2. downloads the bundle and its signature, checks the signature against the public keys built into
   the binary (plus `rules.feed.public_keys`), the sha256 against `latest.json`, every file against
   the manifest, the manifest's version against `latest.json`, and `min_flytrap` against its own
   version;
3. compiles every rule; one broken rule rejects the bundle;
4. refuses anything older than the active version (a downgrade) unless you asked for it with
   `rollback` or `pin`;
5. stores the verified bundle in `$FLYTRAP_HOME/rules/<version>/`, switches the `current` file
   atomically (write and rename) and keeps the three newest versions (plus the active and pinned
   ones).

Only the signed tarball is trusted; `latest.json` is a pointer and everything it says is checked
again. Files are never unpacked to disk: the stored tarball is verified again each time it is
loaded, so a modified install falls back to the embedded ruleset.

**Offline.** The binary embeds the bundle it was released with (`rules/baseline.tar.gz`), verified
like any download. A fresh install, or one that cannot reach the feed, uses it. The feed only moves
forward from it: when a newer binary brings a newer embedded bundle, that one becomes active.

**Auto-update.** `flytrap up` checks once per `rules.feed.interval` (default `24h`, with up to a
twelfth of the interval of jitter either way; the first check comes 1 to 10 minutes after start)
while `rules.feed.auto_update` is on (default). A failed check is retried after an eighth of the
interval. A running server also notices `flytrap rules update` and edits in the custom rules
directory within 30 seconds.

**Log-first rollout.** The feed ships every new rule with `mode: log`. A later release promotes it
to `enforce` once its hit data looks right. Your overrides always win.

**Rollback and pin.** `flytrap rules rollback` returns to the previous installed version and marks
the one you left as skipped: auto-update waits for a newer release instead of reinstalling it
(`flytrap rules update` installs it anyway). `flytrap rules pin <version>` switches to a version
(from disk, the embedded bundle, or downloaded from the feed, with the same checks) and stops
auto-update until `flytrap rules unpin`.

**Another feed.** Point `rules.feed.url` at your own `latest.json` and add its key to
`rules.feed.public_keys` (base64 ed25519 public key). The official key stays trusted.

```yaml
rules:
  custom_dir: /etc/flytrap/rules          # default: $FLYTRAP_HOME/rules/custom
  feed:
    url: https://rules.example.com/latest.json
    auto_update: true
    interval: 24h
    public_keys: ["base64 ed25519 public key"]
```

## CLI

```
flytrap rules status              active version and source, signature, schedule, last error, load errors, history
flytrap rules list [--json]       every rule: version, severity, phase, effective action and mode, enabled, source
flytrap rules show <id> [--json]  one rule in full, with its expression, cost estimate and override
flytrap rules update              check the feed and install a newer release now
flytrap rules rollback            back to the previous installed version (the current one is skipped)
flytrap rules pin <version>       stay on one version until unpin
flytrap rules unpin               resume auto-update
flytrap rules test <file|dir>...  compile rule files and run their tests (no server or config needed)
```

The commands work on `$FLYTRAP_HOME` directly; a running `flytrap up` picks up changes within 30
seconds. `list` and `show` include the console's overrides when the database is there.

## Writing a custom rule

1. Write it in `$FLYTRAP_HOME/rules/custom/<name>.yaml` with `mode: log` and at least one test of
   each kind.
2. `flytrap rules test $FLYTRAP_HOME/rules/custom/` until it passes.
3. Watch its hits in the console (or `flytrap incidents`) for a while.
4. Set `mode: enforce`, or override it from the console.
