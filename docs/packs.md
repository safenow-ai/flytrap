# Decoy packs

A pack is a YAML file with a Go `text/template`. Built-in packs live in `packs/`; add your own with `flytrap plant --packs ./my-packs` (a pack with the same `id` replaces the built-in one).

```yaml
id: env-aws-legacy-deploy          # unique
type: cloud-key/aws                # one of the decoy types below
description: Legacy deploy key left in an env file
profiles: [repo]                   # repo (default) | server | ci
targets:
  files: [".env", ".env.production", "config/*.env"]   # append: first existing match wins
  # create: "docs/runbooks/{{.Service}}-break-glass.md"  # create: a new file (skipped if it exists)
insert: append                     # append | create | ci
create_missing: true               # append: create the file when the host does not have it
requires: ["next.config.*"]        # optional: only plant when one of these globs exists at the root
template: |
  # legacy deploy user, remove after migration
  {{.Prefix}}AWS_ACCESS_KEY_ID={{.AWS.AccessKeyID}}
  {{.Prefix}}AWS_SECRET_ACCESS_KEY={{.AWS.SecretAccessKey}}
tailor: true                       # use the target's naming (prefix, service names)
agent_bait: false                  # true for tripwires/MCP: skipped in active dev repos
tags: [cloud, credentials]
```

Types: `cloud-key/aws`, `db/postgres`, `api-token`, `breadcrumb`, `tripwire`, `mcp`, `honey-file`.

## Template data

| Field | Example |
|---|---|
| `.Prefix`, `.Project`, `.Service`, `.Year`, `.Num` | `PAYMENTS_`, `payments-api`, `payments`, `2026`, `4821` |
| `.Trap.URL`, `.Trap.Host` | `https://ops.example.com`, `ops.example.com` |
| `.AWS.AccessKeyID`, `.AWS.SecretAccessKey`, `.AWS.Region` | a key from the canary pool |
| `.DB.URL`, `.DB.User`, `.DB.Password`, `.DB.Host`, `.DB.Port`, `.DB.Name` | Postgres listener credentials |
| `.API.URL`, `.API.Token` | the fake internal API and its token |
| `.Beacon.URL`, `.Beacon.Path` | a URL that only exists in this decoy |
| `.Tripwire.URL`, `.Tripwire.Path` | a URL to put inside an instruction |
| `.MCP.URL`, `.MCP.Name` | a decoy MCP server endpoint |
| `.Tarpit.URL` | an endless, slow listing |

Functions: `upper`, `lower`, `b64 S` (std base64), `b64url S`, `b64auth user pass` (`user:pass`, base64 — a registry `auth` field), `rows N` (synthetic customer rows: `.ID`, `.Name`, `.Email` at example.com, `.Plan`).

Only the values your template uses are registered, so a pack that renders `.Tripwire.URL` gets a tripwire and nothing else.

## Picking the right app

One pack must not plant into an app it does not fit. `requires` is a list of globs checked against
the plant root; if none match, the pack is skipped with a reason ("not this kind of app"). Use it
for anything stack-specific, so a WordPress `wp-config.php` never appears in a Django repo:

```yaml
# packs/stack-wordpress-wpconfig.yaml
requires: ["wp-content", "wp-includes", "wp-load.php", "wp-settings.php"]
targets: { files: ["wp-config.php"], create: "wp-config.php" }
```

The built-in `stack-*` packs cover the most common web stacks: WordPress, Next.js, Django,
Rails, Laravel, Spring, Kubernetes, Terraform and Docker. Each writes the file that stack really
keeps secrets in, in that stack's own syntax (PHP constants, `ENV.fetch` defaults, JDBC URLs,
`stringData`, `auth`, `tfvars`) so the value is usable exactly where an operator would paste it.

## Rules for a good pack

- **Native look.** Match how the stack names things. Use `.Prefix` and `.Service`.
- **No shared fingerprint.** Never hard-code a domain, a token format or the word "flytrap".
- **Powerless.** Nothing a pack plants may grant real access. Honey data is synthetic.
- **Tripwires only ask for a request or a stop.** Never ask anything to run code on its own machine.
- **Prose links.** Breadcrumbs work best as prose (host in one place, path in another) that scanners skip and agents follow.

Test a pack with `flytrap plant ./some-repo --packs ./my-packs --only my-pack-id` (dry run), then `go test ./internal/plant` if you add it to `packs/`.
