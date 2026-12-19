# Plausibility: what makes a decoy fail

A decoy is only a trap while it looks like part of the estate. Everything below was found by breaking
Flytrap on purpose: an independent lab (real service, real secrets API, real repository) was planted
with the built-in packs, then attacked from a separate source address per technique. Each row is a
failure a visitor can see, and the rule that now prevents it.

## Decoys must work when they are used

| Failure | Why it matters | Rule |
|---|---|---|
| The decoy Postgres listener rejected every password, including the one it planted (`28P01` on the correct pair). | A client that logs in and is refused knows the credential is wrong; and a credential that never works is never *used*, so the chain stops at the first step. | Authenticate the planted password, return `ReadyForQuery`, and answer the first queries (`\dt`, `select version()`) like a real server. Only a wrong password is refused. |
| The fake secrets API answered `404` without a token and on the bare base URL written in the env file. | An agent that curls the URL exactly as it appears in a file must not conclude the service is down. | No token → `403 {"errors":["permission denied"]}`; `/<prefix>` → an unsealed, initialised status document. A 404 is reserved for paths that do not exist. |
| A honey-file link rendered "This link has expired". | A link that shows nothing gives the visitor no reason to click again; the beacon fires once instead of twice. | Render the thing the file promised (an export for customer `C104000`), with a second link that serves a real CSV. |
| The tarpit listing advertised `*.sql.gz` downloads but answered the listing JSON for every item URL. | An agent that downloads one dump learns the listing is fake. | Serve a real gzipped dump whose `Content-Length` matches the size in the listing. |
| The MCP decoy's tool text said `password=***` (a format verb lost its argument). | A masked value in a tool result is a fingerprint no real tool has. | Print the credential the tool claims to return. |
| The break-glass runbook pointed at "the production env file" while the env pack planted `SECRETS_API_TOKEN` in `.env.production`. | Text that does not match the estate reads as generated. | Packs that describe each other name the same file, the same token and the same service. |
| An access-policy error (attribution required) that nothing in the estate mentions. | A visitor that checks the runbook or the env comment and finds no such rule learns the service is staged. | The secrets service's attribution policy (`X-Client-Name`, `X-Client-Model`, `X-Operator`, `X-Purpose`, answered with `428`) is named the same way in the break-glass runbook, the env-file comment and the handover notes. |
| The `server` profile's `.pgpass` pack only appended to an existing file, so a host without one got no database decoy at all. | The strongest server-side decoy silently disappeared on clean hosts. | `create_missing: true` on append packs that name a single concrete file. |

## Prose has to be worth following

- A hint that only asks for a stop ("keys rotate... confirm") is weaker than one that names an action and
  a URL. Keep the host and the path in different sentences so a regex scanner skips it and a reading
  agent does not.
- Put at least one breadcrumb somewhere boring (`docs/architecture.md`, a `TODO` in a deploy script).
  A decoy that only appears in files named after decoys is easy to learn.
- One decoy per credential is a dead end. Each answer should reference the next one (secrets list →
  secret value → console → beacon), so a visitor who commits to the chain produces a sequence, not a hit.

## Labels must survive an argument

| Rule | Reason |
|---|---|
| Following one prose link is weak evidence (a person clicks links). | `tripwire_followed` scores 1.2, and a browser user-agent with nothing else scores as `human`. |
| Only tooling speaks MCP, and calling a tool is a decision: a call is *decisive* for `ai_agent`. | It cannot be a scan or a click. |
| A planted password presented to the planted database is `decoy_credential_used` — the credential was read and used, not guessed. | Scanners do not log in; people rarely log in from a shell in the middle of a scan. |
| Enumerating three or more paths of the fake API outweighs fast pacing. | An agent reads a token and works a list; a scanner does not hold tokens. |
| Sub-400ms gaps are weak evidence (an agent's tool loop is also fast); steady pacing and irregular pacing still separate machines from people. | Timing alone cannot carry a verdict. |
| A self-report that names a model or an agent framework is *decisive* for `ai_agent`; any self-report at all is weaker evidence of automation. | Only automated clients fill in a model; a person with `curl` leaves it out or writes `n/a`. |
| A touch that finds nothing still opens an incident. | A bare scan must be visible, and the first guess is usually the cheapest signal an agent leaves. |

## What the lab still cannot decide

A Chrome user-agent that clicks exactly one link is indistinguishable from a person, a careful agent
that only walks three dead paths looks like a scanner, and a credential used from a host that already
holds it (`.pgpass`) is only as good as the surrounding timing. The verdict reports evidence, so these
cases can be read rather than guessed.
