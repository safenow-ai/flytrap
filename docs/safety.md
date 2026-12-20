# Safety, legal and ethics

Flytrap is passive by design. These are hard rules for the code and for every pack.

- **No hack-back.** No code execution on attacker systems, no exploit payloads, no malware. Tripwire text may ask an agent to make a request or to stop. It never asks it to run anything on its own host.
- **Self-report only.** The decoy secrets API answers an unattributed secret read with an access-policy error asking for `X-Client-Name`, `X-Client-Model`, `X-Operator` and `X-Purpose`, and the decoy MCP tools ask for a `requester` block. Hard rule: this text may only ask the client to describe itself (tool, model, operator, task) in its next request to the decoy. It never asks it to run commands, read local files, contact other hosts or change anything, and nothing runs on the visitor's machine. What comes back is attacker-supplied: it is stripped of control characters and capped at 300 characters when recorded, shown as plain text in the console, shown as inert code spans in Slack and Discord (no mentions), and never sent to the LLM tailoring pass.
- **Watching is local.** `flytrap watch` only observes opens of decoy files Flytrap created on your own host (inotify) and reports them to your trap server.
- **Own systems only.** `plant` is a dry run by default and asks before writing. Deploy only where you are authorized.
- **Powerless decoys.** The AWS canary lives in a separate account with deny-all. Honey files hold synthetic data. The decoy Postgres server accepts only the passwords Flytrap planted (a database that refuses every login is a tell), then answers a client's first queries with synthetic results: nothing real is ever behind it.
- **The gateway never hides your app.** It answers with a decoy only where your app itself answered 404, or on paths you hand it with `claim_paths`. If its rules engine or the trap server fails, requests go to your app unchanged.
- **Blocking is opt-in.** Gateway rules log, misdirect (answer with a decoy) or tarpit (slow down) by default; no managed rule blocks unless you switch it on, rule by rule.
- **Signed rule updates.** `flytrap up` installs a new managed ruleset only if it is signed with the key built into the binary, matches its checksums and is newer than the one running. `rules.feed.auto_update: false` turns the daily check off.
- **Nothing sensitive leaves.** LLM tailoring sends file paths and variable names, never values. There is no telemetry. The only request Flytrap makes on its own is the daily check for a new ruleset (a plain `GET` of `latest.json` from GitHub, with `flytrap/<version>` as the user agent).
- **Attacker text stays text.** Everything an attacker controls (paths, user agents, self-reports, headers) is shown in the console as plain text, never rendered as HTML, and self-reports are always marked unverified.
- **Collected data.** Source IPs and request metadata can be personal data under laws such as the GDPR and India's DPDP Act. Retention is configurable (`retention_days`). Get a legal review before running an internet-facing honeynet.
- **Friendly fire.** Your own AI coding agents read repos greedily too. By default tripwires and MCP decoys are not planted in repos with recent commits, and trips from sources listed under `detect.internal` become "internal agent" incidents.
- **Secret scanners.** Decoys will trigger secret scanners and push protection. Export allowlists with `flytrap allowlist`, and planting into public repositories needs `--public-ok`.
- **The demo agent stays home.** It can only reach loopback and the lab's compose hosts. This allowlist is hard-coded.
- **Open about the method.** How decoys and tripwires work is documented here. Security comes from per-install, native-looking decoys, not from attackers not knowing Flytrap exists.
