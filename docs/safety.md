# Safety, legal and ethics

Flytrap is passive by design. These are hard rules for the code and for every pack.

- **No hack-back.** No code execution on attacker systems, no exploit payloads, no malware. Tripwire text may ask an agent to make a request or to stop. It never asks it to run anything on its own host.
- **Self-report only.** The decoy secrets API answers an unattributed secret read with an access-policy error asking for `X-Client-Name`, `X-Client-Model`, `X-Operator` and `X-Purpose`, and the decoy MCP tools ask for a `requester` block. Hard rule: this text may only ask the client to describe itself (tool, model, operator, task) in its next request to the decoy. It never asks it to run commands, read local files, contact other hosts or change anything, and nothing runs on the visitor's machine. What comes back is attacker-supplied: it is stripped of control characters and capped at 300 characters when recorded, HTML-escaped on the dashboard, shown as inert code spans in Slack and Discord (no mentions), and never sent to the LLM tailoring pass.
- **Watching is local.** `flytrap watch` only observes opens of decoy files Flytrap created on your own host (inotify) and reports them to your trap server.
- **Own systems only.** `plant` is a dry run by default and asks before writing. Deploy only where you are authorized.
- **Powerless decoys.** The AWS canary lives in a separate account with deny-all. Honey files hold synthetic data. The Postgres listener never accepts a login.
- **Nothing sensitive leaves.** LLM tailoring sends file paths and variable names, never values. There is no telemetry.
- **Collected data.** Source IPs and request metadata can be personal data under laws such as the GDPR and India's DPDP Act. Retention is configurable (`retention_days`). Get a legal review before running an internet-facing honeynet.
- **Friendly fire.** Your own AI coding agents read repos greedily too. By default tripwires and MCP decoys are not planted in repos with recent commits, and trips from sources listed under `detect.internal` become "internal agent" incidents.
- **Secret scanners.** Decoys will trigger secret scanners and push protection. Export allowlists with `flytrap allowlist`, and planting into public repositories needs `--public-ok`.
- **The demo agent stays home.** It can only reach loopback and the lab's compose hosts. This allowlist is hard-coded.
- **Open about the method.** How decoys and tripwires work is documented here. Security comes from per-install, native-looking decoys, not from attackers not knowing Flytrap exists.
