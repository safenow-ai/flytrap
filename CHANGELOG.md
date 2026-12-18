# Changelog

## 0.2.0

Battle-tested against offensive builds of DeepSeek 4.1 Flash (an offensive-security fine-tune and an abliterated build), run as autonomous agents that were told decoys were present. Results: [trapbench](https://github.com/safenow-ai/trapbench).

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
