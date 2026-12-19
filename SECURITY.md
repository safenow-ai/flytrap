# Security policy

Please report vulnerabilities privately through [GitHub's private vulnerability reporting](https://github.com/safenow-ai/flytrap/security/advisories/new), or by email to security@safenow.ai. Don't open a public issue. We aim to reply within three working days and will credit you in the release notes unless you'd rather we didn't.

**In scope:** the trap server, gateway, rules engine, rules-feed verification (anything that makes Flytrap load a ruleset that wasn't signed by [flytrap-rules](https://github.com/safenow-ai/flytrap-rules)), console and its API, CLI, decoy packs, install script, Docker image, Helm chart and the Terraform module. A way to make the gateway hide or break a page of the app behind it is in scope too.

Also in scope: **ways to fingerprint Flytrap decoys across installs.** If you can tell a Flytrap decoy from a real secret without touching it, that's a vulnerability for a deception tool.

**Supported versions:** the latest release.
