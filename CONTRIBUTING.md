# Contributing

Thanks for helping. The most useful contributions:

- **Decoy packs** for stacks we don't cover yet (26 ship today, from WordPress to Kubernetes). See [docs/packs.md](docs/packs.md).
- **Rules** and **false-positive reports** for the managed rules go to [safenow-ai/flytrap-rules](https://github.com/safenow-ai/flytrap-rules).
- **Deployment** recipes and fixes (Compose, Helm, systemd).
- **Benchmark runs**: run [trapbench](https://github.com/safenow-ai/trapbench) against your setup and share the results.

## Development

```sh
go test ./...              # unit and integration tests (the lab test takes ~40s; -short skips it)
./scripts/e2e.sh           # end-to-end: install → up → plant → remove → lab
go run ./cmd/flytrap up
```

Go 1.27+, no CGO. Keep dependencies minimal.

The console is a separate Vite + React app in `console/`, built into `web/console/dist`, which is committed so that `go build` works without Node:

```sh
cd console
npm ci
npm run dev:mock           # the console against built-in sample data, no server needed
npm run typecheck && npm run lint && npm test
npm run build              # writes ../web/console/dist; commit it with your change
```

CI fails if `web/console/dist` doesn't match the source. Attacker-controlled text must only ever be rendered as text (the lint config rejects `dangerouslySetInnerHTML` and friends).

Deployment changes: `scripts/deploy-smoke.sh compose` and `scripts/deploy-smoke.sh helm` (needs Docker, kind, kubectl and helm) bring Flytrap up and catch a probe through the gateway; CI runs both.

## How pull requests land

Flytrap is developed inside SafeNow.ai's monorepo and published here with its full history. Open pull requests here as usual. A maintainer imports your commits into the monorepo with your authorship intact and labels the PR `imported`. When the next publish runs, they appear on `main` here and the pull request is closed with a link. GitHub shows it as closed rather than merged; your commits and name are still in the history.

## Rules

- Passive only. No code that acts on an attacker's machine, ever. Blocking stays opt-in.
- Decoys must be powerless and carry no shared fingerprint.
- Tests for new behaviour. `gofmt`, `go vet` and `staticcheck` must pass.
