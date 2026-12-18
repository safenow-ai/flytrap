# Contributing

Thanks for helping. The most useful contributions are **decoy packs** for stacks we don't cover yet (Rails, Django, Next.js, Terraform, Kubernetes…). See [docs/packs.md](docs/packs.md).

## Development

```sh
go test ./...              # unit and integration tests (the lab test takes ~40s; -short skips it)
./scripts/e2e.sh           # end-to-end: install → up → plant → remove → lab → benchmark
go run ./cmd/flytrap up
```

Go 1.27+, no CGO. Keep dependencies minimal.

## How pull requests land

Flytrap is developed inside SafeNow.ai's monorepo and published here with its full history. Open pull requests here as usual. A maintainer imports your commits into the monorepo with your authorship intact and labels the PR `imported`. When the next publish runs, they appear on `main` here and the pull request is closed with a link. GitHub shows it as closed rather than merged; your commits and name are still in the history.

## Rules

- Passive only. No code that acts on an attacker's machine, ever.
- Decoys must be powerless and carry no shared fingerprint.
- Tests for new behaviour. `gofmt`, `go vet` and `staticcheck` must pass.
