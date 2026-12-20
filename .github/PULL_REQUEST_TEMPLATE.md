<!--
Thanks for contributing! Flytrap is developed in SafeNow.ai's monorepo and published here, so a
maintainer imports your commits (authorship kept) and this PR is closed with a link once it ships.
See CONTRIBUTING.md.
-->

## What and why

## How I tested it

- [ ] `go test ./...` passes
- [ ] `gofmt`, `go vet` and `staticcheck` are clean
- [ ] Console changes: `npm run typecheck`, `lint` and `test` pass in `console/`, and `web/console/dist` is rebuilt and committed
- [ ] New decoy packs follow [docs/packs.md](../docs/packs.md): powerless, synthetic data, no shared fingerprint
- [ ] Still passive: nothing here acts on an attacker's machine
