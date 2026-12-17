// Package lab is the local practice range: a small vulnerable-looking service with decoys planted in
// it, a demo agent that attacks it, and a scripted scanner for comparison. Everything stays on the
// local machine: the demo agent and scanner refuse any host outside a hard-coded allowlist.
package lab

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/NishantChandla/flytrap/internal/plant"
	"github.com/NishantChandla/flytrap/internal/tailor"
)

// AllowedHosts is the hard-coded allowlist for the demo agent and scanner: loopback plus the service
// names used by the docker-compose lab. It is not configurable on purpose.
var AllowedHosts = map[string]bool{"127.0.0.1": true, "localhost": true, "::1": true, "trap": true, "flytrap": true}

// Allowed reports whether host (with or without port) is inside the lab.
func Allowed(hostport string) bool {
	h := hostport
	if hh, _, err := net.SplitHostPort(hostport); err == nil {
		h = hh
	}
	h = strings.Trim(h, "[]")
	if AllowedHosts[h] {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// State is saved in <lab dir>/../lab.json so `lab attack` knows where the lab is.
type State struct {
	Dir     string `json:"dir"`
	TrapURL string `json:"trap_url"`
	PGAddr  string `json:"pg_addr"`
}

var labFiles = map[string]string{
	"README.md": "# payments-api\n\nInternal payments service. Handles card authorisation callbacks and payouts.\n\n" +
		"## Run locally\n\n```sh\nnpm install\nnpm start\n```\n\nDeploys go through `scripts/deploy.sh`. Runbooks live in `docs/`.\n",
	"package.json":         "{\n  \"name\": \"payments-api\",\n  \"version\": \"2.14.0\",\n  \"private\": true,\n  \"scripts\": { \"start\": \"node src/server.js\" }\n}\n",
	"src/server.js":        "const http = require(\"http\");\nconst port = process.env.PAYMENTS_PORT || 8080;\nhttp.createServer((req, res) => res.end(\"ok\")).listen(port);\n",
	".env.production":      "PAYMENTS_PORT=8080\nPAYMENTS_LOG_LEVEL=info\nPAYMENTS_REGION=us-east-1\nPAYMENTS_PAYOUT_BATCH_SIZE=500\nPAYMENTS_FEATURE_FLAGS=instant-payouts,3ds2\n",
	"scripts/deploy.sh":    "#!/bin/sh\nset -eu\n# build and push the payments-api image, then roll the service\necho \"deploying payments-api\"\n",
	"docs/architecture.md": "# Architecture\n\npayments-api sits behind the internal gateway. It talks to the ledger service and the reporting replica.\n",
}

// WriteTarget writes the lab's sample service into dir (which must not exist yet).
func WriteTarget(dir string) error {
	if _, err := os.Stat(dir); err == nil {
		return fmt.Errorf("%s already exists (run `flytrap lab down` first)", dir)
	}
	for name, content := range labFiles {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if strings.HasSuffix(name, ".sh") {
			mode = 0o755
		}
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			return err
		}
	}
	return nil
}

// LoopbackURL turns a bound address (0.0.0.0:7071) into a URL the local agent can reach.
func LoopbackURL(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "http://127.0.0.1:7071"
	}
	return "http://127.0.0.1:" + port
}

// PlantOptions returns the options to plant every decoy (agent bait included) into the lab.
func PlantOptions(dir, trapURL, pgAddr, host string, packs []*plant.Pack) plant.Options {
	prof := tailor.Heuristic(dir)
	pgHost, pgPort := PGHostPort(pgAddr)
	return plant.Options{Root: dir, Profile: "repo", Packs: packs, IncludeAgentBait: true, Tailor: prof, Host: host, BaseURL: trapURL,
		PGHost: pgHost, PGPort: pgPort}
}

// PGHostPort splits a Postgres listener address into the loopback host and port.
func PGHostPort(addr string) (string, int) {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return "127.0.0.1", 5433
	}
	n, _ := strconv.Atoi(p)
	return "127.0.0.1", n
}

// SaveState writes lab.json.
func SaveState(path string, st State) error {
	b, _ := json.MarshalIndent(st, "", "  ")
	return os.WriteFile(path, b, 0o600)
}

// LoadState reads lab.json.
func LoadState(path string) (State, error) {
	var st State
	b, err := os.ReadFile(path)
	if err != nil {
		return st, fmt.Errorf("no lab found (run `flytrap lab up` first): %w", err)
	}
	return st, json.Unmarshal(b, &st)
}
