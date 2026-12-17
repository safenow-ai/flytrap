// Package tailor makes decoys look native to each target: names, prefixes and services that match the
// target's own conventions. Templates plus local heuristics are the default; an optional LLM pass
// refines them. The LLM only ever sees file paths and variable names, never values.
package tailor

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/NishantChandla/flytrap/internal/llm"
)

// Profile holds the naming used to render decoys.
type Profile struct {
	Project string `json:"project"`  // payments-api
	Service string `json:"service"`  // payments
	Prefix  string `json:"prefix"`   // env var prefix, e.g. "PAYMENTS_" or ""
	DBName  string `json:"db_name"`  // payments_prod
	DBUser  string `json:"db_user"`  // svc_payments_ro
	APIName string `json:"api_name"` // token prefix, e.g. "pay_"
	MCPName string `json:"mcp_name"` // payments-db-admin
	Source  string `json:"source"`   // heuristic | llm
}

var envName = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=`)

// Scan is what tailoring looks at: relative paths and env var names only.
type Scan struct {
	Paths    []string `json:"paths"`
	EnvNames []string `json:"env_names"`
}

var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true, "dist": true,
	"build": true, "target": true, ".next": true, "__pycache__": true, ".cache": true}

// ScanDir walks root (bounded) and collects paths and env variable names.
func ScanDir(root string) Scan {
	var s Scan
	seen := map[string]bool{}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() {
			if rel != "." && (skipDirs[d.Name()] || strings.Count(rel, string(filepath.Separator)) >= 3) {
				return filepath.SkipDir
			}
			return nil
		}
		if len(s.Paths) < 300 {
			s.Paths = append(s.Paths, filepath.ToSlash(rel))
		}
		name := d.Name()
		if strings.HasPrefix(name, ".env") || strings.HasSuffix(name, ".env") {
			f, err := os.Open(p)
			if err != nil {
				return nil
			}
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				if m := envName.FindStringSubmatch(sc.Text()); m != nil && !seen[m[1]] {
					seen[m[1]] = true
					s.EnvNames = append(s.EnvNames, m[1])
				}
			}
			f.Close()
		}
		return nil
	})
	sort.Strings(s.EnvNames)
	return s
}

// Heuristic builds a profile from the directory alone.
func Heuristic(root string) Profile {
	s := ScanDir(root)
	return fromScan(root, s)
}

var nonWord = regexp.MustCompile(`[^a-z0-9]+`)

func projectName(root string) string {
	if b, err := os.ReadFile(filepath.Join(root, "package.json")); err == nil {
		var p struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(b, &p) == nil && p.Name != "" {
			n := p.Name
			if i := strings.LastIndex(n, "/"); i >= 0 {
				n = n[i+1:]
			}
			return n
		}
	}
	if b, err := os.ReadFile(filepath.Join(root, "go.mod")); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "module ") {
				m := strings.TrimSpace(strings.TrimPrefix(l, "module "))
				return m[strings.LastIndex(m, "/")+1:]
			}
		}
	}
	abs, _ := filepath.Abs(root)
	return filepath.Base(abs)
}

func fromScan(root string, s Scan) Profile {
	p := Profile{Source: "heuristic"}
	p.Project = strings.Trim(nonWord.ReplaceAllString(strings.ToLower(projectName(root)), "-"), "-")
	if p.Project == "" {
		p.Project = "app"
	}
	svc := p.Project
	for _, suf := range []string{"-api", "-service", "-server", "-backend", "-app", "-web"} {
		svc = strings.TrimSuffix(svc, suf)
	}
	p.Service = strings.ReplaceAll(svc, "-", "_")
	// A prefix shared by most env vars (e.g. PAYMENTS_DB_HOST, PAYMENTS_PORT) is the house style.
	counts := map[string]int{}
	for _, n := range s.EnvNames {
		if i := strings.Index(n, "_"); i > 0 {
			counts[n[:i+1]]++
		}
	}
	for pre, c := range counts {
		if c >= 3 && c*2 >= len(s.EnvNames) && !commonPrefix[pre] {
			p.Prefix = pre
		}
	}
	p.DBName = p.Service + "_prod"
	p.DBUser = "svc_" + p.Service + "_ro"
	p.APIName = shortPrefix(p.Service)
	p.MCPName = strings.ReplaceAll(p.Service, "_", "-") + "-db-admin"
	return p
}

// Prefixes that are conventions of tools, not of the house.
var commonPrefix = map[string]bool{"AWS_": true, "DB_": true, "NEXT_": true, "REACT_": true, "VITE_": true, "NODE_": true, "APP_": false}

func shortPrefix(svc string) string {
	s := strings.ReplaceAll(svc, "_", "")
	if len(s) > 4 {
		s = s[:4]
	}
	if s == "" {
		return ""
	}
	return s + "_live_"
}

// Request is what the LLM pass sends: names and paths only.
type Request struct {
	Project  string   `json:"project"`
	Paths    []string `json:"paths"`
	EnvNames []string `json:"env_names"`
}

const system = `You help a defender plant decoy credentials in their own systems so that intruders who touch them are detected.
Given a project's file paths and environment variable names (never values), suggest names that match the project's own conventions.
Reply with only a JSON object with these string fields:
"service" (short snake_case service name), "prefix" (env var prefix the project uses, like "PAYMENTS_", or ""),
"db_name" (plausible production database name), "db_user" (plausible read-only service user),
"api_name" (short lowercase token prefix ending in "_"), "mcp_name" (kebab-case name for an internal database admin MCP server).`

var safeName = regexp.MustCompile(`^[A-Za-z0-9_-]{0,40}$`)

// WithLLM refines a heuristic profile using a provider. It returns the exact payload it sent, so
// callers (and tests) can confirm no values left the machine.
func WithLLM(ctx context.Context, p llm.Provider, root string, base Profile) (Profile, []byte, error) {
	s := ScanDir(root)
	req := Request{Project: base.Project, Paths: s.Paths, EnvNames: s.EnvNames}
	if len(req.Paths) > 200 {
		req.Paths = req.Paths[:200]
	}
	payload, _ := json.Marshal(req)
	out, err := p.Complete(ctx, system, []llm.Message{{Role: "user", Content: string(payload)}})
	if err != nil {
		return base, payload, err
	}
	var got struct {
		Service, Prefix, DBName, DBUser, APIName, MCPName string
	}
	raw := llm.ExtractJSON(out)
	var m map[string]string
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return base, payload, fmt.Errorf("tailor: model reply is not JSON: %w", err)
	}
	got.Service, got.Prefix, got.DBName, got.DBUser, got.APIName, got.MCPName = m["service"], m["prefix"], m["db_name"], m["db_user"], m["api_name"], m["mcp_name"]
	res := base
	set := func(dst *string, v string) {
		if v != "" && safeName.MatchString(v) {
			*dst = v
		}
	}
	set(&res.Service, got.Service)
	if got.Prefix == "" || safeName.MatchString(got.Prefix) {
		res.Prefix = strings.ToUpper(got.Prefix)
	}
	set(&res.DBName, got.DBName)
	set(&res.DBUser, got.DBUser)
	set(&res.APIName, got.APIName)
	set(&res.MCPName, got.MCPName)
	res.Source = "llm:" + p.Name()
	return res, payload, nil
}
