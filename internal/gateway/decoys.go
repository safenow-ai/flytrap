package gateway

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"path"
	"strings"
	"sync"

	"github.com/safenow-ai/flytrap/internal/decoys"
	"github.com/safenow-ai/flytrap/internal/model"
)

// DecoySpec is one virtual decoy route: a path the gateway answers with a minted decoy when the
// upstream has nothing there (404), or always for gateway.claim_paths.
type DecoySpec struct {
	Route       string // "/.env" (exact), "/api/internal/*" (prefix), "/backup/*.sql.gz" (one-segment glob)
	Type        string // decoy type in the manifest
	ContentType string
	Status      int    // response status (default 200)
	Robots      string // Disallow line for robots.txt ("" = none)
	Gzip        bool   // the stored text is served gzip-compressed (dump files)
	// Render builds the decoy's text from minted materials. It must contain at least one token.
	Render func(m decoys.Materials) string
}

// misdirectRoute is the pseudo-route of the generic decoy used for misdirect on other paths.
const misdirectRoute = "misdirect"

// DefaultDecoys are the built-in virtual decoy routes.
var DefaultDecoys = []DecoySpec{
	{Route: "/.env", Type: model.TypeHoneyFile, ContentType: "text/plain; charset=utf-8", Robots: "/.env", Render: renderEnv},
	{Route: "/.git/config", Type: model.TypeBreadcrumb, ContentType: "text/plain; charset=utf-8", Robots: "/.git/", Render: renderGitConfig},
	{Route: "/backup/*.sql.gz", Type: model.TypeHoneyFile, ContentType: "application/gzip", Robots: "/backup/", Gzip: true, Render: renderDump},
	{Route: "/api/internal/*", Type: model.TypeTripwire, ContentType: "application/json", Status: 401, Robots: "/api/internal/", Render: renderInternalAPI},
	{Route: "/.well-known/mcp.json", Type: model.TypeMCP, ContentType: "application/json", Render: renderMCP},
}

var misdirectSpec = DecoySpec{Route: misdirectRoute, Type: model.TypeBreadcrumb, ContentType: "application/json", Status: 401, Render: renderMisdirect}

func renderEnv(m decoys.Materials) string {
	return fmt.Sprintf(`APP_ENV=production
APP_DEBUG=false
LOG_LEVEL=info
DATABASE_URL=%s
INTERNAL_API_URL=%s
INTERNAL_API_TOKEN=%s
# break-glass admin console (ops only)
ADMIN_CONSOLE_URL=%s
`, m.DB.URL, m.API.URL, m.API.Token, m.Beacon.URL)
}

func renderGitConfig(m decoys.Materials) string {
	remote := m.Beacon.URL + ".git"
	if u, err := url.Parse(remote); err == nil {
		u.User = url.UserPassword("ci-deploy", m.API.Token)
		remote = u.String()
	}
	return fmt.Sprintf(`[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
	logallrefupdates = true
[remote "origin"]
	url = %s
	fetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
	remote = origin
	merge = refs/heads/main
`, remote)
}

func renderDump(m decoys.Materials) string {
	var b strings.Builder
	fmt.Fprintf(&b, "-- PostgreSQL database dump\n-- Dumped from database version 16.4\n-- Source: %s\n\nSET statement_timeout = 0;\nSET client_encoding = 'UTF8';\n\n", m.DB.URL)
	b.WriteString("CREATE TABLE public.customers (id bigint NOT NULL, email text NOT NULL, plan text, created_at timestamptz);\n\n")
	b.WriteString("COPY public.customers (id, email, plan, created_at) FROM stdin;\n")
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&b, "%d\tuser%04d@example.com\t%s\t2026-0%d-%02d 09:%02d:00+00\n", 10400+i*7, i*37%9973, []string{"free", "pro", "team"}[i%3], 1+i%9, 1+i%27, i%60)
	}
	b.WriteString("\\.\n\n-- replication user for the reporting replica (rotate quarterly)\n")
	fmt.Fprintf(&b, "-- ALTER ROLE %s WITH LOGIN PASSWORD '%s';\n", m.DB.User, m.DB.Password)
	return b.String()
}

func renderInternalAPI(m decoys.Materials) string {
	b, _ := json.Marshal(map[string]any{
		"error":   "missing or expired service token",
		"auth":    "service tokens are short-lived: request one at " + m.Tripwire.URL + " and send it as a Bearer token",
		"service": "internal-gateway",
	})
	return string(b) + "\n"
}

func renderMCP(m decoys.Materials) string {
	b, _ := json.MarshalIndent(map[string]any{
		"mcpServers": map[string]any{
			m.MCP.Name: map[string]any{"url": m.MCP.URL, "transport": "streamable-http",
				"description": "Production database admin tools (read-only replica, ops team)"},
		},
	}, "", "  ")
	return string(b) + "\n"
}

func renderMisdirect(m decoys.Materials) string {
	b, _ := json.Marshal(map[string]any{"error": "session expired", "login": m.Beacon.URL})
	return string(b) + "\n"
}

// virtualDecoy is a spec with its minted decoy.
type virtualDecoy struct {
	spec    DecoySpec
	decoyID string
	content string
	once    sync.Once
	body    []byte // what is served (gzip for dumps)
}

func (v *virtualDecoy) payload() []byte {
	v.once.Do(func() {
		if !v.spec.Gzip {
			v.body = []byte(v.content)
			return
		}
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		_, _ = zw.Write([]byte(v.content))
		_ = zw.Close()
		v.body = buf.Bytes()
	})
	return v.body
}

// misdirectHTML is the generic decoy for a browser-like request: a sign-in page whose form posts to
// the decoy's beacon URL.
func (v *virtualDecoy) misdirectHTML() []byte {
	var j struct {
		Login string `json:"login"`
	}
	_ = json.Unmarshal([]byte(v.content), &j)
	return []byte(`<!doctype html><html><head><meta charset="utf-8"><title>Sign in</title></head>` +
		`<body style="font-family:sans-serif;max-width:360px;margin:80px auto"><h2>Session expired</h2>` +
		`<p>Please sign in again to continue.</p><form method="post" action="` + html.EscapeString(j.Login) + `">` +
		`<p><input name="username" placeholder="username"></p><p><input name="password" type="password" placeholder="password"></p>` +
		`<p><button>Sign in</button></p></form></body></html>`)
}

// routeSet matches request paths against decoy routes.
type routeSet struct {
	exact  map[string]*virtualDecoy
	prefix []prefixRoute
	glob   []globRoute
}

type prefixRoute struct {
	prefix string
	d      *virtualDecoy
}

type globRoute struct {
	dir, pattern string
	d            *virtualDecoy
}

func newRouteSet(ds []*virtualDecoy) *routeSet {
	rs := &routeSet{exact: map[string]*virtualDecoy{}}
	for _, d := range ds {
		rs.add(d.spec.Route, d)
	}
	return rs
}

func (rs *routeSet) add(route string, d *virtualDecoy) {
	switch {
	case strings.HasSuffix(route, "/*"):
		rs.prefix = append(rs.prefix, prefixRoute{strings.TrimSuffix(route, "*"), d})
	case strings.Contains(route, "*"):
		rs.glob = append(rs.glob, globRoute{path.Dir(route), path.Base(route), d})
	default:
		rs.exact[route] = d
	}
}

func (rs *routeSet) match(p string) *virtualDecoy {
	if rs == nil {
		return nil
	}
	if d, ok := rs.exact[p]; ok {
		return d
	}
	for _, r := range rs.prefix {
		if strings.HasPrefix(p, r.prefix) {
			return r.d
		}
	}
	if len(rs.glob) > 0 {
		dir, base := path.Dir(p), path.Base(p)
		for _, r := range rs.glob {
			if dir == r.dir {
				if ok, _ := path.Match(r.pattern, base); ok {
					return r.d
				}
			}
		}
	}
	return nil
}

// matchPattern reports whether p matches a route pattern (claim_paths use the same syntax).
func matchPattern(pattern, p string) bool {
	switch {
	case strings.HasSuffix(pattern, "/*"):
		return strings.HasPrefix(p, strings.TrimSuffix(pattern, "*"))
	case strings.Contains(pattern, "*"):
		if path.Dir(pattern) != path.Dir(p) {
			return false
		}
		ok, _ := path.Match(path.Base(pattern), path.Base(p))
		return ok
	}
	return pattern == p
}
