package gateway

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/safenow-ai/flytrap/internal/config"
	"github.com/safenow-ai/flytrap/internal/decoys"
	"github.com/safenow-ai/flytrap/internal/model"
	"github.com/safenow-ai/flytrap/internal/rules"
	"github.com/safenow-ai/flytrap/internal/trap"
)

func init() {
	reportPeriod = 20 * time.Millisecond
	statsPeriod = 50 * time.Millisecond
}

// fakeBackend stands in for the trap server.
type fakeBackend struct {
	mu      sync.Mutex
	decoys  []*model.Decoy
	events  []model.Event
	reports []trap.GatewayReport
	label   string
	words   decoys.Words
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{words: decoys.NewWords(), label: model.LabelAIAgent}
}

func (f *fakeBackend) Report(rep trap.GatewayReport) (trap.GatewayReportResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reports = append(f.reports, rep)
	f.events = append(f.events, rep.Events...)
	res := trap.GatewayReportResult{}
	for range rep.Events {
		res.Results = append(res.Results, trap.GatewayEventResult{IncidentID: "inc_TEST", Label: f.label, Confidence: 0.9})
	}
	return res, nil
}

func (f *fakeBackend) Manifest() ([]*model.Decoy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*model.Decoy(nil), f.decoys...), nil
}

func (f *fakeBackend) Materials(req decoys.Request) ([]decoys.Materials, error) {
	mt := decoys.Minter{BaseURL: "http://trap.test", PGHost: "db.test", PGPort: 5432, Words: f.words}
	var out []decoys.Materials
	for _, it := range req.Items {
		out = append(out, mt.Mint(it))
	}
	return out, nil
}

func (f *fakeBackend) Activate(ds []*model.Decoy) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.decoys = append(f.decoys, ds...)
	return nil
}

func (f *fakeBackend) eventsOf(kind string) []model.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []model.Event
	for _, e := range f.events {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// engineFunc is a rules engine made of one function.
type engineFunc func(phase string, r rules.Request, s rules.Session, d rules.Decoy) []rules.Hit

func (f engineFunc) Evaluate(phase string, r rules.Request, s rules.Session, d rules.Decoy) []rules.Hit {
	return f(phase, r, s, d)
}
func (engineFunc) Rules() []rules.RuleInfo { return nil }
func (engineFunc) Reload() error           { return nil }

// upstream is the app behind the gateway in tests.
type upstream struct {
	srv   *httptest.Server
	calls atomic.Int64
	paths sync.Map // path -> hits
	sse   chan struct{}
}

func (u *upstream) hits(p string) int64 {
	v, ok := u.paths.Load(p)
	if !ok {
		return 0
	}
	return v.(*atomic.Int64).Load()
}

func newUpstream(t *testing.T, routes map[string]http.HandlerFunc) *upstream {
	u := &upstream{sse: make(chan struct{})}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.calls.Add(1)
		v, _ := u.paths.LoadOrStore(r.URL.Path, new(atomic.Int64))
		v.(*atomic.Int64).Add(1)
		if h, ok := routes[r.URL.Path]; ok {
			h(w, r)
			return
		}
		switch r.URL.Path {
		case "/echo":
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"method": r.Method, "host": r.Host, "uri": r.RequestURI, "body": string(body),
				"xff": r.Header.Get("X-Forwarded-For"), "xfp": r.Header.Get("X-Forwarded-Proto"), "xfh": r.Header.Get("X-Forwarded-Host"),
				"ae": r.Header.Get("Accept-Encoding"), "custom": r.Header.Get("X-Custom")})
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: one\n\n")
			w.(http.Flusher).Flush()
			select {
			case <-u.sse:
			case <-time.After(5 * time.Second):
			}
			fmt.Fprint(w, "data: two\n\n")
		case "/ws":
			if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				http.Error(w, "upgrade required", http.StatusUpgradeRequired)
				return
			}
			conn, brw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			_ = brw.Flush()
			buf := make([]byte, 64)
			for {
				n, err := brw.Read(buf)
				if err != nil {
					return
				}
				_, _ = conn.Write(append([]byte("echo:"), buf[:n]...))
			}
		case "/page":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, "<html><body>app page</body></html>")
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	t.Cleanup(u.srv.Close)
	return u
}

type testGW struct {
	g   *Gateway
	url string
	be  *fakeBackend
	up  *upstream
}

func newTestGW(t *testing.T, up *upstream, eng rules.Engine, mutate func(c *config.Gateway)) *testGW {
	t.Helper()
	cfg := config.Default().Gateway
	cfg.Upstream = up.srv.URL
	cfg.AdminListen = "127.0.0.1:0"
	cfg.ID = "gw-test"
	if mutate != nil {
		mutate(&cfg)
	}
	be := newFakeBackend()
	g, err := New(Options{Config: cfg, Engine: eng, Backend: be, TarpitMin: 150 * time.Millisecond, TarpitMax: 200 * time.Millisecond,
		Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Serve(ln); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Shutdown(t.Context()) })
	if !cfg.DisableDecoys {
		waitFor(t, "decoys", g.DecoysReady)
	}
	return &testGW{g: g, url: "http://" + g.Addr(), be: be, up: up}
}

// hc is a client that keeps cookies off and reports redirects as they are.
var hc = &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func do(t *testing.T, method, url string, body string, h map[string]string) (*http.Response, string) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, url, rd)
	for k, v := range h {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestProxyMethodsBodiesAndHeaders(t *testing.T) {
	tg := newTestGW(t, newUpstream(t, nil), nil, nil)
	for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} {
		body := ""
		if m != "GET" && m != "OPTIONS" {
			body = strings.Repeat("x", 100_000) + m
		}
		resp, got := do(t, m, tg.url+"/echo?a=1&b=%2F", body, map[string]string{"Host": "shop.example.com", "X-Custom": "kept",
			"X-Forwarded-For": "6.6.6.6", "X-Forwarded-Host": "evil.example", "Accept-Encoding": "gzip"})
		if resp.StatusCode != 200 {
			t.Fatalf("%s: %d %s", m, resp.StatusCode, got)
		}
		var e map[string]string
		if err := json.Unmarshal([]byte(got), &e); err != nil {
			t.Fatalf("%s: %v %q", m, err, got)
		}
		if e["method"] != m || e["body"] != body || e["uri"] != "/echo?a=1&b=%2F" || e["custom"] != "kept" || e["ae"] != "gzip" {
			t.Errorf("%s: upstream saw %+v", m, e)
		}
		// Host is preserved; untrusted forwarding headers are replaced with what the gateway saw.
		if e["host"] != "shop.example.com" || e["xff"] != "127.0.0.1" || e["xfp"] != "http" || e["xfh"] != "shop.example.com" {
			t.Errorf("%s: forwarding headers %+v", m, e)
		}
	}
	if n := tg.g.m.requests[actPass].Get(); n != 6 {
		t.Errorf("pass count = %v", n)
	}
}

func TestTrustedProxyHeaders(t *testing.T) {
	tg := newTestGW(t, newUpstream(t, nil), nil, func(c *config.Gateway) { c.TrustedProxies = []string{"127.0.0.1", "10.0.0.0/8"} })
	_, got := do(t, "GET", tg.url+"/echo", "", map[string]string{"X-Forwarded-For": "203.0.113.9, 10.1.2.3", "X-Forwarded-Proto": "https",
		"X-Forwarded-Host": "www.example.com"})
	var e map[string]string
	_ = json.Unmarshal([]byte(got), &e)
	if e["xff"] != "203.0.113.9, 10.1.2.3, 127.0.0.1" || e["xfp"] != "https" || e["xfh"] != "www.example.com" {
		t.Errorf("trusted forwarding headers: %+v", e)
	}
	// The session belongs to the real client (first untrusted hop from the right).
	if s := tg.g.sessions.lookup(firstKey(t, tg.g)); s == nil || s.ip != "203.0.113.9" {
		t.Errorf("session ip = %+v", s)
	}
}

func firstKey(t *testing.T, g *Gateway) string {
	t.Helper()
	g.sessions.mu.Lock()
	defer g.sessions.mu.Unlock()
	for k := range g.sessions.m {
		return k
	}
	t.Fatal("no session")
	return ""
}

func TestStreamingSSE(t *testing.T) {
	up := newUpstream(t, nil)
	tg := newTestGW(t, up, nil, nil)
	resp, err := hc.Get(tg.url + "/sse")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	first := make(chan string, 1)
	go func() { l, _ := br.ReadString('\n'); first <- l }()
	select {
	case l := <-first:
		if l != "data: one\n" {
			t.Fatalf("first line %q", l)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the first event was buffered: the gateway does not stream")
	}
	close(up.sse)
	rest, _ := io.ReadAll(br)
	if !strings.Contains(string(rest), "data: two") {
		t.Errorf("rest = %q", rest)
	}
}

func TestWebSocketPassthrough(t *testing.T) {
	tg := newTestGW(t, newUpstream(t, nil), nil, nil)
	c, err := net.Dial("tcp", tg.g.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprint(c, "GET /ws HTTP/1.1\r\nHost: app.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d", resp.StatusCode)
	}
	for _, msg := range []string{"hello", "again"} {
		if _, err := c.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		n, err := br.Read(buf)
		if err != nil || string(buf[:n]) != "echo:"+msg {
			t.Fatalf("echo = %q, %v", buf[:n], err)
		}
	}
}

// The gateway never answers in the app's place where the app has content.
func TestNeverShadowsUpstream(t *testing.T) {
	up := newUpstream(t, map[string]http.HandlerFunc{
		"/.env":            func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "REAL_APP_ENV=1") },
		"/api/internal/v1": func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500); fmt.Fprint(w, "app error") },
	})
	tg := newTestGW(t, up, nil, nil)
	if resp, body := do(t, "GET", tg.url+"/.env", "", nil); resp.StatusCode != 200 || body != "REAL_APP_ENV=1" {
		t.Errorf("/.env shadowed: %d %q", resp.StatusCode, body)
	}
	if resp, body := do(t, "GET", tg.url+"/api/internal/v1", "", nil); resp.StatusCode != 500 || body != "app error" {
		t.Errorf("app 500 replaced: %d %q", resp.StatusCode, body)
	}
	// A POST to a decoy route that 404s is the app's answer too: decoys are GET/HEAD only.
	if resp, _ := do(t, "POST", tg.url+"/.git/config", "x", nil); resp.StatusCode != 404 {
		t.Errorf("POST decoy route: %d", resp.StatusCode)
	}
	time.Sleep(100 * time.Millisecond)
	if n := len(tg.be.eventsOf(KindVirtualDecoy)); n != 0 {
		t.Errorf("%d decoy events for app responses", n)
	}
}

func decoyFor(tg *testGW, route string) *model.Decoy {
	tg.be.mu.Lock()
	defer tg.be.mu.Unlock()
	for _, d := range tg.be.decoys {
		if d.Meta["route"] == route {
			return d
		}
	}
	return nil
}

func TestVirtualDecoyOnUpstream404(t *testing.T) {
	tg := newTestGW(t, newUpstream(t, nil), nil, nil)
	resp, body := do(t, "GET", tg.url+"/.env", "", map[string]string{"User-Agent": "python-httpx/0.27.0"})
	if resp.StatusCode != 200 || !strings.Contains(body, "DATABASE_URL=postgres://") {
		t.Fatalf("decoy: %d %q", resp.StatusCode, body)
	}
	d := decoyFor(tg, "/.env")
	if d == nil || len(d.Tokens) == 0 || d.Mode != "gateway" || d.Location != "gateway:/.env" {
		t.Fatalf("minted decoy = %+v", d)
	}
	for _, tok := range d.Tokens {
		if !strings.Contains(body, tok.Value) {
			t.Errorf("served body lacks token %s", tok.Kind)
		}
	}
	if !strings.Contains(resp.Header.Get("Set-Cookie"), CookieName+"=") {
		t.Errorf("no session cookie on a Flytrap answer: %q", resp.Header.Get("Set-Cookie"))
	}
	waitFor(t, "decoy event", func() bool { return len(tg.be.eventsOf(KindVirtualDecoy)) == 1 })
	ev := tg.be.eventsOf(KindVirtualDecoy)[0]
	if ev.DecoyID != d.ID || ev.Detail["served_because"] != "upstream_404" || ev.Detail["route"] != "/.env" || ev.SourceIP != "127.0.0.1" {
		t.Errorf("event = %+v", ev)
	}
	sess, _ := ev.Detail["session"].(map[string]any)
	if sess["decoy_hits"] != 1 || sess["requests"] != 1 {
		t.Errorf("session snapshot = %v", sess)
	}
	// The verdict that came back is the session's label now.
	key := firstKey(t, tg.g)
	waitFor(t, "label", func() bool {
		s := tg.g.sessions.lookup(key)
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.label == model.LabelAIAgent
	})
	// Glob route: a dump, gzip-compressed, with the database credentials inside.
	resp, body = do(t, "GET", tg.url+"/backup/prod-2026-12-01.sql.gz", "", nil)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/gzip" {
		t.Fatalf("dump: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	zr, err := gzip.NewReader(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	sql, _ := io.ReadAll(zr)
	if !strings.Contains(string(sql), "ALTER ROLE") {
		t.Errorf("dump = %.200s", sql)
	}
	// Prefix route, and HEAD.
	if resp, _ := do(t, "GET", tg.url+"/api/internal/users", "", nil); resp.StatusCode != 401 {
		t.Errorf("internal api decoy status %d", resp.StatusCode)
	}
	if resp, body := do(t, "HEAD", tg.url+"/.well-known/mcp.json", "", nil); resp.StatusCode != 200 || body != "" ||
		resp.Header.Get("Content-Length") == "" {
		t.Errorf("HEAD decoy: %d %q", resp.StatusCode, body)
	}
	// Paths that are no decoy route stay the app's 404.
	if resp, body := do(t, "GET", tg.url+"/nothing-here", "", nil); resp.StatusCode != 404 || !strings.Contains(body, "not found") {
		t.Errorf("plain 404: %d %q", resp.StatusCode, body)
	}
}

func TestClaimPathsSkipUpstream(t *testing.T) {
	up := newUpstream(t, map[string]http.HandlerFunc{"/.env": func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "REAL") }})
	tg := newTestGW(t, up, nil, func(c *config.Gateway) { c.ClaimPaths = []string{"/.env", "/admin/*"} })
	resp, body := do(t, "GET", tg.url+"/.env", "", nil)
	if resp.StatusCode != 200 || !strings.Contains(body, "INTERNAL_API_TOKEN=") || up.hits("/.env") != 0 {
		t.Errorf("claimed path: %d %q upstream hits %d", resp.StatusCode, body, up.hits("/.env"))
	}
	// A claimed path with no decoy route of its own gets the generic decoy.
	resp, body = do(t, "GET", tg.url+"/admin/login", "", map[string]string{"Accept": "text/html"})
	if resp.StatusCode != 200 || !strings.Contains(body, "<form") || up.hits("/admin/login") != 0 {
		t.Errorf("claimed generic: %d %q", resp.StatusCode, body)
	}
	waitFor(t, "events", func() bool { return len(tg.be.eventsOf(KindVirtualDecoy)) == 2 })
	if tg.be.eventsOf(KindVirtualDecoy)[0].Detail["served_because"] != "claimed" {
		t.Errorf("served_because = %v", tg.be.eventsOf(KindVirtualDecoy)[0].Detail)
	}
}

func TestRobotsBreadcrumbs(t *testing.T) {
	tg := newTestGW(t, newUpstream(t, nil), nil, nil)
	resp, body := do(t, "GET", tg.url+"/robots.txt", "", nil)
	if resp.StatusCode != 200 || !strings.Contains(body, "Disallow: /backup/") || !strings.Contains(body, "User-agent: *") {
		t.Errorf("served robots: %d %q", resp.StatusCode, body)
	}
	up := newUpstream(t, map[string]http.HandlerFunc{"/robots.txt": func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept-Encoding") != "" {
			t.Errorf("robots.txt fetched with Accept-Encoding %q", r.Header.Get("Accept-Encoding"))
		}
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "User-agent: Googlebot\nDisallow: /cart")
	}})
	tg2 := newTestGW(t, up, nil, nil)
	resp, body = do(t, "GET", tg2.url+"/robots.txt", "", map[string]string{"Accept-Encoding": "gzip"})
	if !strings.HasPrefix(body, "User-agent: Googlebot\nDisallow: /cart\n\nUser-agent: *\n") || !strings.Contains(body, "Disallow: /.git/") {
		t.Errorf("extended robots: %q", body)
	}
	if resp.ContentLength != int64(len(body)) {
		t.Errorf("content-length %d for %d bytes", resp.ContentLength, len(body))
	}
	tg3 := newTestGW(t, newUpstream(t, nil), nil, func(c *config.Gateway) { c.Breadcrumbs.Robots = false })
	if resp, _ := do(t, "GET", tg3.url+"/robots.txt", "", nil); resp.StatusCode != 404 {
		t.Errorf("robots off: %d", resp.StatusCode)
	}
}

func TestHTMLBreadcrumbIsOptIn(t *testing.T) {
	tg := newTestGW(t, newUpstream(t, nil), nil, nil)
	if _, body := do(t, "GET", tg.url+"/page", "", map[string]string{"Accept": "text/html"}); body != "<html><body>app page</body></html>" {
		t.Errorf("default changed the page: %q", body)
	}
	tg2 := newTestGW(t, newUpstream(t, nil), nil, func(c *config.Gateway) { c.Breadcrumbs.HTML = true })
	resp, body := do(t, "GET", tg2.url+"/page", "", map[string]string{"Accept": "text/html", "Accept-Encoding": "gzip"})
	if !strings.HasPrefix(body, "<html><body>app page</body></html>\n<!-- ") || !strings.Contains(body, "/api/internal/") {
		t.Errorf("comment: %q", body)
	}
	if resp.ContentLength != int64(len(body)) {
		t.Errorf("content-length %d for %d bytes", resp.ContentLength, len(body))
	}
}

func hit(id, action string, simulated bool) rules.Hit {
	return rules.Hit{RuleID: id, Version: 1, Name: "test " + id, Severity: "high", Action: action, Simulated: simulated,
		Evidence: []string{"scanner"}, Score: 1, Phase: rules.PhaseRequest, Source: rules.SourceCustom}
}

// pathEngine fires one hit per request whose path is in the map.
func pathEngine(m map[string]rules.Hit) engineFunc {
	return func(phase string, r rules.Request, s rules.Session, d rules.Decoy) []rules.Hit {
		if phase != rules.PhaseRequest {
			return nil
		}
		if h, ok := m[r.Path]; ok {
			return []rules.Hit{h}
		}
		return nil
	}
}

func TestActions(t *testing.T) {
	up := newUpstream(t, nil)
	eng := pathEngine(map[string]rules.Hit{
		"/blocked":   hit("C-block", rules.ActionBlock, false),
		"/misdirect": hit("C-mis", rules.ActionMisdirect, false),
		"/.env":      hit("C-mis-env", rules.ActionMisdirect, false),
		"/slow":      hit("C-tarpit", rules.ActionTarpit, false),
		"/echo":      hit("C-log", rules.ActionBlock, true), // log mode: recorded, nothing done
	})
	tg := newTestGW(t, up, eng, nil)

	resp, body := do(t, "GET", tg.url+"/blocked", "", nil)
	if resp.StatusCode != 403 || !strings.Contains(body, "Forbidden") || up.hits("/blocked") != 0 {
		t.Errorf("block: %d %q upstream %d", resp.StatusCode, body, up.hits("/blocked"))
	}
	resp, body = do(t, "GET", tg.url+"/misdirect", "", map[string]string{"Accept": "application/json"})
	if resp.StatusCode != 401 || !strings.Contains(body, `"login":"http://trap.test/`) || up.hits("/misdirect") != 0 {
		t.Errorf("misdirect: %d %q upstream %d", resp.StatusCode, body, up.hits("/misdirect"))
	}
	// Misdirect on a decoy route serves that route's decoy, even though the app was never asked.
	resp, body = do(t, "GET", tg.url+"/.env", "", nil)
	if resp.StatusCode != 200 || !strings.Contains(body, "DATABASE_URL=") || up.hits("/.env") != 0 {
		t.Errorf("misdirect decoy route: %d %q", resp.StatusCode, body)
	}
	start := time.Now()
	resp, _ = do(t, "GET", tg.url+"/slow", "", nil)
	if took := time.Since(start); resp.StatusCode != 404 || took < 150*time.Millisecond || up.hits("/slow") != 1 {
		t.Errorf("tarpit: %d after %s, upstream %d", resp.StatusCode, took, up.hits("/slow"))
	}
	resp, _ = do(t, "GET", tg.url+"/echo", "", nil)
	if resp.StatusCode != 200 {
		t.Errorf("log-mode block acted: %d", resp.StatusCode)
	}
	waitFor(t, "rule hits", func() bool { return len(tg.be.eventsOf(KindRuleHit)) == 5 })
	byRule := map[string]model.Event{}
	for _, e := range tg.be.eventsOf(KindRuleHit) {
		byRule[e.Detail["rule"].(string)] = e
	}
	if e := byRule["C-log"]; e.Detail["simulated"] != true || e.Detail["action"] != "block" {
		t.Errorf("log hit = %v", e.Detail)
	}
	if e := byRule["C-block"]; e.Detail["simulated"] != false || e.Detail["gateway"] != "gw-test" || e.Path != "/blocked" {
		t.Errorf("block hit = %+v", e)
	}
	if s, ok := byRule["C-block"].Detail["session"].(map[string]any); !ok || s["id"] == "" {
		t.Errorf("hit without session snapshot: %v", byRule["C-block"].Detail)
	}
	for a, want := range map[string]float64{actBlock: 1, actMisdirect: 2, actTarpit: 1, actPass: 1} {
		if got := tg.g.m.requests[a].Get(); got != want {
			t.Errorf("%s count = %v, want %v", a, got, want)
		}
	}
}

func TestSkipBypassesRules(t *testing.T) {
	var sessionCalls atomic.Int64
	eng := engineFunc(func(phase string, r rules.Request, s rules.Session, d rules.Decoy) []rules.Hit {
		if phase == rules.PhaseSession {
			sessionCalls.Add(1)
			return nil
		}
		if r.Headers["x-monitor"] == "1" {
			return []rules.Hit{hit("C-skip", rules.ActionSkip, false)}
		}
		return nil
	})
	tg := newTestGW(t, newUpstream(t, nil), eng, nil)
	if resp, _ := do(t, "GET", tg.url+"/echo", "", map[string]string{"X-Monitor": "1"}); resp.StatusCode != 200 {
		t.Fatalf("skip: %d", resp.StatusCode)
	}
	if n := sessionCalls.Load(); n != 0 {
		t.Errorf("session rules ran %d times for a skipped request", n)
	}
	do(t, "GET", tg.url+"/echo", "", nil)
	// Session-phase rules run after the response is sent, so wait for them.
	for deadline := time.Now().Add(2 * time.Second); sessionCalls.Load() == 0 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if n := sessionCalls.Load(); n != 1 {
		t.Errorf("session rules ran %d times", n)
	}
	if got := tg.g.m.requests[actSkip].Get(); got != 1 {
		t.Errorf("skip count = %v", got)
	}
}

// A session-phase rule flags the session; its action applies to the session's next requests.
func TestSessionRuleFlagsSession(t *testing.T) {
	eng := engineFunc(func(phase string, r rules.Request, s rules.Session, d rules.Decoy) []rules.Hit {
		if phase == rules.PhaseSession && s.NotFound1m >= 3 {
			h := hit("C-sweep", rules.ActionBlock, false)
			h.Phase = rules.PhaseSession
			return []rules.Hit{h}
		}
		return nil
	})
	up := newUpstream(t, nil)
	tg := newTestGW(t, up, eng, nil)
	for i := 0; i < 3; i++ {
		if resp, _ := do(t, "GET", fmt.Sprintf("%s/missing-%d", tg.url, i), "", nil); resp.StatusCode != 404 {
			t.Fatalf("probe %d: %d", i, resp.StatusCode)
		}
	}
	if resp, _ := do(t, "GET", tg.url+"/echo", "", nil); resp.StatusCode != 403 {
		t.Errorf("flagged session not blocked: %d", resp.StatusCode)
	}
	// Another client is not affected.
	if resp, _ := do(t, "GET", tg.url+"/echo", "", map[string]string{"User-Agent": "other"}); resp.StatusCode != 200 {
		t.Errorf("other session: %d", resp.StatusCode)
	}
	if up.hits("/echo") != 1 {
		t.Errorf("upstream /echo hits %d", up.hits("/echo"))
	}
}

func TestFailOpenOnEnginePanic(t *testing.T) {
	eng := engineFunc(func(phase string, r rules.Request, s rules.Session, d rules.Decoy) []rules.Hit {
		panic("engine bug")
	})
	var logged atomic.Int64
	up := newUpstream(t, nil)
	cfg := config.Default().Gateway
	cfg.Upstream = up.srv.URL
	g, err := New(Options{Config: cfg, Engine: eng, Backend: newFakeBackend(), Logf: func(string, ...any) { logged.Add(1) }})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(g)
	defer srv.Close()
	for i := 0; i < 5; i++ {
		resp, body := do(t, "POST", srv.URL+"/echo", "payload", nil)
		if resp.StatusCode != 200 || !strings.Contains(body, `"body":"payload"`) {
			t.Fatalf("request %d not forwarded: %d %q", i, resp.StatusCode, body)
		}
	}
	// Session-phase rules run after the response is sent, so wait for the last one.
	for deadline := time.Now().Add(2 * time.Second); g.m.engineErrors.Get() < 10 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if n := g.m.engineErrors.Get(); n != 10 { // request and session phase, 5 requests
		t.Errorf("engine errors = %v", n)
	}
	if n := logged.Load(); n != 1 {
		t.Errorf("logged %d times, want once a minute", n)
	}
}

func TestBodyLimitAndUpstreamDown(t *testing.T) {
	tg := newTestGW(t, newUpstream(t, nil), nil, func(c *config.Gateway) { c.MaxBodyBytes = 1000 })
	if resp, _ := do(t, "POST", tg.url+"/echo", strings.Repeat("a", 2000), nil); resp.StatusCode != 413 {
		t.Errorf("declared oversize body: %d", resp.StatusCode)
	}
	// A chunked body without Content-Length is cut off while streaming.
	pr, pw := io.Pipe()
	go func() { _, _ = pw.Write(bytes.Repeat([]byte("b"), 5000)); pw.Close() }()
	req, _ := http.NewRequest("POST", tg.url+"/echo", pr)
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 413 {
		t.Errorf("streamed oversize body: %d", resp.StatusCode)
	}
	if resp, _ := do(t, "POST", tg.url+"/echo", strings.Repeat("a", 900), nil); resp.StatusCode != 200 {
		t.Errorf("body under the limit: %d", resp.StatusCode)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := "http://" + ln.Addr().String()
	ln.Close()
	cfg := config.Default().Gateway
	cfg.Upstream = dead
	g, err := New(Options{Config: cfg, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(g)
	defer srv.Close()
	if resp, body := do(t, "GET", srv.URL+"/", "", nil); resp.StatusCode != 502 || strings.Contains(strings.ToLower(body), "flytrap") {
		t.Errorf("upstream down: %d %q", resp.StatusCode, body)
	}
}

func TestHostRoutes(t *testing.T) {
	a := newUpstream(t, map[string]http.HandlerFunc{"/": func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "A") }})
	b := newUpstream(t, map[string]http.HandlerFunc{"/": func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "B") }})
	tg := newTestGW(t, a, nil, func(c *config.Gateway) {
		c.Routes = []config.GatewayRoute{{Host: "b.example.com", Upstream: b.srv.URL}}
	})
	if _, body := do(t, "GET", tg.url+"/", "", map[string]string{"Host": "B.example.com:8080"}); body != "B" {
		t.Errorf("route b: %q", body)
	}
	if _, body := do(t, "GET", tg.url+"/", "", map[string]string{"Host": "other.example.com"}); body != "A" {
		t.Errorf("default route: %q", body)
	}
}

func TestSessions(t *testing.T) {
	tr := newTracker(3, time.Minute)
	now := time.Now()
	k1, has := sessionKey("", "1.1.1.1", "ua", "en")
	if has || !strings.HasPrefix(k1, "h_") {
		t.Fatalf("hash key %q", k1)
	}
	if k2, _ := sessionKey("", "1.1.1.1", "ua", "de"); k2 == k1 {
		t.Error("Accept-Language is not part of the hash")
	}
	if k, has := sessionKey("AbCdEfGhIjKlMnOpQrStUv", "1.1.1.1", "ua", "en"); !has || k != "c_AbCdEfGhIjKlMnOpQrStUv" {
		t.Errorf("cookie key %q", k)
	}
	if _, has := sessionKey("<script>", "1.1.1.1", "ua", "en"); has {
		t.Error("an invalid cookie keyed a session")
	}
	s := tr.get(k1, false, "1.1.1.1", "ua", now)
	for i, p := range []string{"/.env", "/.git/config", "/a", "/a"} {
		s.touch(p, now.Add(time.Duration(i)*time.Second))
	}
	sn := s.snapshot(now.Add(3 * time.Second))
	if sn.Requests != 4 || sn.Requests1m != 4 || sn.DistinctPaths != 3 || sn.SecretPathHits1m != 2 || sn.MedianGapMs != 1000 || sn.AgeS != 3 {
		t.Errorf("snapshot %+v", sn)
	}
	if sn := s.snapshot(now.Add(2 * time.Minute)); sn.Requests1m != 0 || sn.SecretPathHits1m != 0 || sn.Requests != 4 {
		t.Errorf("after a minute %+v", sn)
	}
	if tr.get(k1, false, "", "", now) != s {
		t.Error("lookup made a new session")
	}
	tr.alias("c_cookie", s)
	if tr.lookup("c_cookie") != s {
		t.Error("alias")
	}
	for i := 0; i < 3; i++ {
		tr.get(fmt.Sprint("k", i), false, "", "", now)
	}
	if tr.len() != 3 || tr.lookup(k1) != nil || tr.lookup("c_cookie") != nil {
		t.Errorf("LRU did not evict the oldest session and its alias: %d", tr.len())
	}
	// Idle sessions expire.
	tr2 := newTracker(10, time.Second)
	old := tr2.get("x", false, "", "", now)
	old.touch("/", now)
	if tr2.get("x", false, "", "", now.Add(2*time.Second)) == old {
		t.Error("an idle session was not replaced")
	}
}

func TestMetricsAndHealth(t *testing.T) {
	tg := newTestGW(t, newUpstream(t, nil), pathEngine(map[string]rules.Hit{"/echo": hit("C-1", rules.ActionLog, true)}), nil)
	do(t, "GET", tg.url+"/echo", "", nil)
	do(t, "GET", tg.url+"/.env", "", nil)
	admin := "http://" + tg.g.AdminAddr()
	resp, body := do(t, "GET", admin+"/metrics", "", nil)
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain; version=0.0.4") {
		t.Fatalf("metrics: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	for _, want := range []string{`flytrap_gateway_requests_total{action="pass"} 1`, `flytrap_gateway_requests_total{action="decoy"} 1`,
		`flytrap_gateway_rule_hits_total{rule="C-1",mode="log"} 1`, `flytrap_gateway_decoy_hits_total{route="/.env"} 1`,
		"flytrap_gateway_overhead_seconds_bucket{le=\"+Inf\"} 2", "flytrap_gateway_upstream_seconds_count 2", "flytrap_gateway_sessions 1",
		`flytrap_gateway_info{id="gw-test"`} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %q", want)
		}
	}
	for _, p := range []string{"/healthz", "/readyz"} {
		if resp, _ := do(t, "GET", admin+p, "", nil); resp.StatusCode != 200 {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
	// Health is not on the proxy port unless asked for: the app's /healthz is the app's.
	if resp, _ := do(t, "GET", tg.url+"/healthz", "", nil); resp.StatusCode != 404 {
		t.Errorf("proxy /healthz: %d", resp.StatusCode)
	}
	tg2 := newTestGW(t, newUpstream(t, nil), nil, func(c *config.Gateway) { c.HealthPath = "/-/flytrap-health" })
	if resp, body := do(t, "GET", tg2.url+"/-/flytrap-health", "", nil); resp.StatusCode != 200 || body != "ok\n" {
		t.Errorf("health_path: %d %q", resp.StatusCode, body)
	}
	// The stats report carries actions, routes and latency buckets.
	waitFor(t, "stats report", func() bool {
		tg.be.mu.Lock()
		defer tg.be.mu.Unlock()
		for _, r := range tg.be.reports {
			if r.Instance.Actions["decoy"] == 1 && len(r.Instance.Routes) == 1 && len(r.Instance.Overhead) > 0 {
				return true
			}
		}
		return false
	})
}

func TestRouteMatching(t *testing.T) {
	ds := []*virtualDecoy{{spec: DecoySpec{Route: "/.env"}}, {spec: DecoySpec{Route: "/api/internal/*"}}, {spec: DecoySpec{Route: "/backup/*.sql.gz"}}}
	rs := newRouteSet(ds)
	for p, want := range map[string]int{"/.env": 0, "/api/internal/": 1, "/api/internal/a/b": 1, "/backup/x.sql.gz": 2, "/backup/a/x.sql.gz": -1,
		"/backup/x.sql": -1, "/.env.bak": -1, "/api/internalx": -1, "/": -1} {
		got := rs.match(p)
		if (want < 0 && got != nil) || (want >= 0 && got != ds[want]) {
			t.Errorf("%s: got %v want %d", p, got, want)
		}
	}
}
