package fleet_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/safenow-ai/flytrap/internal/config"
	"github.com/safenow-ai/flytrap/internal/feed"
	"github.com/safenow-ai/flytrap/internal/fleet"
	"github.com/safenow-ai/flytrap/internal/lab"
	"github.com/safenow-ai/flytrap/internal/model"
	"github.com/safenow-ai/flytrap/internal/rules"
	"github.com/safenow-ai/flytrap/internal/trap"
	"github.com/safenow-ai/flytrap/internal/version"
)

// ---- a fake management server ----

type fakeServer struct {
	t   *testing.T
	srv *httptest.Server

	mu        sync.Mutex
	syncs     []map[string]any // raw sync bodies
	reqs      []fleet.SyncRequest
	auth      []string
	uas       []string
	statuses  []int // queued answers for the next syncs (0 = 200)
	always    int   // answer every sync with this status (0 = normal)
	policy    json.RawMessage
	polVer    int64
	commands  []fleet.Command
	ackEvents int64
	ackCap    int64 // when > 0, events are acknowledged only up to here
	ackInc    string
	sensors   map[string]string // name -> sensor id
	tokens    map[string]string // token -> sensor id
	enrolls   []fleet.EnrollRequest
	enrollTok string
	interval  int
}

func newFake(t *testing.T) *fakeServer {
	f := &fakeServer{t: t, sensors: map[string]string{}, tokens: map[string]string{}, enrollTok: "enr-1"}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /fleet/v1/enroll", f.enroll)
	mux.HandleFunc("POST /fleet/v1/sync", f.sync)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeServer) url() string { return f.srv.URL + "/fleet/v1" }

// set changes the fake's settings under its lock.
func (f *fakeServer) set(fn func(f *fakeServer)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

// get reads under the lock.
func get[T any](f *fakeServer, fn func(f *fakeServer) T) T {
	f.mu.Lock()
	defer f.mu.Unlock()
	return fn(f)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeServer) enroll(w http.ResponseWriter, r *http.Request) {
	var req fleet.EnrollRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad body"})
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enrolls = append(f.enrolls, req)
	f.uas = append(f.uas, r.Header.Get("User-Agent"))
	if req.EnrollToken != f.enrollTok {
		writeJSON(w, 401, map[string]string{"error": "unknown enrollment token"})
		return
	}
	id, ok := f.sensors[req.Name]
	if !ok {
		id = fmt.Sprintf("sen_%d", len(f.sensors)+1)
		f.sensors[req.Name] = id
	}
	for tok, sid := range f.tokens { // re-enrolling rotates the token
		if sid == id {
			delete(f.tokens, tok)
		}
	}
	tok := fmt.Sprintf("tok-%s-%d", id, len(f.enrolls))
	f.tokens[tok] = id
	writeJSON(w, 200, fleet.EnrollResponse{SensorID: id, SensorToken: tok, Name: req.Name, IntervalS: 15})
}

func (f *fakeServer) sync(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	f.uas = append(f.uas, r.Header.Get("User-Agent"))
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		f.t.Errorf("sync body is not JSON: %v", err)
	}
	var req fleet.SyncRequest
	_ = json.Unmarshal(body, &req)
	f.syncs = append(f.syncs, raw)
	f.reqs = append(f.reqs, req)
	code := f.always
	if len(f.statuses) > 0 {
		code, f.statuses = f.statuses[0], f.statuses[1:]
	}
	if code != 0 && code != 200 {
		writeJSON(w, code, map[string]string{"error": http.StatusText(code)})
		return
	}
	for _, e := range req.Events {
		if f.ackCap == 0 || e.ID <= f.ackCap {
			f.ackEvents = max(f.ackEvents, e.ID)
		}
	}
	for _, in := range req.Incidents {
		if s := in.LastSeen.UTC().Format(time.RFC3339Nano); f.ackInc == "" || in.LastSeen.After(mustTime(f.ackInc)) {
			f.ackInc = s
		}
	}
	resp := map[string]any{
		"ack":        map[string]any{"events_through": f.ackEvents, "incidents_through": nullable(f.ackInc), "decoys_hash": req.DecoysHash},
		"interval_s": f.interval,
		"policy":     nil,
		"commands":   f.commands,
	}
	f.commands = nil
	if f.policy != nil && req.Policy.Version != f.polVer {
		resp["policy"] = f.policy
	}
	writeJSON(w, 200, resp)
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func mustTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

func (f *fakeServer) setPolicy(v int64, p map[string]any) {
	p["version"] = v
	b, _ := json.Marshal(p)
	f.mu.Lock()
	f.policy, f.polVer = b, v
	f.mu.Unlock()
}

func (f *fakeServer) last() (map[string]any, fleet.SyncRequest) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.syncs) == 0 {
		f.t.Fatal("no sync received")
	}
	return f.syncs[len(f.syncs)-1], f.reqs[len(f.reqs)-1]
}

func (f *fakeServer) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.syncs)
}

// ---- a real trap server with the embedded rules ----

type env struct {
	rg   *lab.Range
	eng  *rules.Set
	home string
}

type fakeFeed struct{}

func (fakeFeed) Status() trap.FeedStatus {
	return trap.FeedStatus{Version: "2026.01.01.1", Source: "embedded"}
}
func (fakeFeed) Update(context.Context) (trap.FeedStatus, error) {
	return trap.FeedStatus{Version: "2026.02.01.1", Source: "feed"}, nil
}
func (fakeFeed) Rollback(context.Context) (trap.FeedStatus, error) {
	return trap.FeedStatus{}, fmt.Errorf("%w: only one version installed", trap.ErrFeedConflict)
}

func newEnv(t *testing.T) *env {
	t.Helper()
	rg, err := lab.NewRange(lab.RangeOptions{Mutate: func(c *config.Config) { c.Rules.Feed.AutoUpdate = false }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rg.Close)
	e := &env{rg: rg, home: rg.Config.Home}
	e.eng = newEngine(t, rg.Config, rg.Store)
	rg.Server.SetRules(e.eng)
	rg.Server.SetFeed(fakeFeed{})
	return e
}

func newEngine(t *testing.T, cfg *config.Config, db rules.OverrideStore) *rules.Set {
	t.Helper()
	m, err := feed.FromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := feed.Engine(cfg, m, db)
	if eng == nil {
		t.Fatal(err)
	}
	return eng
}

func (e *env) connector(t *testing.T, f *fakeServer, token string) (*fleet.Connector, *logs) {
	t.Helper()
	cfg := config.Default().Fleet
	cfg.URL, cfg.Token = f.url(), token
	c := fleet.New(e.home, cfg, e.rg.Server, e.eng, "test-host")
	l := &logs{t: t}
	c.Logf = l.logf
	c.MinBackoff, c.MaxBackoff, c.WatchEvery = 40*time.Millisecond, 400*time.Millisecond, 50*time.Millisecond
	return c, l
}

type logs struct {
	t  *testing.T
	mu sync.Mutex
	l  []string
}

func (l *logs) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := fmt.Sprintf(format, args...)
	l.l = append(l.l, s)
	l.t.Log(s)
}

func (l *logs) count(sub string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, s := range l.l {
		if strings.Contains(s, sub) {
			n++
		}
	}
	return n
}

// probe records an event from ip that touches no decoy (it still opens an incident).
func (e *env) probe(t *testing.T, ip, path string) {
	t.Helper()
	if _, err := e.rg.Server.Record(model.Event{Kind: "probe", Protocol: "http", SourceIP: ip, UserAgent: "python-httpx/0.27.0", Method: "GET", Path: path}); err != nil {
		t.Fatal(err)
	}
}

func syncOK(t *testing.T, c *fleet.Connector) bool {
	t.Helper()
	more, err := c.SyncOnce(context.Background())
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	return more
}

// ---- tests ----

func TestCheckURL(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://fleet.example.com/api/fleet/v1":  true,
		"https://fleet.example.com/api/fleet/v1/": true,
		"http://127.0.0.1:8080/api/fleet/v1":      true,
		"http://localhost:3000/x":                 true,
		"http://[::1]:3000/x":                     true,
		"http://fleet.example.com/api/fleet/v1":   false,
		"http://10.0.0.5/api":                     false,
		"ftp://fleet.example.com/":                false,
		"https://user:pw@fleet.example.com/":      false,
		"fleet.example.com":                       false,
		"":                                        false,
	} {
		u, err := fleet.CheckURL(raw)
		if (err == nil) != ok {
			t.Errorf("CheckURL(%q) = %q, %v; want ok=%v", raw, u, err, ok)
		}
		if err == nil && strings.HasSuffix(u, "/") {
			t.Errorf("CheckURL(%q) = %q: trailing slash", raw, u)
		}
	}
	// The connector refuses a plain-http management server too.
	if _, err := fleet.Resolve(t.TempDir(), config.Fleet{URL: "http://fleet.example.com/v1", Token: "x"}, "h"); err == nil {
		t.Error("Resolve accepted a non-loopback http URL")
	}
	if _, _, err := fleet.Enroll(context.Background(), nil, "http://fleet.example.com/v1", "t", "n", "h"); err == nil {
		t.Error("Enroll accepted a non-loopback http URL")
	}
}

func TestEnrollAndReenroll(t *testing.T) {
	f := newFake(t)
	ctx := context.Background()
	c1, r1, err := fleet.Enroll(ctx, nil, f.url()+"/", "enr-1", "web-1", "host-a")
	if err != nil {
		t.Fatal(err)
	}
	if c1.URL != f.url() || c1.SensorID != "sen_1" || c1.Name != "web-1" || r1.IntervalS != 15 {
		t.Fatalf("credentials = %+v", c1)
	}
	got := get(f, func(f *fakeServer) fleet.EnrollRequest { return f.enrolls[0] })
	if got.Name != "web-1" || got.Hostname != "host-a" || got.Version != version.Version || got.OS == "" || got.Arch == "" {
		t.Errorf("enroll request = %+v", got)
	}
	if ua := get(f, func(f *fakeServer) string { return f.uas[0] }); ua != "flytrap/"+version.Version {
		t.Errorf("User-Agent = %q", ua)
	}
	// Same name: same sensor, new token.
	c2, _, err := fleet.Enroll(ctx, nil, f.url(), "enr-1", "web-1", "host-a")
	if err != nil || c2.SensorID != c1.SensorID || c2.SensorToken == c1.SensorToken {
		t.Fatalf("re-enroll = %+v, %v (first %+v)", c2, err, c1)
	}
	if _, _, err := fleet.Enroll(ctx, nil, f.url(), "wrong", "web-1", "host-a"); !fleet.Unauthorized(err) {
		t.Errorf("wrong enrollment token: %v", err)
	}

	// fleet.enroll_token: the connector enrolls on start, saves the credentials (0600) and syncs.
	e := newEnv(t)
	cfg := config.Fleet{URL: f.url(), EnrollToken: "enr-1", Name: "edge-7"}
	c := fleet.New(e.home, cfg, e.rg.Server, e.eng, "test-host")
	c.MinBackoff, c.WatchEvery = 20*time.Millisecond, 20*time.Millisecond
	runFor(t, c, func() bool { return f.count() >= 1 })
	saved, err := fleet.LoadCredentials(e.home)
	if err != nil || saved == nil || saved.Name != "edge-7" || saved.SensorID == "" {
		t.Fatalf("saved credentials = %+v, %v", saved, err)
	}
	fi, err := os.Stat(filepath.Join(fleet.Dir(e.home), "credentials.json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("credentials.json mode = %v, %v", fi.Mode(), err)
	}
	f.mu.Lock()
	auth := f.auth[0]
	f.mu.Unlock()
	if auth != "Bearer "+saved.SensorToken {
		t.Errorf("sync Authorization = %q", auth)
	}
	// Precedence: fleet.token wins over the saved credentials.
	r, err := fleet.Resolve(e.home, config.Fleet{URL: f.url(), Token: "direct", EnrollToken: "enr-1"}, "h")
	if err != nil || r.Source != "config" || r.Creds.SensorToken != "direct" {
		t.Errorf("Resolve with fleet.token = %+v, %v", r, err)
	}
	if r, _ := fleet.Resolve(e.home, config.Fleet{URL: f.url(), EnrollToken: "enr-1"}, "h"); r.Source != "saved" {
		t.Errorf("saved credentials should win over enroll_token: %+v", r)
	}
}

// runFor runs the connector until cond holds (or 10 s pass).
func runFor(t *testing.T, c *fleet.Connector, cond func() bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestSyncSendsEverythingAndMovesCursorsOnAck(t *testing.T) {
	e := newEnv(t)
	f := newFake(t)
	e.probe(t, "203.0.113.7", "/.env")
	e.probe(t, "203.0.113.7", "/.git/config")
	c, _ := e.connector(t, f, "tok")
	syncOK(t, c)
	raw, req := f.last()
	if req.Protocol != 1 || req.Sensor.Mode != "up" || req.Sensor.Hostname != "test-host" || req.Sensor.Version != version.Version || req.Sensor.StartedAt.IsZero() {
		t.Errorf("sensor = %+v", req.Sensor)
	}
	auth, ua := get(f, func(f *fakeServer) string { return f.auth[0] }), get(f, func(f *fakeServer) string { return f.uas[0] })
	if auth != "Bearer tok" || ua != "flytrap/"+version.Version {
		t.Errorf("auth %q, UA %q", auth, ua)
	}
	if len(req.Events) != 2 || req.Events[0].ID >= req.Events[1].ID || req.MoreEvents {
		t.Fatalf("events = %+v (more %v)", req.Events, req.MoreEvents)
	}
	// Console API shapes (docs/api.md): every field present.
	ev := raw["events"].([]any)[0].(map[string]any)
	for _, k := range []string{"id", "incident_id", "decoy_id", "decoy_type", "kind", "protocol", "source_ip", "user_agent", "method", "path", "headers", "detail", "time", "label"} {
		if _, ok := ev[k]; !ok {
			t.Errorf("event has no %q: %v", k, ev)
		}
	}
	if len(req.Incidents) != 1 || req.Incidents[0].SourceIP != "203.0.113.7" {
		t.Fatalf("incidents = %+v", req.Incidents)
	}
	inc := raw["incidents"].([]any)[0].(map[string]any)
	for _, k := range []string{"id", "verdict", "decoy_ids", "attribution", "rule_hits", "test", "tarpit_seconds"} {
		if _, ok := inc[k]; !ok {
			t.Errorf("incident has no %q", k)
		}
	}
	if len(req.Decoys) == 0 || req.DecoysHash == "" || raw["decoys"] == nil {
		t.Fatalf("decoys = %d, hash %q", len(req.Decoys), req.DecoysHash)
	}
	if req.Rules == nil || !req.Rules.Loaded || req.Rules.GlobalMode != "enforce" || len(req.Rules.Items) == 0 || req.Rules.Feed == nil {
		t.Fatalf("rules = %+v", req.Rules)
	}
	rule := raw["rules"].(map[string]any)["items"].([]any)[0].(map[string]any)
	if rule["origin"] != "local" || rule["fleet_override"] != nil {
		t.Errorf("rule origin = %v, fleet_override = %v", rule["origin"], rule["fleet_override"])
	}
	if _, ok := raw["rules"].(map[string]any)["load_errors"].([]any); !ok {
		t.Error("rules.load_errors is not a list")
	}
	if raw["gateway"] != nil {
		t.Errorf("gateway = %v, want null (no gateway reports)", raw["gateway"])
	}
	pol := raw["policy"].(map[string]any)
	if pol["version"].(float64) != 0 || len(pol["errors"].([]any)) != 0 {
		t.Errorf("policy = %v", pol)
	}
	if _, ok := raw["command_results"].([]any); !ok {
		t.Error("command_results is not a list")
	}
	st := c.Snapshot()
	if st.EventsThrough != req.Events[1].ID || st.IncidentsThrough == nil || st.DecoysHash != req.DecoysHash {
		t.Fatalf("state after ack = %+v", st)
	}

	// Second sync: nothing new. Decoys and rules are not sent again; the acked incident is (>=).
	syncOK(t, c)
	raw, req = f.last()
	if len(req.Events) != 0 || raw["decoys"] != nil || raw["rules"] != nil || len(req.Incidents) != 1 {
		t.Fatalf("second sync: %d events, decoys %v, rules %v, %d incidents", len(req.Events), raw["decoys"] != nil, raw["rules"] != nil, len(req.Incidents))
	}
	// A new event only.
	e.probe(t, "198.51.100.4", "/admin")
	syncOK(t, c)
	_, req = f.last()
	if len(req.Events) != 1 || req.Events[0].SourceIP != "198.51.100.4" {
		t.Fatalf("third sync events = %+v", req.Events)
	}
	// The state survives a restart: a new connector starts from the acked cursors.
	c2, _ := e.connector(t, f, "tok")
	syncOK(t, c2)
	if _, req = f.last(); len(req.Events) != 0 {
		t.Errorf("after restart: %d events re-sent", len(req.Events))
	}
}

func TestFailedSyncResendsAndCursorOnlyMovesOnAck(t *testing.T) {
	e := newEnv(t)
	f := newFake(t)
	e.probe(t, "203.0.113.8", "/.env")
	c, _ := e.connector(t, f, "tok")
	f.set(func(f *fakeServer) { f.statuses = []int{500} })
	if _, err := c.SyncOnce(context.Background()); err == nil {
		t.Fatal("want an error for HTTP 500")
	}
	if st := c.Snapshot(); st.EventsThrough != 0 || st.IncidentsThrough != nil || st.DecoysHash != "" {
		t.Fatalf("cursors moved without an ack: %+v", st)
	}
	_, first := f.last()
	syncOK(t, c)
	_, again := f.last()
	if len(first.Events) != 1 || len(again.Events) != 1 || first.Events[0].ID != again.Events[0].ID || again.Decoys == nil {
		t.Fatalf("not re-sent: %+v / %+v", first.Events, again.Events)
	}
	// The server acknowledges less than was sent: the rest is sent again (re-sends are harmless).
	e.probe(t, "203.0.113.8", "/a")
	e.probe(t, "203.0.113.8", "/b")
	f.mu.Lock()
	f.ackCap = c.Snapshot().EventsThrough + 1
	f.mu.Unlock()
	syncOK(t, c)
	_, sent := f.last()
	if len(sent.Events) != 2 || c.Snapshot().EventsThrough != sent.Events[0].ID {
		t.Fatalf("sent %d events, cursor %d", len(sent.Events), c.Snapshot().EventsThrough)
	}
	f.mu.Lock()
	f.ackCap = 0
	f.mu.Unlock()
	syncOK(t, c)
	if _, again := f.last(); len(again.Events) != 1 || again.Events[0].ID != sent.Events[1].ID {
		t.Fatalf("after a partial ack: %+v", again.Events)
	}
	syncOK(t, c)
	if _, none := f.last(); len(none.Events) != 0 {
		t.Fatalf("after the full ack: %d events", len(none.Events))
	}
}

func TestMoreEventsLoopsAndFreshDatabaseResets(t *testing.T) {
	e := newEnv(t)
	f := newFake(t)
	for i := range 520 {
		e.probe(t, fmt.Sprintf("10.%d.%d.1", i/200, i%200), "/x")
	}
	c, _ := e.connector(t, f, "tok")
	if more := syncOK(t, c); !more {
		t.Fatal("SyncOnce should report more to send")
	}
	_, req := f.last()
	if len(req.Events) != fleet.MaxEvents || !req.MoreEvents || len(req.Incidents) != fleet.MaxIncidents {
		t.Fatalf("first sync: %d events (more %v), %d incidents", len(req.Events), req.MoreEvents, len(req.Incidents))
	}
	syncOK(t, c)
	_, req = f.last()
	if len(req.Events) != 20 || req.MoreEvents {
		t.Fatalf("second sync: %d events (more %v)", len(req.Events), req.MoreEvents)
	}
	// Run loops immediately while there is more: all 520 incidents arrive without waiting 15 s.
	c3, _ := e.connector(t, f, "tok")
	c3.Config.Interval.Duration = time.Hour
	runFor(t, c3, func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		seen := map[string]bool{}
		for _, r := range f.reqs {
			for _, in := range r.Incidents {
				seen[in.ID] = true
			}
		}
		return len(seen) >= 520
	})

	// A fresh database under an old cursor: start from 0 instead of waiting for ID 1000000.
	e2 := newEnv(t)
	f2 := newFake(t)
	f2.set(func(f *fakeServer) { f.ackEvents = 1_000_000 })
	c2, l := e2.connector(t, f2, "tok")
	syncOK(t, c2) // the server acks 1000000
	e2.probe(t, "203.0.113.50", "/new")
	syncOK(t, c2)
	_, req = f2.last()
	if len(req.Events) != 1 || req.Events[0].SourceIP != "203.0.113.50" || l.count("above this database") != 1 {
		t.Fatalf("after a fresh database: %+v", req.Events)
	}
}

const fleetRule = `id: C-fleet-ua
version: 1
name: Fleet test rule
severity: high
expression: request.ua.contains("evil-bot")
action: block
mode: enforce
`

func managedLogRule(t *testing.T, eng *rules.Set) rules.RuleInfo {
	t.Helper()
	for _, r := range eng.Rules() {
		if r.Source == rules.SourceManaged && r.Mode == rules.ModeLog && r.Action != rules.ActionBlock {
			return r
		}
	}
	t.Fatal("no managed rule in log mode")
	return rules.RuleInfo{}
}

func find(eng *rules.Set, id string) *rules.RuleInfo {
	for _, r := range eng.Rules() {
		if r.ID == id {
			return &r
		}
	}
	return nil
}

func TestPolicyApplies(t *testing.T) {
	e := newEnv(t)
	f := newFake(t)
	target := managedLogRule(t, e.eng)
	f.setPolicy(7, map[string]any{
		"global_mode": nil,
		"overrides":   map[string]any{target.ID: map[string]any{"enabled": nil, "action": "block", "mode": "enforce"}},
		"custom_rules": []map[string]string{
			{"id": "C-fleet-ua", "yaml": fleetRule},
			{"id": "C-broken", "yaml": strings.ReplaceAll(strings.ReplaceAll(fleetRule, "C-fleet-ua", "C-broken"), `request.ua.contains("evil-bot")`, "request.nope == 1")},
			{"id": "C-mismatch", "yaml": fleetRule},
			{"id": "X-bad", "yaml": fleetRule},
		},
	})
	c, _ := e.connector(t, f, "tok")
	syncOK(t, c)

	// The override changes the managed rule's effective action and mode; the fleet layer shows.
	got := find(e.eng, target.ID)
	if got == nil || got.Action != rules.ActionBlock || got.Mode != rules.ModeEnforce || got.FleetOverride == nil {
		t.Fatalf("overridden rule = %+v", got)
	}
	// The valid custom rule is loaded with origin fleet and matches.
	r := find(e.eng, "C-fleet-ua")
	if r == nil || r.Origin != rules.OriginFleet {
		t.Fatalf("fleet rule = %+v", r)
	}
	hits := e.eng.Evaluate(rules.PhaseRequest, rules.Request{Method: "GET", Path: "/", UA: "evil-bot/2.0"}, rules.Session{}, rules.Decoy{})
	action, win := rules.Decide(hits)
	if action != rules.ActionBlock || win == nil {
		t.Fatalf("hits = %+v", hits)
	}
	if _, err := os.Stat(filepath.Join(fleet.RulesDir(e.home), "C-fleet-ua.yaml")); err != nil {
		t.Errorf("fleet rule file: %v", err)
	}
	for _, id := range []string{"C-broken", "C-mismatch", "X-bad"} {
		if find(e.eng, id) != nil {
			t.Errorf("%s loaded", id)
		}
	}
	// The next sync reports the version and the three errors.
	syncOK(t, c)
	raw, req := f.last()
	if req.Policy.Version != 7 || len(req.Policy.Errors) != 3 {
		t.Fatalf("policy status = %+v", req.Policy)
	}
	errs := map[string]string{}
	for _, pe := range req.Policy.Errors {
		errs[pe.RuleID] = pe.Error
	}
	if !strings.Contains(errs["C-broken"], "expression") || !strings.Contains(errs["C-mismatch"], "C-fleet-ua") || !strings.Contains(errs["X-bad"], "C-") {
		t.Errorf("policy errors = %v", errs)
	}
	if raw["policy"].(map[string]any)["errors"].([]any)[0].(map[string]any)["rule_id"] == nil {
		t.Error("policy errors have no rule_id")
	}
	// The console API shows where each rule comes from.
	var list struct {
		Items []struct {
			ID            string         `json:"id"`
			Origin        string         `json:"origin"`
			FleetOverride map[string]any `json:"fleet_override"`
			Mode          string         `json:"mode"`
		} `json:"items"`
		GlobalMode string `json:"global_mode"`
	}
	getJSON(t, e, "/api/v1/rules", &list)
	origins := map[string]string{}
	for _, it := range list.Items {
		origins[it.ID] = it.Origin
		if it.ID == target.ID && (it.FleetOverride["mode"] != "enforce" || it.Mode != "enforce") {
			t.Errorf("console rule %s: %+v", it.ID, it)
		}
	}
	if origins["C-fleet-ua"] != "fleet" || origins[target.ID] != "local" {
		t.Errorf("origins = %v", origins)
	}
	// A console PATCH is stored, but the fleet layer wins.
	patch(t, e, "/api/v1/rules/"+target.ID, `{"mode":"log"}`)
	if got := find(e.eng, target.ID); got.Mode != rules.ModeEnforce {
		t.Errorf("after console PATCH mode=log: effective mode %s, want enforce (fleet wins)", got.Mode)
	}

	// global_mode log: everything simulate-only.
	f.setPolicy(8, map[string]any{"global_mode": "log", "overrides": map[string]any{}, "custom_rules": []map[string]string{{"id": "C-fleet-ua", "yaml": fleetRule}}})
	syncOK(t, c)
	if e.eng.GlobalMode() != rules.ModeLog {
		t.Fatalf("global mode = %s", e.eng.GlobalMode())
	}
	hits = e.eng.Evaluate(rules.PhaseRequest, rules.Request{Method: "GET", Path: "/", UA: "evil-bot/2.0"}, rules.Session{}, rules.Decoy{})
	if action, _ := rules.Decide(hits); action != "" || len(hits) == 0 || !hits[0].Simulated {
		t.Fatalf("global log mode: hits %+v, action %q", hits, action)
	}
	if got := find(e.eng, target.ID); got.FleetOverride != nil {
		t.Errorf("override from policy 7 still applies: %+v", got.FleetOverride)
	}
	getJSON(t, e, "/api/v1/rules", &list)
	if list.GlobalMode != "log" {
		t.Errorf("console global_mode = %s", list.GlobalMode)
	}
	syncOK(t, c)
	if _, req := f.last(); req.Policy.Version != 8 || len(req.Policy.Errors) != 0 {
		t.Errorf("policy status = %+v", req.Policy)
	}
}

func getJSON(t *testing.T, e *env, path string, out any) {
	t.Helper()
	req, _ := http.NewRequest("GET", e.rg.Client.Base+path, nil)
	req.Header.Set("Authorization", "Bearer "+e.rg.Client.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("GET %s: %d %s", path, resp.StatusCode, b)
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		t.Fatal(err)
	}
}

func patch(t *testing.T, e *env, path, body string) {
	t.Helper()
	req, _ := http.NewRequest("PATCH", e.rg.Client.Base+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+e.rg.Client.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("PATCH %s: %d", path, resp.StatusCode)
	}
}

func TestPolicyPersistsAndAppliesBeforeFirstSync(t *testing.T) {
	e := newEnv(t)
	f := newFake(t)
	target := managedLogRule(t, e.eng)
	f.setPolicy(3, map[string]any{"global_mode": nil, "overrides": map[string]any{target.ID: map[string]any{"mode": "enforce"}},
		"custom_rules": []map[string]string{{"id": "C-fleet-ua", "yaml": fleetRule}}})
	c, _ := e.connector(t, f, "tok")
	syncOK(t, c)

	// Restart with the server gone: a new engine gets the policy from disk before any sync.
	f.srv.Close()
	eng2 := newEngine(t, e.rg.Config, nil)
	if find(eng2, "C-fleet-ua") != nil {
		t.Fatal("a fresh engine has the fleet rule before the policy is applied")
	}
	cfg := config.Fleet{URL: f.url(), Token: "tok"}
	c2 := fleet.New(e.home, cfg, e.rg.Server, eng2, "test-host")
	if errs := c2.ApplyStoredPolicy(); len(errs) != 0 {
		t.Fatalf("stored policy errors: %v", errs)
	}
	if r := find(eng2, "C-fleet-ua"); r == nil || r.Origin != rules.OriginFleet {
		t.Fatalf("fleet rule after restart = %+v", r)
	}
	if r := find(eng2, target.ID); r.Mode != rules.ModeEnforce {
		t.Fatalf("override after restart: %+v", r)
	}
	// Offline: the sync fails, the policy stays.
	if _, err := c2.SyncOnce(context.Background()); err == nil {
		t.Fatal("sync to a closed server succeeded")
	}
	if find(eng2, "C-fleet-ua") == nil {
		t.Fatal("policy dropped while offline")
	}
	// The `flytrap rules` CLI sees the same layer.
	if l, ok := fleet.StoredLayer(e.home, cfg, "h"); !ok || l.Dir == "" || l.Overrides[target.ID].Mode == nil {
		t.Errorf("StoredLayer = %+v, %v", l, ok)
	}
	// Not configured (no token, no saved credentials): the stored policy is ignored.
	c3 := fleet.New(e.home, config.Fleet{}, e.rg.Server, newEngine(t, e.rg.Config, nil), "h")
	if errs := c3.ApplyStoredPolicy(); errs != nil {
		t.Errorf("unconfigured: %v", errs)
	}
	// Disconnect deletes the policy and its rules.
	if err := fleet.Disconnect(e.home); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(fleet.RulesDir(e.home)); !os.IsNotExist(err) {
		t.Errorf("fleet rules dir after disconnect: %v", err)
	}
	eng3 := newEngine(t, e.rg.Config, nil)
	c4 := fleet.New(e.home, cfg, e.rg.Server, eng3, "h")
	c4.ApplyStoredPolicy()
	if find(eng3, "C-fleet-ua") != nil {
		t.Error("fleet rule after disconnect")
	}
}

func TestCommands(t *testing.T) {
	e := newEnv(t)
	f := newFake(t)
	c, _ := e.connector(t, f, "tok")
	syncOK(t, c) // decoys and rules acked
	f.set(func(f *fakeServer) {
		f.commands = []fleet.Command{{ID: "cmd_1", Type: "test_alert"}, {ID: "cmd_2", Type: "resync"}, {ID: "cmd_3", Type: "self_destruct"},
			{ID: "cmd_4", Type: "feed_update"}, {ID: "cmd_5", Type: "feed_rollback"}}
	})
	if more := syncOK(t, c); !more {
		t.Error("commands ran: the results should go out right away")
	}
	syncOK(t, c)
	raw, req := f.last()
	res := map[string]fleet.CommandResult{}
	for _, r := range req.CommandResults {
		res[r.ID] = r
	}
	ta := res["cmd_1"]
	m, _ := ta.Result.(map[string]any)
	incID, _ := m["incident_id"].(string)
	if !ta.OK || incID == "" {
		t.Fatalf("test_alert result = %+v", ta)
	}
	if in, err := e.rg.Store.GetIncident(incID); err != nil || !in.Test {
		t.Errorf("test incident %s: %+v, %v", incID, in, err)
	}
	if !res["cmd_2"].OK || res["cmd_3"].OK || res["cmd_3"].Error != "unknown command" {
		t.Errorf("resync %+v, unknown %+v", res["cmd_2"], res["cmd_3"])
	}
	if fu := res["cmd_4"]; !fu.OK || fu.Result.(map[string]any)["version"] != "2026.02.01.1" {
		t.Errorf("feed_update = %+v", fu)
	}
	if fr := res["cmd_5"]; fr.OK || !strings.Contains(fr.Error, "roll back") {
		t.Errorf("feed_rollback = %+v", fr)
	}
	// resync: decoys and rules in full on the sync after the command.
	if raw["decoys"] == nil || raw["rules"] == nil {
		t.Errorf("after resync: decoys %v, rules %v", raw["decoys"] != nil, raw["rules"] != nil)
	}
	// Results are sent until acked, then not again; a re-sent command is answered without running.
	syncOK(t, c)
	if raw, req = f.last(); len(req.CommandResults) != 0 || raw["decoys"] != nil {
		t.Errorf("results re-sent: %+v; decoys %v", req.CommandResults, raw["decoys"] != nil)
	}
	before, _ := e.rg.Store.ListIncidents(1000)
	f.set(func(f *fakeServer) { f.commands = []fleet.Command{{ID: "cmd_1", Type: "test_alert"}} })
	syncOK(t, c)
	syncOK(t, c)
	after, _ := e.rg.Store.ListIncidents(1000)
	_, req = f.last()
	if len(after) != len(before) || len(req.CommandResults) != 1 || req.CommandResults[0].ID != "cmd_1" {
		t.Errorf("re-sent command ran again (%d -> %d incidents) or got no result: %+v", len(before), len(after), req.CommandResults)
	}
}

func TestUnauthorizedStopsSyncing(t *testing.T) {
	e := newEnv(t)
	f := newFake(t)
	f.setPolicy(2, map[string]any{"global_mode": nil, "overrides": map[string]any{}, "custom_rules": []map[string]string{{"id": "C-fleet-ua", "yaml": fleetRule}}})
	c, l := e.connector(t, f, "tok")
	syncOK(t, c)
	f.mu.Lock()
	f.always = 401
	f.mu.Unlock()
	n := f.count()
	runFor(t, c, func() bool {
		if c.Snapshot().Stopped == "" {
			return false
		}
		time.Sleep(400 * time.Millisecond) // several watch intervals, still running
		return true
	})
	if got := f.count() - n; got != 1 {
		t.Errorf("%d sync attempts after a 401, want 1", got)
	}
	if l.count("refused the sensor token") != 1 {
		t.Errorf("logged %d times", l.count("refused the sensor token"))
	}
	if find(e.eng, "C-fleet-ua") == nil {
		t.Error("the last policy was dropped after a 401")
	}
	// New credentials (flytrap connect) resume syncing without a restart.
	f.mu.Lock()
	f.always = 0
	f.mu.Unlock()
	c.Config.Token = ""
	if err := fleet.SaveCredentials(e.home, fleet.Credentials{URL: f.url(), SensorID: "sen_9", SensorToken: "tok-new", Name: "web"}); err != nil {
		t.Fatal(err)
	}
	runFor(t, c, func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.auth[len(f.auth)-1] == "Bearer tok-new" && c.Snapshot().Stopped == ""
	})
	// Disconnect while running: the fleet layer goes away.
	if err := fleet.Disconnect(e.home); err != nil {
		t.Fatal(err)
	}
	runFor(t, c, func() bool { return find(e.eng, "C-fleet-ua") == nil })
}

func TestBackoffOnServerErrors(t *testing.T) {
	e := newEnv(t)
	f := newFake(t)
	f.set(func(f *fakeServer) { f.always = 500 })
	c, l := e.connector(t, f, "tok")
	c.MinBackoff, c.MaxBackoff = 50*time.Millisecond, 200*time.Millisecond
	start := time.Now()
	runFor(t, c, func() bool { return f.count() >= 5 })
	el := time.Since(start)
	// Waits of at least 25, 50, 100, 100 ms (half of 50, 100, 200, 200 with jitter).
	if el < 250*time.Millisecond {
		t.Errorf("5 attempts in %v: no backoff", el)
	}
	if l.count("sync failed") != 1 {
		t.Errorf("the same failure was logged %d times", l.count("sync failed"))
	}
	if st := c.Snapshot(); !strings.Contains(st.LastError, "500") || st.LastSync != nil {
		t.Errorf("state = %+v", st)
	}
	// Recovery.
	f.mu.Lock()
	f.always = 0
	f.mu.Unlock()
	runFor(t, c, func() bool { return c.Snapshot().LastSync != nil })
	if st := c.Snapshot(); st.LastError != "" {
		t.Errorf("error kept after recovery: %q", st.LastError)
	}
	// 429 with Retry-After is honoured up to the cap.
	f.mu.Lock()
	f.always = 429
	f.mu.Unlock()
	n := f.count()
	c.MaxBackoff = 300 * time.Millisecond
	runFor(t, c, func() bool { return f.count() >= n+3 })
}

func TestStatusAndGatewayAndBody(t *testing.T) {
	e := newEnv(t)
	f := newFake(t)
	e.probe(t, "203.0.113.9", "/x")
	cfg := config.Fleet{URL: f.url(), Token: "tok"}
	s := fleet.ReadStatus(e.home, cfg, "h", e.rg.Store)
	if !s.Configured || s.Source != "config" || s.PendingEvents == nil || *s.PendingEvents < 1 || s.LastSync != nil {
		t.Fatalf("status before sync = %+v", s)
	}
	// A gateway reports: the sync carries GET /api/v1/gateway.
	e.rg.Server.RecordGatewayReport(trap.GatewayReport{Instance: trap.GatewayInstance{ID: "gw-1", Version: "x", Mode: "remote", StartedAt: time.Now()}})
	c, _ := e.connector(t, f, "tok")
	syncOK(t, c)
	raw, _ := f.last()
	gw, _ := raw["gateway"].(map[string]any)
	if gw == nil || len(gw["instances"].([]any)) != 1 {
		t.Errorf("gateway = %v", raw["gateway"])
	}
	s = fleet.ReadStatus(e.home, cfg, "h", e.rg.Store)
	if s.LastSync == nil || *s.PendingEvents != 0 || s.EventsThrough == 0 {
		t.Errorf("status after sync = %+v", s)
	}
	if s := fleet.ReadStatus(t.TempDir(), config.Fleet{}, "h", nil); s.Configured {
		t.Errorf("unconfigured status = %+v", s)
	}
}

// A blocklist of 1,000 addresses (how a management server delivers IP lists) loads and matches.
func TestLargeIPListRule(t *testing.T) {
	var ips []string
	for i := range 1000 {
		ips = append(ips, fmt.Sprintf(`"2001:db8:%x:%x:%x:%x:%x:%x"`, i, i+1, i+2, i+3, i+4, i+5))
	}
	y := "id: C-blocklist\nversion: 1\nname: Blocked addresses\nseverity: high\naction: block\nmode: enforce\nexpression: 'request.ip in [" +
		strings.Join(ips, ", ") + "]'\n"
	e := newEnv(t)
	f := newFake(t)
	f.setPolicy(1, map[string]any{"global_mode": nil, "overrides": map[string]any{}, "custom_rules": []map[string]string{{"id": "C-blocklist", "yaml": y}}})
	c, _ := e.connector(t, f, "tok")
	syncOK(t, c)
	if find(e.eng, "C-blocklist") == nil {
		t.Fatalf("not loaded: %v", e.eng.Errors())
	}
	hits := e.eng.Evaluate(rules.PhaseRequest, rules.Request{IP: "2001:db8:3e7:3e8:3e9:3ea:3eb:3ec"}, rules.Session{}, rules.Decoy{})
	if action, _ := rules.Decide(hits); action != rules.ActionBlock {
		t.Fatalf("hits = %+v", hits)
	}
}
