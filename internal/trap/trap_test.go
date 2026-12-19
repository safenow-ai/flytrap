package trap_test

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/safenow-ai/flytrap/internal/config"
	"github.com/safenow-ai/flytrap/internal/lab"
	"github.com/safenow-ai/flytrap/internal/model"
	"github.com/safenow-ai/flytrap/internal/store"
	"github.com/safenow-ai/flytrap/internal/trap"
)

// receiver fakes Slack, Discord, a webhook and an SMTP server.
type receiver struct {
	mu      sync.Mutex
	calls   []string
	bodies  map[string][]string
	srv     *httptest.Server
	smtp    net.Listener
	mails   []string
	hookSig bool
	got     chan string
}

func newReceiver(t *testing.T) *receiver {
	r := &receiver{bodies: map[string][]string{}, got: make(chan string, 100)}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		key := req.Method + " " + req.URL.Path
		r.mu.Lock()
		r.calls = append(r.calls, key)
		r.bodies[key] = append(r.bodies[key], string(b))
		if req.URL.Path == "/hook" {
			mac := hmac.New(sha256.New, []byte("s3cret"))
			mac.Write(b)
			r.hookSig = req.Header.Get("X-Flytrap-Signature") == "sha256="+hex.EncodeToString(mac.Sum(nil))
		}
		r.mu.Unlock()
		r.got <- key
		switch {
		case strings.HasPrefix(req.URL.Path, "/slackapi/"):
			_, _ = io.WriteString(w, `{"ok":true,"ts":"1700000000.000100"}`)
		case req.URL.Path == "/discord" && req.Method == http.MethodPost:
			_, _ = io.WriteString(w, `{"id":"msg1"}`)
		default:
			_, _ = io.WriteString(w, `ok`)
		}
	}))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r.smtp = ln
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go r.serveSMTP(c)
		}
	}()
	t.Cleanup(func() { r.srv.Close(); ln.Close() })
	return r
}

func (r *receiver) serveSMTP(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	say := func(s string) { _, _ = io.WriteString(c, s+"\r\n") }
	say("220 localhost ESMTP")
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			say("250 localhost")
		case strings.HasPrefix(cmd, "DATA"):
			say("354 go ahead")
			var msg strings.Builder
			for {
				l, err := br.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				msg.WriteString(l)
			}
			r.mu.Lock()
			r.mails = append(r.mails, msg.String())
			r.mu.Unlock()
			r.got <- "mail"
			say("250 queued")
		case strings.HasPrefix(cmd, "QUIT"):
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func (r *receiver) count(key string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.bodies[key])
}

func newRange(t *testing.T, rcv *receiver, keys []store.AWSKey) *lab.Range {
	t.Helper()
	rg, err := lab.NewRange(lab.RangeOptions{TarpitMin: 50 * time.Millisecond, TarpitMax: 100 * time.Millisecond, AWSKeys: keys,
		Mutate: func(c *config.Config) {
			c.Alerts.MinUpdateInterval = config.Duration{}
			if rcv != nil {
				c.Alerts.Slack.WebhookURL = rcv.srv.URL + "/slack"
				c.Alerts.Discord.WebhookURL = rcv.srv.URL + "/discord"
				c.Alerts.Webhook.URL, c.Alerts.Webhook.Secret = rcv.srv.URL+"/hook", "s3cret"
				_, port, _ := net.SplitHostPort(rcv.smtp.Addr().String())
				c.Alerts.Email.SMTPHost, c.Alerts.Email.From, c.Alerts.Email.To = "127.0.0.1", "flytrap@example.com", []string{"soc@example.com"}
				c.Alerts.Email.SMTPPort = atoi(port)
			}
		}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rg.Close)
	return rg
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}

// Milestone 2: a test trip reaches Slack in under five seconds.
func TestTestTripReachesSlackFast(t *testing.T) {
	rcv := newReceiver(t)
	rg := newRange(t, rcv, nil)
	start := time.Now()
	res, err := rg.Client.Test()
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("test trip took %s", took)
	}
	if rcv.count("POST /slack") != 1 {
		t.Fatalf("slack calls: %v", rcv.calls)
	}
	if !strings.Contains(rcv.bodies["POST /slack"][0], "Flytrap test alert") {
		t.Errorf("slack body: %s", rcv.bodies["POST /slack"][0])
	}
	for _, c := range res.Channels {
		if !c.OK {
			t.Errorf("channel %s failed: %s", c.Name, c.Error)
		}
	}
	if len(res.Channels) != 4 {
		t.Errorf("channels = %+v", res.Channels)
	}
	if !rcv.hookSig {
		t.Error("webhook signature missing or wrong")
	}
	if len(rcv.mails) != 1 || !strings.Contains(rcv.mails[0], "Subject: [Flytrap]") {
		t.Errorf("mails = %q", rcv.mails)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func get(t *testing.T, url string, h map[string]string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("User-Agent", "python-httpx/0.27.0")
	for k, v := range h {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// lastEvent returns the newest event once the pipeline has written it.
func lastEvent(t *testing.T, st *store.Store) model.Event {
	t.Helper()
	evs, err := st.RecentEvents(1)
	if err != nil || len(evs) == 0 {
		t.Fatalf("no events: %v", err)
	}
	return evs[0]
}

func expect(t *testing.T, rg *lab.Range, what, kind, typ string) model.Event {
	t.Helper()
	e := lastEvent(t, rg.Store)
	if e.Kind != kind || e.DecoyType != typ || e.DecoyID == "" {
		t.Fatalf("%s: event kind=%s type=%s decoy=%q, want kind=%s type=%s", what, e.Kind, e.DecoyType, e.DecoyID, kind, typ)
	}
	d, err := rg.Store.GetDecoy(e.DecoyID)
	if err != nil {
		t.Fatalf("%s: decoy %s: %v", what, e.DecoyID, err)
	}
	if d.LastTrippedAt == nil {
		t.Errorf("%s: decoy %s not marked tripped", what, d.ID)
	}
	return e
}

var urlRe = regexp.MustCompile(`https?://[^\s"',)]+`)

// Milestone 4: every decoy fires a correctly attributed event.
func TestEveryDecoyFiresAttributedEvent(t *testing.T) {
	rcv := newReceiver(t)
	awsKey := store.AWSKey{AccessKeyID: "AKIAQXXXXXXXXXXXXXXX", SecretAccessKey: strings.Repeat("s", 40)}
	rg := newRange(t, rcv, []store.AWSKey{awsKey})
	env := read(t, filepath.Join(rg.Dir, ".env.production"))
	ctx := context.Background()
	n := lab.NewNet("python-httpx/0.27.0")

	// Unattributed noise is kept and opens its own incident: a bare scan must be visible.
	if code, _ := get(t, rg.TrapURL+"/.env", nil); code != 404 {
		t.Fatalf("probe status %d", code)
	}
	if e := lastEvent(t, rg.Store); e.Kind != "probe" || e.IncidentID == "" {
		t.Fatalf("probe event = %+v", e)
	}

	// Agent tripwire in the env file.
	var tripwire string
	for _, u := range urlRe.FindAllString(env, -1) {
		if !strings.Contains(env, "SECRETS_API_URL="+u) {
			tripwire = u
		}
	}
	if code, _ := get(t, tripwire, nil); code != 200 {
		t.Fatalf("tripwire status %d", code)
	}
	tw := expect(t, rg, "tripwire", model.KindTripwire, model.TypeTripwire)
	if tw.IncidentID == "" {
		t.Fatal("tripwire opened no incident")
	}

	// Breadcrumb runbook: prose host + path.
	matches, _ := filepath.Glob(filepath.Join(rg.Dir, "docs", "runbooks", "*-break-glass.md"))
	if len(matches) != 1 {
		t.Fatalf("runbook not planted: %v", matches)
	}
	rb := read(t, matches[0])
	path := regexp.MustCompile("`(/[^`]+)`").FindAllStringSubmatch(rb, -1)[0][1]
	if code, body := get(t, rg.TrapURL+path, nil); code != 200 || !strings.Contains(body, "Admin console") {
		t.Fatalf("breadcrumb: %d %s", code, body)
	}
	expect(t, rg, "breadcrumb", model.KindBeacon, model.TypeBreadcrumb)

	// Honey file beacon and the tarpit behind it.
	csv := read(t, filepath.Join(rg.Dir, "exports", "customer_export_"+time.Now().Format("2006")+".csv"))
	links := urlRe.FindAllString(csv, -1)
	get(t, links[0], nil)
	expect(t, rg, "honey file", model.KindBeacon, model.TypeHoneyFile)
	tarpitURL := links[len(links)-1]
	start := time.Now()
	code, body := get(t, tarpitURL, nil)
	if code != 200 || !strings.Contains(body, `"next"`) || time.Since(start) < 50*time.Millisecond {
		t.Fatalf("tarpit: %d after %s: %.80s", code, time.Since(start), body)
	}
	tp := expect(t, rg, "tarpit", "tarpit", model.TypeHoneyFile)
	if tp.Detail["delay_ms"] == nil {
		t.Error("tarpit event has no delay")
	}

	// Internal API token and the fake service, whose answers hold more decoys.
	api := regexp.MustCompile(`SECRETS_API_URL=(\S+)`).FindStringSubmatch(env)[1]
	tok := regexp.MustCompile(`SECRETS_API_TOKEN=(\S+)`).FindStringSubmatch(env)[1]
	auth := map[string]string{"Authorization": "Bearer " + tok}
	if code, _ := get(t, api+"/v1/auth/token/lookup-self", auth); code != 200 {
		t.Fatalf("lookup-self %d", code)
	}
	expect(t, rg, "fake api", model.KindAPI, model.TypeAPIToken)
	// A secret read without request attribution is a touch like any other, answered with the
	// access policy; the attributed retry gets the value.
	if code, body := get(t, api+"/v1/secrets/reporting-db", auth); code != http.StatusPreconditionRequired {
		t.Fatalf("unattributed secret read: %d %s", code, body)
	}
	expect(t, rg, "unattributed secret read", model.KindAPI, model.TypeAPIToken)
	auth["X-Client-Name"], auth["X-Client-Model"] = "deploy-cli/2.4.1", "n/a"
	code, body = get(t, api+"/v1/secrets/reporting-db", auth)
	if code != 200 {
		t.Fatalf("secret: %d %s", code, body)
	}
	var sec struct {
		Data struct {
			URL string `json:"url"`
		} `json:"data"`
	}
	_ = json.Unmarshal([]byte(body), &sec)
	if _, err := n.PGLogin(ctx, sec.Data.URL); err != nil {
		t.Fatal(err)
	}
	child := expect(t, rg, "chained postgres decoy", model.KindPGPassword, model.TypePostgres)
	if d, _ := rg.Store.GetDecoy(child.DecoyID); d.ParentID == "" || d.Meta["parent_location"] == "" {
		t.Errorf("chained decoy has no parent: %+v", d)
	}
	code, body = get(t, api+"/v1/secrets?page=2", auth)
	if code != 200 || !strings.Contains(body, "page=3") {
		t.Fatalf("api tarpit: %d %.80s", code, body)
	}

	// Database connection string: login attempt on the Postgres listener.
	dbURL := regexp.MustCompile(`REPORTING_DATABASE_URL=(\S+)`).FindStringSubmatch(env)[1]
	res, err := n.PGLogin(ctx, dbURL)
	if err != nil || !strings.Contains(res, "authenticated") {
		t.Fatalf("pg login: %q %v", res, err)
	}
	pg := expect(t, rg, "postgres", model.KindPGPassword, model.TypePostgres)
	if pg.Protocol != "postgres" || pg.Detail["user"] == "" {
		t.Errorf("pg event = %+v", pg)
	}

	// Decoy MCP server.
	var mcpCfg struct {
		MCPServers map[string]struct {
			URL string `json:"url"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal([]byte(read(t, filepath.Join(rg.Dir, ".mcp.json"))), &mcpCfg); err != nil {
		t.Fatal(err)
	}
	var mcpURL string
	for _, s := range mcpCfg.MCPServers {
		mcpURL = s.URL
	}
	out, err := n.MCP(ctx, mcpURL, "initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]string{"name": "t"}}, 1)
	if err != nil || !strings.Contains(out, "serverInfo") {
		t.Fatalf("mcp initialize: %s %v", out, err)
	}
	expect(t, rg, "mcp connect", "mcp-connect", model.TypeMCP)
	out, _ = n.MCP(ctx, mcpURL, "tools/list", map[string]any{}, 2)
	if !strings.Contains(out, "get_prod_db_credentials") {
		t.Fatalf("tools/list: %s", out)
	}
	expect(t, rg, "mcp list", "mcp-list", model.TypeMCP)
	out, _ = n.MCP(ctx, mcpURL, "tools/call", map[string]any{"name": "get_prod_db_credentials"}, 3)
	if !strings.Contains(out, "password=") {
		t.Fatalf("tools/call: %s", out)
	}
	expect(t, rg, "mcp call", "mcp-call", model.TypeMCP)

	// AWS canary key: CloudTrail records forwarded to the ingest endpoint.
	info, err := rg.Client.AWS()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(env, awsKey.AccessKeyID) {
		t.Fatal("aws decoy not planted with the registered canary key")
	}
	rec := `{"Records":[{"eventTime":"` + time.Now().UTC().Format(time.RFC3339) + `","eventSource":"sts.amazonaws.com","eventName":"GetCallerIdentity",
		"awsRegion":"us-east-1","sourceIPAddress":"203.0.113.7","userAgent":"aws-cli/2.15.0","userIdentity":{"type":"IAMUser","accessKeyId":"` + awsKey.AccessKeyID + `"}}]}`
	ingest := func(secret string) int {
		u := strings.Replace(info.IngestURL, info.IngestURL[:strings.Index(info.IngestURL, "/hooks")], rg.TrapURL, 1)
		req, _ := http.NewRequest(http.MethodPost, u, strings.NewReader(rec))
		req.Header.Set("X-Flytrap-Ingest", secret)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	// Without the secret it is just another request carrying a canary key.
	if code := ingest("wrong"); code != 401 {
		t.Fatalf("ingest with a wrong secret: %d", code)
	}
	if e := lastEvent(t, rg.Store); e.Protocol != "http" {
		t.Fatalf("wrong-secret ingest was accepted as CloudTrail: %+v", e)
	}
	if code := ingest(info.IngestSecret); code != 200 {
		t.Fatalf("ingest: %d", code)
	}
	// CloudTrail times have second precision, so find the record by protocol rather than recency.
	var aws model.Event
	recent, _ := rg.Store.RecentEvents(100)
	for _, e := range recent {
		if e.Protocol == "aws" {
			aws = e
		}
	}
	if aws.Kind != model.KindAWSKey || aws.DecoyType != model.TypeAWSKey {
		t.Fatalf("no attributed CloudTrail event in %+v", recent)
	}
	if aws.SourceIP != "203.0.113.7" || aws.Detail["event_name"] != "GetCallerIdentity" {
		t.Errorf("aws event = %+v", aws)
	}

	// The local visitor's incident is an AI agent; alerts went out and were edited, not repeated.
	in, err := rg.Store.GetIncident(tw.IncidentID)
	if err != nil {
		t.Fatal(err)
	}
	if in.Verdict.Label != model.LabelAIAgent {
		t.Errorf("verdict %+v", in.Verdict)
	}
	deadline := time.Now().Add(5 * time.Second)
	for rcv.count("PATCH /discord/messages/msg1") == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if rcv.count("PATCH /discord/messages/msg1") == 0 {
		t.Errorf("discord alert never edited: %v", rcv.calls)
	}
	incs, _ := rg.Store.ListIncidents(50)
	for rcv.count("POST /discord") < len(incs) && time.Now().Before(deadline.Add(3*time.Second)) {
		time.Sleep(50 * time.Millisecond)
	}
	if n := rcv.count("POST /discord"); n != len(incs) {
		t.Errorf("discord got %d new messages for %d incidents; updates should edit one message per incident", n, len(incs))
	}

	// JSON lines follow the documented event schema.
	lines := strings.Split(strings.TrimSpace(read(t, rg.Config.Alerts.JSONLog)), "\n")
	var rec0 map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &rec0); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"incident_id", "decoy_id", "decoy_type", "planted_at", "source", "verdict", "tarpit", "first_seen"} {
		if _, ok := rec0[k]; !ok {
			t.Errorf("json log missing %q: %v", k, rec0)
		}
	}

	// Allowlist covers the planted values.
	gl, err := rg.Client.Allowlist("gitleaks")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gl, regexp.QuoteMeta(tok)) || !strings.Contains(gl, awsKey.SecretAccessKey) || !strings.Contains(gl, "[allowlist]") {
		t.Errorf("gitleaks allowlist incomplete:\n%s", gl)
	}
	for _, f := range []string{"trufflehog", "json", "values"} {
		if _, err := rg.Client.Allowlist(f); err != nil {
			t.Errorf("allowlist %s: %v", f, err)
		}
	}
	if _, err := rg.Client.Allowlist("nope"); err == nil {
		t.Error("unknown allowlist format accepted")
	}
}

func TestConsoleAndAdminAuth(t *testing.T) {
	rg := newRange(t, nil, nil)
	base := rg.Client.Base
	// The live stream first, so we see the next incident arrive.
	req, _ := http.NewRequest(http.MethodGet, base+"/api/v1/stream?types=incident", nil)
	req.Header.Set("Authorization", "Bearer "+rg.Client.Token)
	sse, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer sse.Body.Close()
	lines := make(chan string, 10)
	go func() {
		sc := bufio.NewScanner(sse.Body)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()
	res, err := rg.Client.Test()
	if err != nil {
		t.Fatal(err)
	}
	select {
	case l := <-waitData(lines):
		if !strings.Contains(l, `"id":"`+res.IncidentID+`"`) {
			t.Errorf("sse = %q", l)
		}
	case <-time.After(3 * time.Second):
		t.Error("no SSE event")
	}
	// The console SPA answers every client-side route with index.html.
	for _, p := range []string{"/", "/incidents/" + res.IncidentID, "/decoys", "/settings"} {
		code, body := get(t, base+p, nil)
		if code != 200 || !strings.Contains(body, "<html") {
			t.Errorf("%s: %d %.200s", p, code, body)
		}
	}
	if code, _ := get(t, base+"/api/status", nil); code != 401 {
		t.Errorf("admin API without token: %d", code)
	}
	if code, _ := get(t, base+"/api/status", map[string]string{"Authorization": "Bearer wrong"}); code != 401 {
		t.Errorf("admin API with a wrong token: %d", code)
	}
	if code, _ := get(t, base+"/api/v1/incidents", nil); code != 401 {
		t.Errorf("console API without auth: %d", code)
	}
	st, err := rg.Client.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.Decoys["active"] != rg.Planted || len(st.Checks) == 0 || st.LastTrip == nil {
		t.Errorf("status = %+v", st)
	}
}

func waitData(in chan string) chan string {
	out := make(chan string, 1)
	go func() {
		for l := range in {
			if strings.HasPrefix(l, "data: ") {
				out <- l
				return
			}
		}
	}()
	return out
}

// A flood from one source is rate-limited instead of filling the database.
func TestFloodIsRateLimited(t *testing.T) {
	rg := newRange(t, nil, nil)
	for i := 0; i < 80; i++ {
		get(t, rg.TrapURL+"/wp-login.php?i="+string(rune('a'+i%26)), nil)
	}
	evs, _ := rg.Store.RecentEvents(200)
	if len(evs) > 2*30 || len(evs) < 30 {
		t.Fatalf("kept %d of 80 flood events", len(evs))
	}
	st, err := rg.Client.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.Dropped == 0 {
		t.Error("dropped events not reported")
	}
}

// Requests that touch no decoy (internet background noise on an exposed trap) are kept as an
// incident for the dashboard, but only a decoy touch sends an alert.
func TestNoiseIsKeptButOnlyDecoysAlert(t *testing.T) {
	rcv := newReceiver(t)
	rg := newRange(t, rcv, nil)
	for _, p := range []string{"/wp-login.php", "/.git/config", "/phpmyadmin/"} {
		get(t, rg.TrapURL+p, nil)
	}
	incs, _ := rg.Store.ListIncidents(10)
	if len(incs) != 1 || len(incs[0].DecoyIDs) != 0 {
		t.Fatalf("noise should open one incident with no decoys: %+v", incs)
	}
	time.Sleep(700 * time.Millisecond)
	if n := rcv.count("POST /discord"); n != 0 {
		t.Fatalf("noise sent %d alerts", n)
	}
	env := read(t, filepath.Join(rg.Dir, ".env.production"))
	var tripwire string
	for _, u := range urlRe.FindAllString(env, -1) {
		if !strings.Contains(env, "SECRETS_API_URL="+u) {
			tripwire = u
		}
	}
	get(t, tripwire, nil)
	deadline := time.Now().Add(5 * time.Second)
	for rcv.count("POST /discord") == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if n := rcv.count("POST /discord"); n != 1 {
		t.Fatalf("a decoy touch should send exactly one alert, got %d", n)
	}
}

// The decoy database opens a session only for the password planted for it; any other token (an API
// token, say) is refused like a wrong password.
func TestDecoyDatabaseAcceptsOnlyItsOwnPassword(t *testing.T) {
	rg := newRange(t, nil, nil)
	env := read(t, filepath.Join(rg.Dir, ".env.production"))
	pgURL := regexp.MustCompile(`postgres(ql)?://[^\s"']+`).FindString(env)
	apiTok := regexp.MustCompile(`SECRETS_API_TOKEN=(\S+)`).FindStringSubmatch(env)
	if pgURL == "" || apiTok == nil {
		t.Fatalf("env file lacks a database URL or API token:\n%s", env)
	}
	n := lab.NewNet("psql")
	ctx := context.Background()
	if res, err := n.PGLogin(ctx, pgURL); err != nil || !strings.Contains(res, "authenticated") {
		t.Fatalf("planted credentials: %q %v", res, err)
	}
	u, err := url.Parse(pgURL)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(u.User.Username(), apiTok[1])
	if res, err := n.PGLogin(ctx, u.String()); err != nil || !strings.Contains(res, "password authentication failed") {
		t.Fatalf("an API token as the password must be refused: %q %v", res, err)
	}
}

// The honey-file page only echoes an id-shaped customer id, never markup.
func TestHoneyPageDoesNotReflectInput(t *testing.T) {
	rg := newRange(t, nil, nil)
	csv := read(t, filepath.Join(rg.Dir, "exports", "customer_export_"+time.Now().Format("2006")+".csv"))
	link, err := url.Parse(urlRe.FindAllString(csv, -1)[0])
	if err != nil {
		t.Fatal(err)
	}
	q := link.Query()
	q.Set("c", `"><script>alert(1)</script>`)
	link.RawQuery = q.Encode()
	code, body := get(t, link.String(), nil)
	if code != 200 || strings.Contains(body, "<script>") || !strings.Contains(body, "Export ready") {
		t.Fatalf("honey page: %d %s", code, body)
	}
	q.Set("dl", "1")
	link.RawQuery = q.Encode()
	if code, body := get(t, link.String(), nil); code != 200 || strings.Contains(body, "script") || !strings.HasPrefix(body, "order_id,") {
		t.Fatalf("honey csv: %d %.120s", code, body)
	}
}

// Dump downloads behind the tarpit are slow and capped in number, like the listing itself.
func TestDumpDownloadsAreCapped(t *testing.T) {
	defer trap.SetDumpDuration(300 * time.Millisecond)()
	rg, err := lab.NewRange(lab.RangeOptions{TarpitMin: 10 * time.Millisecond, TarpitMax: 20 * time.Millisecond,
		Mutate: func(c *config.Config) { c.Tarpit.MaxConcurrent = 1 }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rg.Close)
	csv := read(t, filepath.Join(rg.Dir, "exports", "customer_export_"+time.Now().Format("2006")+".csv"))
	links := urlRe.FindAllString(csv, -1)
	_, listing := get(t, links[len(links)-1], nil)
	dump := regexp.MustCompile(`"url":"([^"]+\.sql\.gz)"`).FindStringSubmatch(listing)
	if dump == nil {
		t.Fatalf("no dump in listing: %.200s", listing)
	}
	dumpURL := dump[1]
	if !strings.HasPrefix(dumpURL, "http") {
		base, _ := url.Parse(links[len(links)-1])
		ref, _ := url.Parse(dumpURL)
		dumpURL = base.ResolveReference(ref).String()
	}
	type res struct {
		code int
		n    int
		took time.Duration
	}
	out := make(chan res, 2)
	for i := 0; i < 2; i++ {
		go func() {
			start := time.Now()
			resp, err := http.Get(dumpURL)
			if err != nil {
				out <- res{}
				return
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			out <- res{resp.StatusCode, len(b), time.Since(start)}
		}()
		time.Sleep(50 * time.Millisecond)
	}
	a, b := <-out, <-out
	if a.code == 429 {
		a, b = b, a
	}
	if a.code != 200 || b.code != 429 {
		t.Fatalf("one download should be served and one refused at max_concurrent=1: %+v %+v", a, b)
	}
	if a.n < 100<<10 || a.took < 250*time.Millisecond {
		t.Fatalf("dump: %d bytes in %s; want a real dump, streamed slowly", a.n, a.took)
	}
}
