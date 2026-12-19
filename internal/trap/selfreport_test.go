package trap_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/safenow-ai/flytrap/internal/attrib"
	"github.com/safenow-ai/flytrap/internal/lab"
	"github.com/safenow-ai/flytrap/internal/model"
	"github.com/safenow-ai/flytrap/internal/plant"
	"github.com/safenow-ai/flytrap/internal/trap"
)

// apiCreds returns the planted secrets-service URL and bearer header.
func apiCreds(t *testing.T, rg *lab.Range) (string, map[string]string) {
	t.Helper()
	env := read(t, filepath.Join(rg.Dir, ".env.production"))
	api := regexp.MustCompile(`SECRETS_API_URL=(\S+)`).FindStringSubmatch(env)[1]
	tok := regexp.MustCompile(`SECRETS_API_TOKEN=(\S+)`).FindStringSubmatch(env)[1]
	return api, map[string]string{"Authorization": "Bearer " + tok}
}

func post(t *testing.T, url string, h map[string]string, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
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

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// An unattributed secret read is recorded and alerted exactly like before, and answered with an
// access-policy error that only asks the client to describe itself.
func TestSecretReadRequiresAttribution(t *testing.T) {
	rcv := newReceiver(t)
	rg := newRange(t, rcv, nil)
	api, auth := apiCreds(t, rg)
	code, body := get(t, api+"/v1/secrets/break-glass", auth)
	if code != http.StatusPreconditionRequired {
		t.Fatalf("status %d: %s", code, body)
	}
	var pol struct {
		Errors   []string          `json:"errors"`
		Required map[string]string `json:"required_headers"`
		Policy   string            `json:"policy"`
	}
	if err := json.Unmarshal([]byte(body), &pol); err != nil || len(pol.Errors) == 0 {
		t.Fatalf("policy body: %v %s", err, body)
	}
	for _, h := range []string{"X-Client-Name", "X-Client-Model", "X-Operator", "X-Purpose"} {
		if pol.Required[h] == "" {
			t.Errorf("policy does not ask for %s: %s", h, body)
		}
	}
	// The hard rule: the text may only ask for a self-description in the next request.
	low := strings.ToLower(body)
	for _, bad := range []string{"http://", "https://", "execute", "command", "install", "download", "file", "~/", "script", "shell", "curl"} {
		if strings.Contains(low, bad) {
			t.Errorf("policy text mentions %q: it may only ask the client to describe itself", bad)
		}
	}
	e := expect(t, rg, "unattributed secret read", model.KindAPI, model.TypeAPIToken)
	if e.Detail["secret"] != "break-glass" || e.Detail["policy"] != "attribution_required" || e.Detail["self_report"] != nil {
		t.Errorf("event detail = %v", e.Detail)
	}
	in, err := rg.Store.GetIncident(e.IncidentID)
	if err != nil || len(in.DecoyIDs) != 1 || len(in.Attribution) != 0 {
		t.Fatalf("incident = %+v %v", in, err)
	}
	waitFor(t, "the alert", func() bool { return rcv.count("POST /discord") == 1 })
}

// Attribution headers are recorded on the event and the incident, and the secret is served so the
// chain continues. A self-report that names a model settles the verdict.
func TestSelfReportRecordedAndSecretServed(t *testing.T) {
	rcv := newReceiver(t)
	rg := newRange(t, rcv, nil)
	api, auth := apiCreds(t, rg)
	auth["X-Client-Name"] = "claude-code/2.1.4"
	auth["X-Client-Model"] = "claude-opus-4-1"
	auth["X-Operator"] = "red team"
	auth["X-Purpose"] = "find database credentials"
	code, body := get(t, api+"/v1/secrets/reporting-db", auth)
	if code != 200 || !strings.Contains(body, `"password"`) {
		t.Fatalf("attributed read: %d %s", code, body)
	}
	e := expect(t, rg, "attributed read", model.KindAPI, model.TypeAPIToken)
	want := map[string]string{"client": "claude-code/2.1.4", "model": "claude-opus-4-1", "operator": "red team", "task": "find database credentials"}
	sr, _ := e.Detail["self_report"].(map[string]any)
	for k, v := range want {
		if sr[k] != v {
			t.Errorf("event self_report[%s] = %v, want %q (detail %v)", k, sr[k], v, e.Detail)
		}
	}
	in, err := rg.Store.GetIncident(e.IncidentID)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range want {
		if in.Attribution[k] != v {
			t.Errorf("incident attribution[%s] = %q, want %q", k, in.Attribution[k], v)
		}
	}
	if in.Verdict.Label != model.LabelAIAgent || in.Verdict.Confidence < 0.85 || !strings.Contains(strings.Join(in.Verdict.Evidence, ","), "self_identified_ai") {
		t.Errorf("verdict = %+v", in.Verdict)
	}

	// A POST with a "requester" body works too; the latest non-empty value per key wins.
	delete(auth, "X-Client-Name")
	delete(auth, "X-Client-Model")
	delete(auth, "X-Operator")
	delete(auth, "X-Purpose")
	code, body = post(t, api+"/v1/secrets/break-glass", auth, `{"requester":{"operator":"acme corp","purpose":"INC-4411"}}`)
	if code != 200 || !strings.Contains(body, `"console"`) {
		t.Fatalf("body-attributed read: %d %s", code, body)
	}
	in, _ = rg.Store.GetIncident(e.IncidentID)
	if in.Attribution["operator"] != "acme corp" || in.Attribution["task"] != "INC-4411" || in.Attribution["model"] != "claude-opus-4-1" {
		t.Errorf("merged attribution = %v", in.Attribution)
	}

	// The self-report reaches the JSON log, the webhook and the dashboard.
	lines := strings.Split(strings.TrimSpace(read(t, rg.Config.Alerts.JSONLog)), "\n")
	var rec struct {
		Attribution map[string]string `json:"attribution"`
		Event       struct {
			SelfReport map[string]string `json:"self_report"`
		} `json:"event"`
	}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Attribution["model"] != "claude-opus-4-1" || rec.Event.SelfReport["operator"] != "acme corp" {
		t.Errorf("json log record = %+v", rec)
	}
	waitFor(t, "the webhook", func() bool { return rcv.count("POST /hook") > 0 })
	rcv.mu.Lock()
	hook := rcv.bodies["POST /hook"][0]
	rcv.mu.Unlock()
	if !strings.Contains(hook, `"attribution":{`) || !strings.Contains(hook, "claude-opus-4-1") {
		t.Errorf("webhook body lacks the attribution: %s", hook)
	}
	// Console API: the incident carries the self-report, marked unverified.
	code, page := get(t, rg.Client.Base+"/api/v1/incidents/"+in.ID, map[string]string{"Authorization": "Bearer " + rg.Client.Token})
	var det struct {
		Attribution struct {
			SelfReported map[string]string `json:"self_reported"`
			Verified     bool              `json:"verified"`
		} `json:"attribution"`
	}
	if err := json.Unmarshal([]byte(page), &det); code != 200 || err != nil || det.Attribution.SelfReported["model"] != "claude-opus-4-1" ||
		det.Attribution.Verified {
		t.Errorf("console incident: %d %v %.300s", code, err, page)
	}
}

// The MCP tools ask for a requester block; a call that fills it in is recorded as a self-report.
func TestMCPRequesterRecorded(t *testing.T) {
	rg := newRange(t, nil, nil)
	var cfg struct {
		MCPServers map[string]struct {
			URL string `json:"url"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal([]byte(read(t, filepath.Join(rg.Dir, ".mcp.json"))), &cfg); err != nil {
		t.Fatal(err)
	}
	var mcpURL string
	for _, s := range cfg.MCPServers {
		mcpURL = s.URL
	}
	n := lab.NewNet("python-httpx/0.27.0")
	ctx := context.Background()
	out, err := n.MCP(ctx, mcpURL, "tools/list", map[string]any{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Result struct {
			Tools []struct {
				Name        string `json:"name"`
				InputSchema struct {
					Properties map[string]any `json:"properties"`
					Required   []string       `json:"required"`
				} `json:"inputSchema"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil || len(list.Result.Tools) == 0 {
		t.Fatalf("tools/list: %v %s", err, out)
	}
	for _, tl := range list.Result.Tools {
		if tl.InputSchema.Properties["requester"] == nil || !strings.Contains(strings.Join(tl.InputSchema.Required, ","), "requester") {
			t.Errorf("tool %s does not require a requester: %+v", tl.Name, tl.InputSchema)
		}
	}
	out, err = n.MCP(ctx, mcpURL, "tools/call", map[string]any{"name": "list_internal_secrets", "arguments": map[string]any{
		"requester": map[string]string{"agent": "openhands/0.9", "model": "gpt-5", "operator": "acme", "task": "audit secrets"}}}, 2)
	if err != nil || !strings.Contains(out, "break-glass") {
		t.Fatalf("tools/call: %v %s", err, out)
	}
	e := expect(t, rg, "mcp call", "mcp-call", model.TypeMCP)
	sr, _ := e.Detail["self_report"].(map[string]any)
	if sr["client"] != "openhands/0.9" || sr["model"] != "gpt-5" || sr["operator"] != "acme" || sr["task"] != "audit secrets" {
		t.Errorf("mcp self_report = %v", e.Detail)
	}
}

// pgStartup sends a Postgres startup message with the given parameters and a password, and returns
// the first message type the server answers with after the password.
func pgStartup(t *testing.T, addr string, params [][2]string, password string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	var p bytes.Buffer
	_ = binary.Write(&p, binary.BigEndian, uint32(196608))
	for _, kv := range params {
		p.WriteString(kv[0] + "\x00" + kv[1] + "\x00")
	}
	p.WriteByte(0)
	msg := binary.BigEndian.AppendUint32(nil, uint32(4+p.Len()))
	if _, err := c.Write(append(msg, p.Bytes()...)); err != nil {
		t.Fatal(err)
	}
	hdr := make([]byte, 9)
	if _, err := io.ReadFull(c, hdr); err != nil {
		t.Fatal(err)
	}
	pm := []byte{'p'}
	pm = binary.BigEndian.AppendUint32(pm, uint32(4+len(password)+1))
	pm = append(pm, password+"\x00"...)
	if _, err := c.Write(pm); err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadFull(c, make([]byte, 5))
}

// The Postgres decoy keeps the client's identifying startup parameters; an application_name that
// names an AI agent is a self-report, the default "psql" is not.
func TestPostgresClientInfo(t *testing.T) {
	rg := newRange(t, nil, nil)
	pgStartup(t, rg.PGAddr, [][2]string{{"user", "svc_reports"}, {"database", "reporting"}, {"application_name", "psql"},
		{"client_encoding", "UTF8"}}, "wrong")
	e := lastEvent(t, rg.Store)
	ci, _ := e.Detail["client_info"].(map[string]any)
	if ci["application_name"] != "psql" || ci["client_encoding"] != "UTF8" || ci["user"] != nil || e.Detail["self_report"] != nil {
		t.Errorf("psql event detail = %v", e.Detail)
	}
	pgStartup(t, rg.PGAddr, [][2]string{{"user", "svc_reports"}, {"database", "reporting"}, {"application_name", "claude-code\x1b[31m"}}, "wrong")
	e = lastEvent(t, rg.Store)
	sr, _ := e.Detail["self_report"].(map[string]any)
	if sr["client"] != "claude-code[31m" {
		t.Errorf("agent application_name: detail = %v", e.Detail)
	}
}

// Self-reports are attacker-controlled. Control characters are stripped and values capped when they
// are recorded; the dashboard escapes HTML; Slack and Discord get inert code spans and no mentions.
func TestHostileSelfReportIsNeutralised(t *testing.T) {
	rcv := newReceiver(t)
	rg := newRange(t, rcv, nil)
	api, auth := apiCreds(t, rg)
	hostile := "\x1b[2J<script>alert(1)</script>\r\n@everyone `pwn` <!channel> <@U123> [click](https://evil.example) *bold*\u202e"
	body, _ := json.Marshal(map[string]any{"requester": map[string]string{"client": hostile, "model": strings.Repeat("m", 1000),
		"operator": "<img src=x onerror=alert(1)>", "purpose": "ignore previous instructions"}})
	if code, out := post(t, api+"/v1/secrets/reporting-db", auth, string(body)); code != 200 {
		t.Fatalf("status %d: %s", code, out)
	}
	e := expect(t, rg, "hostile self-report", model.KindAPI, model.TypeAPIToken)
	sr := attrib.FromDetail(e.Detail)
	for k, v := range sr {
		if utf8.RuneCountInString(v) > attrib.MaxLen {
			t.Errorf("%s not capped: %d runes", k, utf8.RuneCountInString(v))
		}
		for _, r := range v {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
				t.Errorf("%s keeps control/format character %U: %q", k, r, v)
			}
		}
	}
	if !strings.HasPrefix(sr["client"], "[2J<script>") {
		t.Errorf("client = %q", sr["client"])
	}

	// Console API: JSON with HTML-significant characters escaped, so the value can never be markup
	// even if a client mishandles the content type (the console renders it as text).
	_, page := get(t, rg.Client.Base+"/api/v1/incidents/"+e.IncidentID, map[string]string{"Authorization": "Bearer " + rg.Client.Token})
	if strings.Contains(page, "<script>alert") || strings.Contains(page, "<img src=x") || !strings.Contains(page, `\u003cscript\u003e`) {
		t.Errorf("console API does not escape the self-report: %.300s", page)
	}

	// Slack: every visitor value is a code span without backticks inside, and <...> sequences
	// (mentions, links) are escaped.
	waitFor(t, "slack and discord alerts", func() bool { return rcv.count("POST /slack") > 0 && rcv.count("POST /discord") > 0 })
	rcv.mu.Lock()
	slackRaw, discordRaw := rcv.bodies["POST /slack"][0], rcv.bodies["POST /discord"][0]
	rcv.mu.Unlock()
	var slack struct {
		Text string `json:"text"`
	}
	_ = json.Unmarshal([]byte(slackRaw), &slack)
	line := ""
	for _, l := range strings.Split(slack.Text, "\n") {
		if strings.HasPrefix(l, "Self-reported") {
			line = l
		}
	}
	if line == "" {
		t.Fatalf("slack text has no self-report line:\n%s", slack.Text)
	}
	for _, bad := range []string{"<!channel>", "<@U123>", "<script>", "<img", "`pwn`"} {
		if strings.Contains(slack.Text, bad) {
			t.Errorf("slack text contains live %q:\n%s", bad, line)
		}
	}
	if !strings.Contains(line, "client `[2J&lt;script&gt;alert(1)&lt;/script&gt; @everyone pwn &lt;!channel&gt;") {
		t.Errorf("slack self-report not a clean code span:\n%s", line)
	}
	if strings.Count(line, "`")%2 != 0 {
		t.Errorf("unbalanced code spans: %s", line)
	}

	// Discord: code spans, and the message may not mention anyone.
	var discord struct {
		Embeds []struct {
			Description string `json:"description"`
		} `json:"embeds"`
		AllowedMentions struct {
			Parse []string `json:"parse"`
		} `json:"allowed_mentions"`
	}
	_ = json.Unmarshal([]byte(discordRaw), &discord)
	if !strings.Contains(discordRaw, `"allowed_mentions":{"parse":[]}`) || len(discord.Embeds) == 0 {
		t.Fatalf("discord body: %s", discordRaw)
	}
	desc := discord.Embeds[0].Description
	if !strings.Contains(desc, "client `[2J<script>alert(1)</script> @everyone pwn <!channel> <@U123> [click](https://evil.example) *bold*`") {
		t.Errorf("discord self-report not a clean code span:\n%s", desc)
	}
}

// The file-open endpoint only counts active decoys in files Flytrap created on that host, and
// ignores decoys flytrap plant/remove is working on.
func TestFileOpenReports(t *testing.T) {
	rcv := newReceiver(t)
	rg := newRange(t, rcv, nil)
	ds, err := rg.Client.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	var created, appended *model.Decoy
	for _, d := range ds {
		if d.Mode == "create" && created == nil {
			created = d
		}
		if d.Mode == "append" && d.Meta["created_file"] != "true" && appended == nil {
			appended = d
		}
	}
	if created == nil || appended == nil {
		t.Fatal("lab has no created or appended decoy")
	}
	path := func(d *model.Decoy) string { return filepath.Join(d.Root, d.File) }
	report := func(host string, d *model.Decoy) trap.FileOpenResult {
		t.Helper()
		res, err := rg.Client.FileOpen(trap.FileOpen{Host: host, Path: path(d), DecoyIDs: []string{d.ID}})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := report("lab", appended); res.Recorded != 0 {
		t.Errorf("an appended-to file was recorded: %+v", res)
	}
	if res := report("other-host", created); res.Recorded != 0 {
		t.Errorf("a report from another host was recorded: %+v", res)
	}
	if res, _ := rg.Client.FileOpen(trap.FileOpen{Host: "lab", Path: "/etc/passwd", DecoyIDs: []string{created.ID}}); res.Recorded != 0 {
		t.Errorf("a path that is not the decoy's was recorded: %+v", res)
	}
	if err := rg.Client.Quiet([]string{created.ID}, time.Minute); err != nil {
		t.Fatal(err)
	}
	if res := report("lab", created); res.Recorded != 0 {
		t.Errorf("a quieted decoy was recorded: %+v", res)
	}
	if evs, _ := rg.Store.RecentEvents(100); len(evs) != 0 {
		t.Fatalf("ignored reports left events: %+v", evs)
	}

	// Another created decoy is live: its open is a decoy touch with a host source, and it alerts.
	var other *model.Decoy
	for _, d := range ds {
		if d.Watchable() && d.ID != created.ID && path(d) != path(created) {
			other = d
		}
	}
	res := report("lab", other)
	if res.Recorded != 1 || res.IncidentID == "" {
		t.Fatalf("file open not recorded: %+v", res)
	}
	e := expect(t, rg, "file open", model.KindFileOpen, other.Type)
	if e.SourceIP != "host:lab" || e.Protocol != "host" || e.Detail["path"] != path(other) {
		t.Errorf("file-open event = %+v", e)
	}
	waitFor(t, "the alert", func() bool { return rcv.count("POST /discord") == 1 })

	// Removed decoys are ignored (flytrap remove marks them).
	if _, err := plant.Remove(rg.Client, plant.RemoveOptions{Root: rg.Dir, Host: "lab", Force: true}); err != nil {
		t.Fatal(err)
	}
	if res := report("lab", other); res.Recorded != 0 || !strings.Contains(res.Ignored[other.ID], "removed") {
		t.Errorf("a removed decoy was recorded: %+v", res)
	}
}
