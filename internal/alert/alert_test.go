package alert

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/safenow-ai/flytrap/internal/model"
)

func incident(label string, events int) *model.Incident {
	return &model.Incident{ID: "inc_1", SourceIP: "203.0.113.7", UserAgent: "python-httpx/0.27", EventCount: events,
		FirstSeen: time.Now(), LastSeen: time.Now(), DecoyIDs: []string{"dcy_1"},
		Verdict: model.Verdict{Label: label, Confidence: 0.86, Evidence: []string{"tripwire_followed", "breadcrumb_chain:3"}}}
}

func TestAlertText(t *testing.T) {
	a := Alert{Incident: incident(model.LabelAIAgent, 4), DashboardURL: "http://127.0.0.1:7070",
		Decoys: []*model.Decoy{{ID: "dcy_1", Type: model.TypeAPIToken, Location: "repo:payments-api/.env.production"}}}
	if a.Title() != "AI agent caught: touched 1 decoy, acted on a tripwire" {
		t.Errorf("title = %q", a.Title())
	}
	txt := a.Text()
	for _, want := range []string{"confidence 86%", "not a certainty", "203.0.113.7", "repo:payments-api/.env.production",
		"rotate real secrets", "http://127.0.0.1:7070/incidents/inc_1"} {
		if !strings.Contains(txt, want) {
			t.Errorf("text misses %q:\n%s", want, txt)
		}
	}
	// A chained decoy points the defender at where its parent was planted.
	a.Decoys = []*model.Decoy{{ID: "dcy_2", ParentID: "dcy_1", Location: "chain:dcy_1:api", Meta: map[string]string{"parent_location": "host:web-1:~/.env"}}}
	if !strings.Contains(a.FirstStep(), "host:web-1:~/.env") {
		t.Errorf("first step = %q", a.FirstStep())
	}
}

func TestSlackBotEditsOneMessage(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		calls = append(calls, r.URL.Path)
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer xoxb-1" {
			_, _ = io.WriteString(w, `{"ok":false,"error":"not_authed"}`)
			return
		}
		if r.URL.Path == "/chat.update" && body["ts"] != "111.222" {
			_, _ = io.WriteString(w, `{"ok":false,"error":"bad ts"}`)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true,"ts":"111.222"}`)
	}))
	defer srv.Close()
	s := Slack{BotToken: "xoxb-1", Channel: "C1", APIBase: srv.URL}
	ref, err := s.Send(context.Background(), Alert{Incident: incident(model.LabelUnknown, 1)}, "")
	if err != nil || ref != "111.222" {
		t.Fatalf("post: %q %v", ref, err)
	}
	if _, err := s.Send(context.Background(), Alert{Incident: incident(model.LabelAIAgent, 5), Update: true}, ref); err != nil {
		t.Fatal(err)
	}
	if strings.Join(calls, ",") != "/chat.postMessage,/chat.update" {
		t.Errorf("calls = %v", calls)
	}
	bad := Slack{BotToken: "nope", Channel: "C1", APIBase: srv.URL}
	if _, err := bad.Send(context.Background(), Alert{Incident: incident(model.LabelUnknown, 1)}, ""); err == nil {
		t.Error("slack error not reported")
	}
}

type countN struct {
	mu    sync.Mutex
	sends []Alert
}

func (c *countN) Name() string { return "count" }
func (c *countN) Send(_ context.Context, a Alert, ref string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sends = append(c.sends, a)
	return "ref", nil
}
func (c *countN) n() int { c.mu.Lock(); defer c.mu.Unlock(); return len(c.sends) }

// One alert per incident, edited only when the verdict changes or it grows past 5/20/100 events, and
// no more often than MinInterval.
func TestManagerDebounces(t *testing.T) {
	cur := incident(model.LabelUnknown, 1)
	var mu sync.Mutex
	n := &countN{}
	m := &Manager{Notifiers: []Notifier{n}, MinInterval: 150 * time.Millisecond, Build: func(string) (Alert, error) {
		mu.Lock()
		defer mu.Unlock()
		c := *cur
		return Alert{Incident: &c}, nil
	}}
	set := func(label string, events int) {
		mu.Lock()
		cur = incident(label, events)
		mu.Unlock()
	}
	m.Notify("inc_1")
	m.Notify("inc_1") // nothing changed
	if n.n() != 1 || n.sends[0].Update {
		t.Fatalf("first send: %d", n.n())
	}
	set(model.LabelUnknown, 3) // same bucket
	m.Notify("inc_1")
	set(model.LabelAIAgent, 4) // label change, but inside the interval: delayed
	m.Notify("inc_1")
	if n.n() != 1 {
		t.Fatalf("update not delayed: %d", n.n())
	}
	time.Sleep(300 * time.Millisecond)
	if n.n() != 2 || !n.sends[1].Update || !n.sends[1].LabelChanged {
		t.Fatalf("delayed update: %d %+v", n.n(), n.sends)
	}
	if st := m.Status(); len(st) != 1 || st[0].LastOK.IsZero() {
		t.Errorf("status = %+v", st)
	}
}

func TestEmailSkipsMinorUpdates(t *testing.T) {
	e := Email{Host: "127.0.0.1", Port: 1, From: "a@example.com", To: []string{"b@example.com"}}
	ref, err := e.Send(context.Background(), Alert{Incident: incident(model.LabelAIAgent, 6), Update: true}, "sent")
	if err != nil || ref != "sent" {
		t.Fatalf("minor update should be skipped without sending: %q %v", ref, err)
	}
}

// Visitor-supplied values are inert in chat channels: code spans without backticks inside, and
// Slack's <...> control sequences escaped. Plain text keeps them as they are (already cleaned).
func TestSelfReportRendering(t *testing.T) {
	in := incident(model.LabelAIAgent, 2)
	in.UserAgent = "curl/8 <!here>"
	in.Attribution = map[string]string{"client": "x` <!channel> @everyone [a](https://evil.example)", "model": "gpt-5"}
	a := Alert{Incident: in}
	plain := a.Text()
	if !strings.Contains(plain, "Self-reported (unverified): client x` <!channel> @everyone [a](https://evil.example) · model gpt-5") {
		t.Errorf("plain:\n%s", plain)
	}
	slack := a.render(styleSlack)
	if !strings.Contains(slack, "client `x &lt;!channel&gt; @everyone [a](https://evil.example)` · model `gpt-5`") ||
		!strings.Contains(slack, "`curl/8 &lt;!here&gt;`") || strings.Contains(slack, "<!") {
		t.Errorf("slack:\n%s", slack)
	}
	discord := a.render(styleDiscord)
	if !strings.Contains(discord, "client `x <!channel> @everyone [a](https://evil.example)` · model `gpt-5`") {
		t.Errorf("discord:\n%s", discord)
	}
	if styleSlack.value("```") != "(blank)" {
		t.Error("a value of only backticks must not open a code block")
	}
	if SelfReportLine(nil) != "" {
		t.Error("empty self-report")
	}
}
