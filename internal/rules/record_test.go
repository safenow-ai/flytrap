package rules

import (
	"testing"
	"time"

	"github.com/safenow-ai/flytrap/internal/detect"
	"github.com/safenow-ai/flytrap/internal/model"
)

func TestRecorderRateLimitsLogHits(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	rc := NewRecorder()
	rc.Now = func() time.Time { return now }
	req := Request{Method: "GET", Path: "/.env", IP: "203.0.113.9", UA: "python-httpx/0.27", Query: "x=1"}
	sess := Session{ID: "s1"}
	logHit := Hit{RuleID: "FT-1201", Version: 1, Name: ".env", Severity: "medium", Action: ActionMisdirect, Simulated: true,
		Evidence: []string{"ai_agent", "scanner"}, Score: 1.5, Phase: PhaseRequest, Source: SourceManaged}
	enforced := Hit{RuleID: "C-block", Version: 1, Name: "block", Severity: "high", Action: ActionBlock}
	skip := Hit{RuleID: "C-allow", Action: ActionSkip}

	recorded := 0
	for i := 0; i < 10; i++ {
		evs := rc.Events([]Hit{logHit, enforced, skip}, req, sess)
		for _, e := range evs {
			if e.Detail["rule"] == "FT-1201" {
				recorded++
			}
			if e.Detail["rule"] == "C-allow" {
				t.Fatal("enforced skip hits are not recorded")
			}
		}
		if evs[len(evs)-1].Detail["rule"] != "C-block" {
			t.Fatal("enforced hits are always recorded")
		}
	}
	if recorded != 3 {
		t.Fatalf("log-mode hits recorded in a burst: %d, want 3", recorded)
	}
	// Another session has its own budget.
	if evs := rc.Events([]Hit{logHit}, req, Session{ID: "s2"}); len(evs) != 1 {
		t.Fatal("other session limited")
	}
	// A minute later one more gets through, carrying the count of what was dropped.
	now = now.Add(time.Minute)
	evs := rc.Events([]Hit{logHit}, req, sess)
	if len(evs) != 1 || evs[0].Detail["suppressed"] != 7 {
		t.Fatalf("after a minute: %+v", evs)
	}
	e := evs[0]
	if e.Kind != KindRuleHit || e.Protocol != "http" || e.SourceIP != req.IP || e.Path != "/.env" || e.Detail["simulated"] != true ||
		e.Detail["action"] != ActionMisdirect || e.Detail["session"] != "s1" || e.Detail["query"] != "x=1" {
		t.Fatalf("event: %+v", e)
	}
	// Without a session ID the source IP is the key.
	if evs := rc.Events([]Hit{logHit}, Request{IP: "198.51.100.1"}, Session{}); len(evs) != 1 {
		t.Fatal("ip-keyed hit")
	}
}

func TestHitEventsReachTheVerdict(t *testing.T) {
	files := map[string]string{
		"rules/FT-0001.yaml": ruleYAML("FT-0001", `ua_matches("langchain")`, "misdirect", "log"),
		"rules/FT-0002.yaml": ruleYAML("FT-0002", `path_in(["*/.env"])`, "misdirect", "log"),
	}
	s := newSet(t, Options{Managed: managed(files)})
	rc := NewRecorder()
	req := Request{Method: "GET", Path: "/app/.env", IP: "203.0.113.9", UA: "langchain/0.3"}
	var events []model.Event
	events = append(events, model.Event{Kind: "probe", Protocol: "http", SourceIP: req.IP, UserAgent: req.UA, Path: req.Path, Time: time.Now()})
	events = append(events, rc.Events(s.Evaluate(PhaseRequest, req, Session{ID: "s"}, Decoy{}), req, Session{ID: "s"})...)
	if len(events) != 3 {
		t.Fatalf("events: %d", len(events))
	}
	v := detect.Classify(detect.Input{Events: events})
	found := 0
	for _, e := range v.Evidence {
		if e == "rule:FT-0001" || e == "rule:FT-0002" {
			found++
		}
	}
	if found != 2 || v.Label != model.LabelAIAgent {
		t.Fatalf("verdict: %+v", v)
	}
}
