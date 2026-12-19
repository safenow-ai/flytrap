package detect

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/safenow-ai/flytrap/internal/model"
)

func ruleHit(at time.Time, rule string, score float64, evidence ...string) model.Event {
	return model.Event{Kind: "rule-hit", Protocol: "http", SourceIP: "203.0.113.4", Path: "/.env", Time: at,
		Detail: map[string]any{"rule": rule, "score": score, "evidence": evidence, "simulated": true}}
}

func TestRuleHitsFeedTheVerdict(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var events []model.Event
	// One probe, and three rule hits on it: each rule counts once, however often it fired.
	events = append(events, model.Event{Kind: "probe", Protocol: "http", SourceIP: "203.0.113.4", Path: "/.env", Time: t0})
	for i := 0; i < 5; i++ {
		events = append(events, ruleHit(t0, "FT-1004", 2, "ai_agent"))
	}
	events = append(events, ruleHit(t0, "FT-1201", 1.5, "ai_agent", "scanner"), ruleHit(t0, "FT-1409", 0))
	v := Classify(Input{Events: events})
	if v.Label != model.LabelAIAgent {
		t.Fatalf("verdict %+v", v)
	}
	want := map[string]bool{"rule:FT-1004": true, "rule:FT-1201": true, "rule:FT-1409": true}
	for _, e := range v.Evidence {
		delete(want, e)
		if e == "timing:burst" {
			t.Fatal("rule-hit events must not count as requests for timing")
		}
	}
	if len(want) > 0 {
		t.Fatalf("missing evidence %v in %v", want, v.Evidence)
	}

	// Stored events come back from JSON with []any evidence and float64 scores.
	raw, _ := json.Marshal(events)
	var back []model.Event
	json.Unmarshal(raw, &back)
	if v2 := Classify(Input{Events: back}); v2.Label != v.Label || v2.Confidence != v.Confidence {
		t.Fatalf("after a JSON round trip: %+v vs %+v", v2, v)
	}

	// Scanner evidence pulls the other way.
	scan := []model.Event{ruleHit(t0, "FT-1101", 3, "scanner"), ruleHit(t0, "FT-1402", 2, "scanner")}
	if v := Classify(Input{Events: scan}); v.Label != model.LabelScanner {
		t.Fatalf("scanner rules: %+v", v)
	}
}
