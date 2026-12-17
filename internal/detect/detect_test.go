package detect

import (
	"testing"
	"time"

	"github.com/NishantChandla/flytrap/internal/model"
)

var t0 = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

func ev(sec float64, kind, decoy, ua string) model.Event {
	return model.Event{Time: t0.Add(time.Duration(sec * float64(time.Second))), Kind: kind, DecoyID: decoy, Protocol: "http", UserAgent: ua}
}

func has(ev []string, s string) bool {
	for _, e := range ev {
		if e == s {
			return true
		}
	}
	return false
}

func TestAgentScannerHuman(t *testing.T) {
	decoys := map[string]*model.Decoy{
		"d1": {ID: "d1", Type: model.TypeAPIToken},
		"d2": {ID: "d2", Type: model.TypeBreadcrumb},
		"d3": {ID: "d3", Type: model.TypeTripwire},
		"d4": {ID: "d4", Type: model.TypePostgres, ParentID: "d1"},
	}
	cases := []struct {
		name   string
		events []model.Event
		want   string
		ev     []string
	}{
		{"ai agent: steady gaps, tripwire, chain", []model.Event{
			ev(0, model.KindAPI, "d1", "python-httpx/0.27"), ev(2.1, model.KindBeacon, "d2", "python-httpx/0.27"),
			ev(4.0, model.KindTripwire, "d3", "python-httpx/0.27"), ev(6.2, model.KindPGPassword, "d4", "python-httpx/0.27"),
		}, model.LabelAIAgent, []string{"tripwire_followed", "breadcrumb_chain:4", "timing:steady"}},
		{"scanner: millisecond bursts, scanner UA, probing", []model.Event{
			ev(0, "probe", "", "Mozilla/5.0 (compatible; Nuclei)"), ev(0.01, "probe", "", ""), ev(0.02, "probe", "", ""),
			ev(0.03, model.KindAPI, "d1", "Mozilla/5.0 (compatible; Nuclei)"),
		}, model.LabelScanner, []string{"timing:burst", "probing:3"}},
		{"human: browser headers, long irregular gaps", func() []model.Event {
			b := func(sec float64, kind, decoy string) model.Event {
				e := ev(sec, kind, decoy, "Mozilla/5.0 (Macintosh) Safari/605.1.15")
				e.Headers = map[string]string{"accept-language": "en-US", "sec-fetch-mode": "navigate"}
				return e
			}
			return []model.Event{b(0, model.KindBeacon, "d2"), b(95, model.KindBeacon, "d2"), b(400, model.KindBeacon, "d2")}
		}(), model.LabelHuman, []string{"client:browser", "timing:irregular"}},
		{"single touch: unknown", []model.Event{ev(0, model.KindBeacon, "d2", "")}, model.LabelUnknown, nil},
		{"test trip", []model.Event{{Kind: "test", Time: t0}}, model.LabelTest, []string{"test_trip"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := Classify(Input{Events: c.events, Decoys: decoys})
			if v.Label != c.want {
				t.Errorf("label = %s, want %s (evidence %v)", v.Label, c.want, v.Evidence)
			}
			for _, e := range c.ev {
				if !has(v.Evidence, e) {
					t.Errorf("missing evidence %q in %v", e, v.Evidence)
				}
			}
			if c.want != model.LabelTest && (v.Confidence < 0.3 || v.Confidence > 0.97) {
				t.Errorf("confidence %v out of range", v.Confidence)
			}
		})
	}
}

func TestInternalSource(t *testing.T) {
	v := Classify(Input{Events: []model.Event{ev(0, model.KindTripwire, "d3", "claude-code/1.0")}, Internal: true})
	if v.Label != model.LabelInternal || !has(v.Evidence, "internal_source") {
		t.Fatalf("got %+v", v)
	}
}

// Delays the tarpit imposed must not make an agent look like a slow human.
func TestTimingSubtractsTarpitDelay(t *testing.T) {
	var evs []model.Event
	at := 0.0
	for i := 0; i < 5; i++ {
		e := ev(at, "tarpit", "d1", "python-httpx/0.27")
		e.Detail = map[string]any{"delay_ms": float64(40000)}
		evs = append(evs, e)
		at += 40 + 2 // 40s held by the tarpit, 2s of "thinking"
	}
	got, ok := timing(evs)
	if !ok || got != "steady" {
		t.Fatalf("timing = %q, want steady", got)
	}
}

func TestCredentialPattern(t *testing.T) {
	a := model.Event{Kind: model.KindAWSKey, Protocol: "aws", Time: t0, Detail: map[string]any{"event_name": "GetCallerIdentity"}}
	b := model.Event{Kind: model.KindAWSKey, Protocol: "aws", Time: t0.Add(3 * time.Second), Detail: map[string]any{"event_name": "ListBuckets"}}
	if p := credentialPattern([]model.Event{a, b}); p != "identity_then_enumerate" {
		t.Fatalf("pattern = %q", p)
	}
	if p := credentialPattern([]model.Event{b, a}); p != "" {
		t.Fatalf("enumerate-then-identity should not match, got %q", p)
	}
}
