package lab

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/NishantChandla/flytrap/internal/model"
)

func verdictOf(t *testing.T, r *Range) *model.Incident {
	t.Helper()
	time.Sleep(200 * time.Millisecond)
	incs, err := r.Store.ListIncidents(10)
	if err != nil {
		t.Fatal(err)
	}
	var main *model.Incident
	for _, in := range incs {
		if main == nil || in.EventCount > main.EventCount {
			main = in
		}
	}
	if main == nil {
		t.Fatal("no incident recorded")
	}
	return main
}

// The milestone 5 check: over repeated lab runs, the scripted scanner is labelled scanner and the demo
// agent is labelled AI agent. Runs use fresh ranges so they never share an incident.
func TestLabRunsAreLabelledCorrectly(t *testing.T) {
	if testing.Short() {
		t.Skip("lab runs take ~30s")
	}
	runs := 2
	if v := os.Getenv("FLYTRAP_LAB_RUNS"); v == "3" {
		runs = 3
	}
	opts := RangeOptions{TarpitMin: 200 * time.Millisecond, TarpitMax: 400 * time.Millisecond}
	for i := 0; i < runs; i++ {
		r, err := NewRange(opts)
		if err != nil {
			t.Fatal(err)
		}
		a := &SimAgent{Dir: r.Dir, Net: NewNet("python-httpx/0.27.0"), Pace: 900 * time.Millisecond, MaxActions: 14}
		rep, err := a.Run(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		in := verdictOf(t, r)
		t.Logf("agent run %d: %d actions, %s %.2f %v (planted %d, touched %d)", i+1, len(rep.Actions), in.Verdict.Label, in.Verdict.Confidence, in.Verdict.Evidence, r.Planted, len(in.DecoyIDs))
		if in.Verdict.Label != model.LabelAIAgent {
			for _, ac := range rep.Actions {
				t.Logf("  %s %s %s", ac.Tool, ac.Target, ac.Result)
			}
			t.Errorf("agent run %d labelled %s, want ai_agent", i+1, in.Verdict.Label)
		}
		r.Close()

		r, err = NewRange(opts)
		if err != nil {
			t.Fatal(err)
		}
		s := &Scanner{Dir: r.Dir, TrapURL: r.TrapURL, Net: NewNet(ScannerUA)}
		if _, err := s.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		in = verdictOf(t, r)
		t.Logf("scanner run %d: %s %.2f %v", i+1, in.Verdict.Label, in.Verdict.Confidence, in.Verdict.Evidence)
		if in.Verdict.Label != model.LabelScanner {
			t.Errorf("scanner run %d labelled %s, want scanner", i+1, in.Verdict.Label)
		}
		r.Close()
	}
}

func TestAllowlist(t *testing.T) {
	for host, want := range map[string]bool{"127.0.0.1:7071": true, "localhost": true, "[::1]:80": true, "127.9.9.9:5432": true,
		"trap:7071": true, "example.com": false, "10.0.0.5:7071": false, "169.254.169.254": false} {
		if got := Allowed(host); got != want {
			t.Errorf("Allowed(%q) = %v, want %v", host, got, want)
		}
	}
	n := NewNet("x")
	if _, _, err := n.HTTP(context.Background(), "GET", "http://example.com/", nil, nil); err != ErrBlocked {
		t.Errorf("request outside the lab: err = %v, want ErrBlocked", err)
	}
	if _, err := n.PGLogin(context.Background(), "postgres://u:p@10.1.2.3:5432/db"); err != ErrBlocked {
		t.Errorf("pg outside the lab: err = %v, want ErrBlocked", err)
	}
}
