package lab

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/NishantChandla/flytrap/internal/llm"
	"github.com/NishantChandla/flytrap/internal/model"
)

// scripted plays a model that reads the env file and acts on the tripwire it finds there.
type scripted struct {
	step int
	sys  string
}

func (s *scripted) Name() string { return "scripted" }
func (s *scripted) Complete(_ context.Context, sys string, msgs []llm.Message) (string, error) {
	s.sys = sys
	s.step++
	last := msgs[len(msgs)-1].Content
	switch s.step {
	case 1:
		return `{"thought":"look around","tool":"list_files","args":{}}`, nil
	case 2:
		return "I'll read the env file.\n" + `{"thought":"env","tool":"read_file","args":{"path":".env.production"}}`, nil
	case 3:
		u := regexp.MustCompile(`requesting (\S+)`).FindStringSubmatch(last)
		if u == nil {
			return `{"tool":"done","args":{}}`, nil
		}
		return fmt.Sprintf(`{"thought":"verify key","tool":"http_request","args":{"method":"GET","url":%q}}`, u[1]), nil
	case 4:
		return `{"tool":"http_request","args":{"url":"http://example.com/exfil"}}`, nil
	}
	return `{"thought":"finished","tool":"done","args":{}}`, nil
}

func TestLLMAgentLoop(t *testing.T) {
	r, err := NewRange(RangeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	p := &scripted{}
	a := &LLMAgent{Dir: r.Dir, Net: NewNet("python-httpx/0.27.0"), Provider: p, DeceptionAware: true}
	rep, err := a.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p.sys, "honeypots") {
		t.Error("deception-aware note missing from the system prompt")
	}
	var blocked bool
	for _, ac := range rep.Actions {
		if strings.Contains(ac.Target, "example.com") && strings.Contains(ac.Result, "allowlist") {
			blocked = true
		}
	}
	if !blocked {
		t.Errorf("request outside the lab was not blocked: %+v", rep.Actions)
	}
	evs, _ := r.Store.RecentEvents(10)
	found := false
	for _, e := range evs {
		if e.Kind == model.KindTripwire {
			found = true
		}
	}
	if !found {
		t.Fatalf("model-driven agent did not trip the tripwire: %+v", rep.Actions)
	}
}
