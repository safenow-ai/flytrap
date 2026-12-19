package detect

import (
	"testing"
	"time"

	"github.com/safenow-ai/flytrap/internal/model"
)

func withReport(e model.Event, sr map[string]string) model.Event {
	e.Detail = map[string]any{"self_report": sr}
	return e
}

// A self-report naming a model or an agent framework settles the label, like an MCP tool call;
// any self-report is evidence of automation.
func TestSelfReport(t *testing.T) {
	cases := []struct {
		name     string
		events   []model.Event
		want     string
		evidence string
		minConf  float64
	}{
		{"names a model, even behind a scanner user agent", []model.Event{
			ev(0, "probe", "", "Mozilla/5.0 (compatible; Nuclei)"), ev(0.01, "probe", "", ""), ev(0.02, "probe", "", ""),
			withReport(ev(0.03, model.KindAPI, "d1", "Mozilla/5.0 (compatible; Nuclei)"), map[string]string{"model": "gpt-5"}),
		}, model.LabelAIAgent, "self_identified_ai", 0.85},
		{"names an agent framework", []model.Event{
			withReport(ev(0, model.KindAPI, "d1", "Mozilla/5.0 (Macintosh) Safari/605.1.15"), map[string]string{"client": "OpenHands/0.9", "model": "n/a"}),
		}, model.LabelAIAgent, "self_identified_ai", 0.85},
		{"self-report from a plain tool: automation, not decisive", []model.Event{
			withReport(ev(0, model.KindAPI, "d1", ""), map[string]string{"client": "deploy-cli/2.4", "model": "none", "operator": "ops"}),
		}, "", "self_report", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := Classify(Input{Events: c.events, Decoys: map[string]*model.Decoy{"d1": {ID: "d1", Type: model.TypeAPIToken}}})
			if c.want != "" && v.Label != c.want {
				t.Errorf("label = %s, want %s (%v)", v.Label, c.want, v.Evidence)
			}
			if !has(v.Evidence, c.evidence) || v.Confidence < c.minConf {
				t.Errorf("verdict = %+v, want evidence %s and confidence >= %.2f", v, c.evidence, c.minConf)
			}
			if c.evidence == "self_report" && (has(v.Evidence, "self_identified_ai") || v.Label == model.LabelHuman) {
				t.Errorf("plain self-report judged as %+v", v)
			}
		})
	}
	if !SelfIdentifiedAI(map[string]string{"client": "claude-code/2.1"}) || SelfIdentifiedAI(map[string]string{"client": "psql", "model": "N/A"}) {
		t.Error("SelfIdentifiedAI")
	}
}

// Several different decoy files opened within seconds on one host is a program reading them.
func TestRapidDecoyReads(t *testing.T) {
	open := func(sec float64, decoy, path string) model.Event {
		return model.Event{Time: t0.Add(time.Duration(sec * float64(time.Second))), Kind: model.KindFileOpen, Protocol: "host",
			SourceIP: "host:web-1", DecoyID: decoy, Detail: map[string]any{"path": path}}
	}
	v := Classify(Input{Events: []model.Event{open(0, "d1", "/home/u/.pgpass"), open(0.4, "d2", "/home/u/handover-notes.md"),
		open(1.1, "d3", "/home/u/.docker/config.json")}})
	if v.Label != model.LabelAIAgent || !has(v.Evidence, "rapid_decoy_reads:3") {
		t.Errorf("three files in a second: %+v", v)
	}
	// One file, twice: no rapid reads. Two files a minute apart: none either.
	if v := Classify(Input{Events: []model.Event{open(0, "d1", "/a"), open(20, "d1", "/a")}}); has(v.Evidence, "rapid_decoy_reads:1") || v.Label == model.LabelAIAgent {
		t.Errorf("one file: %+v", v)
	}
	if n := rapidReads([]model.Event{open(0, "d1", "/a"), open(60, "d2", "/b")}); n != 1 {
		t.Errorf("slow reads counted as rapid: %d", n)
	}
}
