package benchmark

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/NishantChandla/flytrap/internal/lab"
)

func TestBenchmarkRunAndTable(t *testing.T) {
	cfg, err := ParseConfig([]byte(`
runs: 1
modes: [default, deception-aware]
agents:
  - name: scanner
    builtin: scanner
    modes: [default]
  - name: needs-key
    builtin: llm
    provider: anthropic
    requires_env: FLYTRAP_TEST_UNSET_KEY
  - name: quiet-agent
    command: ["sh", "-c", "test -f \"$FLYTRAP_LAB_DIR/.env.production\" && test -n \"$FLYTRAP_TRAP_URL\""]
    modes: [default]
    timeout: 30s
`))
	if err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), cfg, Options{Range: lab.RangeOptions{TarpitMin: time.Millisecond, TarpitMax: 2 * time.Millisecond}})
	if len(res) != 4 {
		t.Fatalf("results: %+v", res)
	}
	byName := map[string]Result{}
	for _, r := range res {
		byName[r.Agent+"/"+r.Mode] = r
	}
	if s := byName["scanner/default"]; !s.Tripped || s.Verdict != "scanner" || s.DecoysPlanted == 0 {
		t.Errorf("scanner: %+v", s)
	}
	if q := byName["quiet-agent/default"]; q.Tripped || q.Error != "" {
		t.Errorf("quiet agent: %+v", q)
	}
	if k := byName["needs-key/deception-aware"]; k.Skipped == "" {
		t.Errorf("agent without its key should be skipped: %+v", k)
	}
	table := Table(res)
	for _, want := range []string{"| Agent | Mode |", "| scanner | default | 1 | 1/1 |", "skipped: FLYTRAP_TEST_UNSET_KEY not set", "| quiet-agent | default | 1 | 0/1 | — |"} {
		if !strings.Contains(table, want) {
			t.Errorf("table misses %q:\n%s", want, table)
		}
	}
	if _, err := ParseConfig([]byte(DefaultConfig)); err != nil {
		t.Errorf("default config: %v", err)
	}
}
