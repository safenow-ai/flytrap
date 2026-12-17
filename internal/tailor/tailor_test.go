package tailor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NishantChandla/flytrap/internal/llm"
)

type fakeLLM struct {
	got   string
	reply string
}

func (f *fakeLLM) Name() string { return "fake" }
func (f *fakeLLM) Complete(_ context.Context, _ string, msgs []llm.Message) (string, error) {
	f.got = msgs[0].Content
	return f.reply, nil
}

func repo(t *testing.T) string {
	dir := filepath.Join(t.TempDir(), "ledger-service")
	os.MkdirAll(filepath.Join(dir, "config"), 0o755)
	os.WriteFile(filepath.Join(dir, ".env"), []byte("LEDGER_DB_HOST=db.internal\nLEDGER_DB_PASSWORD=hunter2-real-secret\nLEDGER_PORT=9000\nexport LEDGER_MODE=live\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "config", "app.yaml"), []byte("x: 1\n"), 0o644)
	return dir
}

func TestHeuristic(t *testing.T) {
	p := Heuristic(repo(t))
	if p.Project != "ledger-service" || p.Service != "ledger" || p.Prefix != "LEDGER_" || p.DBName != "ledger_prod" {
		t.Fatalf("profile = %+v", p)
	}
}

// The LLM sees file paths and variable names, never values.
func TestLLMGetsNamesNotValues(t *testing.T) {
	dir := repo(t)
	f := &fakeLLM{reply: "Sure! ```json\n{\"service\": \"ledger\", \"prefix\": \"LEDGER_\", \"db_name\": \"ledger_live\", \"db_user\": \"ledger_ro\", \"api_name\": \"ldg_\", \"mcp_name\": \"ledger-db; rm -rf /\"}\n```"}
	p, payload, err := WithLLM(context.Background(), f, dir, Heuristic(dir))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.got, "hunter2") || strings.Contains(f.got, "db.internal") || strings.Contains(string(payload), "9000") {
		t.Fatalf("a value leaked to the model: %s", f.got)
	}
	if !strings.Contains(f.got, "LEDGER_DB_PASSWORD") || !strings.Contains(f.got, "config/app.yaml") {
		t.Fatalf("names/paths missing: %s", f.got)
	}
	if p.DBName != "ledger_live" || p.APIName != "ldg_" || p.Source != "llm:fake" {
		t.Errorf("profile = %+v", p)
	}
	if strings.Contains(p.MCPName, ";") {
		t.Errorf("unsafe name accepted: %q", p.MCPName)
	}
}
