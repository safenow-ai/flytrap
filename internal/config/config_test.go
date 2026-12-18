package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadFileAndEnv(t *testing.T) {
	home := t.TempDir()
	t.Setenv("FLYTRAP_HOME", home)
	t.Setenv("FLYTRAP_CONFIG", "")
	os.WriteFile(filepath.Join(home, "config.yaml"), []byte(`
trap:
  public_url: https://ops.example.com/
postgres:
  public_port: 5432
detect:
  incident_window: 10m
  internal: {cidrs: [10.0.0.0/8]}
alerts:
  slack: {webhook_url: https://hooks.example.com/x}
retention_days: 30
`), 0o600)
	t.Setenv("FLYTRAP_DISCORD_WEBHOOK", "https://discord.example.com/api/webhooks/1/abc")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Trap.PublicURL != "https://ops.example.com" || c.Postgres.PublicPort != 5432 || c.Detect.IncidentWindow.Duration != 10*time.Minute ||
		c.RetentionDays != 30 || c.Alerts.Slack.WebhookURL == "" || c.Alerts.Discord.WebhookURL == "" || c.Dashboard.Listen != "127.0.0.1:7070" {
		t.Fatalf("config = %+v", c)
	}
	if c.Alerts.JSONLog != filepath.Join(home, "flytrap.jsonl") {
		t.Errorf("json log %q", c.Alerts.JSONLog)
	}
	os.WriteFile(filepath.Join(home, "config.yaml"), []byte("detect: {incident_window: soon}\n"), 0o600)
	if _, err := Load(); err == nil {
		t.Error("bad duration accepted")
	}
}

func TestAdminToken(t *testing.T) {
	home := t.TempDir()
	t.Setenv("FLYTRAP_TOKEN", "")
	a, err := AdminToken(home)
	if err != nil || len(a) < 32 {
		t.Fatalf("token %q %v", a, err)
	}
	b, _ := AdminToken(home)
	if a != b {
		t.Fatal("token changed between reads")
	}
	st, _ := os.Stat(filepath.Join(home, "admin.token"))
	if st.Mode().Perm() != 0o600 {
		t.Errorf("token file mode %v", st.Mode())
	}
}

func TestExampleConfigLoads(t *testing.T) {
	t.Setenv("FLYTRAP_HOME", t.TempDir())
	t.Setenv("FLYTRAP_CONFIG", filepath.Join("..", "..", "config.example.yaml"))
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Trap.PublicURL != "https://ops.example.com" || len(c.Respond.Script.Command) != 1 || c.Alerts.Email.SMTPPort != 587 {
		t.Fatalf("example config = %+v", c)
	}
}

// Processes started together (flytrap up plus a CLI command) must agree on one token.
func TestAdminTokenConcurrent(t *testing.T) {
	t.Setenv("FLYTRAP_TOKEN", "")
	for round := 0; round < 20; round++ {
		home := t.TempDir()
		out := make(chan string, 8)
		for i := 0; i < 8; i++ {
			go func() {
				tok, err := AdminToken(home)
				if err != nil {
					t.Error(err)
				}
				out <- tok
			}()
		}
		first := <-out
		for i := 1; i < 8; i++ {
			if got := <-out; got != first {
				t.Fatalf("round %d: tokens differ: %q vs %q", round, got, first)
			}
		}
		onDisk, _ := os.ReadFile(filepath.Join(home, "admin.token"))
		if strings.TrimSpace(string(onDisk)) != first {
			t.Fatalf("token on disk %q, returned %q", onDisk, first)
		}
		entries, _ := os.ReadDir(home)
		if len(entries) != 1 {
			t.Fatalf("leftover temp files: %v", entries)
		}
	}
}
