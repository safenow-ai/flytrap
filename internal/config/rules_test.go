package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRulesConfig(t *testing.T) {
	c := Default()
	if c.Rules.Mode != "enforce" || !c.Rules.Feed.AutoUpdate || c.Rules.Feed.Interval.Duration != 24*time.Hour || c.Rules.Feed.URL != DefaultFeedURL {
		t.Fatalf("defaults: %+v", c.Rules)
	}
	dir := t.TempDir()
	t.Setenv("FLYTRAP_HOME", dir)
	t.Setenv("FLYTRAP_CONFIG", "")
	os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(`rules:
  mode: log
  custom_dir: /etc/flytrap/rules
  overrides:
    FT-1203: {action: block, mode: enforce}
    FT-1003: {enabled: false}
  feed:
    url: https://rules.example.com/latest.json
    auto_update: false
    interval: 6h
    public_keys: [dAFV0sULpvZzpWwjdKwtqNmksbpMH/SeLYycqX7ZTN0=]
`), 0o600)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	r := c.Rules
	if r.Mode != "log" || r.CustomDir != "/etc/flytrap/rules" || r.Feed.AutoUpdate || r.Feed.Interval.Duration != 6*time.Hour ||
		r.Feed.URL != "https://rules.example.com/latest.json" || len(r.Feed.PublicKeys) != 1 {
		t.Fatalf("loaded: %+v", r)
	}
	if o := r.Overrides["FT-1203"]; o.Action == nil || *o.Action != "block" || *o.Mode != "enforce" || o.Enabled != nil {
		t.Fatalf("override: %+v", o)
	}
	if o := r.Overrides["FT-1003"]; o.Enabled == nil || *o.Enabled {
		t.Fatalf("disable override: %+v", o)
	}
}
