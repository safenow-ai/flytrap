// Package config loads flytrap.yaml plus environment overrides.
package config

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the whole trap server configuration. Every field has a working default, so a missing
// config file is fine: `flytrap up` runs with no setup.
type Config struct {
	// Home is the data directory: database, admin token, JSON log, lab. Not read from YAML.
	Home string `yaml:"-"`

	Dashboard struct {
		// Listen is the dashboard and admin API address. Keep it on loopback or a private network.
		Listen string `yaml:"listen"`
	} `yaml:"dashboard"`

	Trap struct {
		// Listen is the address decoy beacons, the fake API, the MCP decoy and the tarpit answer on.
		Listen string `yaml:"listen"`
		// PublicURL is the base URL planted into decoys. Use your own domain or IP: nothing should
		// point at a shared Flytrap domain.
		PublicURL string `yaml:"public_url"`
		// TrustProxyHeaders reads the client IP from X-Forwarded-For / CF-Connecting-IP. Only enable
		// it behind a proxy you control.
		TrustProxyHeaders bool `yaml:"trust_proxy_headers"`
		// RecordProbes keeps requests that match no decoy (scanner noise) as evidence.
		RecordProbes bool `yaml:"record_probes"`
	} `yaml:"trap"`

	Postgres struct {
		Enabled    bool   `yaml:"enabled"`
		Listen     string `yaml:"listen"`
		PublicHost string `yaml:"public_host"`
		PublicPort int    `yaml:"public_port"`
	} `yaml:"postgres"`

	Tarpit struct {
		MinDelay      Duration `yaml:"min_delay"`
		MaxDelay      Duration `yaml:"max_delay"`
		MaxConcurrent int      `yaml:"max_concurrent"`
	} `yaml:"tarpit"`

	Detect struct {
		// IncidentWindow groups events from one source into one incident while they keep coming.
		IncidentWindow Duration `yaml:"incident_window"`
		// Internal lists your own networks and agents: their trips become "internal agent" incidents.
		Internal struct {
			CIDRs      []string `yaml:"cidrs"`
			UserAgents []string `yaml:"user_agents"`
		} `yaml:"internal"`
	} `yaml:"detect"`

	Alerts struct {
		Slack struct {
			WebhookURL string `yaml:"webhook_url"`
			// BotToken + Channel lets Flytrap edit one message per incident instead of posting updates.
			BotToken string `yaml:"bot_token"`
			Channel  string `yaml:"channel"`
			APIBase  string `yaml:"api_base"`
		} `yaml:"slack"`
		Discord struct {
			WebhookURL string `yaml:"webhook_url"`
		} `yaml:"discord"`
		Webhook struct {
			URL    string `yaml:"url"`
			Secret string `yaml:"secret"`
		} `yaml:"webhook"`
		Email struct {
			SMTPHost string   `yaml:"smtp_host"`
			SMTPPort int      `yaml:"smtp_port"`
			Username string   `yaml:"username"`
			Password string   `yaml:"password"`
			From     string   `yaml:"from"`
			To       []string `yaml:"to"`
		} `yaml:"email"`
		// JSONLog is a JSON-lines file for any SIEM. "-" disables it.
		JSONLog string `yaml:"json_log"`
		// MinUpdateInterval rate-limits edits to one incident's alert.
		MinUpdateInterval Duration `yaml:"min_update_interval"`
	} `yaml:"alerts"`

	Respond struct {
		// Labels that trigger hooks. Hooks are off until one is configured.
		Labels        []string `yaml:"labels"`
		MinConfidence float64  `yaml:"min_confidence"`
		MaxPerHour    int      `yaml:"max_per_hour"`
		Script        struct {
			Command []string `yaml:"command"`
			Timeout Duration `yaml:"timeout"`
		} `yaml:"script"`
		Cloudflare struct {
			APIToken  string `yaml:"api_token"`
			ZoneID    string `yaml:"zone_id"`
			AccountID string `yaml:"account_id"`
			APIBase   string `yaml:"api_base"`
		} `yaml:"cloudflare"`
	} `yaml:"respond"`

	AWS struct {
		// IngestSecret authenticates CloudTrail forwarding from the canary account.
		IngestSecret string `yaml:"ingest_secret"`
	} `yaml:"aws"`

	Tailor struct {
		Provider string `yaml:"provider"` // "", anthropic, openai, ollama
		Model    string `yaml:"model"`
		BaseURL  string `yaml:"base_url"`
		APIKey   string `yaml:"api_key"`
	} `yaml:"tailor"`

	// Gateway is the inline reverse proxy (see gateway.go and docs/gateway.md).
	Gateway Gateway `yaml:"gateway"`

	// Rules is the rules engine and the managed rules feed (see rules.go and docs/rules.md).
	Rules Rules `yaml:"rules"`

	// Fleet connects this Flytrap to a management server (see fleet.go and docs/fleet.md).
	Fleet Fleet `yaml:"fleet"`

	// RetentionDays deletes events and incidents older than this. Source IPs can be personal data.
	RetentionDays int `yaml:"retention_days"`
}

// Duration reads "30s", "5m" style values from YAML.
type Duration struct{ time.Duration }

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", n.Value, err)
	}
	d.Duration = v
	return nil
}

func (d Duration) MarshalYAML() (any, error) { return d.String(), nil }

// HomeDir is the data directory: $FLYTRAP_HOME, else ~/.flytrap.
func HomeDir() string {
	if h := os.Getenv("FLYTRAP_HOME"); h != "" {
		return h
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".flytrap"
	}
	return filepath.Join(home, ".flytrap")
}

// Default returns a config that works with no file.
func Default() *Config {
	c := &Config{}
	c.Dashboard.Listen = "127.0.0.1:7070"
	c.Trap.Listen = "0.0.0.0:7071"
	c.Trap.RecordProbes = true
	c.Postgres.Enabled = true
	c.Postgres.Listen = "0.0.0.0:5433"
	c.Tarpit.MinDelay = Duration{time.Second}
	c.Tarpit.MaxDelay = Duration{4 * time.Second}
	c.Tarpit.MaxConcurrent = 32
	c.Detect.IncidentWindow = Duration{30 * time.Minute}
	c.Alerts.MinUpdateInterval = Duration{30 * time.Second}
	c.Respond.Labels = []string{"ai_agent", "scanner"}
	c.Respond.MinConfidence = 0.6
	c.Respond.MaxPerHour = 30
	c.Respond.Script.Timeout = Duration{15 * time.Second}
	c.RetentionDays = 90
	defaultGateway(&c.Gateway)
	defaultRules(&c.Rules)
	defaultFleet(&c.Fleet)
	return c
}

// Load reads $FLYTRAP_CONFIG or <home>/config.yaml when present, then applies env overrides and
// fills derived defaults.
func Load() (*Config, error) {
	c := Default()
	c.Home = HomeDir()
	path := os.Getenv("FLYTRAP_CONFIG")
	if path == "" {
		path = filepath.Join(c.Home, "config.yaml")
	}
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := yaml.Unmarshal(b, c); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}
	c.applyEnv()
	c.fill()
	return c, nil
}

func (c *Config) applyEnv() {
	set := func(env string, dst *string) {
		if v := os.Getenv(env); v != "" {
			*dst = v
		}
	}
	set("FLYTRAP_DASHBOARD_ADDR", &c.Dashboard.Listen)
	set("FLYTRAP_TRAP_ADDR", &c.Trap.Listen)
	set("FLYTRAP_PUBLIC_URL", &c.Trap.PublicURL)
	set("FLYTRAP_PG_ADDR", &c.Postgres.Listen)
	set("FLYTRAP_PG_PUBLIC_HOST", &c.Postgres.PublicHost)
	set("FLYTRAP_SLACK_WEBHOOK", &c.Alerts.Slack.WebhookURL)
	set("FLYTRAP_DISCORD_WEBHOOK", &c.Alerts.Discord.WebhookURL)
	set("FLYTRAP_WEBHOOK_URL", &c.Alerts.Webhook.URL)
	set("FLYTRAP_JSON_LOG", &c.Alerts.JSONLog)
	set("FLYTRAP_TAILOR_PROVIDER", &c.Tailor.Provider)
	set("FLYTRAP_TAILOR_MODEL", &c.Tailor.Model)
	set("FLYTRAP_TAILOR_BASE_URL", &c.Tailor.BaseURL)
	set("FLYTRAP_TAILOR_API_KEY", &c.Tailor.APIKey)
	c.Fleet.applyEnv()
}

func (c *Config) fill() {
	if c.Alerts.JSONLog == "" {
		c.Alerts.JSONLog = filepath.Join(c.Home, "flytrap.jsonl")
	}
	host := LocalIP()
	if c.Trap.PublicURL == "" {
		c.Trap.PublicURL = "http://" + net.JoinHostPort(host, portOf(c.Trap.Listen, "7071"))
	}
	c.Trap.PublicURL = strings.TrimRight(c.Trap.PublicURL, "/")
	if c.Postgres.PublicHost == "" {
		c.Postgres.PublicHost = host
	}
	if c.Postgres.PublicPort == 0 {
		fmt.Sscanf(portOf(c.Postgres.Listen, "5433"), "%d", &c.Postgres.PublicPort)
	}
}

func portOf(addr, def string) string {
	if _, p, err := net.SplitHostPort(addr); err == nil && p != "" && p != "0" {
		return p
	}
	return def
}

// LocalIP is the first non-loopback IPv4 address, or 127.0.0.1.
func LocalIP() string {
	addrs, err := net.InterfaceAddrs()
	if err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLoopback() && ipn.IP.To4() != nil {
				return ipn.IP.String()
			}
		}
	}
	return "127.0.0.1"
}

// AdminToken reads <home>/admin.token, creating it (mode 0600) on first use.
func AdminToken(home string) (string, error) {
	if t := os.Getenv("FLYTRAP_TOKEN"); t != "" {
		return t, nil
	}
	p := filepath.Join(home, "admin.token")
	if b, err := os.ReadFile(p); err == nil {
		return strings.TrimSpace(string(b)), nil
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		return "", err
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	t := hex.EncodeToString(buf)
	// Write to a temp file and hard-link it into place: the link fails if another process (say
	// `flytrap up` and a CLI command started together) created the token first, and then we use theirs.
	tmp, err := os.CreateTemp(home, ".admin.token-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(t + "\n"); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return "", err
	}
	if err := os.Link(tmp.Name(), p); err != nil {
		if errors.Is(err, os.ErrExist) {
			b, rerr := os.ReadFile(p)
			if rerr != nil {
				return "", rerr
			}
			return strings.TrimSpace(string(b)), nil
		}
		return "", err
	}
	return t, nil
}

// ServerURL is the admin API base the CLI talks to: $FLYTRAP_SERVER, else the dashboard address.
func (c *Config) ServerURL() string {
	if s := os.Getenv("FLYTRAP_SERVER"); s != "" {
		return strings.TrimRight(s, "/")
	}
	host, port, err := net.SplitHostPort(c.Dashboard.Listen)
	if err != nil {
		return "http://127.0.0.1:7070"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port)
}
