// Package fleet connects a Flytrap (`flytrap up`) to a management server: it enrolls, sends events,
// incidents, the decoy manifest, the rules and gateway status, and applies the policy and commands
// the server sends back. The protocol is in docs/fleet.md.
//
// The connector only makes outbound HTTPS requests and never sits in the path of trap or gateway
// traffic: when the server is slow, down or refuses the sensor, detection keeps running locally
// with the last policy.
package fleet

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/safenow-ai/flytrap/internal/config"
	"github.com/safenow-ai/flytrap/internal/rules"
	"github.com/safenow-ai/flytrap/internal/trap"
)

// Protocol is the fleet protocol version this Flytrap speaks.
const Protocol = 1

// Limits.
const (
	MaxEvents      = 500     // events per sync
	MaxIncidents   = 200     // incidents per sync
	MaxBody        = 8 << 20 // request body
	maxResponse    = 16 << 20
	maxResults     = 100 // command results kept until the server has them
	maxDone        = 200 // executed command IDs remembered (a re-sent command is not run twice)
	DefaultTimeout = 30 * time.Second
)

// Dir is $FLYTRAP_HOME/fleet: credentials, sync state and the last policy.
func Dir(home string) string { return filepath.Join(home, "fleet") }

// RulesDir is where the policy's custom rules are written: $FLYTRAP_HOME/rules/fleet.
func RulesDir(home string) string { return filepath.Join(home, "rules", "fleet") }

func credentialsPath(home string) string { return filepath.Join(Dir(home), "credentials.json") }
func statePath(home string) string       { return filepath.Join(Dir(home), "state.json") }
func policyPath(home string) string      { return filepath.Join(Dir(home), "policy.json") }

// Credentials are what `flytrap connect` (or enrollment on start) saves.
type Credentials struct {
	URL         string `json:"url"`
	SensorID    string `json:"sensor_id"`
	SensorToken string `json:"sensor_token"`
	Name        string `json:"name"`
}

// LoadCredentials reads the saved credentials (nil, nil when there are none).
func LoadCredentials(home string) (*Credentials, error) {
	b, err := os.ReadFile(credentialsPath(home))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var c Credentials
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", credentialsPath(home), err)
	}
	if c.URL == "" || c.SensorToken == "" {
		return nil, fmt.Errorf("%s: url and sensor_token are required", credentialsPath(home))
	}
	return &c, nil
}

// SaveCredentials writes the credentials (mode 0600).
func SaveCredentials(home string, c Credentials) error {
	return writeJSON(credentialsPath(home), c)
}

// Disconnect deletes the saved credentials, the sync state, the stored policy and the policy's
// custom rules. Config or environment settings (fleet.token, fleet.enroll_token) are not touched.
func Disconnect(home string) error {
	var errs []error
	for _, p := range []string{credentialsPath(home), statePath(home), policyPath(home)} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	if err := os.RemoveAll(RulesDir(home)); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// CheckURL accepts https URLs, and http only for loopback hosts (a management server on the same
// machine). It returns the URL without a trailing slash.
func CheckURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.Opaque != "" {
		return "", fmt.Errorf("fleet url %q: want https://host/path", raw)
	}
	if u.User != nil {
		return "", fmt.Errorf("fleet url %q: credentials in the URL are not allowed", raw)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("fleet url %q: no query or fragment allowed", raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !loopback(u.Hostname()) {
			return "", fmt.Errorf("fleet url %q: plain http is only allowed for loopback addresses (127.0.0.1, ::1, localhost); use https", raw)
		}
	default:
		return "", fmt.Errorf("fleet url %q: want https", raw)
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Policy is what the management server wants applied (docs/fleet.md).
type Policy struct {
	Version     int64                     `json:"version"`
	GlobalMode  *string                   `json:"global_mode"`
	Overrides   map[string]rules.Override `json:"overrides"`
	CustomRules []PolicyRule              `json:"custom_rules"`
}

// PolicyRule is one custom rule of a policy: a YAML document holding exactly that rule.
type PolicyRule struct {
	ID   string `json:"id"`
	YAML string `json:"yaml"`
}

// PolicyError is one part of a policy that could not be applied.
type PolicyError struct {
	RuleID string `json:"rule_id"`
	Error  string `json:"error"`
}

// PolicyStatus is the `policy` field of a sync request.
type PolicyStatus struct {
	Version int64         `json:"version"`
	Errors  []PolicyError `json:"errors"`
}

// Command is one command from the server.
type Command struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

// CommandResult is the outcome of a command, sent with the next sync.
type CommandResult struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Error  string `json:"error"`
	Result any    `json:"result"`
}

// Sensor describes this Flytrap in every sync.
type Sensor struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	Hostname  string    `json:"hostname"`
	OS        string    `json:"os"`
	Arch      string    `json:"arch"`
	StartedAt time.Time `json:"started_at"`
	UptimeS   int64     `json:"uptime_s"`
	PublicURL string    `json:"public_url"`
	Mode      string    `json:"mode"`
}

// SyncRequest is the body of POST {url}/sync.
type SyncRequest struct {
	Protocol       int                 `json:"protocol"`
	Sensor         Sensor              `json:"sensor"`
	Events         []trap.SyncEvent    `json:"events"`
	MoreEvents     bool                `json:"more_events"`
	Incidents      []trap.SyncIncident `json:"incidents"`
	Decoys         []trap.SyncDecoy    `json:"decoys"` // nil (null) unless the manifest changed
	DecoysHash     string              `json:"decoys_hash"`
	Rules          *trap.SyncRules     `json:"rules"`
	Gateway        any                 `json:"gateway"`
	Policy         PolicyStatus        `json:"policy"`
	CommandResults []CommandResult     `json:"command_results"`
}

// SyncResponse is the answer to POST {url}/sync.
type SyncResponse struct {
	Ack struct {
		EventsThrough    *int64  `json:"events_through"`
		IncidentsThrough *string `json:"incidents_through"`
		DecoysHash       *string `json:"decoys_hash"`
	} `json:"ack"`
	IntervalS int             `json:"interval_s"`
	Policy    json.RawMessage `json:"policy"`
	Commands  []Command       `json:"commands"`
}

// EnrollRequest is the body of POST {url}/enroll.
type EnrollRequest struct {
	EnrollToken string `json:"enroll_token"`
	Name        string `json:"name"`
	Hostname    string `json:"hostname"`
	Version     string `json:"version"`
	OS          string `json:"os"`
	Arch        string `json:"arch"`
}

// EnrollResponse is the answer to POST {url}/enroll.
type EnrollResponse struct {
	SensorID    string `json:"sensor_id"`
	SensorToken string `json:"sensor_token"`
	Name        string `json:"name"`
	IntervalS   int    `json:"interval_s"`
}

// State is the connector's persistent state ($FLYTRAP_HOME/fleet/state.json). Cursors move only to
// what the server acknowledged.
type State struct {
	URL              string          `json:"url"`
	SensorID         string          `json:"sensor_id"`
	EventsThrough    int64           `json:"events_through"`
	IncidentsThrough *time.Time      `json:"incidents_through"`
	DecoysHash       string          `json:"decoys_hash"`
	Resync           bool            `json:"resync"`
	LastSync         *time.Time      `json:"last_sync"`
	LastAttempt      *time.Time      `json:"last_attempt"`
	LastError        string          `json:"last_error"`
	LastErrorAt      *time.Time      `json:"last_error_at"`
	Stopped          string          `json:"stopped"` // why syncing stopped (the server refused the token)
	IntervalS        int             `json:"interval_s"`
	PolicyVersion    int64           `json:"policy_version"`
	PolicyErrors     []PolicyError   `json:"policy_errors"`
	PendingResults   []CommandResult `json:"pending_results"`
	Done             []DoneCommand   `json:"done_commands"`
}

// DoneCommand remembers an executed command and its result, so a command the server sends again
// is answered without running it twice.
type DoneCommand struct {
	ID     string        `json:"id"`
	Result CommandResult `json:"result"`
}

func loadState(home string) State {
	var st State
	if b, err := os.ReadFile(statePath(home)); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return st
}

// loadPolicy reads the stored policy (nil when there is none or it is unreadable).
func loadPolicy(home string) *Policy {
	b, err := os.ReadFile(policyPath(home))
	if err != nil {
		return nil
	}
	var p Policy
	if json.Unmarshal(b, &p) != nil {
		return nil
	}
	return &p
}

// writeJSON writes v to path atomically (temp file and rename), mode 0600, in a 0700 directory.
func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(path, append(b, '\n'))
}

func writeFile(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func randSuffix() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Resolved is how the connector authenticates, after applying the precedence fleet.token (config
// or environment) > saved credentials > fleet.enroll_token.
type Resolved struct {
	Source string // config | saved | enroll ("" = not configured)
	Creds  Credentials
	Enroll string // the enrollment token when Source is enroll
}

// Resolve applies the precedence. It does not enroll.
func Resolve(home string, cfg config.Fleet, hostname string) (Resolved, error) {
	name := cfg.Name
	if name == "" {
		name = hostname
	}
	if cfg.Token != "" {
		if cfg.URL == "" {
			return Resolved{}, errors.New("fleet.token is set but fleet.url is not")
		}
		u, err := CheckURL(cfg.URL)
		if err != nil {
			return Resolved{}, err
		}
		r := Resolved{Source: "config", Creds: Credentials{URL: u, SensorToken: cfg.Token, Name: name}}
		if saved, _ := LoadCredentials(home); saved != nil && saved.URL == u && saved.SensorToken == cfg.Token {
			r.Creds.SensorID = saved.SensorID
		}
		return r, nil
	}
	saved, err := LoadCredentials(home)
	if err != nil {
		return Resolved{}, err
	}
	if saved != nil {
		u, err := CheckURL(saved.URL)
		if err != nil {
			return Resolved{}, err
		}
		saved.URL = u
		return Resolved{Source: "saved", Creds: *saved}, nil
	}
	if cfg.EnrollToken != "" {
		if cfg.URL == "" {
			return Resolved{}, errors.New("fleet.enroll_token is set but fleet.url is not")
		}
		u, err := CheckURL(cfg.URL)
		if err != nil {
			return Resolved{}, err
		}
		return Resolved{Source: "enroll", Creds: Credentials{URL: u, Name: name}, Enroll: cfg.EnrollToken}, nil
	}
	return Resolved{}, nil
}
