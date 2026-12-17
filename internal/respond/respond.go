// Package respond runs response hooks: a script that receives the incident JSON on stdin and a
// Cloudflare IP block. Hooks are off by default, rate-limited, and only ever act on the defender's
// own systems. Flytrap never acts on the attacker's machine.
package respond

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/NishantChandla/flytrap/internal/config"
	"github.com/NishantChandla/flytrap/internal/model"
)

// Hook acts on one incident.
type Hook interface {
	Name() string
	Run(ctx context.Context, in *model.Incident, payload []byte) error
}

// Script runs a command with the incident JSON on stdin.
type Script struct {
	Command []string
	Timeout time.Duration
}

func (Script) Name() string { return "script" }

func (s Script) Run(ctx context.Context, in *model.Incident, payload []byte) error {
	if len(s.Command) == 0 {
		return fmt.Errorf("script hook has no command")
	}
	t := s.Timeout
	if t <= 0 {
		t = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.Command[0], s.Command[1:]...)
	cmd.Stdin = bytes.NewReader(payload)
	cmd.Env = append(cmd.Environ(), "FLYTRAP_INCIDENT_ID="+in.ID, "FLYTRAP_SOURCE_IP="+in.SourceIP, "FLYTRAP_VERDICT="+in.Verdict.Label)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("script: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Cloudflare adds an IP access rule that blocks the source on your own zone or account.
type Cloudflare struct {
	APIToken, ZoneID, AccountID, APIBase string
	Client                               *http.Client
}

func (Cloudflare) Name() string { return "cloudflare" }

func (c Cloudflare) Run(ctx context.Context, in *model.Incident, _ []byte) error {
	ip := net.ParseIP(in.SourceIP)
	if ip == nil {
		return fmt.Errorf("cloudflare: %q is not an IP", in.SourceIP)
	}
	target := "ip"
	if ip.To4() == nil {
		target = "ip6"
	}
	base := c.APIBase
	if base == "" {
		base = "https://api.cloudflare.com/client/v4"
	}
	scope := "zones/" + c.ZoneID
	if c.ZoneID == "" {
		scope = "accounts/" + c.AccountID
	}
	body, _ := json.Marshal(map[string]any{
		"mode":          "block",
		"configuration": map[string]string{"target": target, "value": ip.String()},
		"notes":         fmt.Sprintf("flytrap %s: %s (%.0f%%)", in.ID, in.Verdict.Label, in.Verdict.Confidence*100),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/"+scope+"/firewall/access_rules/rules", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.APIToken)
	req.Header.Set("Content-Type", "application/json")
	cl := c.Client
	if cl == nil {
		cl = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("cloudflare: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return nil
}

// Runner decides when hooks fire: once per incident per hook, only for configured labels above the
// confidence floor, never for internal or test incidents, never for private or loopback sources, and
// at most MaxPerHour runs in total.
type Runner struct {
	Hooks         []Hook
	Labels        []string
	MinConfidence float64
	MaxPerHour    int

	mu   sync.Mutex
	done map[string]bool
	runs []time.Time
	// Log records what ran, for tests and the dashboard.
	Log []string
	// wg lets tests wait for async runs.
	wg sync.WaitGroup
}

// FromConfig builds the runner from config. Returns a runner with no hooks when none are set.
func FromConfig(c *config.Config) *Runner {
	r := &Runner{Labels: c.Respond.Labels, MinConfidence: c.Respond.MinConfidence, MaxPerHour: c.Respond.MaxPerHour}
	if len(c.Respond.Script.Command) > 0 {
		r.Hooks = append(r.Hooks, Script{c.Respond.Script.Command, c.Respond.Script.Timeout.Duration})
	}
	cf := c.Respond.Cloudflare
	if cf.APIToken != "" && (cf.ZoneID != "" || cf.AccountID != "") {
		r.Hooks = append(r.Hooks, Cloudflare{APIToken: cf.APIToken, ZoneID: cf.ZoneID, AccountID: cf.AccountID, APIBase: cf.APIBase})
	}
	return r
}

// Eligible reports why an incident would or would not trigger hooks.
func (r *Runner) Eligible(in *model.Incident) (bool, string) {
	if in.Test {
		return false, "test incident"
	}
	if in.Internal {
		return false, "internal source"
	}
	ip := net.ParseIP(in.SourceIP)
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return false, "source is not a public IP"
	}
	ok := false
	for _, l := range r.Labels {
		if l == in.Verdict.Label {
			ok = true
		}
	}
	if !ok {
		return false, "label not configured"
	}
	if in.Verdict.Confidence < r.MinConfidence {
		return false, "confidence below threshold"
	}
	return true, ""
}

// Consider runs hooks for an incident if it qualifies. Runs are asynchronous.
func (r *Runner) Consider(in *model.Incident, payload []byte) {
	if len(r.Hooks) == 0 {
		return
	}
	if ok, _ := r.Eligible(in); !ok {
		return
	}
	for _, h := range r.Hooks {
		key := in.ID + "/" + h.Name()
		r.mu.Lock()
		if r.done == nil {
			r.done = map[string]bool{}
		}
		if r.done[key] {
			r.mu.Unlock()
			continue
		}
		if !r.allow(time.Now()) {
			r.Log = append(r.Log, "rate-limited "+key)
			r.mu.Unlock()
			log.Printf("respond: rate limit reached, skipping %s", key)
			continue
		}
		r.done[key] = true
		r.mu.Unlock()
		r.wg.Add(1)
		go func(h Hook) {
			defer r.wg.Done()
			err := h.Run(context.Background(), in, payload)
			r.mu.Lock()
			defer r.mu.Unlock()
			if err != nil {
				r.Log = append(r.Log, "error "+key+": "+err.Error())
				log.Printf("respond: %s: %v", key, err)
				return
			}
			r.Log = append(r.Log, "ran "+key)
		}(h)
	}
}

// Wait blocks until running hooks finish (tests and shutdown).
func (r *Runner) Wait() { r.wg.Wait() }

func (r *Runner) allow(now time.Time) bool {
	max := r.MaxPerHour
	if max <= 0 {
		max = 30
	}
	cut := now.Add(-time.Hour)
	kept := r.runs[:0]
	for _, t := range r.runs {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	r.runs = kept
	if len(r.runs) >= max {
		return false
	}
	r.runs = append(r.runs, now)
	return true
}
