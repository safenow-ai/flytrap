package rules

import (
	"strings"
	"sync"
	"time"

	"github.com/safenow-ai/flytrap/internal/model"
)

// Recorder turns hits into rule-hit events for the trap pipeline (incidents, verdicts, alerts).
//
// Log-mode hits are rate-limited per rule and session: a rule that matches every request of a busy
// client would otherwise write one event per request while doing nothing. Each (rule, session) may
// record Burst hits, then one per Every; the number suppressed in between rides on the next recorded
// event as detail.suppressed. Enforced hits are always recorded (each one changed a response), except
// skip, which records nothing: it is an allowlist.
type Recorder struct {
	Burst int
	Every time.Duration
	Now   func() time.Time

	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	tokens     float64
	last       time.Time
	suppressed int
}

// maxBuckets bounds the limiter's memory; when exceeded the table is cleared (losing only history).
const maxBuckets = 100000

// NewRecorder returns a recorder that keeps 3 log-mode hits per rule and session, then one a minute.
func NewRecorder() *Recorder { return &Recorder{Burst: 3, Every: time.Minute} }

// Events converts hits (from one Evaluate call) into events, applying the rate limit.
func (rc *Recorder) Events(hits []Hit, r Request, s Session) []model.Event {
	now := time.Now()
	if rc.Now != nil {
		now = rc.Now()
	}
	var out []model.Event
	for _, h := range hits {
		if h.Action == ActionSkip && !h.Simulated {
			continue
		}
		suppressed := 0
		if h.Simulated {
			ok, n := rc.allow(h.RuleID+"\x00"+sessionKey(r, s), now)
			if !ok {
				continue
			}
			suppressed = n
		}
		e := HitEvent(h, r, s, now)
		if suppressed > 0 {
			e.Detail["suppressed"] = suppressed
		}
		out = append(out, e)
	}
	return out
}

func sessionKey(r Request, s Session) string {
	if s.ID != "" {
		return s.ID
	}
	return r.IP
}

func (rc *Recorder) allow(key string, now time.Time) (bool, int) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	burst, every := rc.Burst, rc.Every
	if burst <= 0 {
		burst = 3
	}
	if every <= 0 {
		every = time.Minute
	}
	if rc.buckets == nil || len(rc.buckets) > maxBuckets {
		rc.buckets = map[string]*bucket{}
	}
	b := rc.buckets[key]
	if b == nil {
		b = &bucket{tokens: float64(burst), last: now}
		rc.buckets[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() / every.Seconds()
	if b.tokens > float64(burst) {
		b.tokens = float64(burst)
	}
	b.last = now
	if b.tokens < 1 {
		b.suppressed++
		return false, 0
	}
	b.tokens--
	n := b.suppressed
	b.suppressed = 0
	return true, n
}

// HitEvent is the event for one hit: kind rule-hit, with the rule, action, simulated flag, evidence
// and score in detail (internal/detect reads evidence and score).
func HitEvent(h Hit, r Request, s Session, at time.Time) model.Event {
	ev := h.Evidence
	if ev == nil {
		ev = []string{}
	}
	d := map[string]any{
		"rule": h.RuleID, "rule_version": h.Version, "name": h.Name, "severity": h.Severity, "action": h.Action,
		"simulated": h.Simulated, "evidence": ev, "score": h.Score, "phase": h.Phase, "source": h.Source,
	}
	if s.ID != "" {
		d["session"] = s.ID
	}
	if r.Query != "" {
		d["query"] = truncate(r.Query, 512)
	}
	return model.Event{Kind: KindRuleHit, Protocol: "http", SourceIP: r.IP, UserAgent: truncate(r.UA, 512),
		Method: r.Method, Path: truncate(r.Path, 1024), Detail: d, Time: at.UTC()}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}
