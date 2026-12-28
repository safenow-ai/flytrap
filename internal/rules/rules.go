// Package rules is Flytrap's rules engine: CEL expressions over requests and sessions, with
// actions, rollout modes and operator overrides (docs/rules.md).
//
// Managed rules come from the signed feed (internal/feed); custom rules from $FLYTRAP_HOME/rules/custom.
// Every expression is compiled once at load with a runtime cost limit. Evaluation fails open: a rule
// that errors or overruns its budget does not match.
package rules

import "github.com/safenow-ai/flytrap/internal/store"

// Phases.
const (
	PhaseRequest = "request" // evaluated per request
	PhaseSession = "session" // evaluated after the session updates
)

// Actions, in increasing precedence.
const (
	ActionLog       = "log"
	ActionMisdirect = "misdirect"
	ActionTarpit    = "tarpit"
	ActionBlock     = "block"
	ActionSkip      = "skip"
)

// Modes.
const (
	ModeLog     = "log"     // record the hit with simulated: true, take no action
	ModeEnforce = "enforce" // the rule's action applies
)

// Sources.
const (
	SourceManaged = "managed"
	SourceCustom  = "custom"
)

// KindRuleHit is the event kind of a recorded rule hit.
const KindRuleHit = "rule-hit"

var precedence = map[string]int{ActionLog: 1, ActionMisdirect: 2, ActionTarpit: 3, ActionBlock: 4, ActionSkip: 5}

var severityRank = map[string]int{"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

// Request is what a request-phase rule sees as `request`.
type Request struct {
	Method      string            `json:"method,omitempty" yaml:"method"`
	Path        string            `json:"path,omitempty" yaml:"path"`
	Query       string            `json:"query,omitempty" yaml:"query"`
	Host        string            `json:"host,omitempty" yaml:"host"`
	IP          string            `json:"ip,omitempty" yaml:"ip"`
	UA          string            `json:"ua,omitempty" yaml:"ua"`
	ContentType string            `json:"content_type,omitempty" yaml:"content_type"`
	Proto       string            `json:"proto,omitempty" yaml:"proto"`
	Headers     map[string]string `json:"headers,omitempty" yaml:"headers"` // lower-case names
	BodySize    int64             `json:"body_size,omitempty" yaml:"body_size"`
}

// Session is the client's session as the gateway tracks it (`session` in expressions).
type Session struct {
	ID               string  `json:"id,omitempty" yaml:"id"`
	Requests         int     `json:"requests,omitempty" yaml:"requests"`
	Requests1m       int     `json:"requests_1m,omitempty" yaml:"requests_1m"`
	DistinctPaths    int     `json:"distinct_paths,omitempty" yaml:"distinct_paths"`
	NotFound1m       int     `json:"not_found_1m,omitempty" yaml:"not_found_1m"`
	SecretPathHits1m int     `json:"secret_path_hits_1m,omitempty" yaml:"secret_path_hits_1m"`
	DecoyHits        int     `json:"decoy_hits,omitempty" yaml:"decoy_hits"`
	MedianGapMs      float64 `json:"median_gap_ms,omitempty" yaml:"median_gap_ms"`
	AgeS             int     `json:"age_s,omitempty" yaml:"age_s"`
	Label            string  `json:"label,omitempty" yaml:"label"`
	Confidence       float64 `json:"confidence,omitempty" yaml:"confidence"`
	SelfReported     bool    `json:"self_reported,omitempty" yaml:"self_reported"`
	HasCookie        bool    `json:"has_cookie,omitempty" yaml:"has_cookie"`
}

// Decoy says whether this request touched a decoy (`decoy` in expressions). Kind is the token kind
// (beacon, tripwire, api, mcp, tarpit, ...) or, for gateway virtual decoys, the decoy type.
type Decoy struct {
	Hit  bool   `json:"hit,omitempty" yaml:"hit"`
	Kind string `json:"kind,omitempty" yaml:"kind"`
}

// Hit is one rule that matched. Action is the effective action (what the rule does, or would do in
// log mode); Simulated is true when the rule (or the whole engine) runs in log mode.
type Hit struct {
	RuleID    string   `json:"rule"`
	Version   int      `json:"version"`
	Name      string   `json:"name"`
	Severity  string   `json:"severity"`
	Action    string   `json:"action"`
	Simulated bool     `json:"simulated"`
	Evidence  []string `json:"evidence,omitempty"`
	Score     float64  `json:"score,omitempty"`
	Phase     string   `json:"phase"`
	Source    string   `json:"source"`
}

// Override is a per-rule change of enabled, action or mode (nil keeps the rule's value).
type Override = store.RuleOverride

// RuleInfo describes one loaded rule for the console and the CLI.
type RuleInfo struct {
	ID            string    `json:"id"`
	Version       int       `json:"version"`
	Name          string    `json:"name"`
	Description   string    `json:"description,omitempty"`
	Severity      string    `json:"severity"`
	Phase         string    `json:"phase"`
	Source        string    `json:"source"` // managed | custom
	Origin        string    `json:"origin"` // local | fleet
	Action        string    `json:"action"` // effective
	Mode          string    `json:"mode"`   // effective (log when rules.mode is log)
	Enabled       bool      `json:"enabled"`
	DefaultAction string    `json:"default_action"`
	DefaultMode   string    `json:"default_mode"`
	Override      *Override `json:"override,omitempty"` // merged config + database + fleet override
	// FleetOverride is the part of Override set by a management server (it wins over the rest).
	FleetOverride *Override `json:"fleet_override,omitempty"`
	Expression    string    `json:"expression"`
	Evidence      []string  `json:"evidence,omitempty"`
	Score         float64   `json:"score,omitempty"`
	Tags          []string  `json:"tags,omitempty"`
	References    []string  `json:"references,omitempty"`
	File          string    `json:"file,omitempty"`
	Errors        int64     `json:"eval_errors"` // evaluation errors since load (each one failed open)
	// Cost is the estimated worst-case evaluation cost; above CostLimit the rule always runs with
	// runtime cost tracking.
	Cost uint64 `json:"estimated_cost"`
}

// Engine is what the gateway, the trap server and the console code against.
type Engine interface {
	Evaluate(phase string, r Request, s Session, d Decoy) []Hit
	Rules() []RuleInfo
	Reload() error
}

// Decide picks the action to take for a request: among hits that enforce (not simulated), the one
// with the highest precedence (skip > block > tarpit > misdirect > log), then the highest severity,
// then the lowest rule ID. It returns "" and nil when nothing enforces.
func Decide(hits []Hit) (action string, winner *Hit) {
	for i := range hits {
		h := &hits[i]
		if h.Simulated || precedence[h.Action] == 0 {
			continue
		}
		if winner == nil || beats(h, winner) {
			winner = h
		}
	}
	if winner == nil {
		return "", nil
	}
	return winner.Action, winner
}

func beats(a, b *Hit) bool {
	if pa, pb := precedence[a.Action], precedence[b.Action]; pa != pb {
		return pa > pb
	}
	if sa, sb := severityRank[a.Severity], severityRank[b.Severity]; sa != sb {
		return sa > sb
	}
	return a.RuleID < b.RuleID
}
