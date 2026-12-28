package trap

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/safenow-ai/flytrap/internal/model"
	"github.com/safenow-ai/flytrap/internal/rules"
	"github.com/safenow-ai/flytrap/internal/store"
)

// What the fleet connector (internal/fleet, docs/fleet.md) sends to a management server. The shapes
// are the console API's (docs/api.md), built by the same code.

// SyncEvent is an Event (docs/api.md).
type SyncEvent = apiEvent

// SyncIncident is an Incident (docs/api.md).
type SyncIncident = apiIncident

// SyncDecoy is a Decoy (docs/api.md).
type SyncDecoy = apiDecoy

// SyncRule is a Rule (docs/api.md), with its origin.
type SyncRule = apiRule

// SyncRules is GET /api/v1/rules plus the rules the last reload skipped.
type SyncRules struct {
	Items      []SyncRule        `json:"items"`
	GlobalMode string            `json:"global_mode"`
	Loaded     bool              `json:"loaded"`
	Feed       *FeedStatus       `json:"feed"`
	LoadErrors []rules.LoadError `json:"load_errors"`
}

// SyncEvents returns up to limit events with an ID above after, oldest (lowest ID) first.
func (s *Server) SyncEvents(after int64, limit int) ([]SyncEvent, error) {
	rows, err := s.st.EventsAfter(after, limit)
	if err != nil {
		return nil, err
	}
	out := make([]SyncEvent, 0, len(rows))
	for _, e := range rows {
		out = append(out, toAPIEvent(e.Event, e.Label))
	}
	return out, nil
}

// MaxEventID is the highest event ID the database has handed out.
func (s *Server) MaxEventID() (int64, error) { return s.st.MaxEventID() }

// SyncIncidents returns up to limit incidents (test incidents included) last seen at or after
// since, least recently active first. The zero time returns the oldest ones.
func (s *Server) SyncIncidents(since time.Time, limit int) ([]SyncIncident, error) {
	in, err := s.st.IncidentsSince(since, limit)
	if err != nil {
		return nil, err
	}
	return s.v1.incidents(in), nil
}

// DecoysHash identifies the decoy manifest's current state (sha256 hex over the stored decoys, their
// status and when each was last touched). It reads only the decoys table, so it is cheap to check
// on every sync; SyncDecoys (which counts touches) runs only when it changed.
func (s *Server) DecoysHash() (string, error) {
	ds, err := s.st.ListDecoys(store.DecoyFilter{Statuses: []string{model.StatusActive, model.StatusRemoved}})
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(ds)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

// SyncDecoys returns the decoy manifest (active and removed decoys), newest first.
func (s *Server) SyncDecoys() ([]SyncDecoy, error) {
	ds, err := s.st.ListDecoys(store.DecoyFilter{Statuses: []string{model.StatusActive, model.StatusRemoved}})
	if err != nil {
		return nil, err
	}
	touches, err := s.st.DecoyTouches()
	if err != nil {
		return nil, err
	}
	out := make([]SyncDecoy, 0, len(ds))
	for _, d := range ds {
		out = append(out, toAPIDecoy(d, touches[d.ID]))
	}
	return out, nil
}

// SyncRules returns the loaded rules, the global mode, the feed status and load errors. Without
// hits, hits_24h is 0 and the database is not read (to check for changes cheaply).
func (s *Server) SyncRules(withHits bool) (*SyncRules, error) {
	v := s.v1
	e := v.rulesEngine()
	out := &SyncRules{Items: []SyncRule{}, GlobalMode: globalMode(e), Loaded: e != nil, LoadErrors: []rules.LoadError{}}
	if f := v.feedClient(); f != nil {
		st := f.Status().normalized()
		out.Feed = &st
	}
	if e == nil {
		return out, nil
	}
	hits := map[string]int{}
	if withHits {
		var err error
		if hits, err = s.st.RuleHitsSince(time.Now().Add(-24 * time.Hour)); err != nil {
			return nil, err
		}
	}
	for _, ri := range e.Rules() {
		out.Items = append(out.Items, toAPIRule(ri, hits[ri.ID]))
	}
	if le, ok := e.(interface{ LoadErrors() []rules.LoadError }); ok {
		out.LoadErrors = append(out.LoadErrors, le.LoadErrors()...)
	}
	return out, nil
}

// SyncGateway returns GET /api/v1/gateway, or nil when no gateway reports to this server.
func (s *Server) SyncGateway() any {
	if !s.v1.gw.any() {
		return nil
	}
	snap := s.v1.gw.snapshot(s.cfg.Gateway.Configured(), time.Now())
	if insts, _ := snap["instances"].([]apiGatewayInstance); len(insts) == 0 {
		return nil
	}
	return snap
}

// FeedUpdate is POST /api/v1/rules/feed/update.
func (s *Server) FeedUpdate(ctx context.Context) (FeedStatus, error) {
	f := s.v1.feedClient()
	if f == nil {
		return FeedStatus{}, errors.New("the rules feed client is not running")
	}
	st, err := f.Update(ctx)
	return st.normalized(), err
}

// FeedRollback is POST /api/v1/rules/feed/rollback.
func (s *Server) FeedRollback(ctx context.Context) (FeedStatus, error) {
	f := s.v1.feedClient()
	if f == nil {
		return FeedStatus{}, errors.New("the rules feed client is not running")
	}
	st, err := f.Rollback(ctx)
	return st.normalized(), err
}

// StartedAt is when Start was called (the zero time before).
func (s *Server) StartedAt() time.Time { return s.started }

// PublicURL is the base URL planted into decoys.
func (s *Server) PublicURL() string { return s.cfg.Trap.PublicURL }

// CustomRule is one item of GET /api/v1/rules/custom.
type CustomRule struct {
	ID     string `json:"id"`
	YAML   string `json:"yaml"`
	Origin string `json:"origin"`
}

// CustomRules is GET /api/v1/rules/custom: every custom rule this server loads (its custom rules
// directory and rules from a management server), for standalone gateways.
type CustomRules struct {
	Items      []CustomRule `json:"items"`
	GlobalMode string       `json:"global_mode"`
}

func (v *apiV1) customRules(w http.ResponseWriter, r *http.Request) {
	e := v.rulesEngine()
	if e == nil {
		apiErr(w, http.StatusServiceUnavailable, errors.New("the rules engine is not running"))
		return
	}
	out := CustomRules{Items: []CustomRule{}, GlobalMode: globalMode(e)}
	if cr, ok := e.(interface{ CustomRules() []rules.Rule }); ok {
		for _, rule := range cr.CustomRules() {
			b, err := yaml.Marshal(rule)
			if err != nil {
				continue
			}
			origin := rule.Origin
			if origin == "" {
				origin = rules.OriginLocal
			}
			out.Items = append(out.Items, CustomRule{ID: rule.ID, YAML: string(b), Origin: origin})
		}
	}
	writeJSON(w, 200, out)
}
