package trap

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/safenow-ai/flytrap/internal/rules"
	"github.com/safenow-ai/flytrap/internal/store"
)

// Feed is the rules feed client as the console sees it (internal/feed implements it).
type Feed interface {
	Status() FeedStatus
	Update(ctx context.Context) (FeedStatus, error)
	Rollback(ctx context.Context) (FeedStatus, error)
}

// ErrFeedConflict is returned (wrapped) by Feed.Rollback when there is nothing to roll back to.
var ErrFeedConflict = errors.New("nothing to roll back to")

// FeedStatus is GET /api/v1/rules/feed (docs/api.md).
type FeedStatus struct {
	Version    string        `json:"version"`
	ReleasedAt *time.Time    `json:"released_at"`
	Source     string        `json:"source"` // embedded | feed
	URL        string        `json:"url"`
	AutoUpdate bool          `json:"auto_update"`
	Pinned     string        `json:"pinned"`
	LastCheck  *time.Time    `json:"last_check"`
	NextCheck  *time.Time    `json:"next_check"`
	LastError  string        `json:"last_error"`
	Signature  string        `json:"signature"` // ok | unsigned
	Changelog  string        `json:"changelog"`
	History    []FeedVersion `json:"history"`
}

// FeedVersion is one installed rules version.
type FeedVersion struct {
	Version     string     `json:"version"`
	ReleasedAt  *time.Time `json:"released_at"`
	InstalledAt *time.Time `json:"installed_at"`
	Current     bool       `json:"current"`
}

func (f FeedStatus) normalized() FeedStatus {
	if f.History == nil {
		f.History = []FeedVersion{}
	}
	return f
}

type apiOverride struct {
	Enabled *bool   `json:"enabled"`
	Action  *string `json:"action"`
	Mode    *string `json:"mode"`
}

type apiRule struct {
	ID            string       `json:"id"`
	Version       int          `json:"version"`
	Name          string       `json:"name"`
	Description   string       `json:"description"`
	Severity      string       `json:"severity"`
	Phase         string       `json:"phase"`
	Source        string       `json:"source"`
	Origin        string       `json:"origin"`
	Tags          []string     `json:"tags"`
	Evidence      []string     `json:"evidence"`
	Score         float64      `json:"score"`
	DefaultAction string       `json:"default_action"`
	DefaultMode   string       `json:"default_mode"`
	Action        string       `json:"action"`
	Mode          string       `json:"mode"`
	Enabled       bool         `json:"enabled"`
	Override      *apiOverride `json:"override"`
	FleetOverride *apiOverride `json:"fleet_override"`
	HitsLast24h   int          `json:"hits_24h"`
	Expression    string       `json:"expression"`
	EvalErrors    int64        `json:"eval_errors"`
}

func toAPIRule(ri rules.RuleInfo, hits int) apiRule {
	a := apiRule{ID: ri.ID, Version: ri.Version, Name: ri.Name, Description: ri.Description, Severity: ri.Severity, Phase: ri.Phase,
		Source: ri.Source, Origin: ri.Origin, Tags: ri.Tags, Evidence: ri.Evidence, Score: ri.Score, DefaultAction: ri.DefaultAction, DefaultMode: ri.DefaultMode,
		Action: ri.Action, Mode: ri.Mode, Enabled: ri.Enabled, HitsLast24h: hits, Expression: ri.Expression, EvalErrors: ri.Errors}
	if a.Tags == nil {
		a.Tags = []string{}
	}
	if a.Evidence == nil {
		a.Evidence = []string{}
	}
	if a.Origin == "" {
		a.Origin = rules.OriginLocal
	}
	if ri.Override != nil && !ri.Override.Empty() {
		a.Override = &apiOverride{Enabled: ri.Override.Enabled, Action: ri.Override.Action, Mode: ri.Override.Mode}
	}
	if ri.FleetOverride != nil && !ri.FleetOverride.Empty() {
		a.FleetOverride = &apiOverride{Enabled: ri.FleetOverride.Enabled, Action: ri.FleetOverride.Action, Mode: ri.FleetOverride.Mode}
	}
	return a
}

// globalMode is "log" when the engine runs everything simulate-only (rules.mode: log).
func globalMode(e rules.Engine) string {
	if gm, ok := e.(interface{ GlobalMode() string }); ok && gm.GlobalMode() != "" {
		return gm.GlobalMode()
	}
	return rules.ModeEnforce
}

func (v *apiV1) listRules(w http.ResponseWriter, r *http.Request) {
	e := v.rulesEngine()
	var feed *FeedStatus
	if f := v.feedClient(); f != nil {
		st := f.Status().normalized()
		feed = &st
	}
	items := []apiRule{}
	if e != nil {
		hits, err := v.s.st.RuleHitsSince(time.Now().Add(-24 * time.Hour))
		if err != nil {
			apiErr(w, 500, err)
			return
		}
		for _, ri := range e.Rules() {
			items = append(items, toAPIRule(ri, hits[ri.ID]))
		}
	}
	writeJSON(w, 200, map[string]any{"items": items, "global_mode": globalMode(e), "loaded": e != nil, "feed": feed})
}

// optional is a JSON field that distinguishes "absent" from null.
type optional[T any] struct {
	Set   bool
	Value *T
}

func (o *optional[T]) UnmarshalJSON(b []byte) error {
	o.Set = true
	if string(b) == "null" {
		o.Value = nil
		return nil
	}
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	o.Value = &v
	return nil
}

var (
	validActions = map[string]bool{rules.ActionLog: true, rules.ActionMisdirect: true, rules.ActionTarpit: true, rules.ActionBlock: true, rules.ActionSkip: true}
	validModes   = map[string]bool{rules.ModeLog: true, rules.ModeEnforce: true}
)

// ruleOverrider is how the rules engine can take an override directly (it persists and applies it).
// Without it the override is stored and the engine reloaded.
type ruleOverrider interface {
	SetOverride(id string, o rules.Override) error
}

func (v *apiV1) patchRule(w http.ResponseWriter, r *http.Request) {
	e := v.rulesEngine()
	if e == nil {
		apiErr(w, http.StatusServiceUnavailable, errors.New("the rules engine is not running"))
		return
	}
	id := r.PathValue("id")
	found := false
	for _, ri := range e.Rules() {
		if ri.ID == id {
			found = true
			break
		}
	}
	if !found {
		apiErr(w, 404, errors.New("no such rule"))
		return
	}
	var body struct {
		Enabled optional[bool]   `json:"enabled"`
		Action  optional[string] `json:"action"`
		Mode    optional[string] `json:"mode"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		apiErr(w, 400, errors.New("body must be a JSON object with enabled, action and/or mode"))
		return
	}
	if body.Action.Value != nil && !validActions[*body.Action.Value] {
		apiErr(w, 400, errors.New("action must be log, misdirect, tarpit, block or skip"))
		return
	}
	if body.Mode.Value != nil && !validModes[*body.Mode.Value] {
		apiErr(w, 400, errors.New("mode must be log or enforce"))
		return
	}
	cur, err := v.s.st.RuleOverride(id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		apiErr(w, 500, err)
		return
	}
	if body.Enabled.Set {
		cur.Enabled = body.Enabled.Value
	}
	if body.Action.Set {
		cur.Action = body.Action.Value
	}
	if body.Mode.Set {
		cur.Mode = body.Mode.Value
	}
	if ro, ok := e.(ruleOverrider); ok {
		err = ro.SetOverride(id, cur)
	} else if err = v.s.st.SetRuleOverride(id, cur); err == nil {
		err = e.Reload()
	}
	if err != nil {
		apiErr(w, 500, err)
		return
	}
	hits, _ := v.s.st.RuleHitsSince(time.Now().Add(-24 * time.Hour))
	for _, ri := range e.Rules() {
		if ri.ID == id {
			writeJSON(w, 200, toAPIRule(ri, hits[id]))
			return
		}
	}
	apiErr(w, 404, errors.New("no such rule"))
}

func (v *apiV1) feedStatus(w http.ResponseWriter, r *http.Request) {
	f := v.feedClient()
	if f == nil {
		apiErr(w, http.StatusServiceUnavailable, errors.New("the rules feed client is not running"))
		return
	}
	writeJSON(w, 200, f.Status().normalized())
}

func (v *apiV1) feedAction(w http.ResponseWriter, r *http.Request) {
	f := v.feedClient()
	if f == nil {
		apiErr(w, http.StatusServiceUnavailable, errors.New("the rules feed client is not running"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	var st FeedStatus
	var err error
	if r.URL.Path == "/api/v1/rules/feed/rollback" {
		st, err = f.Rollback(ctx)
	} else {
		st, err = f.Update(ctx)
	}
	switch {
	case errors.Is(err, ErrFeedConflict):
		apiErr(w, http.StatusConflict, err)
	case err != nil:
		apiErr(w, http.StatusBadGateway, err)
	default:
		writeJSON(w, 200, st.normalized())
	}
}

// The engine `flytrap up` runs takes console overrides directly.
var _ ruleOverrider = (*rules.Set)(nil)
