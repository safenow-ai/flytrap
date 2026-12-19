package rules

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cel.dev/cel-go/common/types"
)

// ManagedSet is the managed rules of the active feed bundle.
type ManagedSet struct {
	Version string
	Files   map[string][]byte // path inside the bundle (rules/FT-1001.yaml) -> content
}

// OverrideStore is where the console's overrides live (the database; *store.Store implements it).
type OverrideStore interface {
	RuleOverrides() (map[string]Override, error)
	SetRuleOverride(id string, o Override) error
}

// Options configure a Set.
type Options struct {
	// Managed returns the active managed rules (nil: no managed rules).
	Managed func() (ManagedSet, error)
	// CustomDir holds custom rules (*.yaml, *.yml). Missing is fine.
	CustomDir string
	// Mode is the global mode: "enforce" (default: each rule's own mode applies) or "log" (every
	// rule is simulate-only).
	Mode string
	// Config overrides, by rule ID. Overrides in DB win over these, field by field.
	Config map[string]Override
	// DB holds the console's overrides (may be nil).
	DB OverrideStore
	// Fingerprint, when set, is polled by Watch: a change means the managed rules changed on disk
	// (a `flytrap rules update` run by another process).
	Fingerprint func() string
}

// Set is the rules engine. It is safe for concurrent use; Reload swaps in a new rule set atomically.
type Set struct {
	opts   Options
	mu     sync.Mutex // serialises Reload
	cur    atomic.Pointer[compiled]
	progMu sync.Mutex
	progs  map[string]*Program // compiled expressions, reused across reloads
}

type compiled struct {
	all     []*crule
	byPhase map[string][]*crule // enforced skip rules first, then by ID
	errs    []string
	version string
	managed []*Rule // last good managed rules (kept if the feed fails on a later reload)
	fp      string
}

type crule struct {
	rule      *Rule
	prg       *Program
	enabled   bool
	action    string
	mode      string
	simulated bool
	override  *Override
	errors    atomic.Int64
}

var _ Engine = (*Set)(nil)

// New builds an engine and loads the rules. The returned error lists rules that were skipped; the
// engine is usable either way.
func New(o Options) (*Set, error) {
	if o.Mode == "" {
		o.Mode = ModeEnforce
	}
	if o.Mode != ModeEnforce && o.Mode != ModeLog {
		return nil, fmt.Errorf("rules.mode %q: want enforce or log", o.Mode)
	}
	for id, ov := range o.Config {
		if err := checkOverride(ov); err != nil {
			return nil, fmt.Errorf("rules.overrides.%s: %w", id, err)
		}
	}
	if _, err := celEnv(); err != nil {
		return nil, err
	}
	s := &Set{opts: o, progs: map[string]*Program{}}
	return s, s.Reload()
}

// Evaluate runs every enabled rule of a phase and returns the hits. When an enforcing skip rule
// matches, only the skip hits are returned: the request bypasses all other rules.
func (s *Set) Evaluate(phase string, r Request, sess Session, d Decoy) []Hit {
	c := s.cur.Load()
	if c == nil {
		return nil
	}
	act := &activation{r: &r, s: &sess, d: &d}
	inEnv := withinEnvelope(&r, &sess, &d)
	var hits []Hit
	skipping := false
	for _, cr := range c.byPhase[phase] {
		enforcedSkip := cr.action == ActionSkip && !cr.simulated
		if skipping && !enforcedSkip {
			break // enforced skip rules come first
		}
		if !cr.match(act, inEnv) {
			continue
		}
		if enforcedSkip && !skipping {
			skipping = true
			hits = hits[:0]
		}
		hits = append(hits, cr.hit())
	}
	return hits
}

func (cr *crule) match(act *activation, inEnv bool) (ok bool) {
	defer func() {
		if recover() != nil {
			cr.errors.Add(1)
			ok = false
		}
	}()
	out, err := cr.prg.eval(act, inEnv)
	if err != nil {
		cr.errors.Add(1) // fail open: cost limit, missing map key, ...
		return false
	}
	return out == types.True
}

func (cr *crule) hit() Hit {
	r := cr.rule
	return Hit{RuleID: r.ID, Version: r.Version, Name: r.Name, Severity: r.Severity, Action: cr.action,
		Simulated: cr.simulated, Evidence: r.Evidence, Score: r.Score, Phase: r.Phase, Source: r.Source}
}

// Rules lists every loaded rule (enabled or not) with its effective action and mode, sorted by ID.
func (s *Set) Rules() []RuleInfo {
	c := s.cur.Load()
	if c == nil {
		return nil
	}
	out := make([]RuleInfo, 0, len(c.all))
	for _, cr := range c.all {
		r := cr.rule
		mode := cr.mode
		if cr.simulated {
			mode = ModeLog
		}
		out = append(out, RuleInfo{ID: r.ID, Version: r.Version, Name: r.Name, Description: r.Description,
			Severity: r.Severity, Phase: r.Phase, Source: r.Source, Action: cr.action, Mode: mode,
			Enabled: cr.enabled, DefaultAction: r.Action, DefaultMode: r.Mode, Override: cr.override,
			Expression: r.Expression, Evidence: r.Evidence, Score: r.Score, Tags: r.Tags, References: r.References,
			File: r.File, Errors: cr.errors.Load(), Cost: cr.prg.Cost})
	}
	return out
}

// Rule returns one loaded rule's definition (with its tests), or nil.
func (s *Set) Rule(id string) *Rule {
	c := s.cur.Load()
	if c == nil {
		return nil
	}
	for _, cr := range c.all {
		if cr.rule.ID == id {
			return cr.rule
		}
	}
	return nil
}

// Errors lists the rules and overrides skipped by the last reload.
func (s *Set) Errors() []string {
	if c := s.cur.Load(); c != nil {
		return append([]string(nil), c.errs...)
	}
	return nil
}

// Version is the managed ruleset version in use ("" when there is none).
func (s *Set) Version() string {
	if c := s.cur.Load(); c != nil {
		return c.version
	}
	return ""
}

// GlobalMode is rules.mode: enforce (each rule's mode applies) or log (everything simulate-only).
func (s *Set) GlobalMode() string { return s.opts.Mode }

// Reload re-reads managed rules, custom rules and overrides, and swaps them in. It always installs
// what loaded; the error lists what was skipped.
func (s *Set) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.cur.Load()
	next := &compiled{byPhase: map[string][]*crule{}, fp: s.fingerprint()}

	var managed []*Rule
	if s.opts.Managed != nil {
		ms, err := s.opts.Managed()
		if err != nil {
			next.errs = append(next.errs, "managed rules: "+err.Error())
			if prev != nil {
				managed, next.version = prev.managed, prev.version
			}
		} else {
			next.version = ms.Version
			paths := make([]string, 0, len(ms.Files))
			for p := range ms.Files {
				paths = append(paths, p)
			}
			sort.Strings(paths)
			for _, p := range paths {
				rs, err := ParseRules(ms.Files[p], p, SourceManaged)
				if err != nil {
					next.errs = append(next.errs, err.Error())
					continue
				}
				managed = append(managed, rs...)
			}
		}
	}
	next.managed = managed
	custom, errs := LoadDir(s.opts.CustomDir, SourceCustom)
	for _, err := range errs {
		next.errs = append(next.errs, err.Error())
	}

	overrides, err := s.overrides()
	if err != nil {
		next.errs = append(next.errs, "overrides: "+err.Error())
	}

	seen := map[string]bool{}
	used := map[string]bool{}
	for _, r := range append(append([]*Rule(nil), managed...), custom...) {
		if seen[r.ID] {
			next.errs = append(next.errs, fmt.Sprintf("%s: duplicate rule id %s (skipped)", r.File, r.ID))
			continue
		}
		seen[r.ID] = true
		prg, err := s.program(r.Expression)
		if err != nil {
			next.errs = append(next.errs, fmt.Sprintf("%s: %s: %v", r.File, r.ID, err))
			continue
		}
		cr := &crule{rule: r, prg: prg, enabled: true, action: r.Action, mode: r.Mode}
		if ov, ok := overrides[r.ID]; ok {
			if err := checkOverride(ov); err != nil {
				next.errs = append(next.errs, fmt.Sprintf("override %s: %v (ignored)", r.ID, err))
			} else {
				o := ov
				cr.override = &o
				if ov.Enabled != nil {
					cr.enabled = *ov.Enabled
				}
				if ov.Action != nil {
					cr.action = *ov.Action
				}
				if ov.Mode != nil {
					cr.mode = *ov.Mode
				}
			}
		}
		cr.simulated = cr.mode == ModeLog || s.opts.Mode == ModeLog
		next.all = append(next.all, cr)
		used[r.ID] = true
	}
	sort.Slice(next.all, func(i, j int) bool { return next.all[i].rule.ID < next.all[j].rule.ID })
	for _, cr := range next.all {
		if cr.enabled {
			next.byPhase[cr.rule.Phase] = append(next.byPhase[cr.rule.Phase], cr)
		}
	}
	for _, list := range next.byPhase {
		sort.SliceStable(list, func(i, j int) bool {
			return list[i].action == ActionSkip && !list[i].simulated && !(list[j].action == ActionSkip && !list[j].simulated)
		})
	}
	s.cur.Store(next)
	s.pruneProgs(next)
	if len(next.errs) > 0 {
		return errors.New(strings.Join(next.errs, "; "))
	}
	return nil
}

func (s *Set) program(expr string) (*Program, error) {
	s.progMu.Lock()
	defer s.progMu.Unlock()
	if p, ok := s.progs[expr]; ok {
		return p, nil
	}
	p, err := Compile(expr)
	if err != nil {
		return nil, err
	}
	s.progs[expr] = p
	return p, nil
}

func (s *Set) pruneProgs(c *compiled) {
	s.progMu.Lock()
	defer s.progMu.Unlock()
	live := map[string]bool{}
	for _, cr := range c.all {
		live[cr.rule.Expression] = true
	}
	for k := range s.progs {
		if !live[k] {
			delete(s.progs, k)
		}
	}
}

// overrides merges config overrides with database overrides (database wins field by field).
func (s *Set) overrides() (map[string]Override, error) {
	out := map[string]Override{}
	for id, o := range s.opts.Config {
		out[id] = o
	}
	if s.opts.DB == nil {
		return out, nil
	}
	db, err := s.opts.DB.RuleOverrides()
	if err != nil {
		return out, err
	}
	for id, o := range db {
		m := out[id]
		if o.Enabled != nil {
			m.Enabled = o.Enabled
		}
		if o.Action != nil {
			m.Action = o.Action
		}
		if o.Mode != nil {
			m.Mode = o.Mode
		}
		out[id] = m
	}
	return out, nil
}

func checkOverride(o Override) error {
	if o.Action != nil && precedence[*o.Action] == 0 {
		return fmt.Errorf("action %q: want log, misdirect, tarpit, block or skip", *o.Action)
	}
	if o.Mode != nil && *o.Mode != ModeLog && *o.Mode != ModeEnforce {
		return fmt.Errorf("mode %q: want log or enforce", *o.Mode)
	}
	return nil
}

// WriteOverride applies a console change to one rule's stored override: fields set in patch replace
// the stored ones, nil fields keep them. It returns the stored result. Use Set.SetOverride when an
// engine is running, so it reloads.
func WriteOverride(db OverrideStore, id string, patch Override) (Override, error) {
	if db == nil {
		return Override{}, errors.New("no database for overrides")
	}
	if !managedID.MatchString(id) && !customID.MatchString(id) {
		return Override{}, fmt.Errorf("invalid rule id %q", id)
	}
	if err := checkOverride(patch); err != nil {
		return Override{}, err
	}
	all, err := db.RuleOverrides()
	if err != nil {
		return Override{}, err
	}
	o := all[id]
	if patch.Enabled != nil {
		o.Enabled = patch.Enabled
	}
	if patch.Action != nil {
		o.Action = patch.Action
	}
	if patch.Mode != nil {
		o.Mode = patch.Mode
	}
	return o, db.SetRuleOverride(id, o)
}

// SetOverride replaces the console override of a loaded rule (the console merges its PATCH body
// with RuleOverride first; WriteOverride does that merge for other callers) and reloads. An empty
// override deletes it.
func (s *Set) SetOverride(id string, o Override) error {
	if s.Rule(id) == nil {
		return fmt.Errorf("unknown rule %q", id)
	}
	if s.opts.DB == nil {
		return errors.New("no database for overrides")
	}
	if err := checkOverride(o); err != nil {
		return err
	}
	if err := s.opts.DB.SetRuleOverride(id, o); err != nil {
		return err
	}
	_ = s.Reload() // per-rule load errors are reported through Errors
	return nil
}

// ClearOverride deletes the console override of one rule (config overrides stay) and reloads.
func (s *Set) ClearOverride(id string) error {
	if s.opts.DB == nil {
		return errors.New("no database for overrides")
	}
	if err := s.opts.DB.SetRuleOverride(id, Override{}); err != nil {
		return err
	}
	_ = s.Reload()
	return nil
}

func (s *Set) fingerprint() string {
	var b strings.Builder
	if s.opts.Fingerprint != nil {
		b.WriteString(s.opts.Fingerprint())
	}
	if s.opts.CustomDir != "" {
		_ = filepath.WalkDir(s.opts.CustomDir, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if info, err := d.Info(); err == nil {
				fmt.Fprintf(&b, "|%s:%d:%d", p, info.Size(), info.ModTime().UnixNano())
			}
			return nil
		})
	}
	return b.String()
}

// Watch reloads whenever the managed bundle (Options.Fingerprint) or the custom rules directory
// changes, checking every interval until ctx ends. logf reports reloads and errors.
func (s *Set) Watch(ctx context.Context, every time.Duration, logf func(string, ...any)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		c := s.cur.Load()
		if c != nil && s.fingerprint() == c.fp {
			continue
		}
		err := s.Reload()
		if logf != nil {
			logf("rules: reloaded %d rules (managed %s)", len(s.Rules()), s.Version())
			if err != nil {
				logf("rules: %v", err)
			}
		}
	}
}
