package rules

// Layer is what a Set takes from outside this install's own files: the policy of a management
// server (docs/fleet.md) on a trap server, or the trap server's custom rules on a standalone gateway.
// The zero Layer changes nothing.
type Layer struct {
	// Overrides win over config and database overrides, field by field (nil keeps the lower value).
	Overrides map[string]Override
	// Mode replaces rules.mode when it is "enforce" or "log"; "" leaves it alone.
	Mode string
	// Dir holds custom rules (*.yaml) loaded with origin fleet. Missing is fine.
	Dir string
	// Rules are custom rules as YAML, one rule each, loaded with their own origin.
	Rules []LayerRule
}

// LayerRule is one custom rule delivered as YAML.
type LayerRule struct {
	ID     string `json:"id"`
	YAML   string `json:"yaml"`
	Origin string `json:"origin"`
}

// ErrLocalWins is LoadError.Error for a layer rule skipped because a managed or local custom rule
// has the same ID.
const ErrLocalWins = "a local rule with the same id wins"

// LoadError is a rule or override skipped by the last reload.
type LoadError struct {
	ID    string `json:"id"`    // "" when the rule's ID could not be read
	File  string `json:"file"`  // the rule file's base name, "" when there is none
	Error string `json:"error"` // the reason, without the file path
}

// SetLayer replaces the engine's layer and reloads. The returned error lists skipped rules, like
// Reload.
func (s *Set) SetLayer(l Layer) error {
	cp := l
	s.layer.Store(&cp)
	return s.Reload()
}

// CurrentLayer returns the layer in use (the zero Layer when none was set).
func (s *Set) CurrentLayer() Layer {
	if l := s.layer.Load(); l != nil {
		return *l
	}
	return Layer{}
}

// LoadErrors lists what the last reload skipped, with rule IDs and files where known.
func (s *Set) LoadErrors() []LoadError {
	if c := s.cur.Load(); c != nil {
		return append([]LoadError{}, c.loadErrs...)
	}
	return []LoadError{}
}

// CustomRules returns every loaded custom rule (the custom rules directory and the layer), sorted
// by ID. Each is a copy without its tests.
func (s *Set) CustomRules() []Rule {
	c := s.cur.Load()
	if c == nil {
		return nil
	}
	var out []Rule
	for _, cr := range c.all {
		if cr.rule.Source != SourceCustom {
			continue
		}
		r := *cr.rule
		r.Tests = nil
		out = append(out, r)
	}
	return out
}
