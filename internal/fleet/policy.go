package fleet

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/safenow-ai/flytrap/internal/config"
	"github.com/safenow-ai/flytrap/internal/rules"
)

// Engine is the rules engine a policy applies to (*rules.Set implements it).
type Engine interface {
	SetLayer(rules.Layer) error
	Rules() []rules.RuleInfo
	LoadErrors() []rules.LoadError
}

var _ Engine = (*rules.Set)(nil)

// prepared is a policy checked and ready to apply.
type prepared struct {
	layer rules.Layer
	files map[string][]byte // custom rule file name -> YAML
	ids   []string          // custom rule IDs written
	errs  []PolicyError
}

// prepare validates a policy: every custom rule must parse, hold exactly one rule whose ID is the
// given one (C-...) and compile; every override and the global mode must be valid. What fails is
// reported and left out; the rest applies.
func prepare(p *Policy, home string) prepared {
	out := prepared{files: map[string][]byte{}, errs: []PolicyError{}}
	out.layer.Dir = RulesDir(home)
	if p == nil {
		return out
	}
	if p.GlobalMode != nil {
		switch *p.GlobalMode {
		case rules.ModeEnforce, rules.ModeLog:
			out.layer.Mode = *p.GlobalMode
		default:
			out.errs = append(out.errs, PolicyError{Error: fmt.Sprintf("global_mode %q: want enforce, log or null", *p.GlobalMode)})
		}
	}
	ids := make([]string, 0, len(p.Overrides))
	for id := range p.Overrides {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		o := p.Overrides[id]
		if o.Empty() {
			continue
		}
		if err := checkOverride(o); err != nil {
			out.errs = append(out.errs, PolicyError{RuleID: id, Error: "override: " + err.Error()})
			continue
		}
		if out.layer.Overrides == nil {
			out.layer.Overrides = map[string]rules.Override{}
		}
		out.layer.Overrides[id] = o
	}
	seen := map[string]bool{}
	for _, cr := range p.CustomRules {
		if err := checkCustomRule(cr); err != nil {
			out.errs = append(out.errs, PolicyError{RuleID: cr.ID, Error: err.Error()})
			continue
		}
		if seen[cr.ID] {
			out.errs = append(out.errs, PolicyError{RuleID: cr.ID, Error: "listed twice (the first one applies)"})
			continue
		}
		seen[cr.ID] = true
		out.files[cr.ID+".yaml"] = []byte(cr.YAML)
		out.ids = append(out.ids, cr.ID)
	}
	return out
}

func checkOverride(o rules.Override) error {
	if o.Action != nil {
		switch *o.Action {
		case rules.ActionLog, rules.ActionMisdirect, rules.ActionTarpit, rules.ActionBlock, rules.ActionSkip:
		default:
			return fmt.Errorf("action %q: want log, misdirect, tarpit, block or skip", *o.Action)
		}
	}
	if o.Mode != nil && *o.Mode != rules.ModeLog && *o.Mode != rules.ModeEnforce {
		return fmt.Errorf("mode %q: want log or enforce", *o.Mode)
	}
	return nil
}

func checkCustomRule(cr PolicyRule) error {
	if !strings.HasPrefix(cr.ID, "C-") {
		return fmt.Errorf("custom rule id %q must start with C-", cr.ID)
	}
	rs, err := rules.ParseRules([]byte(cr.YAML), cr.ID+".yaml", rules.SourceCustom)
	if err != nil {
		var pe *rules.ParseError
		if errors.As(err, &pe) {
			return pe.Err
		}
		return err
	}
	if len(rs) != 1 {
		return fmt.Errorf("the YAML holds %d rules; want exactly one", len(rs))
	}
	if rs[0].ID != cr.ID {
		return fmt.Errorf("the YAML's rule id is %q, not %q", rs[0].ID, cr.ID)
	}
	if _, err := rules.Compile(rs[0].Expression); err != nil {
		return fmt.Errorf("expression: %v", err)
	}
	return nil
}

// writeRulesDir replaces dir's contents with files: written to a new directory first, then swapped
// in with two renames, so the engine never loads half a policy.
func writeRulesDir(dir string, files map[string][]byte) error {
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	if len(files) == 0 {
		return os.RemoveAll(dir)
	}
	tmp, err := os.MkdirTemp(parent, ".fleet-new-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(tmp, name), b, 0o600); err != nil {
			return err
		}
	}
	if err := os.Chmod(tmp, 0o700); err != nil {
		return err
	}
	old := filepath.Join(parent, ".fleet-old-"+randSuffix())
	hadOld := false
	if _, err := os.Stat(dir); err == nil {
		if err := os.Rename(dir, old); err != nil {
			return err
		}
		hadOld = true
	}
	if err := os.Rename(tmp, dir); err != nil {
		if hadOld {
			_ = os.Rename(old, dir)
		}
		return err
	}
	if hadOld {
		_ = os.RemoveAll(old)
	}
	return nil
}

// apply writes the policy's custom rules, hands the layer to the engine (which reloads) and returns
// what could not be applied, including custom rules the engine then skipped.
func apply(p *Policy, home string, eng Engine) []PolicyError {
	pr := prepare(p, home)
	if err := writeRulesDir(RulesDir(home), pr.files); err != nil {
		pr.errs = append(pr.errs, PolicyError{Error: "writing custom rules: " + err.Error()})
	}
	if eng == nil {
		return pr.errs
	}
	_ = eng.SetLayer(pr.layer) // per-rule problems are checked below
	loaded := map[string]string{}
	for _, ri := range eng.Rules() {
		loaded[ri.ID] = ri.Origin
	}
	loadErrs := eng.LoadErrors()
	for _, id := range pr.ids {
		if loaded[id] == rules.OriginFleet {
			continue
		}
		why := "not loaded"
		for _, le := range loadErrs {
			if le.ID == id && le.File == id+".yaml" {
				why = le.Error
				break
			}
		}
		pr.errs = append(pr.errs, PolicyError{RuleID: id, Error: why})
	}
	return pr.errs
}

// StoredLayer is the layer of the stored policy, for an engine built outside `flytrap up` (the
// `flytrap rules` commands). ok is false when there is no policy or the fleet is not configured.
// It does not write anything.
func StoredLayer(home string, cfg config.Fleet, hostname string) (rules.Layer, bool) {
	r, err := Resolve(home, cfg, hostname)
	if err != nil || r.Source == "" {
		return rules.Layer{}, false
	}
	p := loadPolicy(home)
	if p == nil {
		return rules.Layer{}, false
	}
	return prepare(p, home).layer, true
}
