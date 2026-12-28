package rules

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Rule is one rule as written in YAML (docs/rules.md).
type Rule struct {
	ID          string   `yaml:"id" json:"id"`
	Version     int      `yaml:"version" json:"version"`
	Name        string   `yaml:"name" json:"name"`
	Description string   `yaml:"description,omitempty" json:"description,omitempty"`
	Severity    string   `yaml:"severity" json:"severity"`
	Phase       string   `yaml:"phase,omitempty" json:"phase"`
	Expression  string   `yaml:"expression" json:"expression"`
	Evidence    []string `yaml:"evidence,omitempty" json:"evidence,omitempty"`
	Score       float64  `yaml:"score,omitempty" json:"score,omitempty"`
	Action      string   `yaml:"action,omitempty" json:"action"`
	Mode        string   `yaml:"mode,omitempty" json:"mode"`
	Tags        []string `yaml:"tags,omitempty" json:"tags,omitempty"`
	References  []string `yaml:"references,omitempty" json:"references,omitempty"`
	// Tests are examples the rule must (match: true) or must not (match: false) fire on. The feed
	// requires at least one of each; `flytrap rules test` runs them.
	Tests []Example `yaml:"tests,omitempty" json:"tests,omitempty"`

	File   string `yaml:"-" json:"file,omitempty"`
	Source string `yaml:"-" json:"source"`
	// Origin is where the rule came from: local (the feed or the custom rules directory) or fleet
	// (delivered by a management server, docs/fleet.md). A standalone gateway keeps the origin the
	// trap server reported.
	Origin string `yaml:"-" json:"origin,omitempty"`
}

// Origins.
const (
	OriginLocal = "local"
	OriginFleet = "fleet"
)

// ParseError is a rule file that failed to parse or validate. Its message is "<file>: <error>".
type ParseError struct {
	File string
	ID   string // the rule's ID when it was read, else ""
	Err  error
}

func (e *ParseError) Error() string { return e.File + ": " + e.Err.Error() }
func (e *ParseError) Unwrap() error { return e.Err }

// Example is one test case of a rule.
type Example struct {
	Name    string  `yaml:"name" json:"name"`
	Match   bool    `yaml:"match" json:"match"`
	Request Request `yaml:"request,omitempty" json:"request"`
	Session Session `yaml:"session,omitempty" json:"session"`
	Decoy   Decoy   `yaml:"decoy,omitempty" json:"decoy"`
}

// Limits on what a rule file may contain.
const (
	MaxExpressionLen = 64 << 10 // room for an IP list of 1,000 addresses
	MaxRuleFileSize  = 256 << 10
	MaxScore         = 10
)

var (
	managedID = regexp.MustCompile(`^FT-[0-9]{4}$`)
	customID  = regexp.MustCompile(`^C-[A-Za-z0-9_.-]{1,64}$`)
	labels    = map[string]bool{"ai_agent": true, "scanner": true, "human": true}
)

// Validate checks a rule's fields (not its expression; Compile does that) and fills defaults:
// phase request, action log, mode log.
func (r *Rule) Validate() error {
	switch r.Source {
	case SourceManaged:
		if !managedID.MatchString(r.ID) {
			return fmt.Errorf("managed rule id %q: want FT-<4 digits>", r.ID)
		}
	case SourceCustom:
		if !customID.MatchString(r.ID) {
			return fmt.Errorf("custom rule id %q: want C-<letters, digits, . _ ->", r.ID)
		}
	default:
		return fmt.Errorf("rule %q: unknown source %q", r.ID, r.Source)
	}
	if r.Version < 1 {
		return fmt.Errorf("%s: version must be 1 or more", r.ID)
	}
	if strings.TrimSpace(r.Name) == "" || len(r.Name) > 120 {
		return fmt.Errorf("%s: name is required (at most 120 characters)", r.ID)
	}
	if severityRank[r.Severity] == 0 {
		return fmt.Errorf("%s: severity %q: want info, low, medium, high or critical", r.ID, r.Severity)
	}
	if r.Phase == "" {
		r.Phase = PhaseRequest
	}
	if r.Phase != PhaseRequest && r.Phase != PhaseSession {
		return fmt.Errorf("%s: phase %q: want request or session", r.ID, r.Phase)
	}
	r.Expression = strings.TrimSpace(r.Expression)
	if r.Expression == "" {
		return fmt.Errorf("%s: expression is required", r.ID)
	}
	if len(r.Expression) > MaxExpressionLen {
		return fmt.Errorf("%s: expression is longer than %d characters", r.ID, MaxExpressionLen)
	}
	for _, l := range r.Evidence {
		if !labels[l] {
			return fmt.Errorf("%s: evidence label %q: want ai_agent, scanner or human", r.ID, l)
		}
	}
	if r.Score < 0 || r.Score > MaxScore {
		return fmt.Errorf("%s: score must be between 0 and %d", r.ID, MaxScore)
	}
	if r.Action == "" {
		r.Action = ActionLog
	}
	if precedence[r.Action] == 0 {
		return fmt.Errorf("%s: action %q: want log, misdirect, tarpit, block or skip", r.ID, r.Action)
	}
	// Blocking is opt-in: only an operator (a custom rule or an override) turns it on.
	if r.Source == SourceManaged && r.Action == ActionBlock {
		return fmt.Errorf("%s: managed rules may not default to block (operators opt in with an override)", r.ID)
	}
	if r.Mode == "" {
		r.Mode = ModeLog
	}
	if r.Mode != ModeLog && r.Mode != ModeEnforce {
		return fmt.Errorf("%s: mode %q: want log or enforce", r.ID, r.Mode)
	}
	for _, ref := range r.References {
		if !strings.HasPrefix(ref, "https://") && !strings.HasPrefix(ref, "http://") {
			return fmt.Errorf("%s: reference %q is not a URL", r.ID, ref)
		}
	}
	for i, t := range r.Tests {
		if t.Name == "" {
			r.Tests[i].Name = fmt.Sprintf("test %d", i+1)
		}
	}
	return nil
}

// ParseRules reads one or more YAML documents (separated by ---), each one rule. Unknown fields are
// errors, so a typo does not silently disable part of a rule.
func ParseRules(data []byte, file, source string) ([]*Rule, error) {
	if len(data) > MaxRuleFileSize {
		return nil, &ParseError{File: file, Err: fmt.Errorf("larger than %d bytes", MaxRuleFileSize)}
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var out []*Rule
	for {
		var r Rule
		err := dec.Decode(&r)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, &ParseError{File: file, Err: err}
		}
		if r.ID == "" && r.Expression == "" && r.Name == "" {
			continue // empty document
		}
		r.File, r.Source = file, source
		if err := r.Validate(); err != nil {
			return nil, &ParseError{File: file, ID: r.ID, Err: err}
		}
		out = append(out, &r)
	}
	return out, nil
}

// SourceFor guesses a rule's source from its ID (for `flytrap rules test`).
func SourceFor(id string) string {
	if strings.HasPrefix(id, "FT-") {
		return SourceManaged
	}
	return SourceCustom
}

// ParseFile reads a rule file of either source, deciding per rule from its ID.
func ParseFile(path string) ([]*Rule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var probe struct {
		ID string `yaml:"id"`
	}
	_ = yaml.Unmarshal(data, &probe)
	return ParseRules(data, path, SourceFor(probe.ID))
}

// LoadFS reads every *.yaml / *.yml file under dir in fsys (sorted). Files that fail to parse are
// reported in errs and skipped, so one bad file does not take the other rules down.
func LoadFS(fsys fs.FS, dir, source string) (rules []*Rule, errs []error) {
	var files []string
	_ = fs.WalkDir(fsys, dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == dir && errors.Is(err, fs.ErrNotExist) {
				return fs.SkipAll
			}
			errs = append(errs, err)
			return nil
		}
		if !d.IsDir() && (strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml")) {
			files = append(files, p)
		}
		return nil
	})
	sort.Strings(files)
	for _, f := range files {
		data, err := fs.ReadFile(fsys, f)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		rs, err := ParseRules(data, f, source)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		rules = append(rules, rs...)
	}
	return rules, errs
}

// LoadDir is LoadFS on a directory of the local file system. A missing directory is not an error.
func LoadDir(dir, source string) ([]*Rule, []error) {
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	rs, errs := LoadFS(os.DirFS(dir), ".", source)
	for _, r := range rs {
		r.File = filepath.Join(dir, r.File)
	}
	return rs, errs
}
