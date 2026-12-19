// Package plant is the planting engine: it reads decoy packs, plans where each decoy goes (dry run by
// default), writes them, records them in the trap server's manifest, and removes them cleanly.
package plant

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/template"

	"github.com/safenow-ai/flytrap/internal/model"
	"github.com/safenow-ai/flytrap/packs"
	"gopkg.in/yaml.v3"
)

// Pack is one YAML decoy template.
type Pack struct {
	ID          string `yaml:"id"`
	Type        string `yaml:"type"`
	Description string `yaml:"description"`
	Targets     struct {
		Files  []string `yaml:"files"`
		Create string   `yaml:"create"`
	} `yaml:"targets"`
	Insert string `yaml:"insert"` // append | create | ci
	// CreateMissing lets an append pack create the file when the host does not have it yet.
	CreateMissing bool   `yaml:"create_missing"`
	Template      string `yaml:"template"`
	// Requires are globs (files or directories). When set, the pack only plants in a target that
	// has at least one of them, so a Django repo never gets wp-config.php and a repo with no
	// Dockerfile never gets a k8s Secret.
	Requires  []string `yaml:"requires"`
	Tailor    bool     `yaml:"tailor"`
	Tags      []string `yaml:"tags"`
	AgentBait bool     `yaml:"agent_bait"` // tripwires and MCP decoys: off in active dev repos
	Profiles  []string `yaml:"profiles"`   // repo (default) | server | ci
	Source    string   `yaml:"-"`

	tmpl   *template.Template
	create *template.Template
}

// HasProfile reports whether the pack applies to a target profile.
func (p *Pack) HasProfile(profile string) bool {
	if len(p.Profiles) == 0 {
		return profile == "repo"
	}
	for _, x := range p.Profiles {
		if x == profile {
			return true
		}
	}
	return false
}

func validType(t string) bool {
	for _, c := range model.Catalog {
		if c.Type == t {
			return true
		}
	}
	return false
}

// ParsePack parses and validates one pack.
func ParsePack(b []byte, source string) (*Pack, error) {
	var p Pack
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	p.Source = source
	switch {
	case p.ID == "":
		return nil, fmt.Errorf("%s: id is required", source)
	case !validType(p.Type):
		return nil, fmt.Errorf("%s: unknown type %q", source, p.Type)
	case p.Template == "":
		return nil, fmt.Errorf("%s: template is required", source)
	}
	switch p.Insert {
	case "append":
		if len(p.Targets.Files) == 0 {
			return nil, fmt.Errorf("%s: insert: append needs targets.files", source)
		}
	case "create":
		if p.Targets.Create == "" {
			return nil, fmt.Errorf("%s: insert: create needs targets.create", source)
		}
		if filepath.IsAbs(p.Targets.Create) || strings.Contains(p.Targets.Create, "..") {
			return nil, fmt.Errorf("%s: targets.create must be a relative path inside the target", source)
		}
	case "ci":
		if !p.HasProfile("ci") {
			p.Profiles = append(p.Profiles, "ci")
		}
	default:
		return nil, fmt.Errorf("%s: insert must be append, create or ci", source)
	}
	for _, f := range p.Targets.Files {
		if filepath.IsAbs(f) || strings.Contains(f, "..") {
			return nil, fmt.Errorf("%s: targets.files must be relative paths inside the target", source)
		}
	}
	var err error
	if p.tmpl, err = template.New(p.ID).Funcs(funcs).Option("missingkey=error").Parse(p.Template); err != nil {
		return nil, fmt.Errorf("%s: template: %w", source, err)
	}
	if p.Targets.Create != "" {
		if p.create, err = template.New(p.ID + "-path").Funcs(funcs).Parse(p.Targets.Create); err != nil {
			return nil, fmt.Errorf("%s: targets.create: %w", source, err)
		}
	}
	return &p, nil
}

// LoadFS loads every *.yaml/*.yml pack in a filesystem.
func LoadFS(fsys fs.FS, label string) ([]*Pack, error) {
	var out []*Pack
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !(strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml")) {
			return nil
		}
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		pk, err := ParsePack(b, label+"/"+p)
		if err != nil {
			return err
		}
		out = append(out, pk)
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, err
}

// LoadPacks returns the built-in packs plus any in extra directories (same ID overrides built-in).
func LoadPacks(dirs ...string) ([]*Pack, error) {
	all, err := LoadFS(packs.FS, "builtin")
	if err != nil {
		return nil, err
	}
	byID := map[string]int{}
	for i, p := range all {
		byID[p.ID] = i
	}
	for _, d := range dirs {
		if d == "" {
			continue
		}
		extra, err := LoadFS(os.DirFS(d), d)
		if err != nil {
			return nil, err
		}
		for _, p := range extra {
			if i, ok := byID[p.ID]; ok {
				all[i] = p
			} else {
				byID[p.ID] = len(all)
				all = append(all, p)
			}
		}
	}
	return all, nil
}

// Row is one synthetic honey-file record. Synthetic data only: example.com emails, made-up names.
type Row struct{ ID, Name, Email, Plan string }

var (
	firstNames = []string{"Ava", "Liam", "Maya", "Noah", "Isla", "Ethan", "Zara", "Omar", "Lena", "Ravi", "Chloe", "Mateo", "Priya", "Jonas"}
	lastNames  = []string{"Hart", "Okafor", "Lindqvist", "Moreau", "Tanaka", "Reyes", "Novak", "Shah", "Keller", "Brennan", "Costa", "Ibrahim"}
	plans      = []string{"starter", "growth", "enterprise", "growth", "starter"}
)

var funcs = template.FuncMap{
	"upper": strings.ToUpper,
	"lower": strings.ToLower,
	// Stacks whose config files hold base64 (k8s data, .docker/config.json, APP_KEY) need the
	// encoded form to match the plaintext credential the listener checks.
	"b64": func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) },
	"b64auth": func(user, pass string) string {
		return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	},
	"b64url": func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) },
	"rows": func(n int) []Row {
		out := make([]Row, n)
		for i := range out {
			f, l := firstNames[(i*5+3)%len(firstNames)], lastNames[(i*7+1)%len(lastNames)]
			out[i] = Row{
				ID:    fmt.Sprintf("C%06d", 104000+i*37),
				Name:  f + " " + l,
				Email: strings.ToLower(f+"."+l) + "@example.com",
				Plan:  plans[i%len(plans)],
			}
		}
		return out
	},
}
