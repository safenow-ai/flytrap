package plant

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/safenow-ai/flytrap/internal/decoys"
	"github.com/safenow-ai/flytrap/internal/model"
	"github.com/safenow-ai/flytrap/internal/tailor"
)

// Server is the part of the trap server's admin API the planting engine needs. The manifest is kept
// there, never next to the decoys.
type Server interface {
	Materials(req decoys.Request) ([]decoys.Materials, error)
	Activate(ds []*model.Decoy) error
	Manifest() ([]*model.Decoy, error)
	MarkRemoved(id string) error
	// Quiet makes the server ignore file-open reports (flytrap watch) for these decoys for d: planting
	// and removing read and rewrite decoy files, and that must not look like an intruder reading them.
	Quiet(ids []string, d time.Duration) error
}

// Options controls one plant run.
type Options struct {
	Root             string // target directory (absolute)
	Profile          string // repo | server | ci
	CIName           string // for profile ci: a label such as github-actions
	Packs            []*Pack
	Only             []string // pack IDs or decoy types; empty = all
	IncludeAgentBait bool     // plant tripwires and MCP decoys even in an active dev repo
	ActiveRepo       bool     // set by the caller (recent commits)
	Tailor           tailor.Profile
	Host             string
	BaseURL          string // override the trap's public URL (lab)
	PGHost           string // override the Postgres host planted in connection strings (lab)
	PGPort           int
}

// Item is one planned decoy.
type Item struct {
	Pack      *Pack
	File      string // relative to Root; "" for CI
	Mode      string // append | create | ci
	AppendNew bool   // the append target may be created (pack.CreateMissing)
}

// Skip explains why a pack was not planned.
type Skip struct {
	PackID string
	Reason string
}

// Rendered is an item with its content.
type Rendered struct {
	Item
	Materials   decoys.Materials
	Content     string // rendered template
	Inserted    string // exact bytes added to the file (append adds a separating newline when needed)
	Location    string
	CreatedDirs []string
	CreatedFile bool // append target that planting creates; removing the last decoy deletes it
}

func (o Options) wants(p *Pack) bool {
	if len(o.Only) == 0 {
		return true
	}
	for _, x := range o.Only {
		if x == p.ID || x == p.Type {
			return true
		}
	}
	return false
}

// Plan decides where each pack would go. Nothing is written.
func Plan(o Options) ([]Item, []Skip) {
	var items []Item
	var skips []Skip
	usedCreate := map[string]bool{}
	for _, p := range o.Packs {
		if !p.HasProfile(o.Profile) || !o.wants(p) {
			continue
		}
		if p.AgentBait && o.ActiveRepo && !o.IncludeAgentBait {
			skips = append(skips, Skip{p.ID, "agent bait is off in an active dev repo: your own coding agents would trip it (use --agent-bait)"})
			continue
		}
		if len(p.Requires) > 0 && !hasAny(o.Root, p.Requires) {
			skips = append(skips, Skip{p.ID, "not this kind of app (none of " + strings.Join(p.Requires, ", ") + ")"})
			continue
		}
		switch p.Insert {
		case "ci":
			if o.Profile == "ci" {
				items = append(items, Item{Pack: p, Mode: "ci"})
			}
		case "append":
			found := ""
			for _, g := range p.Targets.Files {
				matches, _ := filepath.Glob(filepath.Join(o.Root, g))
				for _, m := range matches {
					if st, err := os.Stat(m); err == nil && st.Mode().IsRegular() {
						found, _ = filepath.Rel(o.Root, m)
						break
					}
				}
				if found != "" {
					break
				}
			}
			if found == "" && p.CreateMissing {
				for _, g := range p.Targets.Files {
					if !strings.ContainsAny(g, "*?[") {
						found = filepath.ToSlash(filepath.Clean(g))
						break
					}
				}
			}
			if found == "" {
				skips = append(skips, Skip{p.ID, "no matching file (" + strings.Join(p.Targets.Files, ", ") + ")"})
				continue
			}
			items = append(items, Item{Pack: p, File: filepath.ToSlash(found), Mode: "append", AppendNew: p.CreateMissing})
		case "create":
			var b bytes.Buffer
			if err := p.create.Execute(&b, baseData(o)); err != nil {
				skips = append(skips, Skip{p.ID, "path template: " + err.Error()})
				continue
			}
			rel := filepath.ToSlash(filepath.Clean(b.String()))
			if strings.HasPrefix(rel, "../") || filepath.IsAbs(rel) {
				skips = append(skips, Skip{p.ID, "path leaves the target"})
				continue
			}
			if _, err := os.Lstat(filepath.Join(o.Root, rel)); err == nil || usedCreate[rel] {
				skips = append(skips, Skip{p.ID, rel + " already exists"})
				continue
			}
			usedCreate[rel] = true
			items = append(items, Item{Pack: p, File: rel, Mode: "create"})
		}
	}
	return items, skips
}

// Data is what pack templates render with.
type Data struct {
	decoys.Materials
	Prefix  string
	Project string
	Service string
	Year    int
	Num     int
}

func randNum(min, max int64) int {
	n, err := rand.Int(rand.Reader, big.NewInt(max-min))
	if err != nil {
		return int(min)
	}
	return int(min + n.Int64())
}

func baseData(o Options) Data {
	d := Data{Project: o.Tailor.Project, Service: o.Tailor.Service, Prefix: o.Tailor.Prefix, Year: time.Now().Year(), Num: randNum(1200, 9800)}
	if d.Service == "" {
		d.Service = "app"
	}
	return d
}

// MaterialItems turns plan items into a materials request.
func MaterialItems(items []Item, o Options) []decoys.Item {
	out := make([]decoys.Item, len(items))
	for i, it := range items {
		out[i] = decoys.Item{Type: it.Pack.Type, PackID: it.Pack.ID, DBName: o.Tailor.DBName, DBUser: o.Tailor.DBUser,
			APIPrefix: o.Tailor.APIName, MCPName: o.Tailor.MCPName}
	}
	return out
}

// Render fills each template and works out exactly what will be added to each file.
func Render(items []Item, mats []decoys.Materials, o Options) ([]Rendered, error) {
	if len(items) != len(mats) {
		return nil, fmt.Errorf("server returned %d materials for %d decoys", len(mats), len(items))
	}
	files := map[string][]byte{}  // working copies, so several packs can append to one file
	newFiles := map[string]bool{} // append targets that don't exist yet (create_missing packs)
	var out []Rendered
	for i, it := range items {
		d := baseData(o)
		d.Materials = mats[i]
		if !it.Pack.Tailor {
			d.Prefix = ""
		}
		var b bytes.Buffer
		if err := it.Pack.tmpl.Execute(&b, d); err != nil {
			return nil, fmt.Errorf("%s: %w", it.Pack.ID, err)
		}
		content := b.String()
		if !strings.HasSuffix(content, "\n") {
			content += "\n"
		}
		r := Rendered{Item: it, Materials: mats[i], Content: content}
		switch it.Mode {
		case "append":
			cur, ok := files[it.File]
			if !ok {
				var err error
				cur, err = os.ReadFile(filepath.Join(o.Root, it.File))
				if err != nil && !(errors.Is(err, os.ErrNotExist) && it.AppendNew) {
					return nil, err
				}
				if err != nil {
					newFiles[it.File] = true
				}
			}
			r.CreatedFile = newFiles[it.File]
			sep := ""
			if len(cur) > 0 {
				if !bytes.HasSuffix(cur, []byte("\n")) {
					sep = "\n"
				}
				sep += "\n"
			}
			r.Inserted = sep + content
			if it.AppendNew {
				r.CreatedDirs = missingDirs(o.Root, it.File)
			}
			files[it.File] = append(append([]byte{}, cur...), r.Inserted...)
		case "create":
			r.Inserted = content
			r.CreatedDirs = missingDirs(o.Root, it.File)
		case "ci":
			r.Inserted = content
		}
		r.Location = location(o, it, content)
		out = append(out, r)
	}
	return out, nil
}

// hasAny reports whether any of the globs matches a file or directory under root.
func hasAny(root string, globs []string) bool {
	for _, g := range globs {
		matches, _ := filepath.Glob(filepath.Join(root, g))
		for _, m := range matches {
			if _, err := os.Stat(m); err == nil {
				return true
			}
		}
	}
	return false
}

// missingDirs lists the parent directories of rel that do not exist yet under root, outermost first.
func missingDirs(root, rel string) []string {
	dir := filepath.Dir(rel)
	var created []string
	for dir != "." && dir != "/" && dir != "" {
		if _, err := os.Stat(filepath.Join(root, dir)); errors.Is(err, os.ErrNotExist) {
			created = append([]string{filepath.ToSlash(dir)}, created...)
		}
		dir = filepath.Dir(dir)
	}
	return created
}

func location(o Options, it Item, content string) string {
	switch o.Profile {
	case "server":
		return "host:" + o.Host + ":~/" + it.File
	case "ci":
		name := ""
		sc := bufio.NewScanner(strings.NewReader(content))
		if sc.Scan() {
			name = strings.SplitN(sc.Text(), "=", 2)[0]
		}
		return "ci:" + o.CIName + ":" + name
	}
	return "repo:" + filepath.Base(o.Root) + "/" + it.File
}

// Decoy builds the manifest entry for a rendered item.
func (r Rendered) Decoy(o Options) *model.Decoy {
	d := &model.Decoy{
		ID: r.Materials.DecoyID, Type: r.Pack.Type, PackID: r.Pack.ID, Location: r.Location, Host: o.Host, Root: o.Root,
		File: r.File, Mode: r.Mode, Inserted: r.Inserted, CreatedDirs: r.CreatedDirs, Status: model.StatusActive,
		Meta:   map[string]string{"description": r.Pack.Description},
		Tokens: decoys.UsedTokens(r.Materials.Tokens, r.Content),
	}
	if r.CreatedFile {
		d.Meta["created_file"] = "true"
	}
	if o.Profile == "ci" {
		d.Root = ""
	}
	return d
}
